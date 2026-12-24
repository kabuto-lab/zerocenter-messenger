//! Real mailbox storage and application tests. Legacy is the default carrier;
//! ME55_TEST_MAILBOX_WSS=1 selects the identical workloads over strict TLS/WSS.
use anyhow::{bail, Result};
use libp2p::{
    futures::StreamExt, identity::Keypair, multiaddr::Protocol, noise, request_response,
    swarm::SwarmEvent, tcp, yamux, Multiaddr, StreamProtocol, Swarm, SwarmBuilder,
};
use std::time::Duration;
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{layer::SubscriberExt, Layer};
use ME55_messenger::{
    crypto::keyring::DekSource,
    network::mailbox_codec::MailboxCodec,
    protocol::{mailbox::*, EnvelopeV2, ProtocolMessage},
};
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn use_wss() -> bool {
    let selected = std::env::var("ME55_TEST_MAILBOX_WSS").as_deref() == Ok("1");
    assert!(
        !selected || cfg!(feature = "https-transport"),
        "WSS test mode requires https-transport; no raw fallback"
    );
    selected
}

#[cfg(feature = "https-transport")]
struct LabTls {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

#[cfg(feature = "https-transport")]
fn lab_tls() -> &'static LabTls {
    static TLS: std::sync::OnceLock<LabTls> = std::sync::OnceLock::new();
    TLS.get_or_init(|| {
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        LabTls {
            ca: ca.der().to_vec(),
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    })
}
/// ME55_TEST_METADATA=all runs the same workloads with R4 formats switched on.
fn metadata() -> ME55_messenger::core::MetadataPrivacy {
    std::env::var("ME55_TEST_METADATA").map_or_else(|_| Default::default(), |v| v.parse().unwrap())
}
struct Server {
    dir: tempfile::TempDir,
    identity: Identity,
    enabled: bool,
    metadata: ME55_messenger::core::MetadataPrivacy,
    keepers: Vec<String>,
    listen_port: u16,
    response_observer: Option<tracing::Dispatch>,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
}
impl Server {
    async fn new(enabled: bool) -> Self {
        let mut out = Self {
            dir: tempfile::tempdir().unwrap(),
            identity: Identity::generate(),
            enabled,
            metadata: metadata(),
            keepers: Vec::new(),
            listen_port: 0,
            response_observer: None,
            tx: mpsc::channel(1).0,
            task: tokio::spawn(async {}),
        };
        out.restart().await;
        out
    }
    async fn restart(&mut self) {
        self.stop().await;
        let lock = ProfileLock::acquire(self.dir.path()).unwrap();
        if self.dir.path().join("identity.json").exists() {
            self.identity = Identity::load_or_create(&lock).unwrap();
        } else {
            self.identity.save(&lock).unwrap();
        }
        #[allow(unused_mut)]
        let mut config = Config {
            profile: "keeper-test".into(),
            data_dir: self.dir.path().to_owned(),
            use_default_bootstraps: false,
            disable_mdns: true,
            enable_mailbox_keeper: self.enabled,
            mailbox_keepers: self.keepers.clone(),
            metadata: self.metadata,
            listen_port: self.listen_port,
            ..Config::default()
        };
        #[cfg(feature = "https-transport")]
        if use_wss() {
            let tls = lab_tls();
            config.transport_policy = ME55_messenger::network::TransportPolicy::HttpsOnly;
            config.https_lab_ports = true;
            config.https_lab_trust_ders = vec![tls.ca.clone()];
            config.https_lab_server_cert_key = Some((tls.cert.clone(), tls.key.clone()));
        }
        // Assert even in feature-off builds, so a requested strict run cannot
        // silently exercise the old carrier.
        assert_eq!(config.transport_policy.requires_wss(), use_wss());
        let mut node = P2PNode::new(
            config,
            self.identity.clone(),
            [95; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        self.tx = tx;
        let run = async move { node.run_with_commands(rx).await.unwrap() };
        self.task = match &self.response_observer {
            Some(observer) => tokio::spawn(run.with_subscriber(observer.clone())),
            None => tokio::spawn(run),
        };
        self.listen_port = self
            .address()
            .await
            .iter()
            .find_map(|part| match part {
                Protocol::Tcp(port) => Some(port),
                _ => None,
            })
            .unwrap();
    }
    async fn stop(&mut self) {
        let previous = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        previous.abort();
        let _ = previous.await;
    }
    async fn address(&self) -> Multiaddr {
        timeout(Duration::from_secs(5), async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.tx
                    .send(NodeCommand::QueryListenAddrs(tx))
                    .await
                    .unwrap();
                if let Some(port) = rx
                    .await
                    .unwrap()
                    .iter()
                    .flat_map(|a| a.iter())
                    .find_map(|p| {
                        if let Protocol::Tcp(port) = p {
                            Some(port)
                        } else {
                            None
                        }
                    })
                {
                    if use_wss() {
                        return Multiaddr::empty()
                            .with(Protocol::Dns4("localhost".into()))
                            .with(Protocol::Tcp(port))
                            .with(Protocol::Wss("/me55/transport/v1".into()))
                            .with(Protocol::P2p(self.identity.peer_id()));
                    }
                    return format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", self.identity.peer_id())
                        .parse()
                        .unwrap();
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Client {
    key: Keypair,
    swarm: Swarm<request_response::Behaviour<MailboxCodec>>,
    #[cfg(feature = "https-transport")]
    authority: Option<ME55_messenger::network::https_transport::HttpsAuthority>,
}
impl Client {
    fn new(key: Keypair) -> Self {
        #[cfg(feature = "https-transport")]
        if use_wss() {
            use libp2p::Transport;
            use ME55_messenger::network::{
                admission::AdmitOpts, https_transport::*, TransportPolicy,
            };
            let opts = AdmitOpts {
                allow_non_443: true,
                privileged_ingress: false,
            };
            let authority = HttpsAuthority::new(opts);
            let tls = tls_client_with_lab_trust(&[lab_tls().ca.clone()]).unwrap();
            let transport = build_wss_noise_yamux(&key, tls).unwrap();
            let transport = GuardedTransport::new(transport, TransportPolicy::HttpsOnly, opts)
                .with_authority(authority.clone())
                .boxed();
            let behaviour = request_response::Behaviour::with_codec(
                MailboxCodec::default(),
                [(
                    StreamProtocol::new("/ME55/mailbox/1.0.0"),
                    request_response::ProtocolSupport::Outbound,
                )],
                request_response::Config::default()
                    .with_request_timeout(Duration::from_secs(5))
                    .with_max_concurrent_streams(4),
            );
            let swarm = Swarm::new(
                transport,
                behaviour,
                key.public().to_peer_id(),
                libp2p::swarm::Config::with_tokio_executor()
                    .with_idle_connection_timeout(Duration::from_secs(60)),
            );
            return Self {
                key,
                swarm,
                authority: Some(authority),
            };
        }
        assert!(!use_wss());
        let swarm = SwarmBuilder::with_existing_identity(key.clone())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| {
                request_response::Behaviour::with_codec(
                    MailboxCodec::default(),
                    [(
                        StreamProtocol::new("/ME55/mailbox/1.0.0"),
                        request_response::ProtocolSupport::Outbound,
                    )],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(5))
                        .with_max_concurrent_streams(4),
                )
            })
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        Self {
            key,
            swarm,
            #[cfg(feature = "https-transport")]
            authority: None,
        }
    }
    async fn rpc(&mut self, mut address: Multiaddr, body: RequestBody) -> Result<ResponseBody> {
        #[cfg(feature = "https-transport")]
        if let Some(authority) = &self.authority {
            authority.authorize_explicit(&address)?;
        }
        let Some(Protocol::P2p(keeper)) = address.pop() else {
            bail!("missing keeper identity")
        };
        self.swarm.add_peer_address(keeper, address);
        let until = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let req = MailboxRequest::new(keeper.to_bytes(), body.clone(), &self.key, now())?;
            let id = self
                .swarm
                .behaviour_mut()
                .send_request(&keeper, req.clone());
            let response = timeout(Duration::from_secs(7), async {
                loop {
                    match self.swarm.select_next_some().await {
                        SwarmEvent::Behaviour(request_response::Event::Message {
                            peer,
                            message:
                                request_response::Message::Response {
                                    request_id,
                                    response,
                                },
                            ..
                        }) if request_id == id => {
                            response.verify(&req, &peer.to_bytes(), now())?;
                            return Ok(response.body);
                        }
                        SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                            request_id,
                            error,
                            ..
                        }) if request_id == id => bail!("mailbox RPC failed: {error}"),
                        _ => {}
                    }
                }
            })
            .await??;
            if matches!(
                response,
                ResponseBody::Rejected {
                    code: RejectCode::RateLimited
                }
            ) && tokio::time::Instant::now() < until
            {
                sleep(Duration::from_secs(1)).await;
                continue;
            }
            return Ok(response);
        }
    }
}
fn message(a: &Keypair, b: &Keypair, index: u8) -> MailboxRecord {
    let at = now();
    let envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: b.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            timestamp: at,
            expires_at: at + 600,
            deniable: false,
        },
        vec![index; 32],
        a,
    )
    .unwrap();
    MailboxRecord::new(envelope.to_bytes().unwrap(), a, at).unwrap()
}

#[tokio::test]
async fn ordinary_node_refuses_keeper_storage_without_creating_keeper_database() {
    let server = Server::new(false).await;
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut client = Client::new(a.clone());
    assert!(matches!(
        client
            .rpc(
                server.address().await,
                RequestBody::Put {
                    record: message(&a, &b, 1)
                }
            )
            .await
            .unwrap(),
        ResponseBody::Rejected {
            code: RejectCode::Disabled
        }
    ));
    assert!(!server.dir.path().join("keeper.db").exists());
}

#[tokio::test]
async fn two_distinct_keepers_commit_twenty_records_and_serve_after_sender_disconnect_and_both_restart(
) {
    let mut first = Server::new(true).await;
    let mut second = Server::new(true).await;
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut sender = Client::new(a.clone());
    let mut records = Vec::new();
    for i in 0..20 {
        let record = message(&a, &b, i);
        for keeper in [&first, &second] {
            let ResponseBody::Stored { receipt } = sender
                .rpc(
                    keeper.address().await,
                    RequestBody::Put {
                        record: record.clone(),
                    },
                )
                .await
                .unwrap()
            else {
                panic!("not durably stored")
            };
            receipt
                .verify(&record, &keeper.identity.peer_id().to_bytes(), now())
                .unwrap();
        }
        records.push(record);
    }
    drop(sender);
    first.restart().await;
    second.restart().await;
    let mut recipient = Client::new(b.clone());
    for keeper in [&first, &second] {
        let address = keeper.address().await;
        let ResponseBody::Page { page } = recipient
            .rpc(
                address.clone(),
                RequestBody::List {
                    recipient: b.public().to_peer_id().to_bytes(),
                    after: 0,
                    upper: None,
                    limit: 128,
                },
            )
            .await
            .unwrap()
        else {
            panic!("missing index")
        };
        assert_eq!(page.entries.len(), 20);
        for original in &records {
            assert!(page
                .entries
                .iter()
                .any(|e| e.record_key == original.record_key()));
            let ResponseBody::Record { record } = recipient
                .rpc(
                    address.clone(),
                    RequestBody::Get {
                        locator: DropLocator::for_record(original),
                    },
                )
                .await
                .unwrap()
            else {
                panic!("missing record")
            };
            assert_eq!(&record, original);
        }
    }
}

#[tokio::test]
async fn keeper_commit_failure_closes_rpc_without_returning_a_storage_receipt() {
    let server = Server::new(true).await;
    let conn = rusqlite::Connection::open(server.dir.path().join("keeper.db")).unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;CREATE TABLE parent(id INTEGER PRIMARY KEY);
        CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fault AFTER INSERT ON keeper_records BEGIN INSERT INTO child VALUES(1);END;",
    )
    .unwrap();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut client = Client::new(a.clone());
    let record = message(&a, &b, 1);
    assert!(client
        .rpc(
            server.address().await,
            RequestBody::Put {
                record: record.clone()
            }
        )
        .await
        .is_err());
    assert_eq!(
        conn.query_row("SELECT count(*) FROM keeper_records", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    conn.execute_batch("DROP TRIGGER fault;").unwrap();
    assert!(matches!(
        client
            .rpc(server.address().await, RequestBody::Put { record })
            .await
            .unwrap(),
        ResponseBody::Stored { .. }
    ));
}

async fn await_count(path: &std::path::Path, query: &str, expected: i64) {
    await_count_within(path, query, expected, Duration::from_secs(35)).await;
}
async fn await_count_within(path: &std::path::Path, query: &str, expected: i64, budget: Duration) {
    timeout(budget, async {
        loop {
            let db = rusqlite::Connection::open(path.join("messages.db")).unwrap();
            let count: i64 = db.query_row(query, [], |r| r.get(0)).unwrap();
            if count == expected {
                break;
            }
            sleep(Duration::from_millis(75)).await;
        }
    })
    .await
    .unwrap_or_else(|e| {
        let db = rusqlite::Connection::open(path.join("messages.db")).unwrap();
        let actual: i64 = db.query_row(query, [], |r| r.get(0)).unwrap();
        panic!("durable state did not converge: {e}; query={query}; expected={expected}; actual={actual}");
    });
}

#[tokio::test]
async fn messenger_outbox_automatically_gets_two_verified_replicas_without_claiming_delivery() {
    let first = Server::new(true).await;
    let second = Server::new(true).await;
    let mut sender = Server::new(false).await;
    let mut receiver = Server::new(false).await;
    sender.keepers = vec![
        first.address().await.to_string(),
        second.address().await.to_string(),
    ];
    sender.restart().await;
    sender
        .tx
        .send(NodeCommand::Connect(receiver.address().await))
        .await
        .unwrap();
    let (tx, rx) = oneshot::channel();
    sender
        .tx
        .send(NodeCommand::SendStored(
            receiver.identity.peer_id(),
            "warm hybrid session".into(),
            tx,
        ))
        .await
        .unwrap();
    assert!(rx.await.unwrap().is_ok());
    await_count(receiver.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(sender.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    receiver.task.abort();
    let _ = (&mut receiver.task).await;
    let (tx, rx) = oneshot::channel();
    sender
        .tx
        .send(NodeCommand::SendStored(
            receiver.identity.peer_id(),
            "recipient is offline".into(),
            tx,
        ))
        .await
        .unwrap();
    let source = rx.await.unwrap().unwrap();
    let query=format!("SELECT count(DISTINCT r.keeper_tag) FROM mailbox_replicas r JOIN mailbox_jobs j ON j.id=r.job_id WHERE j.source_kind=0 AND j.source_id={source}");
    await_count(sender.dir.path(), &query, 2).await;
    let db = rusqlite::Connection::open(sender.dir.path().join("messages.db")).unwrap();
    let state: String = db
        .query_row(
            "SELECT state FROM dm_deliveries WHERE outbox_id=?1",
            [source],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(state, "acknowledged");
    assert_eq!(
        db.query_row("SELECT count(*) FROM outbox WHERE id=?1", [source], |r| r
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn offline_application_catchup_and_recipient_ack_survive_both_client_restarts_without_sender_online(
) {
    let first = Server::new(true).await;
    let second = Server::new(true).await;
    let keepers = vec![
        first.address().await.to_string(),
        second.address().await.to_string(),
    ];
    let mut alice = Server::new(false).await;
    let mut bob = Server::new(false).await;
    alice.keepers = keepers.clone();
    bob.keepers = keepers;
    alice.restart().await;
    bob.restart().await;
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    let (tx, rx) = oneshot::channel();
    alice
        .tx
        .send(NodeCommand::SendStored(
            bob.identity.peer_id(),
            "warm before offline".into(),
            tx,
        ))
        .await
        .unwrap();
    assert!(rx.await.unwrap().is_ok());
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    bob.stop().await;
    let (tx, rx) = oneshot::channel();
    alice
        .tx
        .send(NodeCommand::SendStored(
            bob.identity.peer_id(),
            "durable offline application message".into(),
            tx,
        ))
        .await
        .unwrap();
    let source = rx.await.unwrap().unwrap();
    await_count(alice.dir.path(),&format!("SELECT count(DISTINCT r.keeper_tag) FROM mailbox_replicas r JOIN mailbox_jobs j ON j.id=r.job_id WHERE j.source_kind=0 AND j.source_id={source}"),2).await;
    alice.stop().await;
    bob.restart().await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 2).await;
    // A second recipient recreation must replay any unconfirmed ACK intent.
    bob.restart().await;
    alice.restart().await;
    // Sender retry is persisted and exponentially backed off across recreation.
    // The next request may be a PUT refresh before the following GetAck.
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(95),
    )
    .await;
    let db = rusqlite::Connection::open(alice.dir.path().join("messages.db")).unwrap();
    let state: String = db
        .query_row(
            "SELECT state FROM dm_deliveries WHERE outbox_id=?1",
            [source],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "acknowledged");
    let (tx, rx) = oneshot::channel();
    bob.tx
        .send(NodeCommand::QueryMessages(alice.identity.peer_id(), tx))
        .await
        .unwrap();
    let messages = rx.await.unwrap();
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.content == "durable offline application message")
            .count(),
        1
    );
}

#[tokio::test]
#[ignore = "operator-only live mailbox acceptance on owner-approved keepers"]
async fn live_two_keepers_store_and_serve_with_sender_off_and_optional_process_restart() {
    assert_eq!(std::env::var("ME55_LIVE_KEEPERS").as_deref(), Ok("1"));
    let addresses: Vec<Multiaddr> = Config::default()
        .effective_mailbox_keepers()
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let message = message(&a, &b, 42);
    let mut sender = Client::new(a);
    for address in &addresses {
        let Some(Protocol::P2p(peer)) = address.iter().last() else {
            unreachable!()
        };
        let ResponseBody::Stored { receipt } = sender
            .rpc(
                address.clone(),
                RequestBody::Put {
                    record: message.clone(),
                },
            )
            .await
            .unwrap()
        else {
            panic!("live storage not committed")
        };
        receipt.verify(&message, &peer.to_bytes(), now()).unwrap();
    }
    drop(sender);
    if let Ok(ready) = std::env::var("ME55_KEEPER_RESTART_READY") {
        let done =
            std::env::var("ME55_KEEPER_RESTART_DONE").expect("restart completion file required");
        assert!(!std::path::Path::new(&ready).exists());
        assert!(!std::path::Path::new(&done).exists());
        std::fs::write(ready, b"two committed copies; sender transport dropped\n").unwrap();
        timeout(Duration::from_secs(90), async {
            while !std::path::Path::new(&done).exists() {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap();
    }
    let mut recipient = Client::new(b.clone());
    for address in &addresses {
        let ResponseBody::Page { page } = recipient
            .rpc(
                address.clone(),
                RequestBody::List {
                    recipient: b.public().to_peer_id().to_bytes(),
                    after: 0,
                    upper: None,
                    limit: 128,
                },
            )
            .await
            .unwrap()
        else {
            panic!("live list failed")
        };
        assert!(page
            .entries
            .iter()
            .any(|entry| entry.record_key == message.record_key()));
        let ResponseBody::Record { record } = recipient
            .rpc(
                address.clone(),
                RequestBody::Get {
                    locator: DropLocator::for_record(&message),
                },
            )
            .await
            .unwrap()
        else {
            panic!("live durable record lost")
        };
        assert_eq!(record, message);
    }
}

async fn send_text(node: &Server, peer: libp2p::PeerId, text: String) {
    let (tx, rx) = oneshot::channel();
    node.tx
        .send(NodeCommand::SendStored(peer, text, tx))
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
}
async fn all_outbox_replicated(node: &Server) {
    await_count_within(node.dir.path(),"SELECT CASE WHEN EXISTS(SELECT 1 FROM outbox) AND NOT EXISTS(SELECT 1 FROM outbox o WHERE is_wire_bytes=0 OR (SELECT count(DISTINCT r.keeper_tag) FROM mailbox_replicas r JOIN mailbox_jobs j ON j.id=r.job_id WHERE j.source_kind=0 AND j.source_id=o.id)<2) THEN 1 ELSE 0 END",1,Duration::from_secs(120)).await;
}
async fn first_group(node: &Server) -> ME55_messenger::protocol::GroupId {
    timeout(Duration::from_secs(10), async {
        loop {
            let (tx, rx) = oneshot::channel();
            node.tx.send(NodeCommand::QueryGroups(tx)).await.unwrap();
            if let Some(row) = rx.await.unwrap().into_iter().next() {
                return hex::decode(row.group_id).unwrap().try_into().unwrap();
            }
            sleep(Duration::from_millis(75)).await;
        }
    })
    .await
    .unwrap()
}
async fn assert_texts(node: &Server, peer: libp2p::PeerId, prefix: &str) {
    let (tx, rx) = oneshot::channel();
    node.tx
        .send(NodeCommand::QueryMessages(peer, tx))
        .await
        .unwrap();
    let messages = rx.await.unwrap();
    for i in 0..20 {
        let text = format!("{prefix}{i}");
        assert_eq!(
            messages.iter().filter(|m| m.content == text).count(),
            1,
            "{text}"
        );
    }
}

#[tokio::test]
async fn forty_bidirectional_offline_messages_and_group_onboarding_keys_payloads_catch_up_with_senders_stopped(
) {
    let first = Server::new(true).await;
    let second = Server::new(true).await;
    let keepers = vec![
        first.address().await.to_string(),
        second.address().await.to_string(),
    ];
    let mut alice = Server::new(false).await;
    let mut bob = Server::new(false).await;
    alice.keepers = keepers.clone();
    bob.keepers = keepers;
    alice.restart().await;
    bob.restart().await;
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    send_text(&alice, bob.identity.peer_id(), "warm batch".into()).await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    bob.stop().await;
    for i in 0..20 {
        send_text(&alice, bob.identity.peer_id(), format!("A offline {i}")).await;
    }
    alice
        .tx
        .send(NodeCommand::GroupCreate(
            "offline group".into(),
            vec![bob.identity.peer_id()],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .tx
        .send(NodeCommand::GroupSend(group, "offline group first".into()))
        .await
        .unwrap();
    all_outbox_replicated(&alice).await;
    alice.stop().await;
    // Keeper state and recipient cursor/fetch state must survive recreation.
    // Restart both keepers on their existing ports would need a new address;
    // the separate restart tests exercise that fault while this checks application backlog.
    bob.restart().await;
    await_count_within(
        bob.dir.path(),
        "SELECT count(*) FROM messages",
        21,
        Duration::from_secs(120),
    )
    .await;
    await_count_within(
        bob.dir.path(),
        "SELECT count(*) FROM group_messages",
        1,
        Duration::from_secs(120),
    )
    .await;
    assert_eq!(first_group(&bob).await, group);
    assert_texts(&bob, alice.identity.peer_id(), "A offline ").await;
    // A duplicate from the other keeper and a restarted cursor must not add history.
    bob.restart().await;
    for i in 0..20 {
        send_text(&bob, alice.identity.peer_id(), format!("B offline {i}")).await;
    }
    bob.tx
        .send(NodeCommand::GroupSend(group, "offline group reply".into()))
        .await
        .unwrap();
    all_outbox_replicated(&bob).await;
    bob.stop().await;
    alice.restart().await;
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM messages",
        41,
        Duration::from_secs(120),
    )
    .await;
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM group_messages",
        2,
        Duration::from_secs(120),
    )
    .await;
    assert_texts(&alice, bob.identity.peer_id(), "B offline ").await;
    // Reconnect direct with already-committed immutable outbox bytes still pending:
    // shared receipts make this path idempotent too.
    bob.restart().await;
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(120),
    )
    .await;
    await_count_within(
        bob.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(120),
    )
    .await;
    assert_texts(&bob, alice.identity.peer_id(), "A offline ").await;
    assert_texts(&alice, bob.identity.peer_id(), "B offline ").await;
    let (tx, rx) = oneshot::channel();
    alice
        .tx
        .send(NodeCommand::QueryGroupMessages(group, tx))
        .await
        .unwrap();
    let rows = rx.await.unwrap();
    assert_eq!(
        rows.iter()
            .filter(|m| m.content == "offline group reply")
            .count(),
        1
    );
    assert_eq!(rows.len(), 2);
}

/// Opaque TCP forwarding leaves TLS, Noise and mailbox authentication end-to-end.
/// The gate only pauses keeper-to-client bytes; cutting a paused connection loses
/// those bytes permanently instead of delivering a fabricated protocol response.
struct ReturnGate {
    address: Multiaddr,
    response_pause: ResponsePause,
    epoch: tokio::sync::watch::Sender<u64>,
    blocked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct ResponsePause {
    paused: tokio::sync::watch::Sender<bool>,
    armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    observed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
impl ResponsePause {
    fn after_durable_response(&self) {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.paused.send_replace(true);
            self.observed
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

struct PauseDurableResponse {
    stored: ResponsePause,
    ack_stored: ResponsePause,
}
impl<S: tracing::Subscriber> Layer<S> for PauseDurableResponse {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() != "me55::mailbox" {
            return;
        }
        struct Kind<'a>(&'a PauseDurableResponse);
        impl tracing::field::Visit for Kind<'_> {
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                if field.name() != "response_kind" {
                    return;
                }
                match value {
                    "stored" | "already_stored" => self.0.stored.after_durable_response(),
                    "ack_stored" => self.0.ack_stored.after_durable_response(),
                    _ => {}
                }
            }
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }
        // Runs synchronously inside the keeper, before send_response can poll
        // its socket. Only the test's opaque TCP forwarder is controlled here.
        event.record(&mut Kind(self));
    }
}

impl Drop for ReturnGate {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl ReturnGate {
    async fn new(keeper: &Server) -> Self {
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let backend = keeper.listen_port;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let (paused, pause_rx) = tokio::sync::watch::channel(false);
        let (epoch, epoch_rx) = tokio::sync::watch::channel(0);
        let blocked = Arc::new(AtomicUsize::new(0));
        let counter = blocked.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((client, _)) = accepted else { break; };
                        let mut paused = pause_rx.clone();
                        let mut epoch = epoch_rx.clone();
                        epoch.borrow_and_update();
                        let blocked = counter.clone();
                        connections.spawn(async move {
                            let upstream = tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, backend)).await?;
                            let (mut client_read, mut client_write) = client.into_split();
                            let (mut keeper_read, mut keeper_write) = upstream.into_split();
                            let uplink = tokio::io::copy(&mut client_read, &mut keeper_write);
                            let downlink = async {
                                let mut bytes = [0_u8; 16 * 1024];
                                loop {
                                    let count = keeper_read.read(&mut bytes).await?;
                                    if count == 0 { return Ok::<(), std::io::Error>(()); }
                                    if *paused.borrow() { blocked.fetch_add(count, Ordering::SeqCst); }
                                    loop {
                                        let hold = *paused.borrow_and_update();
                                        if !hold { break; }
                                        if paused.changed().await.is_err() { return Ok(()); }
                                    }
                                    client_write.write_all(&bytes[..count]).await?;
                                }
                            };
                            tokio::select! {
                                biased;
                                _ = epoch.changed() => {},
                                _ = uplink => {},
                                _ = downlink => {},
                            }
                            Ok::<(), std::io::Error>(())
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {},
                }
            }
        });
        let mut address = Multiaddr::empty();
        if use_wss() {
            address.push(Protocol::Dns4("localhost".into()));
        } else {
            address.push(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST));
        }
        address.push(Protocol::Tcp(port));
        if use_wss() {
            address.push(Protocol::Wss("/me55/transport/v1".into()));
        }
        address.push(Protocol::P2p(keeper.identity.peer_id()));
        Self {
            address,
            response_pause: ResponsePause {
                paused,
                armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                observed: Arc::new(AtomicUsize::new(0)),
            },
            epoch,
            blocked,
            task,
        }
    }
    fn arm_after_commit(&self) {
        self.response_pause
            .armed
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    fn discard_and_resume(&self) {
        self.epoch.send_modify(|epoch| *epoch += 1);
        self.response_pause.paused.send_replace(false);
    }
    async fn saw_blocked_return(&self) {
        timeout(Duration::from_secs(10), async {
            while self.blocked.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("keeper response did not reach the closed return gate");
        assert_eq!(
            self.response_pause
                .observed
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "response loss must start only after a real durable keeper response"
        );
    }
}

async fn keeper_count(keeper: &Server, query: &str, expected: i64) {
    timeout(Duration::from_secs(40), async {
        loop {
            let db = rusqlite::Connection::open_with_flags(
                keeper.dir.path().join("keeper.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            db.busy_timeout(Duration::from_secs(2)).unwrap();
            let count: i64 = db.query_row(query, [], |row| row.get(0)).unwrap();
            if count == expected {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("keeper durable state did not converge");
}
async fn connected_to_keepers(node: &Server, keepers: &[libp2p::PeerId]) {
    timeout(Duration::from_secs(20), async {
        loop {
            let (reply, response) = oneshot::channel();
            node.tx
                .send(NodeCommand::QueryConnectedPeers(reply))
                .await
                .unwrap();
            let peers = timeout(Duration::from_secs(3), response)
                .await
                .unwrap()
                .unwrap();
            if keepers.iter().all(|keeper| peers.contains(keeper)) {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("keeper TLS/Noise connection did not warm before gating");
}

#[derive(PartialEq, Eq)]
struct PreparedSnapshot {
    wire: Vec<u8>,
    expiry: i64,
    suite: ME55_messenger::crypto::ratchet::EstablishmentSuite,
    session: Vec<u8>,
}
fn stopped_snapshot(node: &Server, recipient: libp2p::PeerId, source: i64) -> PreparedSnapshot {
    let _lock = ProfileLock::acquire(node.dir.path()).unwrap();
    let store = ME55_messenger::storage::MessageStore::open_with_source(
        node.dir.path(),
        [95; 32],
        DekSource::Ephemeral,
    )
    .unwrap();
    let (_, wire, prepared) = store
        .outbox_get_for(&recipient.to_bytes())
        .unwrap()
        .into_iter()
        .find(|(id, _, _)| *id == source)
        .unwrap();
    assert!(prepared, "outage must retry a prepared immutable wire");
    PreparedSnapshot {
        expiry: store.outbox_expires_at(source).unwrap(),
        suite: store.outbox_suite_for_wire(source, &wire).unwrap(),
        wire,
        session: store.load_session(&recipient.to_bytes()).unwrap().unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_stored_and_ackstored_returns_recover_exact_wire_and_durable_ack_after_restarts() {
    let mut first = Server::new(true).await;
    let mut second = Server::new(true).await;
    let mut alice = Server::new(false).await;
    let mut bob = Server::new(false).await;
    let alice_peer = alice.identity.peer_id();
    let bob_peer = bob.identity.peer_id();
    // Establish the application ratchet before either client uses a keeper.
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    send_text(
        &alice,
        bob_peer,
        "HC07 synthetic mailbox loss warmup".into(),
    )
    .await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    bob.stop().await;
    let a_first = ReturnGate::new(&first).await;
    let a_second = ReturnGate::new(&second).await;
    let b_first = ReturnGate::new(&first).await;
    let b_second = ReturnGate::new(&second).await;
    first.response_observer = Some(tracing::Dispatch::new(tracing_subscriber::registry().with(
        PauseDurableResponse {
            stored: a_first.response_pause.clone(),
            ack_stored: b_first.response_pause.clone(),
        },
    )));
    second.response_observer = Some(tracing::Dispatch::new(tracing_subscriber::registry().with(
        PauseDurableResponse {
            stored: a_second.response_pause.clone(),
            ack_stored: b_second.response_pause.clone(),
        },
    )));
    first.restart().await;
    second.restart().await;
    alice.keepers = vec![a_first.address.to_string(), a_second.address.to_string()];
    bob.keepers = vec![b_first.address.to_string(), b_second.address.to_string()];
    alice.restart().await;
    let keepers = [first.identity.peer_id(), second.identity.peer_id()];
    connected_to_keepers(&alice, &keepers).await;
    a_first.arm_after_commit();
    a_second.arm_after_commit();
    let content = "HC07 synthetic immutable message through lost responses";
    let (reply, response) = oneshot::channel();
    alice
        .tx
        .send(NodeCommand::SendStored(bob_peer, content.into(), reply))
        .await
        .unwrap();
    let source = response.await.unwrap().unwrap();
    let replica_query = format!("SELECT count(DISTINCT r.keeper_tag) FROM mailbox_replicas r JOIN mailbox_jobs j ON j.id=r.job_id WHERE j.source_kind=0 AND j.source_id={source}");
    for keeper in [&first, &second] {
        keeper_count(keeper, "SELECT count(*) FROM keeper_records", 1).await;
    }
    a_first.saw_blocked_return().await;
    a_second.saw_blocked_return().await;
    await_count(alice.dir.path(), &replica_query, 0).await;
    alice.stop().await;
    let original = stopped_snapshot(&alice, bob_peer, source);
    assert_eq!(
        original.suite,
        ME55_messenger::crypto::ratchet::EstablishmentSuite::HybridX25519MlKem768
    );
    a_first.discard_and_resume();
    a_second.discard_and_resume();
    first.restart().await;
    second.restart().await;
    alice.restart().await;
    await_count_within(alice.dir.path(), &replica_query, 2, Duration::from_secs(65)).await;
    alice.stop().await;
    assert!(
        stopped_snapshot(&alice, bob_peer, source) == original,
        "Stored loss/retry/restart changed wire, expiry, suite or ratchet state"
    );
    assert_eq!(alice.identity.peer_id(), alice_peer);

    // Hold local application commit after both authenticated records are cached.
    // The return path stays open until both fetches complete; no ACK is forged.
    let fault = rusqlite::Connection::open(bob.dir.path().join("messages.db")).unwrap();
    fault.execute_batch("CREATE TRIGGER mailbox_loss_commit_fault BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT,'synthetic mailbox commit interruption'); END;").unwrap();
    bob.restart().await;
    await_count(
        bob.dir.path(),
        "SELECT count(*) FROM mailbox_fetch WHERE state='deferred'",
        2,
    )
    .await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(
        bob.dir.path(),
        "SELECT count(*) FROM mailbox_ack_intents",
        0,
    )
    .await;
    for keeper in [&first, &second] {
        keeper_count(
            keeper,
            "SELECT count(*) FROM keeper_records WHERE acknowledged=1",
            0,
        )
        .await;
    }
    connected_to_keepers(&bob, &keepers).await;
    b_first.arm_after_commit();
    b_second.arm_after_commit();
    fault
        .execute_batch("DROP TRIGGER mailbox_loss_commit_fault;")
        .unwrap();
    drop(fault);
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 2).await;
    for keeper in [&first, &second] {
        keeper_count(
            keeper,
            "SELECT count(*) FROM keeper_records WHERE acknowledged=1",
            1,
        )
        .await;
    }
    b_first.saw_blocked_return().await;
    b_second.saw_blocked_return().await;
    await_count(
        bob.dir.path(),
        "SELECT count(*) FROM mailbox_ack_intents",
        2,
    )
    .await;
    bob.stop().await;
    // Proof is bound to the original encrypted payload, not just a history row.
    {
        let _lock = ProfileLock::acquire(bob.dir.path()).unwrap();
        let store = ME55_messenger::storage::MessageStore::open_with_source(
            bob.dir.path(),
            [95; 32],
            DekSource::Ephemeral,
        )
        .unwrap();
        use ME55_messenger::protocol::voice::{open_wire, receipt_payload};
        let (_, payload) = open_wire(&original.wire).unwrap();
        assert!(store
            .has_dm_receipt(
                &alice_peer.to_bytes(),
                &bob_peer.to_bytes(),
                &receipt_payload(&payload).unwrap()
            )
            .unwrap());
    }
    b_first.discard_and_resume();
    b_second.discard_and_resume();
    first.restart().await;
    second.restart().await;
    for keeper in [&first, &second] {
        keeper_count(
            keeper,
            "SELECT count(*) FROM keeper_records WHERE acknowledged=1",
            1,
        )
        .await;
    }
    bob.restart().await;
    await_count_within(
        bob.dir.path(),
        "SELECT count(*) FROM mailbox_ack_intents",
        0,
        Duration::from_secs(65),
    )
    .await;
    assert_eq!(bob.identity.peer_id(), bob_peer);
    alice.restart().await;
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(95),
    )
    .await;
    await_count(
        alice.dir.path(),
        &format!(
            "SELECT count(*) FROM dm_deliveries WHERE outbox_id={source} AND state='acknowledged'"
        ),
        1,
    )
    .await;
    let (reply, response) = oneshot::channel();
    bob.tx
        .send(NodeCommand::QueryMessages(alice_peer, reply))
        .await
        .unwrap();
    let rows = response.await.unwrap();
    let committed: Vec<_> = rows.iter().filter(|row| row.content == content).collect();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].expires_at, original.expiry);
    assert_eq!(rows.len(), 2);
    println!("HC07 PASS: real {} downstream Stored/AckStored loss, two durable keepers, exact wire/expiry/hybrid session preserved, ACK intents replayed, one recipient commit", if use_wss() { "TLS1.3/WSS" } else { "Legacy" });
}

/// The default network has one keeper since the former primary was revoked.
/// Pins what that means: offline delivery works; while the keeper is down
/// messages wait in the sender's outbox, uncounted as stored; after it returns
/// they arrive once, with the sender already offline.
#[tokio::test]
async fn single_keeper_delivers_offline_and_its_outage_only_delays() {
    let mut keeper = Server::new(true).await;
    let mut alice = Server::new(false).await;
    let mut bob = Server::new(false).await;
    alice.keepers = vec![keeper.address().await.to_string()];
    bob.keepers = alice.keepers.clone();
    alice.restart().await;
    bob.restart().await;
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    send_text(&alice, bob.identity.peer_id(), "warm single keeper".into()).await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    bob.stop().await;

    let replicas = "SELECT count(*) FROM mailbox_replicas";
    send_text(&alice, bob.identity.peer_id(), "keeper up".into()).await;
    await_count(alice.dir.path(), replicas, 1).await;

    keeper.stop().await;
    send_text(&alice, bob.identity.peer_id(), "keeper down".into()).await;
    sleep(Duration::from_secs(12)).await;
    await_count(alice.dir.path(), replicas, 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 2).await;
    await_count(
        alice.dir.path(),
        "SELECT count(*) FROM dm_deliveries WHERE state='acknowledged'",
        1,
    )
    .await;

    // Nobody has to act, but the sender retries on a doubling timer (5 s … 5 min)
    // that does not notice the keeper's return: expect minutes, not seconds.
    keeper.restart().await;
    await_count_within(alice.dir.path(), replicas, 2, Duration::from_secs(240)).await;
    // One stored copy per message, never reported as two.
    await_count(
        alice.dir.path(),
        "SELECT max(n) FROM (SELECT count(DISTINCT keeper_tag) n FROM mailbox_replicas GROUP BY job_id)",
        1,
    )
    .await;
    alice.stop().await;
    bob.restart().await;
    await_count_within(
        bob.dir.path(),
        "SELECT count(*) FROM messages",
        3,
        Duration::from_secs(120),
    )
    .await;
    // The receipt must reach the keeper before the recipient leaves: with both
    // of them gone, nobody else could tell the sender.
    let acks = || {
        rusqlite::Connection::open(keeper.dir.path().join("keeper.db"))
            .unwrap()
            .query_row("SELECT count(*) FROM keeper_records WHERE acknowledged=1", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    timeout(Duration::from_secs(60), async {
        while acks() < 2 {
            sleep(Duration::from_millis(75)).await;
        }
    })
    .await
    .expect("recipient receipts were not stored by the keeper");
    bob.stop().await;
    // Only every other retry asks for the receipt, so by now that can be more
    // than four minutes away. Skip the wait, not the mechanism.
    rusqlite::Connection::open(alice.dir.path().join("messages.db"))
        .unwrap()
        .execute("UPDATE mailbox_jobs SET attempts=1,next_attempt=0", [])
        .unwrap();
    alice.restart().await;
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(120),
    )
    .await;
    bob.restart().await;
    sleep(Duration::from_secs(6)).await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 3).await;
}

/// A contact that has just gone offline leaves the previous message in a retry
/// pause. A message written during that pause used to stay unencrypted, and so
/// never reached the keeper until both people were online at once.
#[tokio::test]
async fn message_written_during_a_retry_pause_still_reaches_the_keeper() {
    let keeper = Server::new(true).await;
    let mut alice = Server::new(false).await;
    let mut bob = Server::new(false).await;
    alice.keepers = vec![keeper.address().await.to_string()];
    alice.restart().await;
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    send_text(&alice, bob.identity.peer_id(), "warm".into()).await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    bob.stop().await;
    send_text(&alice, bob.identity.peer_id(), "first".into()).await;
    let replicas = "SELECT count(*) FROM mailbox_replicas";
    await_count(alice.dir.path(), replicas, 1).await;
    let db = rusqlite::Connection::open(alice.dir.path().join("messages.db")).unwrap();
    db.busy_timeout(Duration::from_secs(5)).unwrap();
    db.execute(
        "UPDATE dm_deliveries SET next_attempt_at=?1 WHERE state!='acknowledged'",
        [now() + 5],
    )
    .unwrap();
    send_text(&alice, bob.identity.peer_id(), "second".into()).await;
    await_count_within(alice.dir.path(), replicas, 2, Duration::from_secs(60)).await;
}

/// Who published the records a keeper holds for `recipient`.
async fn publishers(keeper: &Server, recipient: &Identity) -> Vec<Vec<u8>> {
    let answer = Client::new(recipient.keypair().clone())
        .rpc(
            keeper.address().await,
            RequestBody::List {
                recipient: recipient.peer_id().to_bytes(),
                after: 0,
                upper: None,
                limit: 128,
            },
        )
        .await
        .unwrap();
    let ResponseBody::Page { page } = answer else {
        panic!("keeper gave no page")
    };
    page.entries.into_iter().map(|e| e.sender).collect()
}
async fn delivery_state(node: &Server, source: i64) -> String {
    let db = rusqlite::Connection::open(node.dir.path().join("messages.db")).unwrap();
    db.query_row(
        "SELECT state FROM dm_deliveries WHERE outbox_id=?1",
        [source],
        |r| r.get(0),
    )
    .unwrap()
}
async fn send_offline(node: &Server, peer: libp2p::PeerId, text: &str) -> i64 {
    let (tx, rx) = oneshot::channel();
    node.tx
        .send(NodeCommand::SendStored(peer, text.into(), tx))
        .await
        .unwrap();
    let source = rx.await.unwrap().unwrap();
    await_count(node.dir.path(), &format!("SELECT count(*) FROM mailbox_replicas r JOIN mailbox_jobs j ON j.id=r.job_id WHERE j.source_kind=0 AND j.source_id={source}"), 1).await;
    source
}
/// Alice and Bob on one unmodified keeper, with a session, Bob switched off.
async fn metadata_pair(alice: &str, bob: &str) -> (Server, Server, Server) {
    let keeper = Server::new(true).await;
    let mut a = Server::new(false).await;
    let mut b = Server::new(false).await;
    for (node, options) in [(&mut a, alice), (&mut b, bob)] {
        node.keepers = vec![keeper.address().await.to_string()];
        node.metadata = match options {
            "" => Default::default(),
            options => options.parse().unwrap(),
        };
        node.restart().await;
    }
    a.tx.send(NodeCommand::Connect(b.address().await))
        .await
        .unwrap();
    send_text(&a, b.identity.peer_id(), "warm".into()).await;
    await_count(b.dir.path(), "SELECT count(*) FROM messages", 1).await;
    await_count(a.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    b.stop().await;
    (keeper, a, b)
}

#[tokio::test]
async fn a_keeper_never_learns_who_wrote_and_the_sender_still_gets_the_receipt() {
    let (keeper, alice, mut bob) = metadata_pair("all", "all").await;
    let peer = bob.identity.peer_id();
    let first = send_offline(&alice, peer, "hidden one").await;
    let second = send_offline(&alice, peer, "hidden two").await;
    let seen = publishers(&keeper, &bob.identity).await;
    assert_eq!(seen.len(), 2);
    assert_ne!(seen[0], seen[1], "two messages are linked");
    assert!(!seen.contains(&alice.identity.peer_id().to_bytes()));
    bob.restart().await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 3).await;
    await_count(bob.dir.path(), "SELECT (SELECT count(*) FROM mailbox_fetch)+(SELECT count(*) FROM mailbox_ack_intents)", 0).await;
    // Bob goes away: only the keeper can tell Alice, through the same aliases.
    bob.stop().await;
    await_count_within(
        alice.dir.path(),
        "SELECT count(*) FROM outbox",
        0,
        Duration::from_secs(240),
    )
    .await;
    for source in [first, second] {
        assert_eq!(delivery_state(&alice, source).await, "acknowledged");
    }
}

#[tokio::test]
async fn an_old_recipient_gets_the_old_record_through_the_keeper() {
    let (keeper, alice, mut bob) = metadata_pair("all", "").await;
    send_offline(&alice, bob.identity.peer_id(), "for the old client").await;
    assert_eq!(
        publishers(&keeper, &bob.identity).await,
        vec![alice.identity.peer_id().to_bytes()]
    );
    bob.restart().await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 2).await;
}

#[tokio::test]
async fn a_recipient_downgraded_while_offline_loses_nothing_silently() {
    let (keeper, alice, mut bob) =
        metadata_pair("accept,sealed-mailbox", "accept,sealed-mailbox").await;
    let source = send_offline(&alice, bob.identity.peer_id(), "sent before the downgrade").await;
    assert_ne!(
        publishers(&keeper, &bob.identity).await,
        vec![alice.identity.peer_id().to_bytes()]
    );
    bob.metadata = Default::default();
    bob.restart().await;
    await_count(
        bob.dir.path(),
        "SELECT count(*) FROM mailbox_fetch WHERE state='rejected'",
        1,
    )
    .await;
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 1).await;
    assert_ne!(delivery_state(&alice, source).await, "acknowledged");
    // The direct path carries the same bytes, which the old client reads.
    alice
        .tx
        .send(NodeCommand::Connect(bob.address().await))
        .await
        .unwrap();
    await_count(bob.dir.path(), "SELECT count(*) FROM messages", 2).await;
    await_count(alice.dir.path(), "SELECT count(*) FROM outbox", 0).await;
    assert_eq!(delivery_state(&alice, source).await, "acknowledged");
}
