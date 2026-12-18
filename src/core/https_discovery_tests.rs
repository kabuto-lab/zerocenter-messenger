//! F03: exercise the real startup resolver, TLS carrier, Noise identity,
//! reservation and application commit with synthetic signed discovery.
use super::P2PNode;
use crate::core::{Config, Identity, MessageDto, NodeCommand, NodeStatusDto, ProfileLock};
use crate::crypto::keyring::DekSource;
use crate::network::bootstrap::{
    hardening_tests::{http, LabTls, ResponseGate, TlsFixture},
    ManifestSource,
};
use crate::network::{https_transport::DEFAULT_WSS_PATH, TransportPolicy};
use crate::storage::{DeliverySnapshot, DeliveryState};
use ed25519_dalek::{Signer, SigningKey};
use futures::StreamExt;
use libp2p::{multiaddr::Protocol, swarm::SwarmEvent, Multiaddr, PeerId};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(40);

// A transparent socket probe observes the first P2P byte before forwarding the
// entire real stream. It neither terminates TLS nor manufactures a P2P response.
struct WireProbe {
    port: u16,
    first_bytes: Arc<Mutex<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WireProbe {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WireProbe {
    async fn start(upstream: Option<u16>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let first_bytes = Arc::new(Mutex::new(Vec::new()));
        let recorded = first_bytes.clone();
        let task = tokio::spawn(async move {
            let mut streams = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut incoming, _) = accepted.unwrap();
                        // A connection with no bytes is still a forbidden dial.
                        let index = { let mut bytes = recorded.lock().unwrap(); bytes.push(0); bytes.len()-1 };
                        let observed = recorded.clone();
                        streams.spawn(async move {
                            let mut first = [0; 1];
                            if !matches!(timeout(Duration::from_secs(5), incoming.read_exact(&mut first)).await, Ok(Ok(_))) { return; }
                            observed.lock().unwrap()[index] = first[0];
                            if let Some(port) = upstream {
                                let mut outgoing = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                                outgoing.write_all(&first).await.unwrap();
                                let _ = tokio::io::copy_bidirectional(&mut incoming, &mut outgoing).await;
                            }
                        });
                    }
                    _ = streams.join_next(), if !streams.is_empty() => {}
                }
            }
        });
        Self {
            port,
            first_bytes,
            task,
        }
    }

    fn bytes(&self) -> Vec<u8> {
        self.first_bytes.lock().unwrap().clone()
    }
}

struct PendingNode {
    node: P2PNode,
    dir: tempfile::TempDir,
}
struct Node {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
    dir: tempfile::TempDir,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl PendingNode {
    async fn new(tls: &LabTls, server: bool, defaults: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            use_default_bootstraps: defaults,
            enable_relay_server: server,
            disable_mdns: true,
            relay_only: true,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            https_lab_server_cert_key: server.then(|| (tls.cert.clone(), tls.key.clone())),
            ..Config::default()
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let node = P2PNode::new(
            config,
            Identity::generate(),
            [63; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        Self { node, dir }
    }

    fn run(self) -> Node {
        let peer = self.node.peer_id();
        let (tx, rx) = mpsc::channel(32);
        let node = self.node;
        let task = tokio::spawn(async move {
            node.run_with_commands(rx).await.unwrap();
        });
        Node {
            peer,
            tx,
            task,
            dir: self.dir,
        }
    }

    async fn start(mut self, source: ManifestSource) -> Node {
        self.node.start_with_manifest_source(source).await.unwrap();
        self.run()
    }
}

impl Node {
    async fn status(&self) -> NodeStatusDto {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::QueryStatus(tx)).await.unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn peers(&self) -> Vec<PeerId> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryConnectedPeers(tx))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn reserved(&self, peer: PeerId) {
        timeout(LIMIT, async {
            loop {
                if self.status().await.relay_reservations == 1 {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("signed WSS endpoint did not authenticate and reserve relay");
        assert_eq!(self.peers().await, vec![peer]);
        assert!(self
            .status()
            .await
            .listen_addresses
            .iter()
            .all(|a| a.contains("/p2p-circuit")));
    }

    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryMessages(peer, tx))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }

    async fn delivery(&self, id: i64) -> DeliverySnapshot {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryDeliveryStatus(id, tx))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap()
    }

    async fn commit_dm(&self, receiver: &Node) {
        let text = "F03 synthetic signed first dial application message";
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::SendStored(receiver.peer, text.into(), tx))
            .await
            .unwrap();
        let outbox = timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let history = self
            .messages(receiver.peer)
            .await
            .into_iter()
            .find(|row| row.is_own && row.content == text)
            .unwrap()
            .id;
        assert_eq!(self.delivery(history).await.outbox_id, outbox);
        timeout(LIMIT, async {
            loop {
                let rows = receiver.messages(self.peer).await;
                if rows.iter().any(|row| !row.is_own && row.content == text)
                    && self.delivery(history).await.state == DeliveryState::Acknowledged
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("signed-discovery connection did not commit application history and ACK");
    }
}

fn live_manifest(peer: PeerId, wss_port: u16, raw_port: u16) -> serde_json::Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    json!({"version":1,"issued_at":now-60,"expires_at":now+600,"min_client_version":"0.1.0",
        "bootstraps":[{"multiaddr":format!("/ip4/127.0.0.1/tcp/{raw_port}/p2p/{peer}")}],
        "https_endpoints":[{"peer_id":peer.to_string(),"host":"localhost","port":wss_port,
            "path":DEFAULT_WSS_PATH,"roles":["relay","bootstrap"]}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_discovery_blocks_every_p2p_dial_until_signature_then_wss_noise_reservation_and_dm()
{
    let tls = LabTls::new();
    let mut pending_relay = PendingNode::new(&tls, true, false).await;
    pending_relay.node.start().await.unwrap();
    let mut swarm = pending_relay.node.swarm.take().unwrap();
    // The fixture owns its transparent public hop. Consume the backend bind
    // event before the normal loop can advertise that private socket, then
    // announce the actual public DNS/WSS probe origin. The production proxy
    // configuration/publication path is exercised separately by F02 nginx.
    let backend = timeout(LIMIT, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .expect("real WSS relay listener did not bind");
    let backend_port = backend
        .iter()
        .find_map(|p| {
            if let Protocol::Tcp(port) = p {
                Some(port)
            } else {
                None
            }
        })
        .unwrap();
    let wss = WireProbe::start(Some(backend_port)).await;
    let public = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(wss.port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
        .with(Protocol::P2p(pending_relay.node.peer_id()));
    swarm.add_external_address(public.clone());
    assert_eq!(
        swarm.external_addresses().cloned().collect::<Vec<_>>(),
        vec![public]
    );
    pending_relay.node.listen_addrs.push(backend);
    pending_relay.node.swarm = Some(swarm);
    let relay = pending_relay.run();
    let raw = WireProbe::start(None).await;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let body = serde_json::to_vec(&live_manifest(relay.peer, wss.port, raw.port)).unwrap();
    let gate = ResponseGate {
        response_index: 1,
        ..Default::default()
    };
    let server = TlsFixture::start(
        vec![http(&body), http(&key.sign(&body).to_bytes())],
        key.verifying_key().to_bytes(),
        Some(gate.clone()),
    )
    .await;
    let pending = PendingNode::new(&tls, false, true).await;
    let source = server.source.clone();
    let starting = tokio::spawn(pending.start(ManifestSource::Lab(source)));
    timeout(Duration::from_secs(10), gate.reached.notified())
        .await
        .expect("startup never fetched detached signature");
    sleep(Duration::from_millis(250)).await;
    assert!(
        !starting.is_finished(),
        "startup continued before detached signature response"
    );
    assert!(wss.bytes().is_empty(), "P2P dial escaped verification gate");
    assert!(
        raw.bytes().is_empty(),
        "raw/default P2P dial escaped verification gate"
    );
    gate.release.notify_one();
    let client = timeout(LIMIT, starting).await.unwrap().unwrap();
    client.reserved(relay.peer).await;
    client.commit_dm(&relay).await;
    assert!(!wss.bytes().is_empty());
    assert!(
        wss.bytes().iter().all(|byte| *byte == 0x16),
        "first P2P bytes were not TLS records: {:?}",
        wss.bytes()
    );
    assert!(
        raw.bytes().is_empty(),
        "strict discovery fell back to signed legacy/raw route"
    );
    assert_eq!(
        server.paths(),
        [
            "GET /manifest.json HTTP/1.1",
            "GET /manifest.json.sig HTTP/1.1"
        ]
    );
    eprintln!("F03 startup PASS: signature gate held all P2P dials; first packet TLS 0x16; Noise expected peer, relay reservation, real DM commit/ACK; raw hits=0");
}

fn queued_snapshot(dir: &std::path::Path) -> Vec<(i64, Vec<u8>, i64, i64)> {
    let db = rusqlite::Connection::open(dir.join("messages.db")).unwrap();
    db.busy_timeout(Duration::from_secs(2)).unwrap();
    let mut query = db
        .prepare("SELECT id,ciphertext,created_at,ttl FROM outbox ORDER BY id")
        .unwrap();
    let rows = query
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn invalid_or_missing_signed_discovery_never_dials_and_preserves_existing_queue() {
    let tls = LabTls::new();
    let wss = WireProbe::start(None).await;
    let raw = WireProbe::start(None).await;
    let target = Identity::generate().peer_id();
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let wrong = SigningKey::generate(&mut rand::rngs::OsRng);
    let valid = live_manifest(target, wss.port, raw.port);
    let body = serde_json::to_vec(&valid).unwrap();
    let mut expired = valid;
    expired["expires_at"] = json!(expired["issued_at"].as_i64().unwrap() + 1);
    let expired = serde_json::to_vec(&expired).unwrap();
    let cases = [
        ("forged",vec![http(&body),http(&wrong.sign(&body).to_bytes())]),
        ("expired",vec![http(&expired),http(&key.sign(&expired).to_bytes())]),
        ("missing",vec![b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()]),
        ("downgrade",vec![format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",raw.port).into_bytes()]),
    ];
    for (name, responses) in cases {
        let server = TlsFixture::start(responses, key.verifying_key().to_bytes(), None).await;
        let pending = PendingNode::new(&tls, false, true).await;
        pending
            .node
            .message_store
            .as_ref()
            .unwrap()
            .queue_dm(
                &pending.node.peer_id().to_bytes(),
                &target.to_bytes(),
                b"F03 preexisting queued plaintext",
                600,
            )
            .unwrap();
        let before = queued_snapshot(pending.dir.path());
        assert_eq!(before.len(), 1);
        let client = pending
            .start(ManifestSource::Lab(server.source.clone()))
            .await;
        sleep(Duration::from_millis(600)).await;
        assert_eq!(
            queued_snapshot(client.dir.path()),
            before,
            "{name} changed immutable queue/expiry"
        );
        assert!(client.peers().await.is_empty(), "{name} authorized a peer");
        assert_eq!(
            client.status().await.relay_reservations,
            0,
            "{name} authorized a reservation"
        );
        assert!(wss.bytes().is_empty(), "{name} dialed unverified WSS");
        assert!(
            raw.bytes().is_empty(),
            "{name} dialed raw fallback/redirect"
        );
    }
    eprintln!("F03 invalid discovery PASS: forged/expired/404/302 all keep queue bytes+expiry, zero WSS/raw hits, no reservations");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_no_default_bootstrap_performs_no_hidden_discovery_fetch() {
    let tls = LabTls::new();
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let server = TlsFixture::start(
        vec![http(b"must never be fetched")],
        key.verifying_key().to_bytes(),
        None,
    )
    .await;
    let client = timeout(
        Duration::from_secs(3),
        PendingNode::new(&tls, false, false)
            .await
            .start(ManifestSource::Lab(server.source.clone())),
    )
    .await
    .unwrap();
    sleep(Duration::from_millis(150)).await;
    assert!(server.paths().is_empty());
    assert!(client.peers().await.is_empty());
    assert_eq!(client.status().await.relay_reservations, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn f06_cached_pex_raw_and_untrusted_wss_never_become_startup_authority() {
    let tls = LabTls::new();
    let raw = WireProbe::start(None).await;
    let wss = WireProbe::start(None).await;
    let mut pending = PendingNode::new(&tls, false, false).await;
    let store = pending.node.message_store.as_ref().unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap().as_secs() as i64;
    let raw_peer = PeerId::random();
    let wss_peer = PeerId::random();
    let raw_addr = format!("/ip4/127.0.0.1/tcp/{}", raw.port);
    let wss_addr = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(wss.port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()));
    store.peer_cache_upsert(&raw_peer.to_bytes(), &raw_addr, "pex", "outbound", now).unwrap();
    store.peer_cache_upsert(&wss_peer.to_bytes(), &wss_addr.to_string(), "pex", "outbound", now).unwrap();
    let cached_before = store.peer_cache_recent_good(50).unwrap();
    assert_eq!(cached_before.len(), 2);
    pending.node.start().await.unwrap();
    assert!(!pending.node.seed_recovery.is_seed(raw_peer));
    assert!(!pending.node.seed_recovery.is_seed(wss_peer));
    let node = pending.run();
    sleep(Duration::from_millis(750)).await;
    assert!(node.peers().await.is_empty());
    assert!(node.status().await.listen_addresses.is_empty());
    assert!(raw.bytes().is_empty(), "cached raw PEX caused actual TCP dial");
    assert!(wss.bytes().is_empty(), "cached WSS PEX acquired origin authority");
    // Stop and await the real node before TempDir/DB cleanup.
    node.task.abort();
    timeout(Duration::from_secs(3), async {
        while !node.task.is_finished() { sleep(Duration::from_millis(5)).await; }
    }).await.unwrap();
    let stored = crate::storage::MessageStore::open(node.dir.path(), [63; 32]).unwrap();
    assert_eq!(stored.peer_cache_recent_good(50).unwrap(), cached_before);
    eprintln!("F06 cached PEX PASS: persisted raw+WSS rows retained, no startup authority, zero actual TCP hits");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn f06_late_discovery_and_dcutr_style_dials_hit_the_real_strict_transport_guard() {
    use crate::network::{BehaviourEvent, PrekeyRequest, TransportFailureKind};
    use crate::network::transport_failure::classify_dial_error;
    use libp2p::swarm::dial_opts::DialOpts;
    let tls = LabTls::new();
    for mode in ["kad", "mdns-event", "identify-event", "pex-raw", "pex-wss", "dcutr-role"] {
        let spy = WireProbe::start(None).await;
        let identity = Identity::generate();
        let peer = identity.peer_id();
        let address: Multiaddr = if mode == "pex-wss" {
            Multiaddr::empty()
                .with(Protocol::Dns4("localhost".into()))
                .with(Protocol::Tcp(spy.port))
                .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
                .with(Protocol::P2p(peer))
        } else {
            format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer}", spy.port).parse().unwrap()
        };
        let mut pending = PendingNode::new(&tls, false, false).await;
        pending.node.start().await.unwrap();
        if mode != "pex-wss" {
            assert!(pending.node.connect_to_peer(address.clone()).is_err(),
                "manual raw connection escaped admission");
        }
        let mut swarm = pending.node.swarm.take().unwrap();
        assert!(swarm.behaviour().mdns.as_ref().is_none());
        assert!(swarm.behaviour().dcutr.as_ref().is_none());
        match mode {
            "mdns-event" => {
                pending.node.handle_behaviour_event(&mut swarm,
                    BehaviourEvent::Mdns(libp2p::mdns::Event::Discovered(vec![(peer, address.clone())])))
                    .unwrap();
                swarm.behaviour_mut().prekey.send_request(&peer, PrekeyRequest);
            }
            "identify-event" => {
                pending.node.handle_behaviour_event(&mut swarm,
                    BehaviourEvent::IdentifyBehaviour(libp2p::identify::Event::Received {
                        peer_id: peer,
                        info: libp2p::identify::Info {
                            public_key: identity.keypair().public(),
                            protocol_version: "/ME55/test".into(),
                            agent_version: "F06 synthetic adversary".into(),
                            listen_addrs: vec![address.clone()],
                            protocols: vec![libp2p::StreamProtocol::new("/ME55/kad/1.0.0")],
                            observed_addr: address.clone(),
                        },
                    })).unwrap();
                // Identify must not import untrusted listen_addrs. An address-less
                // dial is rejected before sockets; either immediately or as an
                // OutgoingConnectionError — both prove zero TCP I/O.
                match swarm.dial(DialOpts::peer_id(peer).build()) {
                    Ok(()) => {}
                    Err(error) => {
                        assert!(spy.bytes().is_empty(), "identify-event: dial Err opened TCP");
                        assert_eq!(swarm.connected_peers().count(), 0);
                        eprintln!(
                            "F06 identify-event: immediate dial Err ({error}), zero TCP accepts, mDNS/DCUtR disabled"
                        );
                        drop(swarm);
                        continue;
                    }
                }
            }
            "kad" => {
                swarm.behaviour_mut().kademlia.add_address(&peer, address.clone());
                swarm.behaviour_mut().prekey.send_request(&peer, PrekeyRequest);
            }
            "pex-raw" | "pex-wss" => {
                pending.node.seed_recovery = super::seed_recovery::SeedRecovery::new(vec![
                    (super::seed_recovery::SeedTier::Pex, address.to_string()),
                ]);
                pending.node.seed_recovery.maintain(&mut swarm, std::time::Instant::now());
            }
            "dcutr-role" => {
                // Even an injected equivalent of DCUtR's listener-role dial is
                // denied below Behaviour; the actual DCUtR Behaviour is absent.
                swarm.dial(DialOpts::peer_id(peer).addresses(vec![address.clone()])
                    .override_role().build()).unwrap();
            }
            _ => unreachable!(),
        }
        let failure = timeout(Duration::from_secs(3), async {
            loop {
                if let SwarmEvent::OutgoingConnectionError { error, .. } = swarm.select_next_some().await {
                    break error;
                }
            }
        }).await.unwrap_or_else(|_| panic!("{mode}: no actual outgoing failure event"));
        let classified = classify_dial_error(&failure);
        let expected = if mode == "identify-event" {
            // No addresses were imported from Identify, so the dial fails before
            // transport admission. Accept typed EndpointMissing or an immediate
            // no-address dial error that still opens zero sockets.
            assert!(
                classified == Some(TransportFailureKind::EndpointMissing)
                    || classified.is_none(),
                "{mode}: unexpected classification {classified:?} for {failure}"
            );
            TransportFailureKind::EndpointMissing
        } else {
            assert_eq!(
                classified,
                Some(TransportFailureKind::PolicyDenied),
                "{mode}: {failure}"
            );
            TransportFailureKind::PolicyDenied
        };
        // Continue polling after rejection; deferred behaviour events cannot
        // quietly start a second route. The spy counts accept before any bytes.
        let _ = timeout(Duration::from_millis(200), async {
            loop { let _ = swarm.select_next_some().await; }
        }).await;
        assert!(spy.bytes().is_empty(), "{mode}: a forbidden real TCP socket was opened");
        assert_eq!(swarm.connected_peers().count(), 0);
        drop(swarm);
        eprintln!("F06 {mode}: actual {:?}, zero TCP accepts, mDNS/DCUtR disabled", expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn revoked_peer_is_dialed_from_no_source_in_strict_mode() {
    let tls = LabTls::new();
    let wss = WireProbe::start(None).await;
    let raw = WireProbe::start(None).await;
    let revoked = PeerId::random();
    crate::network::bootstrap::revocation::lab::revoke(revoked);
    let address = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(wss.port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
        .with(Protocol::P2p(revoked));
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let body = serde_json::to_vec(&live_manifest(revoked, wss.port, raw.port)).unwrap();
    let server = TlsFixture::start(
        vec![http(&body), http(&key.sign(&body).to_bytes())],
        key.verifying_key().to_bytes(),
        None,
    )
    .await;
    // Signed list, compiled-in list, saved settings and peer cache all name it.
    let mut source = server.source.clone();
    source.built_in = crate::network::bootstrap::default_https_endpoints();
    source.built_in.truncate(1);
    source.built_in[0].peer_id = revoked.to_string();
    source.built_in[0].host = "localhost".into();
    source.built_in[0].port = wss.port;
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().into(),
        bootstrap_nodes: vec![address.to_string()],
        relay_addrs: vec![address.to_string()],
        mailbox_keepers: vec![address.to_string()],
        disable_mdns: true,
        transport_policy: TransportPolicy::HttpsOnly,
        https_lab_ports: true,
        https_lab_trust_ders: vec![tls.ca.clone()],
        ..Config::default()
    };
    let lock = ProfileLock::acquire(&config.data_dir).unwrap();
    let node = P2PNode::new(config, Identity::generate(), [63; 32], DekSource::Ephemeral, lock)
        .await
        .unwrap();
    node.message_store
        .as_ref()
        .unwrap()
        .peer_cache_upsert(
            &revoked.to_bytes(),
            &address.to_string(),
            "pex",
            "outbound",
            crate::network::bootstrap::unix_now(),
        )
        .unwrap();
    let client = PendingNode { node, dir }.start(ManifestSource::Lab(source)).await;
    // An owner-typed address is refused as well, and says why.
    client.tx.send(NodeCommand::Connect(address)).await.unwrap();
    sleep(Duration::from_secs(6)).await;
    let status = client.status().await;
    assert_eq!(
        status.transport_error,
        Some(crate::network::TransportFailureKind::PolicyDenied)
    );
    // Nothing usable is left, and the status says so instead of naming a list.
    assert_eq!(status.server_list, super::ServerListSource::None);
    assert!(client.peers().await.is_empty());
    assert!(wss.bytes().is_empty(), "dialed a revoked peer over WSS");
    assert!(raw.bytes().is_empty(), "dialed a revoked peer over raw TCP");
}

#[tokio::test]
async fn stale_work_for_a_revoked_keeper_does_not_starve_the_live_one() {
    use crate::protocol::mailbox::{
        record_key, IndexEntry, ListPage, MailboxRequest, MailboxResponse, RequestBody, ResponseBody,
    };
    use libp2p::identity::Keypair;
    let tls = LabTls::new();
    let pending = PendingNode::new(&tls, false, false).await;
    let store = pending.node.message_store.as_ref().unwrap();
    let now = crate::network::bootstrap::unix_now();
    let own = pending.node.identity.keypair();
    let own_id = own.public().to_peer_id().to_bytes();
    let (revoked, live) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    crate::network::bootstrap::revocation::lab::revoke(revoked.public().to_peer_id());
    let sender = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
    for (keeper, count) in [(&revoked, 20u8), (&live, 1)] {
        let entries: Vec<_> = (1..=count)
            .map(|i| IndexEntry {
                sequence: i.into(),
                sender: sender.clone(),
                drop_id: [i; 32],
                record_key: record_key(&sender, &own_id, &[i; 32]),
                expires_at: now + 600,
                wire_len: 64,
            })
            .collect();
        let request = MailboxRequest::new(
            keeper.public().to_peer_id().to_bytes(),
            RequestBody::List { recipient: own_id.clone(), after: 0, upper: None, limit: 128 },
            own,
            now,
        )
        .unwrap();
        let page = ListPage { db_epoch: [1; 32], after: 0, upper: count.into(), entries };
        let response =
            MailboxResponse::new(&request, ResponseBody::Page { page }, keeper, now).unwrap();
        store.mailbox_commit_page(&request, &response, now).unwrap();
    }
    assert_eq!(store.mailbox_due_fetches(&own_id, now, 128).unwrap().len(), 21);
    pending.node.retire_revoked_keeper_tasks();
    let left = store.mailbox_due_fetches(&own_id, now, 128).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].key.keeper, live.public().to_peer_id().to_bytes());
}
