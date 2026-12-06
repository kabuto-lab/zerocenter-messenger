//! HC04/F01: real application commit over forced WSS relay circuits.
//! Every identity, CA, DEK and message in this fixture is disposable synthetic data.
#![cfg(feature = "https-transport")]

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{layer::SubscriberExt, Layer};
use ME55_messenger::{
    core::{MessageDto, NodeStatusDto},
    crypto::keyring::DekSource,
    network::{https_transport::DEFAULT_WSS_PATH, TransportPolicy},
    storage::{DeliverySnapshot, DeliveryState},
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

struct LabTls {
    ca: Vec<u8>,
    cert: Vec<u8>,
    key: Vec<u8>,
}

impl LabTls {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        Self {
            ca: ca.der().to_vec(),
            cert: leaf.der().to_vec(),
            key: leaf_key.serialize_der(),
        }
    }
}

// QueryStatus deliberately reports live connections rather than dial failures.
// Observe the real node's specific WrongPeerId failure without exposing its
// private Swarm, storing log text, or accepting a generic timeout as rejection.
#[derive(Clone, Default)]
struct WrongPeerObserved(Arc<AtomicBool>);

impl<S: tracing::Subscriber> Layer<S> for WrongPeerObserved {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Visitor<'a>(&'a AtomicBool);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    let message = format!("{value:?}");
                    if std::env::var_os("ME55_CIRCUIT_TRACE").is_some()
                        && [
                            "connection error",
                            "Connection closed",
                            "Connected to:",
                            "Relay ",
                            "relay circuit",
                            "Listening on:",
                            "Listener failed",
                        ]
                        .iter()
                        .any(|prefix| message.contains(prefix))
                    {
                        eprintln!("circuit route: {message}");
                    }
                    if message.contains("Outgoing connection error")
                        && message.contains("Unexpected peer ID")
                    {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        event.record(&mut Visitor(&self.0));
    }
}

struct Node {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
    wrong_peer: WrongPeerObserved,
    _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Node {
    async fn start(tls: &LabTls, server: bool, relays: Vec<String>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let peer = identity.peer_id();
        let config = Config {
            data_dir: dir.path().into(),
            bootstrap_nodes: Vec::new(),
            relay_addrs: relays,
            enable_relay_server: server,
            use_default_bootstraps: false,
            disable_mdns: true,
            relay_only: true, // Also disables DCUtR and direct Identify learning.
            pq_mandatory: true,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            // Both clients are outbound-only; only the relay owns a listener.
            https_lab_server_cert_key: server.then(|| (tls.cert.clone(), tls.key.clone())),
            ..Config::default()
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(config, identity, [51; 32], DekSource::Ephemeral, lock)
            .await
            .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let wrong_peer = WrongPeerObserved::default();
        let subscriber = tracing_subscriber::registry().with(wrong_peer.clone());
        let task = tokio::spawn(
            async move { node.run_with_commands(rx).await.unwrap() }.with_subscriber(subscriber),
        );
        Self {
            peer,
            tx,
            task,
            wrong_peer,
            _dir: dir,
        }
    }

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

    async fn wss_address(&self) -> Multiaddr {
        timeout(Duration::from_secs(15), async {
            loop {
                for address in self.status().await.listen_addresses {
                    let address: Multiaddr = address.parse().unwrap();
                    assert!(address.iter().any(|p| matches!(p, Protocol::Wss(_))));
                    if let Some(port) = address.iter().find_map(|p| match p {
                        Protocol::Tcp(port) => Some(port),
                        _ => None,
                    }) {
                        return Multiaddr::empty()
                            .with(Protocol::Dns4("localhost".into()))
                            .with(Protocol::Tcp(port))
                            .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
                            .with(Protocol::P2p(self.peer));
                    }
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("WSS relay listener did not become ready")
    }

    async fn reserved(&self, relay: PeerId) {
        timeout(Duration::from_secs(40), async {
            loop {
                if self.status().await.relay_reservations == 1 {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("WSS relay reservation was not accepted");
        assert_eq!(self.peers().await, vec![relay]);
        self.assert_only_circuit_listeners().await;
    }

    async fn assert_only_circuit_listeners(&self) {
        let status = self.status().await;
        assert!(!status.listen_addresses.is_empty());
        for address in status.listen_addresses {
            let address: Multiaddr = address.parse().unwrap();
            assert!(address.iter().any(|p| matches!(p, Protocol::P2pCircuit)));
            assert!(address.iter().any(|p| matches!(p, Protocol::Wss(_))));
            assert!(!address
                .iter()
                .any(|p| matches!(p, Protocol::Ws(_) | Protocol::QuicV1)));
        }
    }

    async fn send(&self, target: PeerId, content: &str) -> i64 {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::SendStored(target, content.into(), tx))
            .await
            .unwrap();
        let outbox_id = timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        // SendStored returns an outbox ID; the delivery-query API takes a
        // history ID. Incoming messages make those independent sequences diverge.
        let rows = self.messages(target).await;
        let own: Vec<_> = rows
            .iter()
            .filter(|row| row.is_own && row.content == content)
            .collect();
        assert_eq!(
            own.len(),
            1,
            "send must commit exactly one local history row"
        );
        let history_id = own[0].id;
        assert_eq!(self.delivery(history_id).await.outbox_id, outbox_id);
        history_id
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
            .expect("stored DM must have durable delivery state")
    }

    async fn received_and_acked(&self, recipient: &Self, id: i64, content: &str) {
        timeout(Duration::from_secs(60), async {
            loop {
                let rows = recipient.messages(self.peer).await;
                let matching: Vec<_> = rows.iter().filter(|row| row.content == content).collect();
                assert!(matching.len() <= 1, "recipient committed a duplicate DM");
                if let Some(row) = matching.first() {
                    assert!(!row.is_own);
                    assert_eq!(row.sender, self.peer.to_string());
                    let delivery = self.delivery(id).await;
                    if delivery.state == DeliveryState::Acknowledged {
                        assert_eq!(delivery.expires_at, row.expires_at);
                        return;
                    }
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("application DM commit and recipient ACK did not complete");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbound_only_peers_exchange_committed_dm_through_wss_relay() {
    let tls = LabTls::new();
    let relay = Node::start(&tls, true, vec![]).await;
    let address = relay.wss_address().await.to_string();
    let alice = Node::start(&tls, false, vec![address.clone()]).await;
    let bob = Node::start(&tls, false, vec![address]).await;
    alice.reserved(relay.peer).await;
    bob.reserved(relay.peer).await;
    assert!(alice.status().await.relayed_peers.is_empty());
    assert!(bob.status().await.relayed_peers.is_empty());

    let first = alice.send(bob.peer, "HC04 synthetic circuit first").await;
    alice
        .received_and_acked(&bob, first, "HC04 synthetic circuit first")
        .await;
    let reply = bob.send(alice.peer, "HC04 synthetic circuit reply").await;
    bob.received_and_acked(&alice, reply, "HC04 synthetic circuit reply")
        .await;
    let next = alice.send(bob.peer, "HC04 synthetic circuit ratchet").await;
    alice
        .received_and_acked(&bob, next, "HC04 synthetic circuit ratchet")
        .await;

    assert_eq!(
        alice.status().await.relayed_peers,
        vec![bob.peer.to_string()]
    );
    assert_eq!(
        bob.status().await.relayed_peers,
        vec![alice.peer.to_string()]
    );
    alice.assert_only_circuit_listeners().await;
    bob.assert_only_circuit_listeners().await;
    // Relay is the carrier and cannot commit the peers' end-to-end application DM.
    assert!(relay.messages(alice.peer).await.is_empty());
    assert!(relay.messages(bob.peer).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_peer_secondary_wss_route_survives_first_endpoint_failure() {
    let tls = LabTls::new();
    let relay = Node::start(&tls, true, vec![]).await;
    let live = relay.wss_address().await;
    // A real local endpoint immediately closes every connection. Its port stays
    // reserved throughout the test, so failure does not depend on a port race.
    let dead = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempt_count = attempts.clone();
    struct DeadEndpoint(tokio::task::JoinHandle<()>);
    impl Drop for DeadEndpoint {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _dead_endpoint = DeadEndpoint(tokio::spawn(async move {
        while let Ok((stream, _)) = dead.accept().await {
            attempt_count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    }));
    let dead_address = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(dead_port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
        .with(Protocol::P2p(relay.peer));
    let routes = vec![dead_address.to_string(), live.to_string()];
    let alice = Node::start(&tls, false, routes.clone()).await;
    let bob = Node::start(&tls, false, routes).await;
    let reservations = timeout(Duration::from_secs(40), async {
        loop {
            if alice.status().await.relay_reservations > 0
                && bob.status().await.relay_reservations > 0
                && attempts.load(Ordering::SeqCst) > 0
            {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(reservations.is_ok(),
        "same PeerId's live secondary WSS route did not recover reservations: attempts={}, alice={:?}, bob={:?}",
        attempts.load(Ordering::SeqCst), alice.status().await, bob.status().await);
    assert_eq!(alice.peers().await, vec![relay.peer]);
    assert_eq!(bob.peers().await, vec![relay.peer]);
    alice.assert_only_circuit_listeners().await;
    bob.assert_only_circuit_listeners().await;
    let content = "HC06 synthetic same identity alternate route";
    let message = alice.send(bob.peer, content).await;
    alice.received_and_acked(&bob, message, content).await;
    assert_eq!(
        alice.status().await.relayed_peers,
        vec![bob.peer.to_string()]
    );
    assert!(relay.messages(alice.peer).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn valid_wss_certificate_does_not_authorize_wrong_noise_peer_id() {
    let tls = LabTls::new();
    let server = Node::start(&tls, true, vec![]).await;
    let address = server.wss_address().await;
    let client = Node::start(&tls, false, vec![]).await;
    assert!(client.status().await.listen_addresses.is_empty());
    let wrong = PeerId::random();
    let mut bad_address = address.clone();
    assert_eq!(bad_address.pop(), Some(Protocol::P2p(server.peer)));
    bad_address.push(Protocol::P2p(wrong));
    let pending = client
        .send(wrong, "HC04 synthetic must remain queued")
        .await;
    client
        .tx
        .send(NodeCommand::Connect(bad_address))
        .await
        .unwrap();
    timeout(Duration::from_secs(35), async {
        while !client.wrong_peer.0.load(Ordering::SeqCst) {
            assert!(client.peers().await.is_empty());
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("expected a specific Noise WrongPeerId rejection, not a timeout/TLS failure");
    assert_eq!(
        client.status().await.transport_error,
        Some(ME55_messenger::network::TransportFailureKind::PeerMismatch)
    );
    assert!(client.peers().await.is_empty());
    assert_eq!(client.status().await.relay_reservations, 0);
    assert_ne!(
        client.delivery(pending).await.state,
        DeliveryState::Acknowledged
    );
    assert!(server.messages(client.peer).await.is_empty());

    // Positive control: same host, port, trust anchor and certificate; only the
    // expected Noise identity changes. Proves the negative was not a dead server.
    client.tx.send(NodeCommand::Connect(address)).await.unwrap();
    timeout(Duration::from_secs(30), async {
        while !client.peers().await.contains(&server.peer) {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("correct Noise PeerId failed on the same valid WSS endpoint");
    let good = client
        .send(server.peer, "HC04 synthetic identity control")
        .await;
    client
        .received_and_acked(&server, good, "HC04 synthetic identity control")
        .await;
    assert_ne!(
        client.delivery(pending).await.state,
        DeliveryState::Acknowledged
    );
}
