//! F04/F06: real signed WSS routes, carrier/Applied loss, cold profile restart
//! and the production 512 KiB circuit limit. All keys/profiles are synthetic.
use super::P2PNode;
use crate::core::{Config, Identity, MessageDto, NodeCommand, NodeStatusDto, ProfileLock};
use crate::crypto::{
    keyring::DekSource,
    ratchet::{EstablishmentSuite, RatchetState},
};
use crate::network::bootstrap::{
    hardening_tests::{http, LabTls, TlsFixture, UNRESOLVABLE_HOST},
    ManifestSource,
};
use crate::network::{https_transport::DEFAULT_WSS_PATH, TransportPolicy};
use crate::storage::{DeliverySnapshot, DeliveryState, MessageStore};
use ed25519_dalek::{Signer, SigningKey};
use futures::StreamExt;
use libp2p::{multiaddr::Protocol, swarm::SwarmEvent, Multiaddr, PeerId};
use rand::Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot, watch},
    time::{sleep, timeout},
};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{layer::SubscriberExt, Layer};

const LIMIT: Duration = Duration::from_secs(45);
const DEK: [u8; 32] = [74; 32];

struct LiveSocket(Arc<AtomicUsize>);
impl Drop for LiveSocket {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Proxy {
    port: u16,
    enabled: watch::Sender<bool>,
    bytes: Arc<Mutex<Vec<u8>>>,
    live: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Proxy {
    async fn new(upstream: Option<u16>, initially_enabled: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (enabled, _) = watch::channel(initially_enabled);
        let control = enabled.clone();
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let observed = bytes.clone();
        let live = Arc::new(AtomicUsize::new(0));
        let live_streams = live.clone();
        let task = tokio::spawn(async move {
            let mut streams = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let (mut stream, _) = accepted.unwrap();
                        let index = { let mut all = observed.lock().unwrap(); all.push(0); all.len()-1 };
                        let observed = observed.clone();
                        let live = live_streams.clone();
                        let mut control = control.subscribe();
                        streams.spawn(async move {
                            live.fetch_add(1, Ordering::SeqCst);
                            let _guard = LiveSocket(live);
                            let mut first = [0; 1];
                            if !matches!(timeout(Duration::from_secs(5), stream.read_exact(&mut first)).await, Ok(Ok(_))) { return; }
                            observed.lock().unwrap()[index] = first[0];
                            if !*control.borrow_and_update() { return; }
                            if let Some(port) = upstream {
                                let mut backend = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                                backend.write_all(&first).await.unwrap();
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut stream, &mut backend) => {}
                                    _ = control.changed() => {} // Drop both real TCP streams abruptly.
                                }
                            }
                        });
                    }
                    _ = streams.join_next(), if !streams.is_empty() => {}
                }
            }
        });
        Self {
            port,
            enabled,
            bytes,
            live,
            task,
        }
    }

    async fn cut(&self) {
        self.enabled.send_replace(false);
        timeout(Duration::from_secs(6), async {
            while self.live.load(Ordering::SeqCst) != 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("carrier cut leaked a live proxy socket");
    }
    fn restore(&self) {
        self.enabled.send_replace(true);
    }
    fn attempts(&self) -> usize {
        self.bytes.lock().unwrap().len()
    }
    fn assert_tls(&self) {
        let bytes = self.bytes.lock().unwrap();
        assert!(bytes.iter().any(|byte| *byte == 0x16));
        assert!(
            bytes.iter().all(|byte| *byte == 0 || *byte == 0x16),
            "recovery sent a non-TLS first byte: {bytes:?}"
        );
    }
}

#[derive(Clone)]
struct CircuitEvents {
    accepted: Arc<AtomicUsize>,
    exhausted: Arc<AtomicUsize>,
    began: Arc<std::time::Instant>,
    diagnostics: Arc<Mutex<Vec<String>>>,
    applied_pause: Option<AppliedPause>,
}
impl Default for CircuitEvents {
    fn default() -> Self {
        Self {
            accepted: Arc::new(AtomicUsize::new(0)),
            exhausted: Arc::new(AtomicUsize::new(0)),
            began: Arc::new(std::time::Instant::now()),
            diagnostics: Arc::new(Mutex::new(Vec::new())),
            applied_pause: None,
        }
    }
}
impl CircuitEvents {
    fn dump(&self, name: &str) {
        for line in self.diagnostics.lock().unwrap().iter() {
            eprintln!("F04 diagnostic {name}: {line}");
        }
    }
}
impl<S: tracing::Subscriber> Layer<S> for CircuitEvents {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Visitor<'a>(&'a CircuitEvents);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() != "message" {
                    return;
                }
                let value = format!("{value:?}");
                if let Some(pause) = &self.0.applied_pause {
                    pause.observe(&value);
                }
                if [
                    "Relay server event",
                    "Relay client event",
                    "Connected to:",
                    "Connection closed",
                    "Outgoing connection error",
                    "Incoming connection error",
                    "DM outbound failure",
                    "DM inbound failure",
                    "Listener failed",
                    "Listener closed",
                ]
                .iter()
                .any(|marker| value.contains(marker))
                {
                    let line = format!(
                        "{}ms {}",
                        self.0.began.elapsed().as_millis(),
                        value.chars().take(1200).collect::<String>()
                    );
                    let mut logs = self.0.diagnostics.lock().unwrap();
                    if logs.len() == 512 {
                        logs.remove(0);
                    }
                    logs.push(line);
                }
                if value.contains("Relay server event") && value.contains("CircuitReqAccepted") {
                    self.0.accepted.fetch_add(1, Ordering::SeqCst);
                    eprintln!(
                        "F04 observed circuit accepted at {}ms",
                        self.0.began.elapsed().as_millis()
                    );
                }
                if value.contains("Relay server event")
                    && value.contains("CircuitClosed")
                    && value.contains("Max circuit bytes reached")
                {
                    self.0.exhausted.fetch_add(1, Ordering::SeqCst);
                    eprintln!(
                        "F04 observed real 512KiB circuit exhaustion at {}ms",
                        self.0.began.elapsed().as_millis()
                    );
                }
            }
        }
        event.record(&mut Visitor(self));
    }
}

struct Profile {
    dir: tempfile::TempDir,
    config: Config,
    peer: PeerId,
}
impl Profile {
    fn new(tls: &LabTls, relay: bool) -> Arc<Self> {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            use_default_bootstraps: !relay,
            enable_relay_server: relay,
            disable_mdns: true,
            relay_only: true,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            https_lab_server_cert_key: relay.then(|| (tls.cert.clone(), tls.key.clone())),
            ..Config::default()
        };
        let lock = ProfileLock::acquire(dir.path()).unwrap();
        let peer = Identity::load_or_create(&lock).unwrap().peer_id();
        drop(lock);
        Arc::new(Self { dir, config, peer })
    }

    async fn pending(&self) -> P2PNode {
        let lock = ProfileLock::acquire(self.dir.path()).unwrap();
        let identity = Identity::load_or_create(&lock).unwrap();
        assert_eq!(
            identity.peer_id(),
            self.peer,
            "cold restart changed identity"
        );
        P2PNode::new(
            self.config.clone(),
            identity,
            DEK,
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap()
    }

    async fn start(self: &Arc<Self>, fixture: &TlsFixture) -> Node {
        let mut node = self.pending().await;
        node.start_with_manifest_source(ManifestSource::Lab(fixture.source.clone()))
            .await
            .unwrap();
        Node::run(self.clone(), node, CircuitEvents::default())
    }

    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(self.dir.path().join("messages.db")).unwrap();
        db.busy_timeout(Duration::from_secs(2)).unwrap();
        db
    }

    fn session(&self, peer: PeerId) -> Vec<u8> {
        let bytes = MessageStore::open(self.dir.path(), DEK)
            .unwrap()
            .load_session(&peer.to_bytes())
            .unwrap()
            .unwrap();
        let state = RatchetState::from_json(std::str::from_utf8(&bytes).unwrap()).unwrap();
        assert_eq!(
            state.establishment_suite(),
            EstablishmentSuite::HybridX25519MlKem768
        );
        bytes
    }

    fn wire(&self, peer: PeerId, outbox: i64) -> Wire {
        let (id, bytes, is_wire) = MessageStore::open(self.dir.path(), DEK)
            .unwrap()
            .outbox_get_for(&peer.to_bytes())
            .unwrap()
            .into_iter()
            .find(|row| row.0 == outbox)
            .unwrap();
        assert!(
            is_wire,
            "DM remained plaintext intent instead of immutable ratchet wire"
        );
        let (stored, created, ttl, suite): (Vec<u8>, i64, i64, Vec<u8>) = self
            .db()
            .query_row(
                "SELECT ciphertext,created_at,ttl,establishment_suite FROM outbox WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            MessageStore::open(self.dir.path(), DEK)
                .unwrap()
                .outbox_suite_for_wire(id, &bytes)
                .unwrap(),
            EstablishmentSuite::HybridX25519MlKem768
        );
        let (_, payload) = crate::protocol::voice::open_wire(&bytes).unwrap();
        assert!(
            payload.x3dh_eph.is_none(),
            "warm recovery fixture unexpectedly restarted X3DH"
        );
        Wire {
            bytes,
            stored,
            created,
            ttl,
            suite,
        }
    }

    fn receipts(&self) -> Vec<(Vec<u8>, i64)> {
        let db = self.db();
        let mut stmt = db
            .prepare("SELECT receipt_tag,expires_at FROM dm_receipts ORDER BY receipt_tag")
            .unwrap();
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        rows
    }

    fn assert_no_repair(&self) {
        for table in ["session_repair_pending", "session_repair_commits"] {
            assert_eq!(
                self.db()
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0,
                "transport failure created {table}"
            );
        }
    }

    fn hold_commits(&self) {
        self.db().execute_batch("CREATE TRIGGER hold_f04_history BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'F04 synthetic receive transaction failure'); END;").unwrap();
    }
    fn allow_commits(&self) {
        self.db()
            .execute_batch("DROP TRIGGER hold_f04_history")
            .unwrap();
    }
    fn identity_hash(&self) -> Vec<u8> {
        Sha256::digest(std::fs::read(self.dir.path().join("identity.json")).unwrap()).to_vec()
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Wire {
    bytes: Vec<u8>,
    stored: Vec<u8>,
    created: i64,
    ttl: i64,
    suite: Vec<u8>,
}

struct Node {
    profile: Arc<Profile>,
    tx: mpsc::Sender<NodeCommand>,
    task: Option<tokio::task::JoinHandle<()>>,
    events: CircuitEvents,
}
impl Drop for Node {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
impl Node {
    fn run(profile: Arc<Profile>, node: P2PNode, events: CircuitEvents) -> Self {
        let (tx, rx) = mpsc::channel(32);
        let subscriber = tracing_subscriber::registry().with(events.clone());
        let task = tokio::spawn(
            async move {
                node.run_with_commands(rx).await.unwrap();
            }
            .with_subscriber(subscriber),
        );
        Self {
            profile,
            tx,
            task: Some(task),
            events,
        }
    }
    fn peer(&self) -> PeerId {
        self.profile.peer
    }
    async fn stop(&mut self) {
        assert!(
            ProfileLock::acquire(self.profile.dir.path()).is_err(),
            "second worker acquired live profile"
        );
        let task = self.task.take().unwrap();
        task.abort();
        let _ = task.await;
        drop(
            ProfileLock::acquire(self.profile.dir.path())
                .expect("cancelled node retained profile lock"),
        );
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
    async fn reserved(&self, relay: PeerId) {
        timeout(LIMIT, async {
            loop {
                let status = self.status().await;
                if status.relay_reservations > 0
                    && status
                        .listen_addresses
                        .iter()
                        .any(|address| address.contains(&format!("/p2p/{relay}/p2p-circuit")))
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("signed WSS relay reservation did not recover");
        assert!(self.peers().await.contains(&relay));
    }
    async fn disconnected(&self, relay: PeerId) {
        timeout(LIMIT, async {
            while self.peers().await.contains(&relay) {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("cut relay remained connected");
    }
    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryMessages(peer, tx))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }
    async fn send(&self, peer: PeerId, text: &str) -> (i64, i64) {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::SendStored(peer, text.into(), tx))
            .await
            .unwrap();
        let outbox = timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let history = self
            .messages(peer)
            .await
            .into_iter()
            .find(|row| row.is_own && row.content == text)
            .unwrap()
            .id;
        assert_eq!(self.delivery(history).await.outbox_id, outbox);
        (history, outbox)
    }
    async fn delivery(&self, history: i64) -> DeliverySnapshot {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryDeliveryStatus(history, tx))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .unwrap()
    }
    async fn rejected(&self, history: i64) {
        timeout(LIMIT, async {
            loop {
                let status = self.delivery(history).await;
                assert_ne!(status.state, DeliveryState::Acknowledged);
                if status.error_code.as_deref() == Some("recipient_rejected") {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("recipient commit fault was not observed");
    }
    async fn acked(&self, receiver: &Node, history: i64, text: &str) {
        let result = timeout(LIMIT, async {
            loop {
                // Poll only the small delivery row. Repeatedly decrypting the
                // entire growing conversation blocks this real node's event
                // loop and can itself delay the transport ACK being tested.
                let delivery = self.delivery(history).await;
                if delivery.state != DeliveryState::Acknowledged {
                    sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let rows: Vec<_> = receiver
                    .messages(self.peer())
                    .await
                    .into_iter()
                    .filter(|row| !row.is_own && row.content == text)
                    .collect();
                assert_eq!(
                    rows.len(),
                    1,
                    "ACK without exactly one committed history row"
                );
                assert_eq!(delivery.expires_at, rows[0].expires_at);
                break;
            }
        })
        .await;
        if result.is_err() {
            eprintln!("F04 ACK timeout: history={history}, delivery={}, sender_status={}, receiver_status={}, sender_peers={:?}, receiver_peers={:?}", serde_json::to_string(&self.delivery(history).await).unwrap(), serde_json::to_string(&self.status().await).unwrap(), serde_json::to_string(&receiver.status().await).unwrap(), self.peers().await, receiver.peers().await);
            self.events.dump("sender");
            receiver.events.dump("receiver");
        }
        result.expect("exact queued DM did not commit and ACK after recovery");
    }
}

struct Relay {
    node: Node,
    proxy: Proxy,
    events: CircuitEvents,
}
impl Relay {
    async fn new(tls: &LabTls, enabled: bool) -> Self {
        Self::named(tls, enabled, "localhost").await
    }

    /// `host` is the public name the relay gives out with each reservation.
    async fn named(tls: &LabTls, enabled: bool, host: &str) -> Self {
        let profile = Profile::new(tls, true);
        let mut node = profile.pending().await;
        node.start().await.unwrap();
        let mut swarm = node.swarm.take().unwrap();
        let backend = timeout(LIMIT, async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        let port = backend
            .iter()
            .find_map(|p| {
                if let Protocol::Tcp(port) = p {
                    Some(port)
                } else {
                    None
                }
            })
            .unwrap();
        let proxy = Proxy::new(Some(port), enabled).await;
        let public = Multiaddr::empty()
            .with(Protocol::Dns4(host.to_owned().into()))
            .with(Protocol::Tcp(proxy.port))
            .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
            .with(Protocol::P2p(profile.peer));
        swarm.add_external_address(public);
        node.listen_addrs.push(backend);
        node.swarm = Some(swarm);
        let events = CircuitEvents::default();
        Self {
            node: Node::run(profile, node, events.clone()),
            proxy,
            events,
        }
    }
}

async fn manifest(relays: &[&Relay], raw: &Proxy, starts: usize) -> TlsFixture {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let endpoints: Vec<_> = relays.iter().map(|relay| json!({"peer_id":relay.node.peer().to_string(),"host":"localhost","port":relay.proxy.port,"path":DEFAULT_WSS_PATH,"roles":["relay","bootstrap"]})).collect();
    let body = serde_json::to_vec(&json!({"version":1,"issued_at":now-60,"expires_at":now+1800,
        "bootstraps":[{"multiaddr":format!("/ip4/127.0.0.1/tcp/{}/p2p/{}",raw.port,relays[0].node.peer())}],"https_endpoints":endpoints})).unwrap();
    let signature = key.sign(&body).to_bytes();
    TlsFixture::start(
        (0..starts)
            .flat_map(|_| [http(&body), http(&signature)])
            .collect(),
        key.verifying_key().to_bytes(),
        None,
    )
    .await
}

async fn warm(alice: &Node, bob: &Node) -> i64 {
    let text = "F04 synthetic warm hybrid message";
    let (history, _) = alice.send(bob.peer(), text).await;
    alice.acked(bob, history, text).await;
    let reply = "F04 synthetic warm ratchet reply";
    let (reply_id, _) = bob.send(alice.peer(), reply).await;
    bob.acked(alice, reply_id, reply).await;
    alice.profile.session(bob.peer());
    bob.profile.session(alice.peer());
    history
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_wss_primary_failure_automatically_uses_different_peer_standby_with_exact_wire() {
    let tls = LabTls::new();
    let mut primary = Relay::new(&tls, true).await;
    let mut standby = Relay::new(&tls, false).await;
    assert_ne!(primary.node.peer(), standby.node.peer());
    let raw = Proxy::new(None, false).await;
    let source = manifest(&[&primary, &standby], &raw, 2).await;
    let mut alice = Profile::new(&tls, false).start(&source).await;
    let mut bob = Profile::new(&tls, false).start(&source).await;
    alice.reserved(primary.node.peer()).await;
    bob.reserved(primary.node.peer()).await;
    assert!(!alice.peers().await.contains(&standby.node.peer()));
    let confirmed = warm(&alice, &bob).await;
    let receiver_state = bob.profile.session(alice.peer());
    let receipts = bob.profile.receipts();
    bob.profile.hold_commits();
    let text = "F04 immutable ratchet payload across different relay failure";
    let (history, outbox) = alice.send(bob.peer(), text).await;
    alice.rejected(history).await;
    let original = alice.profile.wire(bob.peer(), outbox);
    let sender_state = alice.profile.session(bob.peer());
    primary.proxy.cut().await;
    alice.disconnected(primary.node.peer()).await;
    bob.disconnected(primary.node.peer()).await;
    let attempts = primary.proxy.attempts() + standby.proxy.attempts();
    sleep(Duration::from_secs(2)).await;
    assert!(
        primary.proxy.attempts() + standby.proxy.attempts() - attempts <= 16,
        "unbounded reconnect burst"
    );
    assert_eq!(alice.profile.wire(bob.peer(), outbox), original);
    assert_eq!(alice.profile.session(bob.peer()), sender_state);
    assert_eq!(bob.profile.session(alice.peer()), receiver_state);
    assert_eq!(bob.profile.receipts(), receipts);
    let degraded = alice.status().await;
    assert_eq!(degraded.relay_reservations, 0);
    assert!(degraded.strict_active && degraded.transport_degraded);
    assert!(
        degraded.transport_error.is_some(),
        "unavailable ingress has no typed diagnostic"
    );
    standby.proxy.restore();
    alice.reserved(standby.node.peer()).await;
    bob.reserved(standby.node.peer()).await;
    assert!(!alice.status().await.transport_degraded);
    assert_eq!(alice.profile.wire(bob.peer(), outbox), original);
    assert_eq!(alice.profile.session(bob.peer()), sender_state);
    bob.profile.allow_commits();
    alice.acked(&bob, history, text).await;
    assert_eq!(
        alice.delivery(history).await.expires_at,
        original.created + original.ttl
    );
    assert_eq!(
        alice.profile.session(bob.peer()),
        sender_state,
        "carrier retry advanced sender ratchet"
    );
    assert_eq!(bob.profile.receipts().len(), receipts.len() + 1);
    assert_eq!(
        alice.delivery(confirmed).await.state,
        DeliveryState::Acknowledged
    );
    alice.profile.assert_no_repair();
    bob.profile.assert_no_repair();
    assert_eq!(raw.attempts(), 0);
    primary.proxy.assert_tls();
    standby.proxy.assert_tls();
    assert!(!alice.task.as_ref().unwrap().is_finished());
    assert!(!bob.task.as_ref().unwrap().is_finished());
    alice.stop().await;
    bob.stop().await;
    primary.proxy.cut().await;
    standby.proxy.cut().await;
    primary.node.stop().await;
    standby.node.stop().await;
    eprintln!("F04 failover PASS: different relay PeerIds, no client restart, exact wire_sha256={} ttl={} expiry={}, durable commit+ACK; attempts primary={} standby={}, active proxy sockets=0, raw hits=0",hex::encode(Sha256::digest(&original.bytes)),original.ttl,original.created+original.ttl,primary.proxy.attempts(),standby.proxy.attempts());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_sender_and_receiver_restart_preserves_wire_sessions_expiry_and_receipts() {
    let tls = LabTls::new();
    let mut relay = Relay::new(&tls, true).await;
    let raw = Proxy::new(None, false).await;
    let source = manifest(&[&relay], &raw, 6).await;
    let alice_profile = Profile::new(&tls, false);
    let bob_profile = Profile::new(&tls, false);
    let alice_identity = alice_profile.identity_hash();
    let bob_identity = bob_profile.identity_hash();
    let mut alice = alice_profile.start(&source).await;
    let mut bob = bob_profile.start(&source).await;
    alice.reserved(relay.node.peer()).await;
    bob.reserved(relay.node.peer()).await;
    let confirmed = warm(&alice, &bob).await;
    let receiver_state = bob_profile.session(alice.peer());
    let receipts = bob_profile.receipts();
    bob_profile.hold_commits();
    let text = "F04 persisted exact wire survives both cold restarts";
    let (history, outbox) = alice.send(bob.peer(), text).await;
    alice.rejected(history).await;
    let original = alice_profile.wire(bob.peer(), outbox);
    let sender_state = alice_profile.session(bob.peer());
    alice.stop().await;
    bob.stop().await;
    relay.proxy.cut().await;
    let mut alice = alice_profile.start(&source).await;
    let mut bob = bob_profile.start(&source).await;
    assert_eq!(alice_profile.identity_hash(), alice_identity);
    assert_eq!(bob_profile.identity_hash(), bob_identity);
    assert_eq!(alice_profile.session(bob.peer()), sender_state);
    assert_eq!(bob_profile.session(alice.peer()), receiver_state);
    assert_eq!(alice_profile.wire(bob.peer(), outbox), original);
    assert_eq!(bob_profile.receipts(), receipts);
    assert_ne!(
        alice.delivery(history).await.state,
        DeliveryState::Acknowledged
    );
    relay.proxy.restore();
    alice.reserved(relay.node.peer()).await;
    bob.reserved(relay.node.peer()).await;
    alice.rejected(history).await;
    assert_eq!(alice_profile.wire(bob.peer(), outbox), original);
    bob_profile.allow_commits();
    alice.acked(&bob, history, text).await;
    assert_eq!(
        alice.delivery(history).await.expires_at,
        original.created + original.ttl
    );
    assert_eq!(
        alice.delivery(confirmed).await.state,
        DeliveryState::Acknowledged
    );
    assert_eq!(alice_profile.session(bob.peer()), sender_state);
    let committed_receiver = bob_profile.session(alice.peer());
    let committed_receipts = bob_profile.receipts();
    assert_eq!(committed_receipts.len(), receipts.len() + 1);
    alice.stop().await;
    bob.stop().await;
    relay.proxy.cut().await;
    let mut alice = alice_profile.start(&source).await;
    let mut bob = bob_profile.start(&source).await;
    assert_eq!(alice_profile.session(bob.peer()), sender_state);
    assert_eq!(bob_profile.session(alice.peer()), committed_receiver);
    assert_eq!(bob_profile.receipts(), committed_receipts);
    assert_eq!(
        alice.delivery(history).await.state,
        DeliveryState::Acknowledged
    );
    assert_eq!(
        bob.messages(alice.peer())
            .await
            .iter()
            .filter(|row| row.content == text)
            .count(),
        1
    );
    alice_profile.assert_no_repair();
    bob_profile.assert_no_repair();
    assert_eq!(raw.attempts(), 0);
    relay.proxy.assert_tls();
    alice.stop().await;
    bob.stop().await;
    relay.proxy.cut().await;
    eprintln!("F04 cold restart PASS: identity/Hybrid session/exact wire_sha256={}/original expiry={} retained; post-ACK second restart kept receipt and single history row; ProfileLock released before next generation; raw hits=0",hex::encode(Sha256::digest(&original.bytes)),original.created+original.ttl);
    relay.node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_512kib_relay_circuit_exhaustion_recovers_and_commits_all_application_messages() {
    // Enough application messages to cross the real circuit byte cap. A padded
    // message is a quarter of the JSON one of earlier releases, for which eight
    // were enough. Too many circuits would exhaust the independent upstream
    // circuit-start bucket (burst 30, refill ONE token/120s), whose deliberate
    // delay exceeds this test's unchanged 45s ACK bound. That separate denial is
    // preserved in HC07/finish-20261029/quota-debug-1.log; neither quota is
    // relaxed here.
    let padded = crate::core::MetadataPrivacy::default().padding;
    let payloads = if padded { 40 } else { 8 };
    let tls = LabTls::new();
    let mut relay = Relay::new(&tls, true).await;
    let raw = Proxy::new(None, false).await;
    let source = manifest(&[&relay], &raw, 2).await;
    let mut alice = Profile::new(&tls, false).start(&source).await;
    let mut bob = Profile::new(&tls, false).start(&source).await;
    alice.reserved(relay.node.peer()).await;
    bob.reserved(relay.node.peer()).await;
    warm(&alice, &bob).await;
    let initial_circuits = relay.events.accepted.load(Ordering::SeqCst);
    assert!(
        initial_circuits > 0,
        "warm DM had no observed relay circuit"
    );
    for index in 0..payloads {
        let began = std::time::Instant::now();
        let content: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(15_800)
            .map(char::from)
            .collect();
        let text = format!("F04 circuit cap payload {index:02}: {content}");
        assert!(text.len() <= 16_000);
        let (history, _) = alice.send(bob.peer(), &text).await;
        alice.acked(&bob, history, &text).await;
        eprintln!(
            "F04 quota payload {index:02} committed+ACKed in {}ms; circuits={} exhausted={}",
            began.elapsed().as_millis(),
            relay.events.accepted.load(Ordering::SeqCst),
            relay.events.exhausted.load(Ordering::SeqCst)
        );
    }
    assert!(
        relay.events.exhausted.load(Ordering::SeqCst) > 0,
        "no actual Max circuit bytes reached event was observed"
    );
    assert!(
        relay.events.accepted.load(Ordering::SeqCst) > initial_circuits,
        "circuit did not reopen after production cap"
    );
    assert_eq!(bob.messages(alice.peer()).await.len(), payloads + 2); // Payloads + warm + own reply.
    assert_eq!(bob.profile.receipts().len(), payloads + 1);
    alice.profile.assert_no_repair();
    bob.profile.assert_no_repair();
    assert_eq!(raw.attempts(), 0);
    relay.proxy.assert_tls();
    alice.stop().await;
    bob.stop().await;
    relay.proxy.cut().await;
    relay.node.stop().await;
    eprintln!("F04 circuit quota PASS: production max_circuit_bytes=512KiB, observed exhaustion={}, accepted circuits={}, all {payloads} application payloads committed+ACKed once, no repair/raw fallback",relay.events.exhausted.load(Ordering::SeqCst),relay.events.accepted.load(Ordering::SeqCst));
}

const APPLIED_LOSS_TEXT: &str = "F06 synthetic committed DM whose Applied return is lost";

/// The existing post-commit trace runs synchronously before process_incoming_dm
/// returns Applied to send_response. This observer controls only the test TCP
/// proxy; it neither changes a response nor bypasses the production transaction.
#[derive(Clone)]
struct AppliedPause {
    paused: watch::Sender<bool>,
    armed: Arc<AtomicBool>,
    commits: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
}
impl AppliedPause {
    fn observe(&self, message: &str) {
        if message.contains("Decrypted DM from ")
            && message.contains(APPLIED_LOSS_TEXT)
            && self.armed.swap(false, Ordering::SeqCst)
        {
            self.paused.send_replace(true);
            self.commits.fetch_add(1, Ordering::SeqCst);
        }
        if self.commits.load(Ordering::SeqCst) > 0 && message.contains("DM response sent to ") {
            self.responses.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Opaque TLS forwarding with a bounded 16 KiB return buffer. The gate is closed
/// only after durable commit; cutting it discards the encrypted return forever.
/// Its public port stays fixed while the same receiver profile binds a new port.
struct AppliedGate {
    address: Multiaddr,
    backend: Arc<AtomicUsize>,
    enabled: Arc<AtomicBool>,
    epoch: watch::Sender<u64>,
    pause: AppliedPause,
    blocked: Arc<AtomicUsize>,
    first_bytes: Arc<Mutex<Vec<u8>>>,
    live: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for AppliedGate {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl AppliedGate {
    async fn new(peer: PeerId) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend = Arc::new(AtomicUsize::new(0));
        let enabled = Arc::new(AtomicBool::new(false));
        let (paused, pause_rx) = watch::channel(false);
        let (epoch, epoch_rx) = watch::channel(0);
        let blocked = Arc::new(AtomicUsize::new(0));
        let first_bytes = Arc::new(Mutex::new(Vec::new()));
        let live = Arc::new(AtomicUsize::new(0));
        let upstream_port = backend.clone();
        let accept_enabled = enabled.clone();
        let counter = blocked.clone();
        let observed = first_bytes.clone();
        let live_streams = live.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((mut client, _)) = accepted else { break; };
                        let mut epoch = epoch_rx.clone();
                        epoch.borrow_and_update();
                        if !accept_enabled.load(Ordering::SeqCst) { continue; }
                        let port = upstream_port.load(Ordering::SeqCst) as u16;
                        let mut paused = pause_rx.clone();
                        let blocked = counter.clone();
                        let observed = observed.clone();
                        let live = live_streams.clone();
                        // Increment before spawn so cut cannot race task admission.
                        live.fetch_add(1, Ordering::SeqCst);
                        let guard = LiveSocket(live);
                        connections.spawn(async move {
                            let _guard = guard;
                            let forward = async {
                                let mut first = [0; 1];
                                timeout(Duration::from_secs(5), client.read_exact(&mut first)).await??;
                                observed.lock().unwrap().push(first[0]);
                                let mut server = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await?;
                                server.write_all(&first).await?;
                                let (mut client_read, mut client_write) = client.into_split();
                                let (mut server_read, mut server_write) = server.into_split();
                                let uplink = tokio::io::copy(&mut client_read, &mut server_write);
                                let downlink = async {
                                    let mut bytes = [0_u8; 16 * 1024];
                                    loop {
                                        let count = server_read.read(&mut bytes).await?;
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
                                tokio::select! { _ = uplink => {}, _ = downlink => {} }
                                Ok::<(), std::io::Error>(())
                            };
                            tokio::select! {
                                biased;
                                _ = epoch.changed() => {},
                                _ = forward => {},
                            }
                        });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {},
                }
            }
        });
        Self {
            address: Multiaddr::empty()
                .with(Protocol::Dns4("localhost".into()))
                .with(Protocol::Tcp(port))
                .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
                .with(Protocol::P2p(peer)),
            backend,
            enabled,
            epoch,
            blocked,
            first_bytes,
            live,
            task,
            pause: AppliedPause {
                paused,
                armed: Arc::new(AtomicBool::new(false)),
                commits: Arc::new(AtomicUsize::new(0)),
                responses: Arc::new(AtomicUsize::new(0)),
            },
        }
    }

    async fn receiver(&self, profile: &Arc<Profile>) -> Node {
        let mut node = profile.pending().await;
        node.start().await.unwrap();
        let mut swarm = node.swarm.take().unwrap();
        let backend = timeout(LIMIT, async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        assert!(backend.iter().any(|p| matches!(p, Protocol::Wss(_))));
        let port = backend
            .iter()
            .find_map(|p| match p {
                Protocol::Tcp(port) => Some(port),
                _ => None,
            })
            .unwrap();
        self.backend.store(usize::from(port), Ordering::SeqCst);
        // Public authority names the proxy origin, never the private backend.
        swarm.add_external_address(self.address.clone());
        node.listen_addrs.push(backend);
        node.swarm = Some(swarm);
        Node::run(
            profile.clone(),
            node,
            CircuitEvents {
                applied_pause: Some(self.pause.clone()),
                ..CircuitEvents::default()
            },
        )
    }

    fn restore(&self) {
        self.pause.paused.send_replace(false);
        self.enabled.store(true, Ordering::SeqCst);
    }

    async fn cut(&self) {
        self.enabled.store(false, Ordering::SeqCst);
        self.epoch.send_modify(|value| *value += 1);
        timeout(Duration::from_secs(6), async {
            while self.live.load(Ordering::SeqCst) != 0 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Applied loss left a live return socket");
    }

    async fn connect(&self, sender: &Node, receiver: &Node) {
        sender
            .tx
            .send(NodeCommand::Connect(self.address.clone()))
            .await
            .unwrap();
        timeout(LIMIT, async {
            while !sender.peers().await.contains(&receiver.peer())
                || !receiver.peers().await.contains(&sender.peer())
            {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("direct WSS/Noise peers did not connect through Applied gate");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_applied_after_receiver_commit_survives_both_cold_restarts_without_duplicate_history()
{
    let tls = LabTls::new();
    let mut alice_profile = Profile::new(&tls, false);
    Arc::get_mut(&mut alice_profile)
        .unwrap()
        .config
        .use_default_bootstraps = false;
    let mut bob_profile = Profile::new(&tls, true);
    Arc::get_mut(&mut bob_profile)
        .unwrap()
        .config
        .enable_relay_server = false;
    let alice_identity = alice_profile.identity_hash();
    let bob_identity = bob_profile.identity_hash();
    let gate = AppliedGate::new(bob_profile.peer).await;
    let mut bob = gate.receiver(&bob_profile).await;
    let mut pending = alice_profile.pending().await;
    pending.start().await.unwrap();
    let mut alice = Node::run(alice_profile.clone(), pending, CircuitEvents::default());
    gate.restore();
    gate.connect(&alice, &bob).await;
    let confirmed = warm(&alice, &bob).await;
    let receipts_before = bob_profile.receipts();
    let receiver_before = bob_profile.session(alice.peer());
    gate.pause.armed.store(true, Ordering::SeqCst);
    let (history, outbox) = alice.send(bob.peer(), APPLIED_LOSS_TEXT).await;
    timeout(Duration::from_secs(10), async {
        while gate.blocked.load(Ordering::SeqCst) == 0
            || gate.pause.responses.load(Ordering::SeqCst) == 0
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("post-COMMIT Applied was not generated and blocked on its encrypted return");
    assert_eq!(gate.pause.commits.load(Ordering::SeqCst), 1);
    assert_ne!(
        alice.delivery(history).await.state,
        DeliveryState::Acknowledged
    );
    let original = alice_profile.wire(bob.peer(), outbox);
    let sender_state = alice_profile.session(bob.peer());
    let receiver_state = bob_profile.session(alice.peer());
    assert_ne!(
        receiver_state, receiver_before,
        "recipient ratchet did not durably commit"
    );
    let receipts = bob_profile.receipts();
    assert_eq!(receipts.len(), receipts_before.len() + 1);
    let rows: Vec<_> = bob
        .messages(alice.peer())
        .await
        .into_iter()
        .filter(|row| !row.is_own && row.content == APPLIED_LOSS_TEXT)
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "post-commit gate fired without durable history"
    );
    let receiver_history = rows[0].id;
    assert_eq!(rows[0].expires_at, original.created + original.ttl);
    let (_, payload) = crate::protocol::voice::open_wire(&original.bytes).unwrap();
    assert!(MessageStore::open(bob_profile.dir.path(), DEK)
        .unwrap()
        .has_dm_receipt(
            &alice.peer().to_bytes(),
            &bob.peer().to_bytes(),
            &crate::protocol::voice::receipt_payload(&payload).unwrap()
        )
        .unwrap());
    eprintln!("F06 lost Applied: durable history+exact receipt observed, ResponseSent={}, blocked encrypted bytes={}, sender state={:?}",
        gate.pause.responses.load(Ordering::SeqCst), gate.blocked.load(Ordering::SeqCst), alice.delivery(history).await.state);
    gate.cut().await;
    alice.stop().await;
    bob.stop().await;
    // Snapshot both closed stores before any new worker can perform a retry.
    assert_eq!(alice_profile.wire(bob_profile.peer, outbox), original);
    assert_eq!(alice_profile.session(bob_profile.peer), sender_state);
    assert_eq!(bob_profile.session(alice_profile.peer), receiver_state);
    assert_eq!(bob_profile.receipts(), receipts);
    assert_eq!(alice_profile.identity_hash(), alice_identity);
    assert_eq!(bob_profile.identity_hash(), bob_identity);
    let mut bob = gate.receiver(&bob_profile).await;
    let mut pending = alice_profile.pending().await;
    pending.start().await.unwrap();
    let mut alice = Node::run(alice_profile.clone(), pending, CircuitEvents::default());
    assert_eq!(alice_profile.wire(bob.peer(), outbox), original);
    assert_ne!(
        alice.delivery(history).await.state,
        DeliveryState::Acknowledged
    );
    gate.restore();
    gate.connect(&alice, &bob).await;
    alice.acked(&bob, history, APPLIED_LOSS_TEXT).await;
    assert_eq!(
        alice.delivery(history).await.expires_at,
        original.created + original.ttl
    );
    assert_eq!(
        alice.delivery(confirmed).await.state,
        DeliveryState::Acknowledged
    );
    assert_eq!(
        alice_profile.session(bob.peer()),
        sender_state,
        "retry re-encrypted sender wire"
    );
    assert_eq!(
        bob_profile.session(alice.peer()),
        receiver_state,
        "receipt replay advanced recipient ratchet"
    );
    assert_eq!(
        bob_profile.receipts(),
        receipts,
        "receipt replay changed or duplicated durable receipt"
    );
    let rows: Vec<_> = bob
        .messages(alice.peer())
        .await
        .into_iter()
        .filter(|row| !row.is_own && row.content == APPLIED_LOSS_TEXT)
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].id, receiver_history,
        "retry replaced committed history"
    );
    assert_eq!(rows[0].expires_at, original.created + original.ttl);
    alice_profile.assert_no_repair();
    bob_profile.assert_no_repair();
    assert!(alice.status().await.strict_active && bob.status().await.strict_active);
    let bytes = gate.first_bytes.lock().unwrap().clone();
    assert!(
        bytes.len() >= 2,
        "cold restart did not establish a new WSS carrier"
    );
    assert!(
        bytes.iter().all(|byte| *byte == 0x16),
        "non-TLS fallback: {bytes:?}"
    );
    alice.stop().await;
    bob.stop().await;
    gate.cut().await;
    eprintln!("F06 lost Applied PASS: both cold profiles retained identities/hybrid sessions/exact wire_sha256={}/expiry={}; receipt replay ACKed once with original history id, no repair, all {} carriers TLS-first, active sockets=0",
        hex::encode(Sha256::digest(&original.bytes)), original.created + original.ttl, bytes.len());
}

fn endpoint_of(relay: &Relay) -> crate::network::bootstrap::HttpsEndpointEntry {
    serde_json::from_value(json!({"peer_id":relay.node.peer().to_string(),"host":"localhost",
        "port":relay.proxy.port,"path":DEFAULT_WSS_PATH,"roles":["relay","bootstrap"]}))
    .unwrap()
}

/// Signed list naming one ingress that expires `lifetime` seconds from now.
async fn short_lived_manifest(relay: &Relay, raw: &Proxy, lifetime: i64) -> TlsFixture {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = crate::network::bootstrap::unix_now();
    let body = serde_json::to_vec(&json!({"version":1,"issued_at":now-5,"expires_at":now+lifetime,
        "bootstraps":[{"multiaddr":format!("/ip4/127.0.0.1/tcp/{}/p2p/{}",raw.port,relay.node.peer())}],
        "https_endpoints":[{"peer_id":relay.node.peer().to_string(),"host":"localhost",
            "port":relay.proxy.port,"path":DEFAULT_WSS_PATH,"roles":["relay","bootstrap"]}]}))
    .unwrap();
    TlsFixture::start(
        vec![http(&body), http(&key.sign(&body).to_bytes())],
        key.verifying_key().to_bytes(),
        None,
    )
    .await
}

async fn exchange(alice: &Node, bob: &Node, label: &str) {
    let text = format!("C1 {label} from alice");
    let (history, _) = alice.send(bob.peer(), &text).await;
    alice.acked(bob, history, &text).await;
    let text = format!("C1 {label} from bob");
    let (history, _) = bob.send(alice.peer(), &text).await;
    bob.acked(alice, history, &text).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_either_of_two_ingresses_neither_loses_nor_duplicates_messages() {
    let tls = LabTls::new();
    let first = Relay::new(&tls, true).await;
    let second = Relay::new(&tls, true).await;
    let raw = Proxy::new(None, false).await;
    let source = manifest(&[&first, &second], &raw, 2).await;
    let alice = Profile::new(&tls, false).start(&source).await;
    let bob = Profile::new(&tls, false).start(&source).await;
    for relay in [&first, &second] {
        alice.reserved(relay.node.peer()).await;
        bob.reserved(relay.node.peer()).await;
    }
    warm(&alice, &bob).await;
    for (lost, label) in [(&first, "first ingress lost"), (&second, "second ingress lost")] {
        // Queue while the carrier is being cut, so the message has to cross it.
        let text = format!("C1 in flight while {label}");
        let cut = lost.proxy.cut();
        let (history, _) = alice.send(bob.peer(), &text).await;
        cut.await;
        alice.disconnected(lost.node.peer()).await;
        bob.disconnected(lost.node.peer()).await;
        alice.acked(&bob, history, &text).await;
        exchange(&alice, &bob, label).await;
        lost.proxy.restore();
        alice.reserved(lost.node.peer()).await;
        bob.reserved(lost.node.peer()).await;
    }
    // `acked` proves exactly one copy at that moment; late retries through the
    // restored ingress must not add another one afterwards.
    sleep(Duration::from_secs(6)).await;
    for (node, peer) in [(&alice, bob.peer()), (&bob, alice.peer())] {
        let rows = node.messages(peer).await;
        let unique: std::collections::HashSet<_> =
            rows.iter().map(|row| (row.is_own, row.content.clone())).collect();
        assert_eq!(rows.len(), unique.len(), "duplicate history row");
        assert_eq!(rows.len(), 8, "lost or extra message");
    }
    assert_eq!(raw.attempts(), 0, "opened direct TCP");
    first.proxy.assert_tls();
    second.proxy.assert_tls();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unusable_signed_list_falls_back_to_built_in_ingresses_and_never_to_direct_tcp() {
    let tls = LabTls::new();
    // One of the two compiled-in ingresses is down from the start.
    let down = Relay::new(&tls, false).await;
    let up = Relay::new(&tls, true).await;
    let raw = Proxy::new(None, false).await;
    let expired = short_lived_manifest(&down, &raw, -1).await;
    let missing = TlsFixture::start(
        vec![b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()],
        expired.source.pinned,
        None,
    )
    .await;
    let mut nodes = Vec::new();
    for (server, stored) in [(&expired, None), (&missing, Some(&b"damaged stored list"[..]))] {
        let profile = Profile::new(&tls, false);
        if let Some(stored) = stored {
            let path = profile.dir.path().join(crate::network::bootstrap::MANIFEST_CACHE_FILE);
            std::fs::write(path, stored).unwrap();
        }
        let mut source = server.source.clone();
        source.built_in = vec![endpoint_of(&down), endpoint_of(&up)];
        let mut node = profile.pending().await;
        node.start_with_manifest_source(ManifestSource::Lab(source)).await.unwrap();
        nodes.push(Node::run(profile, node, CircuitEvents::default()));
    }
    let (alice, bob) = (&nodes[0], &nodes[1]);
    alice.reserved(up.node.peer()).await;
    bob.reserved(up.node.peer()).await;
    let status = alice.status().await;
    assert_eq!(status.server_list, super::ServerListSource::BuiltIn);
    assert_eq!(status.server_list_expires_at, None);
    exchange(alice, bob, "built-in ingress").await;
    assert_eq!(raw.attempts(), 0, "opened direct TCP");
    up.proxy.assert_tls();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_list_expiring_while_running_hands_over_to_built_in_ingress_without_restart() {
    let tls = LabTls::new();
    let signed = Relay::new(&tls, true).await;
    let built_in = Relay::new(&tls, true).await;
    let raw = Proxy::new(None, false).await;
    let mut nodes = Vec::new();
    let mut fixtures = Vec::new();
    for _ in 0..2 {
        let fixture = short_lived_manifest(&signed, &raw, 25).await;
        let mut source = fixture.source.clone();
        source.built_in = vec![endpoint_of(&built_in)];
        let profile = Profile::new(&tls, false);
        let mut node = profile.pending().await;
        node.start_with_manifest_source(ManifestSource::Lab(source)).await.unwrap();
        nodes.push(Node::run(profile, node, CircuitEvents::default()));
        fixtures.push(fixture);
    }
    let (alice, bob) = (&nodes[0], &nodes[1]);
    alice.reserved(signed.node.peer()).await;
    bob.reserved(signed.node.peer()).await;
    let status = alice.status().await;
    assert_eq!(status.server_list, super::ServerListSource::Signed);
    assert!(status.server_list_expires_at.is_some());
    assert_eq!(built_in.proxy.attempts(), 0, "built-in used while a signed list is valid");
    exchange(alice, bob, "before expiry").await;
    for node in [alice, bob] {
        node.reserved(built_in.node.peer()).await;
        assert_eq!(node.status().await.server_list, super::ServerListSource::BuiltIn);
    }
    // The expired grant is void: the node must not dial that ingress again.
    signed.proxy.cut().await;
    let attempts = signed.proxy.attempts();
    exchange(alice, bob, "after expiry").await;
    sleep(Duration::from_secs(6)).await;
    assert_eq!(signed.proxy.attempts(), attempts, "dialed an expired signed route");
    assert_eq!(raw.attempts(), 0, "opened direct TCP");
}

/// Signed list with one ingress whose name DNS cannot resolve.
async fn unresolvable_manifest(
    peer: PeerId, host: &str, port: u16, raw: &Proxy, fallback: &[&str],
) -> TlsFixture {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = crate::network::bootstrap::unix_now();
    let body = serde_json::to_vec(&json!({"version":1,"issued_at":now-5,"expires_at":now+600,
        "bootstraps":[{"multiaddr":format!("/ip4/127.0.0.1/tcp/{}/p2p/{peer}",raw.port)}],
        "https_endpoints":[{"peer_id":peer.to_string(),"host":host,"port":port,
            "path":DEFAULT_WSS_PATH,"roles":["relay","bootstrap"],"fallback_ipv4":fallback}]}))
    .unwrap();
    TlsFixture::start(
        vec![http(&body), http(&key.sign(&body).to_bytes())],
        key.verifying_key().to_bytes(),
        None,
    )
    .await
}

async fn start_from(tls: &LabTls, fixture: &TlsFixture) -> Node {
    let profile = Profile::new(tls, false);
    let mut node = profile.pending().await;
    let source = ManifestSource::Lab(fixture.source.clone());
    node.start_with_manifest_source(source).await.unwrap();
    Node::run(profile, node, CircuitEvents::default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unresolvable_ingress_is_reached_through_its_signed_address() {
    let tls = LabTls::new();
    let relay = Relay::named(&tls, true, UNRESOLVABLE_HOST).await;
    let raw = Proxy::new(None, false).await;
    let mut nodes = Vec::new();
    for _ in 0..2 {
        let fixture = unresolvable_manifest(
            relay.node.peer(), UNRESOLVABLE_HOST, relay.proxy.port, &raw, &["127.0.0.1"],
        )
        .await;
        nodes.push(start_from(&tls, &fixture).await);
    }
    let (alice, bob) = (&nodes[0], &nodes[1]);
    alice.reserved(relay.node.peer()).await;
    bob.reserved(relay.node.peer()).await;
    exchange(alice, bob, "signed address").await;
    assert_eq!(raw.attempts(), 0, "opened direct TCP");
    relay.proxy.assert_tls();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_address_does_not_relax_the_name_or_the_peer_identity() {
    let tls = LabTls::new();
    let raw = Proxy::new(None, false).await;
    let expected = crate::core::Identity::generate().peer_id();
    // A certificate for another name, then the right name with another PeerId.
    for wrong_name in [true, false] {
        let relay = Relay::new(&tls, true).await;
        let (peer, host) = if wrong_name {
            (relay.node.peer(), "other.me55-lab.invalid")
        } else {
            (expected, UNRESOLVABLE_HOST)
        };
        let fixture =
            unresolvable_manifest(peer, host, relay.proxy.port, &raw, &["127.0.0.1"]).await;
        let client = start_from(&tls, &fixture).await;
        timeout(LIMIT, async {
            while relay.proxy.attempts() == 0 {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("signed address was never tried");
        sleep(Duration::from_secs(3)).await;
        assert!(client.peers().await.is_empty(), "wrong_name={wrong_name}");
        assert_eq!(client.status().await.relay_reservations, 0, "wrong_name={wrong_name}");
        relay.proxy.assert_tls();
    }
    assert_eq!(raw.attempts(), 0, "opened direct TCP");
}
