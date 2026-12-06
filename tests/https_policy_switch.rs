//! F04: actual transport replacement under one owner and the same durable profile.
//! Profiles, identities, certificates, DEKs and messages here are disposable.
#![cfg(feature = "https-transport")]

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};
use ME55_messenger::{
    core::{
        transport_settings::TransportSettings, NodeCoordinator, NodeStatusDto, RuntimePhase,
        RuntimeStatus, WorkerFactory,
    },
    crypto::keyring::DekSource,
    network::{https_transport::DEFAULT_WSS_PATH, TransportPolicy},
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

struct LabTls {
    ca: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}
impl LabTls {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        Self {
            ca: ca.der().to_vec(),
            certificate: certificate.der().to_vec(),
            key: key.serialize_der(),
        }
    }
}

#[derive(Default)]
struct Workers {
    live: AtomicUsize,
    peak: AtomicUsize,
    starts: AtomicUsize,
    fail_strict: AtomicBool,
    identities: Mutex<Vec<PeerId>>,
}
struct LiveWorker(Arc<Workers>);
impl Drop for LiveWorker {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Node {
    directory: tempfile::TempDir,
    owner: NodeCoordinator,
    workers: Arc<Workers>,
}
impl Node {
    async fn new(
        tls: Arc<LabTls>,
        policy: TransportPolicy,
        server: bool,
        strict_route: Option<String>,
    ) -> Self {
        let directory = tempfile::tempdir().unwrap();
        TransportSettings::save(directory.path(), policy).unwrap();
        let path = directory.path().to_path_buf();
        let workers = Arc::new(Workers::default());
        let counts = workers.clone();
        let factory: WorkerFactory = Arc::new(move |commands, events, ready| {
            let path = path.clone();
            let tls = tls.clone();
            let counts = counts.clone();
            let strict_route = strict_route.clone();
            Box::pin(async move {
                let live = counts.live.fetch_add(1, Ordering::SeqCst) + 1;
                counts.peak.fetch_max(live, Ordering::SeqCst);
                counts.starts.fetch_add(1, Ordering::SeqCst);
                let _worker = LiveWorker(counts.clone());
                // Policy and identity are reloaded after the previous worker
                // has dropped. No in-memory identity clone bridges generations.
                let lock = ProfileLock::acquire(&path)?;
                let identity = Identity::load_or_create(&lock)?;
                counts.identities.lock().unwrap().push(identity.peer_id());
                let policy = TransportSettings::load(&path)?.policy;
                let config = Config {
                    data_dir: path,
                    transport_policy: policy,
                    use_default_bootstraps: false,
                    disable_mdns: true,
                    relay_only: true,
                    enable_relay_server: server,
                    bootstrap_nodes: if policy == TransportPolicy::HttpsOnly {
                        strict_route.into_iter().collect()
                    } else {
                        vec![]
                    },
                    https_lab_ports: true,
                    https_lab_trust_ders: vec![tls.ca.clone()],
                    https_lab_server_cert_key: server
                        .then(|| (tls.certificate.clone(), tls.key.clone())),
                    // Deliberately invalid strict configuration tests fail-closed
                    // startup after old sockets/profile ownership have dropped.
                    obfs_key: (policy == TransportPolicy::HttpsOnly
                        && counts.fail_strict.load(Ordering::SeqCst))
                    .then_some([79; 32]),
                    ..Config::default()
                };
                let mut node =
                    P2PNode::new(config, identity, [62; 32], DekSource::Ephemeral, lock).await?;
                node.set_gui_event_sender(events);
                node.start().await?;
                let _ = ready.send(());
                node.run_with_commands(commands).await
            })
        });
        let owner = NodeCoordinator::new(
            &tokio::runtime::Handle::current(),
            factory,
            Arc::new(|_, _| {}),
        );
        owner.acquire(1).unwrap();
        owner
            .wait_phase(RuntimePhase::Running, Duration::from_secs(10))
            .await
            .unwrap();
        Self {
            directory,
            owner,
            workers,
        }
    }

    async fn status(&self) -> NodeStatusDto {
        let (reply, response) = oneshot::channel();
        self.owner
            .send_command(NodeCommand::QueryStatus(reply))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap()
    }
    async fn peer(&self) -> PeerId {
        let (reply, response) = oneshot::channel();
        self.owner
            .send_command(NodeCommand::QueryPeerId(reply))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap()
            .parse()
            .unwrap()
    }
    async fn peers(&self) -> Vec<PeerId> {
        let (reply, response) = oneshot::channel();
        self.owner
            .send_command(NodeCommand::QueryConnectedPeers(reply))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap()
    }
    async fn wait_peer(&self, peer: PeerId, connected: bool) {
        timeout(Duration::from_secs(15), async {
            while self.peers().await.contains(&peer) != connected {
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("peer connection state did not change");
    }
    async fn address(&self, wss: bool) -> Multiaddr {
        timeout(Duration::from_secs(10), async {
            loop {
                let (reply, response) = oneshot::channel();
                self.owner
                    .send_command(NodeCommand::QueryListenAddrs(reply))
                    .await
                    .unwrap();
                for address in timeout(Duration::from_secs(5), response)
                    .await
                    .unwrap()
                    .unwrap()
                {
                    if address.iter().any(|part| matches!(part, Protocol::Wss(_))) != wss {
                        continue;
                    }
                    if let Some(port) = address.iter().find_map(|part| match part {
                        Protocol::Tcp(port) => Some(port),
                        _ => None,
                    }) {
                        let mut result = Multiaddr::empty();
                        if wss {
                            result.push(Protocol::Dns4("localhost".into()));
                        } else {
                            result.push(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST));
                        }
                        result.push(Protocol::Tcp(port));
                        if wss {
                            result.push(Protocol::Wss(DEFAULT_WSS_PATH.into()));
                        }
                        return result.with(Protocol::P2p(self.peer().await));
                    }
                }
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("node did not listen")
    }
    async fn wait_generation(&self, previous: u64) -> RuntimeStatus {
        let mut changes = self.owner.subscribe_status();
        timeout(Duration::from_secs(15), async {
            loop {
                let status = changes.borrow_and_update().clone();
                if status.generation > previous {
                    assert_ne!(status.phase, RuntimePhase::Failed, "replacement failed");
                }
                if status.generation > previous && status.phase == RuntimePhase::Running {
                    return status;
                }
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("replacement did not become ready")
    }
    async fn switch(&self, policy: TransportPolicy) -> RuntimeStatus {
        let previous = self.owner.status().generation;
        TransportSettings::save(self.directory.path(), policy).unwrap();
        self.owner.restart().unwrap();
        self.wait_generation(previous).await
    }
    async fn queue(&self, recipient: PeerId) -> i64 {
        let (reply, response) = oneshot::channel();
        self.owner
            .send_command(NodeCommand::SendStored(
                recipient,
                "HC07 synthetic retained policy-switch intent".into(),
                reply,
            ))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), response)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
    async fn shutdown(&self) {
        self.owner.release(1);
        self.owner
            .wait_phase(RuntimePhase::Stopped, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(self.workers.live.load(Ordering::SeqCst), 0);
    }
}

#[derive(PartialEq, Eq)]
struct QueuedRow {
    ciphertext: Vec<u8>,
    wire: bool,
    expiry: i64,
    suite: Option<Vec<u8>>,
}
fn queued_row(path: &Path, id: i64) -> QueuedRow {
    let db = rusqlite::Connection::open_with_flags(
        path.join("messages.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(2)).unwrap();
    db.query_row("SELECT ciphertext,is_wire_bytes,created_at+ttl,establishment_suite FROM outbox WHERE id=?1", [id], |row| {
        Ok(QueuedRow { ciphertext: row.get(0)?, wire: row.get::<_, i64>(1)? != 0, expiry: row.get(2)?, suite: row.get(3)? })
    }).unwrap()
}
fn identity_hash(path: &Path) -> Vec<u8> {
    Sha256::digest(std::fs::read(path.join("identity.json")).unwrap()).to_vec()
}
fn port(address: &Multiaddr) -> u16 {
    address
        .iter()
        .find_map(|part| match part {
            Protocol::Tcp(port) => Some(port),
            _ => None,
        })
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn persisted_policy_switch_replaces_real_sockets_without_second_profile_owner() {
    let tls = Arc::new(LabTls::new());
    let ingress = Node::new(tls.clone(), TransportPolicy::HttpsOnly, true, None).await;
    let wss = ingress.address(true).await;
    let remote = Node::new(tls.clone(), TransportPolicy::Legacy, false, None).await;
    let node = Node::new(tls, TransportPolicy::Legacy, false, Some(wss.to_string())).await;
    let own = node.peer().await;
    let identity = identity_hash(node.directory.path());
    let raw = node.address(false).await;
    remote
        .owner
        .send_command(NodeCommand::Connect(raw.clone()))
        .await
        .unwrap();
    remote.wait_peer(own, true).await;
    node.wait_peer(remote.peer().await, true).await;
    let row_id = node.queue(PeerId::random()).await;
    let queued = queued_row(node.directory.path(), row_id);
    assert!(ProfileLock::acquire(node.directory.path()).is_err());

    let strict = node.switch(TransportPolicy::HttpsOnly).await;
    assert_eq!(strict.generation, 2);
    let status = node.status().await;
    assert_eq!(status.transport_policy, TransportPolicy::HttpsOnly);
    assert!(status.strict_active);
    // Running belongs to the rebuilt strict generation; its predecessor's raw
    // listener is already closed, before connecting to the real WSS endpoint.
    // Rebinding proves the old listener has closed. Windows may spend several
    // seconds retrying a refused connect, so its timeout is not this proof.
    let reclaimed = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port(&raw)))
        .await
        .expect("old raw listener still owns its port after strict replacement");
    drop(reclaimed);
    assert!(node.status().await.listen_addresses.is_empty());
    remote.wait_peer(own, false).await;
    node.wait_peer(ingress.peer().await, true).await;
    assert_eq!(node.peer().await, own);
    assert!(identity_hash(node.directory.path()) == identity);
    assert!(queued_row(node.directory.path(), row_id) == queued);
    assert!(ProfileLock::acquire(node.directory.path()).is_err());

    let legacy = node.switch(TransportPolicy::Legacy).await;
    assert_eq!(legacy.generation, 3);
    let status = node.status().await;
    assert_eq!(status.transport_policy, TransportPolicy::Legacy);
    assert!(!status.strict_active);
    ingress.wait_peer(own, false).await;
    let raw_again = node.address(false).await;
    remote
        .owner
        .send_command(NodeCommand::Connect(raw_again))
        .await
        .unwrap();
    remote.wait_peer(own, true).await;
    assert_eq!(node.peer().await, own);
    assert!(identity_hash(node.directory.path()) == identity);
    assert!(queued_row(node.directory.path(), row_id) == queued);
    assert_eq!(node.workers.peak.load(Ordering::SeqCst), 1);
    assert_eq!(node.workers.starts.load(Ordering::SeqCst), 3);
    assert!(node
        .workers
        .identities
        .lock()
        .unwrap()
        .iter()
        .all(|peer| *peer == own));
    node.shutdown().await;
    assert!(ProfileLock::acquire(node.directory.path()).is_ok());
    remote.shutdown().await;
    ingress.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn failed_strict_replacement_keeps_persisted_policy_queue_and_no_legacy_worker() {
    let node = Node::new(
        Arc::new(LabTls::new()),
        TransportPolicy::Legacy,
        false,
        None,
    )
    .await;
    let raw = node.address(false).await;
    let own = node.peer().await;
    let identity = identity_hash(node.directory.path());
    let row_id = node.queue(PeerId::random()).await;
    let queued = queued_row(node.directory.path(), row_id);
    node.workers.fail_strict.store(true, Ordering::SeqCst);
    TransportSettings::save(node.directory.path(), TransportPolicy::HttpsOnly).unwrap();
    node.owner.restart().unwrap();
    let failed = node
        .owner
        .wait_phase(RuntimePhase::Failed, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(failed.generation, 2);
    assert_eq!(failed.error_code, Some("node_failed"));
    let reclaimed = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port(&raw)))
        .await
        .expect("failed replacement left the old raw listener alive");
    drop(reclaimed);
    assert_eq!(node.workers.live.load(Ordering::SeqCst), 0);
    assert!(ProfileLock::acquire(node.directory.path()).is_ok());
    sleep(Duration::from_millis(150)).await;
    assert_eq!(node.owner.status(), failed);
    assert_eq!(node.workers.starts.load(Ordering::SeqCst), 2);
    assert_eq!(
        TransportSettings::load(node.directory.path())
            .unwrap()
            .policy,
        TransportPolicy::HttpsOnly
    );
    assert!(identity_hash(node.directory.path()) == identity);
    assert!(queued_row(node.directory.path(), row_id) == queued);
    // Recovery is explicit and still uses the saved strict policy.
    node.workers.fail_strict.store(false, Ordering::SeqCst);
    node.owner.restart().unwrap();
    node.wait_generation(failed.generation).await;
    assert_eq!(node.peer().await, own);
    assert!(node.status().await.listen_addresses.is_empty());
    assert_eq!(node.workers.peak.load(Ordering::SeqCst), 1);
    node.shutdown().await;
}
