//! W2_RELAY: relays of the ordinary mode come from the owner's signed list.
//! Everything runs on loopback; the compiled-in servers are lab ones as well.
use super::*;
use crate::core::NodeStatusDto;
use crate::crypto::keyring::DekSource;
use crate::storage::DeliveryState;
use crate::network::bootstrap::{
    hardening_tests::{http, TlsFixture},
    unix_now, ManifestSource,
};
use crate::network::TransportPolicy;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(60);
const OLD: &str = "12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9";

struct Node {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn pending(config: Config) -> (tempfile::TempDir, P2PNode) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().into(),
        disable_mdns: true,
        relay_only: true,
        ..config
    };
    let lock = ProfileLock::acquire(&config.data_dir).unwrap();
    let node =
        P2PNode::new(config, Identity::generate(), [71; 32], DekSource::Ephemeral, lock)
            .await
            .unwrap();
    (dir, node)
}

/// An ordinary client with default discovery, given a lab source.
async fn client(source: LabSource) -> Node {
    let (dir, mut node) = pending(Config::default()).await;
    node.start_with_manifest_source(ManifestSource::Lab(source)).await.unwrap();
    Node::run(dir, node)
}

type LabSource = crate::network::bootstrap::LabManifestSource;

/// Relay and keeper in one, like the owner's servers.
async fn server() -> (Node, String) {
    let (dir, mut node) = pending(Config {
        use_default_bootstraps: false,
        enable_relay_server: true,
        enable_mailbox_keeper: true,
        ..Config::default()
    })
    .await;
    node.start().await.unwrap();
    let node = Node::run(dir, node);
    let address = timeout(LIMIT, async {
        loop {
            let status = node.status().await;
            if let Some(address) =
                status.listen_addresses.iter().find(|a| a.starts_with("/ip4/127.0.0.1/tcp/"))
            {
                break address.clone();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    (node, address)
}

/// A socket that counts connections and never answers.
async fn probe() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    let task = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            open.push(stream);
        }
    });
    (port, hits, task)
}

fn dead() -> String {
    format!("/ip4/127.0.0.1/tcp/1/p2p/{}", Identity::generate().peer_id())
}

fn list(servers: &[&str], age: i64, lifetime: i64) -> Value {
    let now = unix_now();
    json!({"version":1,"issued_at":now-age,"expires_at":now+lifetime,"min_client_version":"0.1.0",
        "bootstraps":servers.iter().map(|a| json!({"multiaddr":a})).collect::<Vec<_>>(),
        "roles":servers.iter().map(|a| json!({"multiaddr":a,"protocol":"/ME55/mailbox/1.0.0",
            "max_record_bytes":262144,"max_retention_secs":604800})).collect::<Vec<_>>()})
}

/// One mirror that serves these lists one after another, signed by `signer`.
async fn mirror(lists: &[Value], signer: &SigningKey, pinned: &SigningKey, spare: &str) -> TlsFixture {
    let responses = lists
        .iter()
        .flat_map(|value| {
            let body = serde_json::to_vec(value).unwrap();
            [http(&body), http(&signer.sign(&body).to_bytes())]
        })
        .collect();
    let mut fixture = TlsFixture::start(responses, pinned.verifying_key().to_bytes(), None).await;
    fixture.source.built_in_raw = vec![spare.to_owned()];
    fixture.source.unusable_grace = Some(Duration::from_secs(2));
    fixture
}

fn key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

fn circuits(status: &NodeStatusDto) -> Vec<String> {
    status.listen_addresses.iter().filter(|a| a.contains("/p2p-circuit")).cloned().collect()
}

impl Node {
    fn run(dir: tempfile::TempDir, node: P2PNode) -> Self {
        let peer = node.peer_id();
        let (tx, rx) = mpsc::channel(32);
        let task = tokio::spawn(async move { node.run_with_commands(rx).await.unwrap() });
        Self { peer, tx, task, _dir: dir }
    }

    async fn status(&self) -> NodeStatusDto {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::QueryStatus(tx)).await.unwrap();
        timeout(LIMIT, rx).await.unwrap().unwrap()
    }

    /// Every address this node offers to others leads through `relay`.
    async fn reachable_only_through(&self, relay: PeerId) {
        let expected = format!("/p2p/{relay}/p2p-circuit");
        let mut last = Vec::new();
        let ready = timeout(LIMIT, async {
            loop {
                let status = self.status().await;
                last = circuits(&status);
                if status.relay_reservations == 1
                    && !last.is_empty()
                    && last.iter().all(|address| address.contains(&expected))
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        assert!(ready.is_ok(), "expected only {relay}, offered {last:?}");
    }

    /// The first message to somebody never seen before, committed and confirmed.
    async fn first_message(&self, receiver: &Node, text: &str) {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::SendStored(receiver.peer, text.into(), tx)).await.unwrap();
        timeout(LIMIT, rx).await.unwrap().unwrap().unwrap();
        timeout(LIMIT, async {
            loop {
                let received = receiver.messages(self.peer).await;
                let sent = self.messages(receiver.peer).await;
                let sent = sent.iter().find(|m| m.is_own && m.content == text).unwrap().id;
                if received.iter().any(|m| !m.is_own && m.content == text)
                    && self.acknowledged(sent).await
                {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("first message to a new contact did not arrive");
        assert!(self.status().await.relayed_peers.contains(&receiver.peer.to_string()));
    }

    async fn acknowledged(&self, id: i64) -> bool {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::QueryDeliveryStatus(id, tx)).await.unwrap();
        let delivery = timeout(LIMIT, rx).await.unwrap().unwrap().unwrap().unwrap();
        delivery.state == DeliveryState::Acknowledged
    }

    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::QueryMessages(peer, tx)).await.unwrap();
        timeout(LIMIT, rx).await.unwrap().unwrap()
    }
}

/// The owner replaced the server: the compiled-in one is dead, the list names
/// the new one. This is what failed before: the list gave seeds and keepers only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_contact_gets_the_first_message_through_a_relay_of_the_signed_list() {
    let (relay, address) = server().await;
    let (owner, spare) = (key(), dead());
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mirror = mirror(&[list(&[&address], 60, 600)], &owner, &owner, &spare).await;
        clients.push(client(mirror.source.clone()).await);
    }
    clients[0].first_message(&clients[1], "first ever").await;
    for client in &clients {
        client.reachable_only_through(relay.peer).await;
        assert_eq!(client.status().await.server_list, ServerListSource::Signed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_list_moves_running_clients_to_the_new_relay() {
    let (first, first_address) = server().await;
    let (second, second_address) = server().await;
    let owner = key();
    let mut clients = Vec::new();
    let mut mirrors = Vec::new();
    for _ in 0..2 {
        // The compiled-in server is the first one, as in a released program.
        let lists = [list(&[&first_address], 60, 600), list(&[&second_address], 30, 600)];
        let mirror = mirror(&lists, &owner, &owner, &first_address).await;
        clients.push(client(mirror.source.clone()).await);
        mirrors.push(mirror);
    }
    for client in &clients {
        client.reachable_only_through(first.peer).await;
    }
    drop(first);
    for client in &clients {
        client.reachable_only_through(second.peer).await;
    }
    clients[0].first_message(&clients[1], "after the move").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_list_leaves_the_compiled_in_relay() {
    let (signed, signed_address) = server().await;
    let (spare, spare_address) = server().await;
    let owner = key();
    let mut clients = Vec::new();
    for _ in 0..2 {
        let mirror = mirror(&[list(&[&signed_address], 5, 25)], &owner, &owner, &spare_address).await;
        clients.push(client(mirror.source.clone()).await);
    }
    // Both hold a place at both servers while the list is in date.
    timeout(LIMIT, async {
        for client in &clients {
            while client.status().await.relay_reservations != 2 {
                sleep(Duration::from_millis(50)).await;
            }
        }
    })
    .await
    .expect("signed and compiled-in relays are used together");
    for client in &clients {
        client.reachable_only_through(spare.peer).await;
        assert_eq!(client.status().await.server_list, ServerListSource::BuiltIn);
    }
    drop(signed);
    clients[0].first_message(&clients[1], "after expiry").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_and_revoked_relays_are_never_dialed() {
    let (spare, spare_address) = server().await;
    let owner = key();
    let (port, hits, _task) = probe().await;
    let forged = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", Identity::generate().peer_id());
    let revoked = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{OLD}");
    for (server, signer) in [(&forged, &key()), (&revoked, &owner)] {
        let mirror = mirror(&[list(&[server.as_str()], 60, 600)], signer, &owner, &spare_address).await;
        let client = client(mirror.source.clone()).await;
        client.reachable_only_through(spare.peer).await;
        assert_eq!(client.status().await.server_list, ServerListSource::BuiltIn);
        // Two retry ticks more.
        sleep(Duration::from_secs(6)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0, "dialed {server}");
    }
}

/// "Через веб" gets nothing raw from the same list, at start or later.
#[cfg(feature = "https-transport")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_strict_mode_takes_no_raw_relay_from_the_list() {
    let owner = key();
    let (port, hits, _task) = probe().await;
    let raw = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", Identity::generate().peer_id());
    let lists = [list(&[&raw], 60, 600), list(&[&raw], 30, 600)];
    let mirror = mirror(&lists, &owner, &owner, &raw).await;
    let (dir, mut node) = pending(Config {
        transport_policy: TransportPolicy::HttpsOnly,
        https_lab_ports: true,
        ..Config::default()
    })
    .await;
    node.start_with_manifest_source(ManifestSource::Lab(mirror.source.clone())).await.unwrap();
    assert!(!node.relay_recovery.is_relay(raw.rsplit('/').next().unwrap().parse().unwrap()));
    let node = Node::run(dir, node);
    timeout(LIMIT, async {
        while mirror.paths().len() < 4 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the running node did not ask for the list again");
    sleep(Duration::from_secs(6)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "raw dial in the strict mode");
    assert!(node.status().await.listen_addresses.is_empty());
}

#[tokio::test]
async fn explicit_relays_win_and_isolated_nodes_take_none() {
    let manifest = |servers: &[&str]| -> bootstrap::BootstrapManifest {
        serde_json::from_value(list(servers, 60, 600)).unwrap()
    };
    let (signed, spare, manual) = (dead(), dead(), dead());
    let fixture = mirror(&[], &key(), &key(), &spare).await;
    let source = ManifestSource::Lab(fixture.source.clone());
    let list = manifest(&[&signed]);
    let relays = |config: Config| {
        let (source, list) = (source.clone(), list.clone());
        async move { pending(config).await.1.raw_routes(Some(&list), &source).relays }
    };
    assert_eq!(relays(Config::default()).await, [signed.clone(), spare.clone()]);
    let config = Config { relay_addrs: vec![manual.clone()], ..Config::default() };
    assert_eq!(relays(config).await, [manual]);
    let config = Config { use_default_bootstraps: false, ..Config::default() };
    assert!(relays(config).await.is_empty());
    let config = Config { enable_relay_server: true, ..Config::default() };
    assert!(relays(config).await.is_empty());
}

#[test]
fn a_signed_bootstrap_is_a_relay_unless_the_owner_describes_it_otherwise() {
    let (plain, relay, other) = (dead(), dead(), dead());
    let peer = |address: &str| address.rsplit('/').next().unwrap().to_owned();
    let wss = format!("/dns4/relay.example/tcp/443/wss/p2p/{}", peer(&dead()));
    let revoked = format!("/ip4/127.0.0.1/tcp/1/p2p/{OLD}");
    let mut value = list(&[&plain, &relay, &other, &wss, &revoked], 60, 600);
    let endpoint = |address: &str, roles: Value| {
        json!({"peer_id":peer(address),"host":"relay.example","port":443,"roles":roles})
    };
    value["https_endpoints"] = json!([
        endpoint(&relay, json!(["bootstrap", "relay"])),
        endpoint(&other, json!(["bootstrap"])),
        endpoint(&dead(), json!(["relay"])),
    ]);
    let manifest: bootstrap::BootstrapManifest = serde_json::from_value(value).unwrap();
    assert_eq!(manifest.raw_relays(), [plain, relay]);
}

#[test]
fn a_long_signed_list_keeps_the_limits_and_the_spare_relay() {
    use relay_recovery::RelayRecovery;
    let spare = dead();
    let signed: Vec<_> = (0..32).map(|_| dead()).collect();
    let relays = RelayRecovery::signed_then_spare(signed.clone(), vec![spare.clone()]);
    assert_eq!(relays.len(), 8);
    assert_eq!((&relays[..7], &relays[7]), (&signed[..7], &spare));
    RelayRecovery::new(relays).unwrap();
    // Many addresses of one server, the spare among them.
    let peer = Identity::generate().peer_id();
    let mut signed: Vec<_> =
        (1..=32).map(|port| format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer}")).collect();
    let spare = signed[31].clone();
    signed.push(signed[0].clone());
    let relays = RelayRecovery::signed_then_spare(signed.clone(), vec![spare.clone()]);
    assert_eq!(relays.len(), 16);
    assert_eq!((&relays[..15], &relays[15]), (&signed[..15], &spare));
    RelayRecovery::new(relays).unwrap();
}
