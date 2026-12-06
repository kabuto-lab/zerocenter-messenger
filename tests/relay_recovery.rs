//! Circuit-only TCP scenarios. Public acceptance is explicitly ignored by default.
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use std::time::Duration;
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use ME55_messenger::core::NodeStatusDto;
use ME55_messenger::crypto::keyring::DekSource;
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

// Explicit operator acceptance only: two disposable local clients, public relay.
// This proves an Internet circuit, not separate physical client networks/Doze.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owner-approved live relay and signed HTTPS manifest"]
async fn live_signed_manifest_and_forced_circuit_dm_with_failed_first_relay() {
    use ME55_messenger::network::bootstrap;
    let live = std::env::var("ME55_LIVE_RELAY").expect("ME55_LIVE_RELAY full multiaddr");
    let manifest = bootstrap::fetch_signed_manifest(
        bootstrap::DEFAULT_MANIFEST_URL,
        &bootstrap::MAINTAINER_PUBKEY,
    )
    .await
    .unwrap();
    assert!(manifest.bootstraps.iter().any(|b| b.multiaddr == live));
    let dead = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", PeerId::random());
    let (alice, bob) = if std::env::var_os("ME55_LIVE_DEFAULTS").is_some() {
        (Node::defaults().await, Node::defaults().await)
    } else {
        (
            Node::start(vec![dead.clone(), live.clone()], false).await,
            Node::start(vec![dead, live], false).await,
        )
    };
    alice.reserved().await;
    bob.reserved().await;
    alice.send(&bob, "ME55 disposable relay acceptance A").await;
    bob.received(alice.peer(), "ME55 disposable relay acceptance A")
        .await;
    alice.acknowledged().await;
    if let Some(path) = std::env::var_os("ME55_LIVE_RESTART_READY") {
        use std::io::Write;
        assert!(std::env::var_os("ME55_LIVE_DEFAULTS").is_none());
        let mut ready = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap();
        ready
            .write_all(b"ready for operator relay interruption\n")
            .unwrap();
        timeout(Duration::from_secs(90), async {
            loop {
                let status = alice.status().await;
                if status.relay_reservations == 0 && status.relayed_peers.is_empty() {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("operator did not interrupt the relay");
        alice
            .send(&bob, "ME55 queued during live relay interruption")
            .await;
        alice.reserved().await;
        bob.reserved().await;
        bob.received(alice.peer(), "ME55 queued during live relay interruption")
            .await;
        alice.acknowledged().await;
    }
    bob.send(&alice, "ME55 disposable relay acceptance B").await;
    alice
        .received(bob.peer(), "ME55 disposable relay acceptance B")
        .await;
    bob.acknowledged().await;
    assert!(alice
        .status()
        .await
        .relayed_peers
        .contains(&bob.peer().to_string()));
    assert!(bob
        .status()
        .await
        .relayed_peers
        .contains(&alice.peer().to_string()));
}

struct Node {
    dir: tempfile::TempDir,
    config: Config,
    identity: Identity,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Node {
    async fn defaults() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            disable_mdns: true,
            relay_only: true,
            ..Config::default()
        };
        let identity = Identity::generate();
        let (tx, task) = Self::run(&config, &identity).await;
        Self {
            dir,
            config,
            identity,
            tx,
            task,
        }
    }

    fn peer(&self) -> PeerId {
        self.identity.peer_id()
    }

    async fn start(relays: Vec<String>, server: bool) -> Self {
        if std::env::var_os("ME55_TEST_TRACE").is_some() {
            let _ = tracing_subscriber::fmt()
                .with_env_filter("ME55_messenger=debug")
                .with_test_writer()
                .try_init();
        }
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            relay_addrs: relays,
            enable_relay_server: server,
            disable_mdns: true,
            relay_only: !server,
            use_default_bootstraps: false,
            ..Config::default()
        };
        let identity = Identity::generate();
        let (tx, task) = Self::run(&config, &identity).await;
        Self {
            dir,
            config,
            identity,
            tx,
            task,
        }
    }

    async fn run(
        config: &Config,
        identity: &Identity,
    ) -> (mpsc::Sender<NodeCommand>, tokio::task::JoinHandle<()>) {
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(
            config.clone(),
            identity.clone(),
            [0; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            node.run_with_commands(rx).await.unwrap();
        });
        (tx, task)
    }

    async fn seeded(seeds: Vec<String>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            bootstrap_nodes: seeds,
            use_default_bootstraps: false,
            disable_mdns: true,
            ..Config::default()
        };
        let identity = Identity::generate();
        let (tx, task) = Self::run(&config, &identity).await;
        Self {
            dir,
            config,
            identity,
            tx,
            task,
        }
    }

    async fn connected_to(&self, peer: PeerId) {
        timeout(Duration::from_secs(30), async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.tx
                    .send(NodeCommand::QueryConnectedPeers(tx))
                    .await
                    .unwrap();
                if rx.await.unwrap().contains(&peer) {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("bootstrap candidate was not connected/recovered");
    }

    async fn stop(&mut self) {
        self.task.abort();
        let old = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        let _ = old.await;
    }

    async fn restart(&mut self) {
        self.stop().await;
        (self.tx, self.task) = Self::run(&self.config, &self.identity).await;
    }

    async fn status(&self) -> NodeStatusDto {
        let (tx, rx) = oneshot::channel();
        self.tx.send(NodeCommand::QueryStatus(tx)).await.unwrap();
        timeout(Duration::from_secs(3), rx).await.unwrap().unwrap()
    }

    async fn address(&mut self) -> String {
        timeout(Duration::from_secs(10), async {
            loop {
                for address in self.status().await.listen_addresses {
                    let address: Multiaddr = address.parse().unwrap();
                    if let Some(port) = address.iter().find_map(|p| {
                        if let Protocol::Tcp(p) = p {
                            Some(p)
                        } else {
                            None
                        }
                    }) {
                        self.config.listen_port = port; // Same endpoint after relay restart.
                        return format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", self.peer());
                    }
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("relay never listened")
    }

    async fn reserved(&self) {
        timeout(Duration::from_secs(35), async {
            loop {
                if self.status().await.relay_reservations > 0 {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("relay reservation was not recovered")
    }

    async fn send(&self, target: &Self, text: &str) {
        self.tx
            .send(NodeCommand::Send(target.peer(), text.into()))
            .await
            .unwrap();
    }

    async fn received(&self, sender: PeerId, text: &str) {
        timeout(Duration::from_secs(50), async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.tx
                    .send(NodeCommand::QueryMessages(sender, tx))
                    .await
                    .unwrap();
                let messages = rx.await.unwrap();
                if messages.iter().any(|m| m.content == text) {
                    assert_eq!(messages.iter().filter(|m| m.content == text).count(), 1);
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("pending DM was not delivered through relay")
    }

    async fn acknowledged(&self) {
        timeout(Duration::from_secs(20), async {
            loop {
                let db = rusqlite::Connection::open(self.dir.path().join("messages.db")).unwrap();
                db.busy_timeout(Duration::from_secs(2)).unwrap();
                let remaining: i64 = db
                    .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))
                    .unwrap();
                if remaining == 0 {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("recipient commit ACK was not received")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn failed_first_bootstrap_and_seed_restart_recover_without_client_restart() {
    let mut seed = Node::start(vec![], true).await;
    let good = seed.address().await;
    let dead = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", PeerId::random());
    let client = Node::seeded(vec![dead, good]).await;
    client.connected_to(seed.peer()).await;
    seed.stop().await;
    timeout(Duration::from_secs(15), async {
        loop {
            if client.status().await.connected_peers == 0 {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("dead bootstrap still reported connected");
    seed.restart().await;
    client.connected_to(seed.peer()).await;
    assert!(!client.task.is_finished());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unavailable_first_relay_does_not_block_cold_circuit_only_dm() {
    let mut relay = Node::start(vec![], true).await;
    let address = relay.address().await;
    let dead = format!("/ip4/127.0.0.1/tcp/1/p2p/{}", PeerId::random());
    let alice = Node::start(vec![dead.clone(), address.clone()], false).await;
    let bob = Node::start(vec![dead, address], false).await;
    alice.reserved().await;
    bob.reserved().await;
    assert!(
        alice.status().await.relayed_peers.is_empty(),
        "relay availability must not imply a contact connection"
    );
    alice.send(&bob, "cold relay first").await;
    bob.received(alice.peer(), "cold relay first").await;
    alice.acknowledged().await;
    assert!(alice
        .status()
        .await
        .relayed_peers
        .contains(&bob.peer().to_string()));
    assert!(bob
        .status()
        .await
        .relayed_peers
        .contains(&alice.peer().to_string()));
    bob.send(&alice, "relay reply").await;
    alice.received(bob.peer(), "relay reply").await;
    bob.acknowledged().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_restart_recovers_reservations_and_queued_dm_without_client_restart() {
    let mut relay = Node::start(vec![], true).await;
    let address = relay.address().await;
    let alice = Node::start(vec![address.clone()], false).await;
    let bob = Node::start(vec![address], false).await;
    alice.reserved().await;
    bob.reserved().await;
    alice.send(&bob, "before relay restart").await;
    bob.received(alice.peer(), "before relay restart").await;
    alice.acknowledged().await;
    assert!(alice
        .status()
        .await
        .relayed_peers
        .contains(&bob.peer().to_string()));

    relay.stop().await;
    timeout(Duration::from_secs(15), async {
        loop {
            let status = alice.status().await;
            if status.relay_reservations == 0 && status.relayed_peers.is_empty() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("stale relay/circuit remained reported as live");
    alice.send(&bob, "queued during relay outage").await;
    sleep(Duration::from_secs(3)).await;
    relay.restart().await;
    alice.reserved().await;
    bob.reserved().await;
    bob.received(alice.peer(), "queued during relay outage")
        .await;
    alice.acknowledged().await;
    assert!(alice
        .status()
        .await
        .relayed_peers
        .contains(&bob.peer().to_string()));
    assert!(bob
        .status()
        .await
        .relayed_peers
        .contains(&alice.peer().to_string()));
}
