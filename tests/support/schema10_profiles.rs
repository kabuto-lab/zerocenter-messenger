//! Real schema-10 profiles for the `updated_` tests in `tests/voice_e2e.rs`. This file is not
//! a target of this tree: copy it into `tests/` of a worktree of 1afeb86 (the
//! last commit before voice messages) and run it there, see the test for how.
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use ME55_messenger::{
    crypto::keyring::DekSource, protocol::GroupId, Config, Identity, NodeCommand, P2PNode,
    ProfileLock,
};

const DEK: [u8; 32] = [77; 32];

fn root() -> PathBuf {
    std::env::var_os("ME55_SCHEMA10_DIR")
        .expect("set ME55_SCHEMA10_DIR")
        .into()
}

struct Node {
    dir: PathBuf,
    identity: Identity,
    port: u16,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
}
impl Node {
    async fn start(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let lock = ProfileLock::acquire(dir).unwrap();
        if !dir.join("identity.json").exists() {
            Identity::generate().save(&lock).unwrap();
        }
        let identity = Identity::load_or_create(&lock).unwrap();
        let config = Config {
            profile: "schema10".into(),
            data_dir: dir.to_owned(),
            use_default_bootstraps: false,
            disable_mdns: true,
            listen_port: 0,
            ..Config::default()
        };
        let mut node = P2PNode::new(config, identity.clone(), DEK, DekSource::PlainFile, lock)
            .await
            .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let task = tokio::spawn(async move { node.run_with_commands(rx).await.unwrap() });
        let mut node = Self {
            dir: dir.to_owned(),
            identity,
            port: 0,
            tx,
            task,
        };
        node.port = timeout(Duration::from_secs(5), async {
            loop {
                let addresses = node.ask(NodeCommand::QueryListenAddrs).await;
                for part in addresses.iter().flat_map(|address| address.iter()) {
                    if let Protocol::Tcp(port) = part {
                        return port;
                    }
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        node
    }
    async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
    fn peer(&self) -> PeerId {
        self.identity.peer_id()
    }
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> NodeCommand) -> T {
        let (tx, rx) = oneshot::channel();
        self.tx.send(command(tx)).await.unwrap();
        timeout(Duration::from_secs(10), rx).await.unwrap().unwrap()
    }
    async fn connect(&self, other: &Node) {
        let address: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", other.port, other.peer())
            .parse()
            .unwrap();
        self.tx.send(NodeCommand::Connect(address)).await.unwrap();
    }
    async fn text(&self, peer: PeerId, text: &str) {
        self.ask(|tx| NodeCommand::SendStored(peer, text.into(), tx))
            .await
            .unwrap();
    }
    async fn group_text(&self, group: GroupId, text: &str) {
        self.ask(|tx| NodeCommand::GroupSendStored(group, text.into(), tx))
            .await
            .unwrap();
    }
    async fn wait_text(&self, peer: PeerId, text: &str) {
        timeout(Duration::from_secs(30), async {
            loop {
                let rows = self
                    .ask(|tx| NodeCommand::QueryMessagePage(peer, None, tx))
                    .await
                    .unwrap();
                if rows.iter().any(|m| m.content == text) {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {text:?}"));
    }
    async fn wait_group(&self) -> GroupId {
        timeout(Duration::from_secs(30), async {
            loop {
                if let Some(group) = self.ask(NodeCommand::QueryGroups).await.pop() {
                    return hex::decode(group.group_id).unwrap().try_into().unwrap();
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("no group")
    }
    async fn wait_group_text(&self, group: GroupId, text: &str) {
        timeout(Duration::from_secs(30), async {
            loop {
                let rows = self
                    .ask(|tx| NodeCommand::QueryGroupMessagePage(group, None, tx))
                    .await
                    .unwrap();
                if rows.iter().any(|m| m.content == text) {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no group {text:?}"));
    }
    fn count(&self, query: &str) -> i64 {
        let db = rusqlite::Connection::open(self.dir.join("messages.db")).unwrap();
        db.query_row(query, [], |r| r.get(0)).unwrap()
    }
    async fn settled(&self) {
        timeout(Duration::from_secs(30), async {
            while self.count("SELECT count(*) FROM outbox") > 0 {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the queue did not drain");
    }
}

/// Alice, Bob and Carol: both-way chats, a group of three, then Bob goes offline
/// and Alice writes to him, to the group and to somebody she has never met.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "fixture for voice_e2e: set ME55_SCHEMA10_DIR to an empty directory"]
async fn make() {
    let root = root();
    let alice = Node::start(&root.join("alice")).await;
    let bob = Node::start(&root.join("bob")).await;
    let carol = Node::start(&root.join("carol")).await;
    alice.connect(&bob).await;
    alice.connect(&carol).await;
    carol.connect(&bob).await;
    for (friend, name) in [(&bob, "Боб"), (&carol, "Кэрол")] {
        alice.text(friend.peer(), &format!("привет, {name}")).await;
        friend.wait_text(alice.peer(), &format!("привет, {name}")).await;
        friend.text(alice.peer(), &format!("{name} на связи")).await;
        alice.wait_text(friend.peer(), &format!("{name} на связи")).await;
    }
    let members = vec![bob.peer(), carol.peer()];
    alice
        .ask(|tx| NodeCommand::GroupCreateStored("Старая группа".into(), members, tx))
        .await
        .unwrap();
    let group = alice.wait_group().await;
    bob.wait_group().await;
    carol.wait_group().await;
    alice.group_text(group, "в группе от Алисы").await;
    bob.wait_group_text(group, "в группе от Алисы").await;
    carol.wait_group_text(group, "в группе от Алисы").await;
    carol.group_text(group, "в группе от Кэрол").await;
    alice.wait_group_text(group, "в группе от Кэрол").await;
    for node in [&alice, &bob, &carol] {
        node.settled().await;
    }
    let bob_peer = bob.peer();
    bob.stop().await;
    sleep(Duration::from_millis(500)).await;
    alice.text(bob_peer, "из очереди 1").await;
    alice.text(bob_peer, "из очереди 2").await;
    alice.group_text(group, "группа из очереди").await;
    carol.wait_group_text(group, "группа из очереди").await;
    alice.text(PeerId::random(), "незнакомцу").await;
    sleep(Duration::from_secs(6)).await; // one round of the delivery timer
    assert!(alice.count("SELECT count(*) FROM outbox") >= 4);
    assert_eq!(alice.count("PRAGMA user_version"), 10);
    let stranger = alice.count("SELECT count(*) FROM outbox WHERE is_wire_bytes=0");
    eprintln!("queued rows not encrypted yet: {stranger}");
    alice.stop().await;
    carol.stop().await;
}

/// The real old client keeps running on the profile ME55_SCHEMA10_DIR until the
/// file `stop` appears next to it. Its address goes to the file `address`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "peer for voice_e2e: set ME55_SCHEMA10_DIR to one profile"]
async fn serve() {
    let dir = root();
    let node = Node::start(&dir).await;
    assert_eq!(node.count("PRAGMA user_version"), 10);
    let address = format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", node.port, node.peer());
    let part = dir.with_extension("address.part");
    std::fs::write(&part, address).unwrap();
    std::fs::rename(part, dir.with_extension("address")).unwrap();
    while !dir.with_extension("stop").exists() {
        sleep(Duration::from_millis(100)).await;
    }
    node.stop().await;
}

/// After the update the old client must refuse the profile and leave it alone.
#[test]
#[ignore = "check for voice_e2e: set ME55_SCHEMA10_DIR to an updated profile"]
fn refuses_the_updated_profile() {
    let error = ME55_messenger::storage::MessageStore::open_with_source(
        root(),
        DEK,
        DekSource::PlainFile,
    )
    .err()
    .expect("the old client opened a newer database");
    assert!(error.to_string().contains("newer client"), "{error}");
}
