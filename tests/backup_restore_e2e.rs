//! A profile dies, its backup is restored on another computer, and the
//! conversation goes on: two real nodes over loopback TCP, nothing else.
//!
//! What is proven here and not by the unit tests: a contact who knows nothing
//! about the restore accepts the new prekey, repairs the lost session on its
//! own and reads the new group sender chain.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

use ME55_messenger::crypto::keyring::{DekSource, IdentityKeyStore, SecretKey};
use ME55_messenger::protocol::GroupId;
use ME55_messenger::storage::backup::{backup_status, ProfileKeys, Service};
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

const PASSWORD: &str = "long enough password";

/// Key store of one computer; never the real one.
#[derive(Default)]
struct Keys(Mutex<HashMap<String, SecretKey>>);
struct NoIdentityKeys;
impl IdentityKeyStore for NoIdentityKeys {
    fn load(&self) -> anyhow::Result<Option<SecretKey>> {
        Ok(None)
    }
    fn create(&self) -> anyhow::Result<SecretKey> {
        anyhow::bail!("identities stay open in this test")
    }
}
impl ProfileKeys for Keys {
    fn dek(&self, profile: &str, _: &Path) -> anyhow::Result<Option<SecretKey>> {
        Ok(self.0.lock().unwrap().get(profile).cloned())
    }
    fn create_dek(&self, profile: &str, _: &Path) -> anyhow::Result<SecretKey> {
        let key = SecretKey::new(rand::random());
        self.0.lock().unwrap().insert(profile.into(), key.clone());
        Ok(key)
    }
    fn identity(&self, _: &str, _: &Path) -> Box<dyn IdentityKeyStore> {
        Box::new(NoIdentityKeys)
    }
    fn seals(&self) -> bool {
        false
    }
}

struct Computer {
    root: tempfile::TempDir,
    keys: Keys,
}
impl Computer {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            keys: Keys::default(),
        }
    }
    fn profile(&self) -> PathBuf {
        self.root.path().join("profile")
    }

    async fn start(&self) -> Node {
        let mut config = Config::with_profile("profile")
            .with_data_dir(self.profile())
            .with_port(0);
        config.disable_mdns = true;
        config.use_default_bootstraps = false;
        config.bootstrap_nodes = Vec::new();
        config.relay_addrs = Vec::new();
        config.enable_relay_server = false;
        let lock = ProfileLock::acquire(self.profile()).unwrap();
        config.data_dir = lock.directory().to_path_buf();
        let identity = Identity::load_or_create(&lock).unwrap();
        let peer = identity.peer_id();
        let dek = match self.keys.dek("profile", &self.profile()).unwrap() {
            Some(dek) => dek,
            None => self.keys.create_dek("profile", &self.profile()).unwrap(),
        };
        let mut node = P2PNode::new(config, identity, *dek, DekSource::Keyring, lock)
            .await
            .unwrap();
        node.start().await.unwrap();
        let (commands, inbox) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            let _ = node.run_with_commands(inbox).await;
        });
        Node {
            peer,
            commands,
            task,
        }
    }
}

struct Node {
    peer: PeerId,
    commands: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Node {
    async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> NodeCommand) -> T {
        let (tx, rx) = oneshot::channel();
        self.commands.send(command(tx)).await.unwrap();
        rx.await.unwrap()
    }
    async fn connect(&self, other: &Node) {
        let port = eventually("listen address", async || {
            other
                .ask(NodeCommand::QueryListenAddrs)
                .await
                .iter()
                .find_map(|addr: &Multiaddr| {
                    addr.iter().find_map(|p| {
                        if let Protocol::Tcp(port) = p {
                            Some(port)
                        } else {
                            None
                        }
                    })
                })
        })
        .await;
        let address = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", other.peer)
            .parse()
            .unwrap();
        self.commands
            .send(NodeCommand::Connect(address))
            .await
            .unwrap();
        eventually("connection", async || {
            self.ask(NodeCommand::QueryConnectedPeers)
                .await
                .contains(&other.peer)
                .then_some(())
        })
        .await;
    }
    async fn write(&self, to: &Node, text: &str) {
        self.ask(|tx| NodeCommand::SendStored(to.peer, text.into(), tx))
            .await
            .unwrap();
    }
    async fn history(&self, with: PeerId) -> Vec<String> {
        self.ask(|tx| NodeCommand::QueryMessages(with, tx))
            .await
            .into_iter()
            .map(|m| m.content)
            .collect()
    }
    async fn receives(&self, from: PeerId, text: &str) {
        eventually(text, async || {
            self.history(from)
                .await
                .iter()
                .any(|t| t == text)
                .then_some(())
        })
        .await;
    }
    async fn group(&self) -> GroupId {
        eventually("group", async || {
            let group = self
                .ask(NodeCommand::QueryGroups)
                .await
                .into_iter()
                .next()?;
            Some(hex::decode(group.group_id).unwrap().try_into().unwrap())
        })
        .await
    }
    async fn write_group(&self, group: GroupId, text: &str) {
        self.commands
            .send(NodeCommand::GroupSend(group, text.into()))
            .await
            .unwrap();
    }
    async fn receives_in(&self, group: GroupId, text: &str) {
        eventually(text, async || {
            let rows = self
                .ask(|tx| NodeCommand::QueryGroupMessages(group, tx))
                .await;
            rows.iter().any(|row| row.content == text).then_some(())
        })
        .await;
    }
}

async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    timeout(Duration::from_secs(45), async {
        loop {
            if let Some(found) = check().await {
                return found;
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never happened: {what}"))
}

/// Conversation and group, a copy made beside the running node, and then more
/// messages that the copy does not know about.
async fn broken_computer() -> (Computer, Node, PeerId, GroupId, PathBuf) {
    let (old, other) = (Computer::new(), Computer::new());
    let (alice, bob) = (old.start().await, other.start().await);
    alice.connect(&bob).await;
    alice.write(&bob, "first").await;
    bob.receives(alice.peer, "first").await;
    bob.write(&alice, "answer").await;
    alice.receives(bob.peer, "answer").await;
    alice
        .commands
        .send(NodeCommand::GroupCreate("crew".into(), vec![bob.peer]))
        .await
        .unwrap();
    let group = alice.group().await;
    alice.write_group(group, "group first").await;
    bob.receives_in(group, "group first").await;
    bob.write_group(group, "group answer").await;
    alice.receives_in(group, "group answer").await;

    let copy = other.root.path().join("alice.me55backup");
    let made = Service::for_test(&old.keys)
        .create(&old.profile(), &copy, PASSWORD, true, false)
        .unwrap();
    assert_eq!(
        (
            made.counts.contacts,
            made.counts.messages,
            made.counts.skipped
        ),
        (1, 2, 0)
    );

    // The old device goes on: its ratchet and its sender chain advance.
    for text in ["after the copy 1", "after the copy 2"] {
        alice.write(&bob, text).await;
        bob.receives(alice.peer, text).await;
    }
    alice.write_group(group, "group after the copy").await;
    bob.receives_in(group, "group after the copy").await;
    let peer = alice.peer;
    alice.stop().await;
    (other, bob, peer, group, copy)
}

async fn restored(copy: &Path, peer: PeerId) -> (Computer, Node) {
    let new = Computer::new();
    let started = Service::for_test(&new.keys)
        .restore(&new.profile(), copy, PASSWORD, false)
        .unwrap();
    assert_eq!(started.peer_id, peer.to_string());
    let alice = new.start().await;
    assert_eq!(alice.peer, peer);
    assert!(backup_status(&new.profile())
        .last_restore
        .unwrap()
        .error_code
        .is_none());
    (new, alice)
}

#[tokio::test]
async fn contact_writes_first_after_the_restore() {
    let (other, bob, peer, group, copy) = broken_computer().await;
    let (_new, alice) = restored(&copy, peer).await;
    let history = alice.history(bob.peer).await;
    assert!(history.contains(&"first".into()) && history.contains(&"answer".into()));
    alice.connect(&bob).await;
    // Bob still has the old session and uses it. Nobody can open these two any
    // more; Bob must be told so instead of waiting for ever.
    bob.write(&alice, "are you there").await;
    bob.write_group(group, "group too early").await;
    eventually("both are reported as undelivered", async || {
        let db = rusqlite::Connection::open(other.profile().join("messages.db")).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let failed: i64 = db
            .query_row(
                "SELECT count(*) FROM dm_deliveries
                 WHERE state='failed' AND error_code='session_replaced_requires_resend'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (failed == 2).then_some(())
    })
    .await;
    assert!(!alice
        .history(bob.peer)
        .await
        .contains(&"are you there".into()));
    // Sent again, by hand, both arrive.
    bob.write(&alice, "are you there, again").await;
    alice.receives(bob.peer, "are you there, again").await;
    bob.write_group(group, "group to the new device").await;
    alice.receives_in(group, "group to the new device").await;
    alice.write(&bob, "new device").await;
    bob.receives(peer, "new device").await;
    bob.write(&alice, "I see you").await;
    alice.receives(bob.peer, "I see you").await;
}

#[tokio::test]
async fn restored_side_writes_first() {
    let (_other, bob, peer, group, copy) = broken_computer().await;
    let (_new, alice) = restored(&copy, peer).await;
    alice.connect(&bob).await;
    alice.write(&bob, "I am back").await;
    bob.receives(peer, "I am back").await;
    bob.write(&alice, "welcome").await;
    alice.receives(bob.peer, "welcome").await;
    // A new sender chain: the old one would have repeated message keys.
    alice.write_group(group, "group from the new device").await;
    bob.receives_in(group, "group from the new device").await;
    bob.write_group(group, "group welcome").await;
    alice.receives_in(group, "group welcome").await;
}
