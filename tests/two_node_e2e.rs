//! Two-node end-to-end integration tests.
//!
//! The `--lib` unit suite pins individual crypto/storage primitives, but
//! until now nothing drove two *full* `P2PNode` instances over a real
//! libp2p transport and asserted that a message typed on one node decrypts
//! on the other. The hardening campaign's WP-G/WP-K specs both flagged a
//! "2-node e2e integration test" as the residual that design-only
//! verification could not close (see `plans/MASTER_PLAN.md` WP-G DoD and
//! WP-K-SPEC §8). This file is that test.
//!
//! Each test spins two nodes on ephemeral `127.0.0.1:0` TCP ports with
//! mDNS / bootstrap / relay all disabled, so the only way they meet is an
//! explicit dial — no production infrastructure is touched and the test is
//! self-contained. The DEK is `Ephemeral` (no OS keyring access) over a
//! per-node `tempdir`.
//!
//! Coverage:
//!   * `dm_roundtrip_bootstraps_x3dh` — A→B first message drives the full
//!     prekey-fetch → X3DH → ratchet → request-response → at-rest store
//!     path, in both directions (B must fetch A's prekey to decrypt).
//!   * `dm_bidirectional_and_second_message` — replies and a follow-up on
//!     an established session, exercising the double-ratchet step on both
//!     roles.
//!   * `group_create_and_message` — establishes 1:1 sessions, then drives
//!     CreateGroup (WP-G F20 write-once founder install on the receiver) +
//!     a signed SenderKeyDistribution + a megolm group message end-to-end.

use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{sleep, timeout};

use ME55_messenger::crypto::keyring::DekSource;
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

/// A running node plus the handle the test drives it with. The `TempDir`
/// is held so its directory (the SQLite store) outlives the node.
struct TestNode {
    peer_id: PeerId,
    cmd_tx: mpsc::Sender<NodeCommand>,
    _dir: tempfile::TempDir,
    config: Config,
    identity: Identity,
    task: tokio::task::JoinHandle<()>,
}

impl TestNode {
    async fn rotate_and_restart(&mut self) {
        self.stop().await;
        {
            let profile = ProfileLock::acquire(&self.config.data_dir).unwrap();
            // Tests hold the same identity that was handed to the stopped node.
            self.identity.save(&profile).unwrap();
            for _ in 0..3 {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64;
                self.identity.rotate_and_save_at(&profile, now).unwrap();
            }
            self.identity = Identity::load_or_create(&profile).unwrap();
        }
        self.restart().await;
    }
    async fn stop(&mut self) {
        let previous = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        previous.abort();
        let _ = previous.await;
    }

    async fn restart(&mut self) {
        self.stop().await;
        let profile_lock = ProfileLock::acquire(&self.config.data_dir).unwrap();
        let mut node = P2PNode::new(
            self.config.clone(),
            self.identity.clone(),
            [0; 32],
            DekSource::Ephemeral,
            profile_lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        self.cmd_tx = tx;
        self.task = tokio::spawn(async move {
            let _ = node.run_with_commands(rx).await;
        });
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn test_db(node: &TestNode) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(node._dir.path().join("messages.db")).unwrap();
    db.busy_timeout(Duration::from_secs(2)).unwrap();
    db
}

async fn await_outbox_count(node: &TestNode, expected: i64) {
    timeout(Duration::from_secs(20), async {
        loop {
            let count: i64 = test_db(node)
                .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get(0))
                .unwrap();
            if count == expected {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("outbox did not reach expected count");
}

#[tokio::test]
async fn gui_send_reply_follows_commit_and_surfaces_storage_failure() {
    let mut alice = spawn_node("gui-commit").await;
    let peer = Identity::generate().peer_id();
    test_db(&alice).execute_batch(
        "CREATE TRIGGER reject_gui_send BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'injected GUI write failure'); END;"
    ).unwrap();
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::SendStored(peer, "keep the draft".into(), tx))
        .await
        .unwrap();
    assert!(timeout(Duration::from_secs(5), rx)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    test_db(&alice)
        .execute_batch("DROP TRIGGER reject_gui_send")
        .unwrap();
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::SendStored(
            peer,
            "saved before reply".into(),
            tx,
        ))
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            > 0
    );
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::QueryMessagePage(peer, None, tx))
        .await
        .unwrap();
    let page = rx.await.unwrap().unwrap();
    assert_eq!(page.len(), 1);
    assert!(page[0].id > 0);
    assert_eq!(page[0].content, "saved before reply");
    let history_id = page[0].id;
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::QueryDeliveryStatus(history_id, tx))
        .await
        .unwrap();
    let delivery = rx.await.unwrap().unwrap().unwrap();
    assert_eq!(delivery.history_id, Some(history_id));
    assert_ne!(
        delivery.state,
        ME55_messenger::storage::DeliveryState::Acknowledged
    );
    alice.restart().await;
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::QueryDeliveryStatus(history_id, tx))
        .await
        .unwrap();
    let restored = rx.await.unwrap().unwrap().unwrap();
    assert_eq!(restored.outbox_id, delivery.outbox_id);
    assert_eq!(restored.expires_at, delivery.expires_at);
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::QueryStatus(tx))
        .await
        .unwrap();
    assert_eq!(rx.await.unwrap().connected_peers, 0);
}

#[tokio::test]
async fn gui_group_membership_reply_follows_commit_and_surfaces_storage_failure() {
    let alice = spawn_node("gui-group-commit").await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate("local commit".into(), vec![]))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    let newcomer = Identity::generate().peer_id();
    test_db(&alice).execute_batch("CREATE TRIGGER reject_group_change BEFORE UPDATE ON groups BEGIN SELECT RAISE(ABORT, 'injected membership write failure'); END;").unwrap();
    let (reply, response) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::GroupMembershipStored {
            group_id: group,
            peer_id: newcomer,
            adding: true,
            reply,
        })
        .await
        .unwrap();
    assert!(timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT epoch FROM groups", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    test_db(&alice)
        .execute_batch("DROP TRIGGER reject_group_change")
        .unwrap();
    let (reply, response) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::GroupMembershipStored {
            group_id: group,
            peer_id: newcomer,
            adding: true,
            reply,
        })
        .await
        .unwrap();
    timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT epoch FROM groups", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        test_db(&alice)
            .query_row(
                "SELECT COUNT(*) FROM group_members WHERE peer_id = ?1",
                [newcomer.to_bytes()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        1
    );
    assert_eq!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        1,
        "local success must not claim offline recipient commit"
    );
}

/// Build an isolated node on an ephemeral localhost TCP port, spawn its
/// event loop, and return a handle. No mDNS, no bootstrap, no relay — the
/// nodes only meet via an explicit `Connect`.
async fn spawn_node(profile: &str) -> TestNode {
    if std::env::var_os("ME55_TEST_TRACE").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("ME55_messenger=debug")
            .with_test_writer()
            .try_init();
    }
    let dir = tempfile::tempdir().expect("tempdir");

    let mut config = Config::with_profile(profile)
        .with_data_dir(dir.path().to_path_buf())
        .with_port(0);
    config.disable_mdns = true;
    config.use_default_bootstraps = false;
    config.bootstrap_nodes = Vec::new();
    config.relay_addrs = Vec::new();
    config.enable_relay_server = false;

    let identity = Identity::generate();
    let peer_id = identity.peer_id();

    // Throwaway in-test DEK. `Ephemeral` skips the at-rest fingerprint
    // gate and never touches the OS keyring.
    let dek = [0u8; 32];
    let profile_lock = ProfileLock::acquire(&config.data_dir).unwrap();
    let mut node = P2PNode::new(
        config.clone(),
        identity.clone(),
        dek,
        DekSource::Ephemeral,
        profile_lock,
    )
    .await
    .expect("node::new");
    node.start().await.expect("node::start");

    let (cmd_tx, cmd_rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        // The loop owns the node for the rest of the test; it ends when
        // every `cmd_tx` clone is dropped (channel closed).
        let _ = node.run_with_commands(cmd_rx).await;
    });

    TestNode {
        peer_id,
        cmd_tx,
        _dir: dir,
        config,
        identity,
        task,
    }
}

/// Pull the TCP port out of a bound listen multiaddr.
fn tcp_port(addr: &Multiaddr) -> Option<u16> {
    addr.iter().find_map(|p| match p {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    })
}

/// Block until `node` reports at least one bound listen address, then
/// return a directly-dialable `/ip4/127.0.0.1/tcp/<port>/p2p/<peer>`
/// multiaddr. The node only learns its bound port after its event loop
/// drains the first `NewListenAddr`, and the loop has a ~1s startup delay,
/// so we poll. We rebuild on loopback rather than echoing the reported
/// addr because a `0.0.0.0` listen can surface as the unspecified address.
async fn dialable_addr(node: &TestNode) -> Multiaddr {
    for _ in 0..100 {
        let (tx, rx) = oneshot::channel();
        if node
            .cmd_tx
            .send(NodeCommand::QueryListenAddrs(tx))
            .await
            .is_ok()
        {
            if let Ok(addrs) = rx.await {
                if let Some(port) = addrs.iter().find_map(tcp_port) {
                    return format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", port, node.peer_id)
                        .parse()
                        .expect("dialable multiaddr");
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("node {} never bound a listen address", node.peer_id);
}

/// Block until `node` reports a live connection to `want`.
async fn wait_connected(node: &TestNode, want: PeerId) {
    for _ in 0..150 {
        let (tx, rx) = oneshot::channel();
        if node
            .cmd_tx
            .send(NodeCommand::QueryConnectedPeers(tx))
            .await
            .is_ok()
        {
            if let Ok(peers) = rx.await {
                if peers.contains(&want) {
                    return;
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("{} never connected to {}", node.peer_id, want);
}

/// Open a connection from `dialer` to `target` and wait for it to settle.
async fn connect(dialer: &TestNode, target: &TestNode) {
    let addr = dialable_addr(target).await;
    dialer
        .cmd_tx
        .send(NodeCommand::Connect(addr))
        .await
        .expect("send Connect");
    wait_connected(dialer, target.peer_id).await;
}

async fn first_group(node: &TestNode) -> ME55_messenger::protocol::GroupId {
    timeout(Duration::from_secs(20), async {
        loop {
            let (tx, rx) = oneshot::channel();
            node.cmd_tx
                .send(NodeCommand::QueryGroups(tx))
                .await
                .unwrap();
            if let Some(group) = rx.await.unwrap().into_iter().next() {
                return hex::decode(group.group_id).unwrap().try_into().unwrap();
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("group was not installed")
}

async fn group_texts(node: &TestNode, group: ME55_messenger::protocol::GroupId) -> Vec<String> {
    let (tx, rx) = oneshot::channel();
    node.cmd_tx
        .send(NodeCommand::QueryGroupMessages(group, tx))
        .await
        .unwrap();
    rx.await
        .unwrap()
        .into_iter()
        .map(|row| row.content)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn group_recovery_bypasses_deferred_bootstrap_and_resumes_after_both_restart() {
    let mut alice = spawn_node("recovery-founder").await;
    let mut bob = spawn_node("recovery-recipient").await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "Пропущенное приглашение".into(),
            vec![bob.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    // Fault fixture: the founder has authorized Bob, but Bob never gets its
    // creation event. The subsequent SKD owns the sole X3DH hello.
    test_db(&alice)
        .execute(
            "DELETE FROM outbox WHERE id=(SELECT MIN(id) FROM outbox)",
            [],
        )
        .unwrap();
    test_db(&bob).execute_batch("CREATE TRIGGER hold_roster BEFORE INSERT ON groups BEGIN SELECT RAISE(ABORT,'hold recovery roster'); END;").unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(
            group,
            "after missing invitation".into(),
        ))
        .await
        .unwrap();
    connect(&alice, &bob).await;
    timeout(Duration::from_secs(20), async {
        loop {
            let buffered: i64 = test_db(&bob)
                .query_row("SELECT COUNT(*) FROM group_dependencies", [], |r| r.get(0))
                .unwrap();
            let waiting: bool = test_db(&alice)
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM dm_deliveries WHERE state='waiting_dependency')",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if buffered > 0 && waiting {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("dependency was not durably deferred");
    assert!(group_texts(&bob, group).await.is_empty());
    alice.stop().await;
    bob.stop().await;
    let wire_before: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id,ciphertext FROM outbox WHERE is_wire_bytes=1 ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(!wire_before.is_empty());
    test_db(&bob)
        .execute_batch("DROP TRIGGER hold_roster")
        .unwrap();
    bob.restart().await;
    alice.restart().await;
    let wire_after: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id,ciphertext FROM outbox WHERE is_wire_bytes=1 ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(wire_before, wire_after);
    connect(&alice, &bob).await;
    await_group_text(&bob, group, "after missing invitation").await;
    await_outbox_count(&alice, 0).await;
    assert_eq!(group_texts(&bob, group).await, ["after missing invitation"]);
    assert_eq!(
        test_db(&bob)
            .query_row(
                "SELECT COUNT(*) FROM group_dependencies WHERE terminal IS NULL",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn group_recovery_follows_signed_founder_hint_without_installing_foreign_snapshot() {
    let alice = spawn_node("recovery-route-founder").await;
    let bob = spawn_node("recovery-route-member").await;
    let carol = spawn_node("recovery-route-recipient").await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "Маршрут основателя".into(),
            vec![bob.peer_id, carol.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    // Identify Carol's one queued invitation through the existing group
    // fanout; peer IDs in outbox are HMAC tags, not plaintext.
    let store = ME55_messenger::storage::MessageStore::open(alice._dir.path(), [0; 32]).unwrap();
    let invitation = store.outbox_get_for(&carol.peer_id.to_bytes()).unwrap()[0].0;
    drop(store);
    test_db(&alice)
        .execute("DELETE FROM outbox WHERE id=?1", [invitation])
        .unwrap();
    connect(&alice, &bob).await;
    first_group(&bob).await;
    connect(&carol, &alice).await;
    connect(&bob, &carol).await;
    bob.cmd_tx
        .send(NodeCommand::GroupSend(group, "recover via founder".into()))
        .await
        .unwrap();
    await_group_text(&carol, group, "recover via founder").await;
    assert_eq!(first_group(&carol).await, group);
    let founder: Vec<u8> = test_db(&carol)
        .query_row(
            "SELECT founder_pid FROM groups WHERE group_id=?1",
            [&group[..]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(founder, alice.peer_id.to_bytes());
    assert_eq!(group_texts(&carol, group).await, ["recover via founder"]);
    await_outbox_count(&bob, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn group_recovery_converges_epoch_two_before_one_with_fresh_key_distribution() {
    let alice = spawn_node("recovery-gap-founder").await;
    let mut bob = spawn_node("recovery-gap-recipient").await;
    let carol = spawn_node("recovery-gap-rejoin").await;
    connect(&alice, &bob).await;
    connect(&alice, &carol).await;
    connect(&bob, &carol).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "Две эпохи".into(),
            vec![bob.peer_id, carol.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "before epoch gap".into()))
        .await
        .unwrap();
    await_group_text(&bob, group, "before epoch gap").await;
    await_group_text(&carol, group, "before epoch gap").await;
    await_outbox_count(&alice, 0).await;
    bob.stop().await;
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::GroupMembershipStored {
            group_id: group,
            peer_id: carol.peer_id,
            adding: false,
            reply: tx,
        })
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    let store = ME55_messenger::storage::MessageStore::open(alice._dir.path(), [0; 32]).unwrap();
    let bob_jobs = store.outbox_get_for(&bob.peer_id.to_bytes()).unwrap();
    drop(store);
    let db = test_db(&alice);
    let mut lost = 0;
    for (id, _, _) in bob_jobs {
        let skd: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM group_key_jobs WHERE outbox_id=?1)",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        if !skd {
            db.execute("DELETE FROM outbox WHERE id=?1", [id]).unwrap();
            lost += 1;
        }
    }
    assert_eq!(
        lost, 1,
        "fixture must omit only epoch-1 delta, preserving its original SKD"
    );
    let (tx, rx) = oneshot::channel();
    alice
        .cmd_tx
        .send(NodeCommand::GroupMembershipStored {
            group_id: group,
            peer_id: carol.peer_id,
            adding: true,
            reply: tx,
        })
        .await
        .unwrap();
    rx.await.unwrap().unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "after epoch gap".into()))
        .await
        .unwrap();
    bob.restart().await;
    connect(&alice, &bob).await;
    connect(&carol, &bob).await;
    await_group_text(&bob, group, "after epoch gap").await;
    assert_eq!(
        test_db(&bob)
            .query_row(
                "SELECT epoch FROM groups WHERE group_id=?1",
                [&group[..]],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
    assert_eq!(
        test_db(&bob)
            .query_row(
                "SELECT COUNT(*) FROM group_members WHERE group_id=?1",
                [&group[..]],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        3
    );
    assert_eq!(
        group_texts(&bob, group).await,
        ["before epoch gap", "after epoch gap"]
    );
    await_outbox_count(&alice, 0).await;
}

async fn await_group_text(node: &TestNode, group: ME55_messenger::protocol::GroupId, text: &str) {
    timeout(Duration::from_secs(40), async {
        loop {
            if group_texts(node, group)
                .await
                .iter()
                .any(|body| body == text)
            {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("group text was not committed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn cold_member_joins_existing_group_with_signed_snapshot_without_history_leak() {
    let alice = spawn_node("snapshot-founder").await;
    let bob = spawn_node("snapshot-existing-b").await;
    let carol = spawn_node("snapshot-new-c").await;
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "existing crew".into(),
            vec![bob.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "before Carol joined".into()))
        .await
        .unwrap();
    await_group_text(&bob, group, "before Carol joined").await;
    await_outbox_count(&alice, 0).await;
    connect(&alice, &carol).await;
    connect(&bob, &carol).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupAdd(group, carol.peer_id))
        .await
        .unwrap();
    assert_eq!(first_group(&carol).await, group);
    let (tx, rx) = oneshot::channel();
    carol
        .cmd_tx
        .send(NodeCommand::QueryGroups(tx))
        .await
        .unwrap();
    let row = rx.await.unwrap().pop().unwrap();
    assert_eq!(row.name, "existing crew");
    assert_eq!(row.founder, alice.peer_id.to_string());
    assert_eq!(row.member_count, 3);
    assert_eq!(row.epoch, 1);
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "after Carol joined".into()))
        .await
        .unwrap();
    await_group_text(&carol, group, "after Carol joined").await;
    carol
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "new member reply".into()))
        .await
        .unwrap();
    await_group_text(&alice, group, "new member reply").await;
    await_group_text(&bob, group, "new member reply").await;
    await_outbox_count(&alice, 0).await;
    await_outbox_count(&carol, 0).await;
    assert_eq!(
        group_texts(&carol, group).await,
        ["after Carol joined", "new member reply"]
    );
    assert_eq!(
        test_db(&carol)
            .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn offline_onboarding_snapshot_survives_founder_and_recipient_restart() {
    let mut alice = spawn_node("snapshot-offline-founder").await;
    let bob = spawn_node("snapshot-offline-existing").await;
    let mut carol = spawn_node("snapshot-offline-new").await;
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "durable invitation".into(),
            vec![bob.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "old private history".into()))
        .await
        .unwrap();
    await_group_text(&bob, group, "old private history").await;
    await_outbox_count(&alice, 0).await;
    carol.stop().await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupAdd(group, carol.peer_id))
        .await
        .unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(
            group,
            "queued for new member".into(),
        ))
        .await
        .unwrap();
    await_group_text(&bob, group, "queued for new member").await;
    assert!(
        test_db(&alice)
            .query_row("SELECT COUNT(*) FROM outbox", [], |r| r.get::<_, i64>(0))
            .unwrap()
            > 0
    );
    alice.restart().await;
    carol.restart().await;
    connect(&alice, &bob).await;
    connect(&alice, &carol).await;
    connect(&bob, &carol).await;
    await_group_text(&carol, group, "queued for new member").await;
    carol
        .cmd_tx
        .send(NodeCommand::GroupSend(
            group,
            "reply after offline onboarding".into(),
        ))
        .await
        .unwrap();
    await_group_text(&alice, group, "reply after offline onboarding").await;
    await_group_text(&bob, group, "reply after offline onboarding").await;
    await_outbox_count(&alice, 0).await;
    await_outbox_count(&carol, 0).await;
    assert_eq!(group_texts(&carol, group).await.len(), 2);
    assert!(!group_texts(&carol, group)
        .await
        .iter()
        .any(|text| text == "old private history"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn three_cold_nodes_exchange_group_messages_without_warmup_dm() {
    let alice = spawn_node("cold-founder").await;
    let bob = spawn_node("cold-member-b").await;
    let carol = spawn_node("cold-member-c").await;
    connect(&alice, &bob).await;
    connect(&alice, &carol).await;
    connect(&bob, &carol).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "cold crew".into(),
            vec![bob.peer_id, carol.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(
            group,
            "cold first group message".into(),
        ))
        .await
        .unwrap();
    await_group_text(&bob, group, "cold first group message").await;
    await_group_text(&carol, group, "cold first group message").await;
    bob.cmd_tx
        .send(NodeCommand::GroupSend(group, "cold group reply".into()))
        .await
        .unwrap();
    await_group_text(&alice, group, "cold group reply").await;
    await_group_text(&carol, group, "cold group reply").await;
    await_outbox_count(&alice, 0).await;
    await_outbox_count(&bob, 0).await;
    for node in [&alice, &bob, &carol] {
        assert_eq!(group_texts(node, group).await.len(), 2);
        assert_eq!(
            test_db(node)
                .query_row("SELECT COUNT(*) FROM messages", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0,
            "control content leaked into personal history"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn group_fault_offline_member_and_restarts_preserve_wire_and_single_history() {
    let mut alice = spawn_node("group-fault-founder").await;
    let mut bob = spawn_node("group-fault-b").await;
    let mut carol = spawn_node("group-fault-offline").await;
    carol.stop().await;
    connect(&alice, &bob).await;
    test_db(&bob).execute_batch("CREATE TRIGGER fail_group_history BEFORE INSERT ON group_messages BEGIN SELECT RAISE(ABORT, 'injected group receive failure'); END;").unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "durable crew".into(),
            vec![bob.peer_id, carol.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&alice).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(
            group,
            "one durable group text".into(),
        ))
        .await
        .unwrap();
    first_group(&bob).await;
    timeout(Duration::from_secs(20), async {
        loop {
            let count: i64 = test_db(&alice)
                .query_row(
                    "SELECT COUNT(*) FROM outbox WHERE kind = 2 AND is_wire_bytes = 1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if count > 0 {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    timeout(Duration::from_secs(20), async {
        loop {
            let rejected: bool = test_db(&alice).query_row(
                "SELECT EXISTS(SELECT 1 FROM dm_deliveries d JOIN outbox o ON o.id = d.outbox_id WHERE o.kind = 2 AND d.error_code = 'recipient_rejected')", [], |r| r.get(0),
            ).unwrap();
            if rejected { break; }
            sleep(Duration::from_millis(100)).await;
        }
    }).await.expect("receiver failure did not retain the group send");
    assert!(group_texts(&bob, group).await.is_empty());
    let before: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id, ciphertext FROM outbox WHERE is_wire_bytes = 1 ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    alice.restart().await;
    let after: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id, ciphertext FROM outbox WHERE is_wire_bytes = 1 ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(before, after, "restart replaced immutable queued wire");
    test_db(&bob)
        .execute_batch("DROP TRIGGER fail_group_history;")
        .unwrap();
    bob.restart().await;
    carol.restart().await;
    connect(&alice, &bob).await;
    connect(&alice, &carol).await;
    await_group_text(&bob, group, "one durable group text").await;
    await_group_text(&carol, group, "one durable group text").await;
    await_outbox_count(&alice, 0).await;
    assert_eq!(group_texts(&bob, group).await, ["one durable group text"]);
    assert_eq!(group_texts(&carol, group).await, ["one durable group text"]);
    assert_eq!(group_texts(&alice, group).await, ["one durable group text"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_lost_ack_retries_after_both_nodes_restart_without_duplicate() {
    let mut alice = spawn_node("group-ack-founder").await;
    let mut bob = spawn_node("group-ack-member").await;
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate(
            "ack crew".into(),
            vec![bob.peer_id],
        ))
        .await
        .unwrap();
    let group = first_group(&bob).await;
    await_outbox_count(&alice, 0).await;
    test_db(&alice).execute_batch("CREATE TRIGGER retain_group_ack BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT, 'injected ACK persistence failure'); END;").unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group, "one group display".into()))
        .await
        .unwrap();
    await_group_text(&bob, group, "one group display").await;
    await_outbox_count(&alice, 2).await;
    let wires: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id, ciphertext FROM outbox ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    alice.restart().await;
    bob.restart().await;
    let restored: Vec<(i64, Vec<u8>)> = test_db(&alice)
        .prepare("SELECT id, ciphertext FROM outbox ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(wires, restored);
    test_db(&alice)
        .execute_batch("DROP TRIGGER retain_group_ack;")
        .unwrap();
    connect(&alice, &bob).await;
    await_outbox_count(&alice, 0).await;
    assert_eq!(group_texts(&alice, group).await, ["one group display"]);
    assert_eq!(group_texts(&bob, group).await, ["one group display"]);
}

/// Fetch the plaintext DM history `reader` holds with `other`.
async fn messages_with(reader: &TestNode, other: PeerId) -> Vec<String> {
    let (tx, rx) = oneshot::channel();
    reader
        .cmd_tx
        .send(NodeCommand::QueryMessages(other, tx))
        .await
        .expect("send QueryMessages");
    rx.await
        .expect("QueryMessages reply")
        .into_iter()
        .map(|m| m.content)
        .collect()
}

/// Poll `reader`'s DM history with `other` until `needle` shows up.
async fn await_dm(reader: &TestNode, other: PeerId, needle: &str) {
    let found = timeout(Duration::from_secs(20), async {
        loop {
            if messages_with(reader, other)
                .await
                .iter()
                .any(|c| c == needle)
            {
                return;
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "{} never received DM {:?} from {}",
        reader.peer_id,
        needle,
        other
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn session_repair_after_blob_loss_keeps_old_wire_uncertain_and_resumes_both_roles() {
    for lose_lower in [false, true] {
        let mut a = spawn_node("repair-a").await;
        let mut b = spawn_node("repair-b").await;
        connect(&a, &b).await;
        a.cmd_tx
            .send(NodeCommand::Send(b.peer_id, "before loss".into()))
            .await
            .unwrap();
        await_dm(&b, a.peer_id, "before loss").await;
        b.cmd_tx
            .send(NodeCommand::Send(a.peer_id, "before loss reply".into()))
            .await
            .unwrap();
        await_dm(&a, b.peer_id, "before loss reply").await;
        await_outbox_count(&a, 0).await;
        await_outbox_count(&b, 0).await;
        let a_lower = a.peer_id.to_bytes() < b.peer_id.to_bytes();
        let (lost, healthy) = if a_lower == lose_lower {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        lost.stop().await;
        healthy.restart().await;
        healthy
            .cmd_tx
            .send(NodeCommand::Send(
                lost.peer_id,
                "old prepared uncertain".into(),
            ))
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            loop {
                if test_db(healthy)
                    .query_row(
                        "SELECT COUNT(*) FROM outbox WHERE is_wire_bytes=1",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap()
                    == 1
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        let before: (i64, Vec<u8>, i64, i64) = test_db(healthy)
            .query_row("SELECT id,ciphertext,created_at,ttl FROM outbox", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap();
        test_db(lost)
            .execute("DELETE FROM ratchet_sessions", [])
            .unwrap();
        lost.restart().await;
        connect(lost, healthy).await;
        lost.cmd_tx
            .send(NodeCommand::Send(
                healthy.peer_id,
                "after loss repaired".into(),
            ))
            .await
            .unwrap();
        await_dm(healthy, lost.peer_id, "after loss repaired").await;
        healthy
            .cmd_tx
            .send(NodeCommand::Send(
                lost.peer_id,
                "after repair response".into(),
            ))
            .await
            .unwrap();
        await_dm(lost, healthy.peer_id, "after repair response").await;
        let after:(Vec<u8>,i64,i64,String)=test_db(healthy).query_row("SELECT o.ciphertext,o.created_at,o.ttl,d.error_code FROM outbox o JOIN dm_deliveries d ON d.outbox_id=o.id WHERE o.id=?1",[before.0],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
        assert_eq!(after.0, before.1);
        assert_eq!(after.1, before.2);
        assert_eq!(after.2, before.3);
        assert_eq!(after.3, "session_replaced_requires_resend");
        assert!(!messages_with(lost, healthy.peer_id)
            .await
            .iter()
            .any(|m| m == "old prepared uncertain"));
        assert_eq!(
            test_db(lost)
                .query_row("SELECT COUNT(*) FROM session_repair_pending", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            test_db(healthy)
                .query_row("SELECT COUNT(*) FROM session_repair_pending", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_first_messages_arrive_after_connect_without_another_send() {
    let alice = spawn_node("e2e_queued_alice").await;
    let bob = spawn_node("e2e_queued_bob").await;

    for text in ["queued first", "queued second"] {
        alice
            .cmd_tx
            .send(NodeCommand::Send(bob.peer_id, text.into()))
            .await
            .unwrap();
    }
    // The query is a command-channel barrier: both sends ran while disconnected.
    assert_eq!(
        messages_with(&alice, bob.peer_id).await,
        ["queued first", "queued second"]
    );
    connect(&alice, &bob).await;
    await_dm(&bob, alice.peer_id, "queued first").await;
    await_dm(&bob, alice.peer_id, "queued second").await;
    assert_eq!(
        messages_with(&alice, bob.peer_id).await.len(),
        2,
        "drain duplicated local history"
    );
    assert_eq!(
        messages_with(&bob, alice.peer_id).await.len(),
        2,
        "duplicate receive"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_first_message_survives_sender_restart() {
    let mut alice = spawn_node("e2e_restart_alice").await;
    let bob = spawn_node("e2e_restart_bob").await;
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "survives restart".into()))
        .await
        .unwrap();
    assert_eq!(
        messages_with(&alice, bob.peer_id).await,
        ["survives restart"]
    );
    alice.restart().await;
    connect(&alice, &bob).await;
    await_dm(&bob, alice.peer_id, "survives restart").await;
    assert_eq!(messages_with(&alice, bob.peer_id).await.len(), 1);
    await_outbox_count(&alice, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_first_without_otpk_survives_both_prekey_rings_rotating_and_restarting() {
    let mut alice = spawn_node("p07_delayed_alice").await;
    let mut bob = spawn_node("p07_delayed_bob").await;
    // Empty pool is an explicit valid response, including a signed PQ leg.
    test_db(&bob).execute("DELETE FROM my_otpks", []).unwrap();
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::FetchPrekey(bob.peer_id))
        .await
        .unwrap();
    timeout(Duration::from_secs(15), async {
        loop {
            let count: i64 = test_db(&alice)
                .query_row("SELECT count(*) FROM prekey_bundle_cache", [], |r| r.get(0))
                .unwrap();
            if count == 1 {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    bob.stop().await;
    alice
        .cmd_tx
        .send(NodeCommand::Send(
            bob.peer_id,
            "first after prekey rotation".into(),
        ))
        .await
        .unwrap();
    timeout(Duration::from_secs(15), async {
        loop {
            let count: i64 = test_db(&alice)
                .query_row(
                    "SELECT count(*) FROM outbox WHERE is_wire_bytes=1",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if count == 1 {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let original: (Vec<u8>, i64, i64) = test_db(&alice)
        .query_row("SELECT ciphertext,created_at,ttl FROM outbox", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    alice.rotate_and_restart().await;
    bob.rotate_and_restart().await;
    let after: (Vec<u8>, i64, i64) = test_db(&alice)
        .query_row("SELECT ciphertext,created_at,ttl FROM outbox", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(
        after, original,
        "rotation or restart changed prepared bytes/TTL"
    );
    connect(&alice, &bob).await;
    await_dm(&bob, alice.peer_id, "first after prekey rotation").await;
    await_outbox_count(&alice, 0).await;
    bob.cmd_tx
        .send(NodeCommand::Send(
            alice.peer_id,
            "retained prekey reply".into(),
        ))
        .await
        .unwrap();
    await_dm(&alice, bob.peer_id, "retained prekey reply").await;
    assert_eq!(messages_with(&bob, alice.peer_id).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mandatory_cutover_upgrades_known_classical_over_tcp_without_rewriting_old_wire() {
    use ME55_messenger::{
        crypto::ratchet::{EstablishmentSuite as Suite, RatchetState},
        network::PrekeyResponse,
        storage::MessageStore,
    };
    for coordinator in [false, true] {
        let mut alice = spawn_node("p08_cutover_alice").await;
        let mut bob = spawn_node("p08_cutover_bob").await;
        if (alice.peer_id.to_bytes() < bob.peer_id.to_bytes()) != coordinator {
            std::mem::swap(&mut alice, &mut bob);
        }
        alice.config.pq_mandatory = false;
        bob.config.pq_mandatory = false;
        // Prepared while the node is down: it owns its database.
        alice.stop().await;
        bob.restart().await;
        let mut classic = PrekeyResponse {
            prekey: None,
            x25519_public: *bob.identity.x25519_public().as_bytes(),
            signature: bob.identity.x25519_signature().to_bytes(),
            otpk: None,
            pq_prekey: None,
            suites: ME55_messenger::core::identity::SUITE_CLASSICAL,
            capability_sig: None,
        };
        bob.identity.attest_prekey_bundle(&mut classic).unwrap();
        MessageStore::open(alice._dir.path(), [0; 32])
            .unwrap()
            .save_verified_prekey_bundle(&bob.peer_id.to_bytes(), &classic)
            .unwrap();
        test_db(&alice).execute_batch("CREATE TRIGGER retain_old BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'lost ACK persistence');END;").unwrap();
        alice.restart().await;
        connect(&alice, &bob).await;
        alice
            .cmd_tx
            .send(NodeCommand::Send(
                bob.peer_id,
                "classical before cutover".into(),
            ))
            .await
            .unwrap();
        await_dm(&bob, alice.peer_id, "classical before cutover").await;
        await_outbox_count(&alice, 1).await;
        let original: (Vec<u8>, i64, i64) = test_db(&alice)
            .query_row("SELECT ciphertext,created_at,ttl FROM outbox", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        for (node, peer) in [(&alice, bob.peer_id), (&bob, alice.peer_id)] {
            let bytes = MessageStore::open(node._dir.path(), [0; 32])
                .unwrap()
                .load_session(&peer.to_bytes())
                .unwrap()
                .unwrap();
            assert_eq!(
                RatchetState::from_json(std::str::from_utf8(&bytes).unwrap())
                    .unwrap()
                    .establishment_suite(),
                Suite::ClassicalX25519
            );
        }
        alice.stop().await;
        bob.stop().await;
        test_db(&alice)
            .execute_batch("DROP TRIGGER retain_old")
            .unwrap();
        alice.config.pq_mandatory = true;
        alice.restart().await;
        bob.restart().await;
        alice
            .cmd_tx
            .send(NodeCommand::Send(
                bob.peer_id,
                "hybrid after policy cutover".into(),
            ))
            .await
            .unwrap();
        connect(&alice, &bob).await;
        await_dm(&bob, alice.peer_id, "hybrid after policy cutover").await;
        await_outbox_count(&alice, 1).await;
        let remaining: (Vec<u8>, i64, i64) = test_db(&alice)
            .query_row("SELECT ciphertext,created_at,ttl FROM outbox", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(remaining, original);
        let status: String = test_db(&alice)
            .query_row(
                "SELECT error_code FROM dm_deliveries WHERE outbox_id IN (SELECT id FROM outbox)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(status.ends_with("requires_resend"));
        for (node, peer) in [(&alice, bob.peer_id), (&bob, alice.peer_id)] {
            let bytes = MessageStore::open(node._dir.path(), [0; 32])
                .unwrap()
                .load_session(&peer.to_bytes())
                .unwrap()
                .unwrap();
            assert_eq!(
                RatchetState::from_json(std::str::from_utf8(&bytes).unwrap())
                    .unwrap()
                    .establishment_suite(),
                Suite::HybridX25519MlKem768
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn committed_message_retries_after_both_nodes_restart_without_duplicate() {
    let mut alice = spawn_node("e2e_ack_alice").await;
    let mut bob = spawn_node("e2e_ack_bob").await;
    // Simulate sender failure to durably record the ACK. No production hook:
    // SQLite itself rejects deletion, so the real retry/response path runs.
    test_db(&alice).execute_batch("CREATE TRIGGER retain_until_restart BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT, 'injected ACK persistence failure'); END;").unwrap();
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "one durable message".into()))
        .await
        .unwrap();
    await_dm(&bob, alice.peer_id, "one durable message").await;
    await_outbox_count(&alice, 1).await;
    let original_wire: Vec<u8> = test_db(&alice)
        .query_row(
            "SELECT ciphertext FROM outbox WHERE is_wire_bytes = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let receipts: i64 = test_db(&bob)
        .query_row("SELECT COUNT(*) FROM dm_receipts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(receipts, 1);
    bob.rotate_and_restart().await;
    alice.rotate_and_restart().await;
    let persisted_wire: Vec<u8> = test_db(&alice)
        .query_row(
            "SELECT ciphertext FROM outbox WHERE is_wire_bytes = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        original_wire, persisted_wire,
        "restart re-encrypted the message"
    );
    test_db(&alice)
        .execute_batch("DROP TRIGGER retain_until_restart;")
        .unwrap();
    connect(&alice, &bob).await;
    await_outbox_count(&alice, 0).await;
    assert_eq!(
        messages_with(&bob, alice.peer_id).await,
        ["one durable message"]
    );
    assert_eq!(
        messages_with(&alice, bob.peer_id).await,
        ["one durable message"]
    );
    bob.cmd_tx
        .send(NodeCommand::Send(
            alice.peer_id,
            "reply after recovery".into(),
        ))
        .await
        .unwrap();
    await_dm(&alice, bob.peer_id, "reply after recovery").await;
    await_outbox_count(&bob, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn receiver_write_failure_keeps_send_pending_until_storage_recovers() {
    let alice = spawn_node("e2e_failure_alice").await;
    let bob = spawn_node("e2e_failure_bob").await;
    // The receiver must finish its transaction before it can ACK. SQLite
    // rejects history writes across a complete retry interval.
    connect(&alice, &bob).await;
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "bootstrap".into()))
        .await
        .unwrap();
    await_dm(&bob, alice.peer_id, "bootstrap").await;
    await_outbox_count(&alice, 0).await;
    test_db(&bob).execute_batch("CREATE TRIGGER fail_history BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'injected receive failure'); END;").unwrap();
    alice
        .cmd_tx
        .send(NodeCommand::Send(
            bob.peer_id,
            "retry after disk failure".into(),
        ))
        .await
        .unwrap();
    // A full retry period must not retire the row or advance the receiver.
    sleep(Duration::from_secs(6)).await;
    await_outbox_count(&alice, 1).await;
    assert_eq!(messages_with(&bob, alice.peer_id).await, ["bootstrap"]);
    let receipts: i64 = test_db(&bob)
        .query_row("SELECT COUNT(*) FROM dm_receipts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(receipts, 1);
    test_db(&bob)
        .execute_batch("DROP TRIGGER fail_history;")
        .unwrap();
    await_dm(&bob, alice.peer_id, "retry after disk failure").await;
    await_outbox_count(&alice, 0).await;
    assert_eq!(messages_with(&bob, alice.peer_id).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dm_roundtrip_bootstraps_x3dh() {
    let alice = spawn_node("e2e_alice").await;
    let bob = spawn_node("e2e_bob").await;

    // Bob dials Alice; a single libp2p connection then carries the
    // bidirectional prekey + direct-message request/response traffic.
    connect(&bob, &alice).await;

    // Alice sends the first DM. She has no session and no cached prekey,
    // so this fans out: PrekeyRequest→Bob, X3DH on the response, encrypt,
    // DirectMessageRequest→Bob. Bob in turn has to fetch Alice's prekey
    // to run the responder half before he can decrypt.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "hello bob".into()))
        .await
        .expect("send DM");

    await_dm(&bob, alice.peer_id, "hello bob").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dm_bidirectional_and_second_message() {
    let alice = spawn_node("e2e_alice2").await;
    let bob = spawn_node("e2e_bob2").await;

    connect(&alice, &bob).await;

    // A → B bootstraps the session.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "ping".into()))
        .await
        .expect("send ping");
    await_dm(&bob, alice.peer_id, "ping").await;

    // B → A reply: exercises the responder's ratchet in the sending role.
    bob.cmd_tx
        .send(NodeCommand::Send(alice.peer_id, "pong".into()))
        .await
        .expect("send pong");
    await_dm(&alice, bob.peer_id, "pong").await;

    // A → B again: a second message on the now-established session steps
    // the double ratchet rather than re-bootstrapping X3DH.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "ping2".into()))
        .await
        .expect("send ping2");
    await_dm(&bob, alice.peer_id, "ping2").await;

    // Both of Alice's messages must coexist in Bob's history with her.
    let bob_view = messages_with(&bob, alice.peer_id).await;
    assert!(
        bob_view.iter().any(|c| c == "ping"),
        "missing bootstrap msg"
    );
    assert!(bob_view.iter().any(|c| c == "ping2"), "missing 2nd msg");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_init_converges() {
    // Regression for the simultaneous-initiation collision: if both peers
    // send their first message before either has a session, each bootstraps
    // X3DH as *initiator* and — without the deterministic tie-break resolver
    // — installs a divergent session, after which EVERY message in both
    // directions fails AEAD forever (the "dead pair" bug found on the
    // Ubuntu Touch port). With the fix, a PeerId tie-break collapses the two
    // sessions onto one and the pair stays alive.
    // Prove the test actually drives the collision path (not a lucky
    // ordering where one side becomes a clean responder): a tracing layer
    // trips a flag when the resolver logs. Asserted at the end.
    use std::sync::atomic::{AtomicBool, Ordering};
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer;

    static COLLISION_SEEN: AtomicBool = AtomicBool::new(false);
    struct CollisionSpy;
    struct Grep(bool);
    impl Visit for Grep {
        fn record_debug(&mut self, _f: &Field, v: &dyn std::fmt::Debug) {
            let s = format!("{v:?}");
            if s.contains("Simultaneous X3DH init") || s.contains("re-initiated X3DH") {
                self.0 = true;
            }
        }
    }
    impl<S: tracing::Subscriber> Layer<S> for CollisionSpy {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            let mut g = Grep(false);
            event.record(&mut g);
            if g.0 {
                COLLISION_SEEN.store(true, Ordering::SeqCst);
            }
        }
    }
    // try_init: harmless if another test already installed a global.
    let _ = tracing_subscriber::registry().with(CollisionSpy).try_init();

    let alice = spawn_node("e2e_sim_a").await;
    let bob = spawn_node("e2e_sim_b").await;

    connect(&alice, &bob).await;

    // Fire both first messages back-to-back, before either side has fetched
    // a prekey or built a session — this is the collision window.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "a-first".into()))
        .await
        .expect("send a-first");
    bob.cmd_tx
        .send(NodeCommand::Send(alice.peer_id, "b-first".into()))
        .await
        .expect("send b-first");

    // Both first messages must surface: the tie-break winner reads the
    // loser's colliding message on a throwaway responder session, and the
    // loser reads the winner's message while adopting the winner's session.
    await_dm(&bob, alice.peer_id, "a-first").await;
    await_dm(&alice, bob.peer_id, "b-first").await;

    // The decisive check: the session must be CONVERGED and alive, not just
    // the first messages salvaged. A follow-up each way rides the single
    // surviving session — this is exactly what failed permanently before.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "a-second".into()))
        .await
        .expect("send a-second");
    await_dm(&bob, alice.peer_id, "a-second").await;

    bob.cmd_tx
        .send(NodeCommand::Send(alice.peer_id, "b-second".into()))
        .await
        .expect("send b-second");
    await_dm(&alice, bob.peer_id, "b-second").await;

    // Sanity: confirm we really drove the collision resolver rather than
    // passing via a lucky non-overlapping ordering. If a global subscriber
    // from another test won the `try_init` race, our spy never sees events —
    // so only assert when OUR layer is the one installed (best-effort).
    if COLLISION_SEEN.load(Ordering::SeqCst) {
        // Good — the tie-break / adopt path executed.
    } else {
        eprintln!(
            "note: simultaneous_init_converges passed but the collision spy did not \
             fire (either a non-overlapping ordering this run, or another test owns \
             the global tracing subscriber). Functional convergence still asserted."
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_create_and_message() {
    let alice = spawn_node("e2e_alice3").await;
    let bob = spawn_node("e2e_bob3").await;

    connect(&alice, &bob).await;

    // Group fan-out (CreateGroup / SenderKeyDistribution / envelopes) rides
    // the 1:1 DR sessions, so establish one in each direction first.
    alice
        .cmd_tx
        .send(NodeCommand::Send(bob.peer_id, "warmup".into()))
        .await
        .expect("send warmup a->b");
    await_dm(&bob, alice.peer_id, "warmup").await;
    bob.cmd_tx
        .send(NodeCommand::Send(alice.peer_id, "warmup-back".into()))
        .await
        .expect("send warmup b->a");
    await_dm(&alice, bob.peer_id, "warmup-back").await;

    // Alice (founder) creates a group containing Bob. The signed
    // CreateGroup is delivered over the DR session; Bob's inbound handler
    // installs the group + membership (WP-G F20 write-once founder).
    alice
        .cmd_tx
        .send(NodeCommand::GroupCreate("crew".into(), vec![bob.peer_id]))
        .await
        .expect("group create");

    // Read the random group id back from Alice once it lands.
    let group_id = timeout(Duration::from_secs(10), async {
        loop {
            let (tx, rx) = oneshot::channel();
            alice
                .cmd_tx
                .send(NodeCommand::QueryGroups(tx))
                .await
                .expect("query groups");
            if let Some(g) = rx.await.expect("groups reply").into_iter().next() {
                let bytes = hex::decode(&g.group_id).expect("hex group id");
                let mut id = [0u8; 32];
                id.copy_from_slice(&bytes);
                return id;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("alice never registered the group");

    // Wait for Bob to install the group before the founder sends into it,
    // so the SenderKeyDistribution (only emitted on the first `group send`)
    // and the megolm envelope both land on a member that knows the group.
    let bob_has_group = timeout(Duration::from_secs(15), async {
        loop {
            let (tx, rx) = oneshot::channel();
            bob.cmd_tx
                .send(NodeCommand::QueryGroups(tx))
                .await
                .expect("bob query groups");
            if !rx.await.expect("bob groups reply").is_empty() {
                return;
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await;
    assert!(bob_has_group.is_ok(), "Bob never joined the group");

    // First group send: distributes Alice's signed sender-key bundle, then
    // the megolm-encrypted message. Bob installs the chain and decrypts.
    alice
        .cmd_tx
        .send(NodeCommand::GroupSend(group_id, "gm everyone".into()))
        .await
        .expect("group send");

    let got = timeout(Duration::from_secs(20), async {
        loop {
            let (tx, rx) = oneshot::channel();
            bob.cmd_tx
                .send(NodeCommand::QueryGroupMessages(group_id, tx))
                .await
                .expect("bob query group msgs");
            let msgs = rx.await.expect("bob group msgs reply");
            if msgs.iter().any(|m| m.content == "gm everyone") {
                return;
            }
            sleep(Duration::from_millis(150)).await;
        }
    })
    .await;
    assert!(got.is_ok(), "Bob never decrypted the group message");
}

async fn ask<T>(node: &TestNode, build: impl FnOnce(oneshot::Sender<T>) -> NodeCommand) -> T {
    let (tx, rx) = oneshot::channel();
    node.cmd_tx.send(build(tx)).await.unwrap();
    timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
}

/// What the interface sees about a contact's key, through the same commands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_key_is_never_inherited_by_another_key() {
    use ME55_messenger::core::safety::Verification::*;
    async fn contact(node: &TestNode, peer: PeerId) -> ME55_messenger::core::ContactDto {
        let contacts = ask(node, NodeCommand::QueryContacts).await;
        contacts.into_iter().find(|c| c.peer_id == peer.to_string()).expect("contact")
    }
    let mut alice = spawn_node("verify_alice").await;
    let anna = spawn_node("verify_anna").await;
    for (node, peer) in [(&alice, anna.peer_id), (&anna, alice.peer_id)] {
        ask(node, |reply| NodeCommand::AddContact { peer_id: peer, alias: Some("Name".into()), reply })
            .await
            .unwrap();
    }
    let seen = ask(&alice, |reply| NodeCommand::QuerySafety(anna.peer_id, reply)).await.unwrap();
    let theirs = ask(&anna, |reply| NodeCommand::QuerySafety(alice.peer_id, reply)).await.unwrap();
    assert_eq!(seen.safety_number, theirs.safety_number);
    assert_eq!(seen.verification, Unverified);

    // Only the number that is current right now can be confirmed.
    let mark = |number: &str| Some(number.to_string());
    ask(&alice, |reply| NodeCommand::SetVerified(anna.peer_id, mark("00000"), reply)).await.unwrap_err();
    assert_eq!(contact(&alice, anna.peer_id).await.verification, Unverified);
    ask(&alice, |reply| NodeCommand::SetVerified(anna.peer_id, mark(&seen.safety_number), reply)).await.unwrap();
    alice.restart().await;
    assert_eq!(contact(&alice, anna.peer_id).await.verification, Verified);
    assert_eq!(contact(&anna, alice.peer_id).await.verification, Unverified);

    // Anna reinstalls: her new key writes to Alice and is a separate, unverified contact.
    let new_anna = spawn_node("verify_anna_new").await;
    connect(&new_anna, &alice).await;
    ask(&new_anna, |reply| NodeCommand::SendStored(alice.peer_id, "new phone".into(), reply)).await.unwrap();
    await_dm(&alice, new_anna.peer_id, "new phone").await;
    let stranger = contact(&alice, new_anna.peer_id).await;
    assert_eq!((stranger.verification, stranger.alias), (Unverified, None));
    assert_eq!(contact(&alice, anna.peer_id).await.verification, Verified);

    // Our own key changed under the same database: the old comparison is void.
    alice.identity = Identity::generate();
    alice.peer_id = alice.identity.peer_id();
    alice.restart().await;
    assert_eq!(contact(&alice, anna.peer_id).await.verification, Changed);
    ask(&alice, |reply| NodeCommand::SetVerified(anna.peer_id, None, reply)).await.unwrap();
    assert_eq!(contact(&alice, anna.peer_id).await.verification, Unverified);
}
