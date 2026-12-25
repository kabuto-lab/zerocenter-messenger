//! Local API regressions: synthetic profiles, no discovery or public servers.
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use ME55_messenger::crypto::keyring::DekSource;
use ME55_messenger::{Config, Identity, NodeCommand, P2PNode, ProfileLock};

async fn request<T>(
    commands: &mpsc::Sender<NodeCommand>,
    make: impl FnOnce(oneshot::Sender<T>) -> NodeCommand,
) -> T {
    let (reply, response) = oneshot::channel();
    commands.send(make(reply)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), response)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn actual_node_acks_group_commits_reports_failures_and_pages_old_history() {
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity::generate();
    let own = identity.peer_id();
    let mut config = Config::with_profile("audit-commit")
        .with_data_dir(dir.path().into())
        .with_port(0);
    config.use_default_bootstraps = false;
    config.disable_mdns = true;
    config.relay_addrs.clear();
    let lock = ProfileLock::acquire(dir.path()).unwrap();
    let mut node = P2PNode::new(config, identity, [9; 32], DekSource::Ephemeral, lock)
        .await
        .unwrap();
    node.start().await.unwrap();
    let (commands, receiver) = mpsc::channel(32);
    let task = tokio::spawn(async move { node.run_with_commands(receiver).await });
    let db = rusqlite::Connection::open(dir.path().join("messages.db")).unwrap();
    db.busy_timeout(Duration::from_secs(2)).unwrap();

    db.execute_batch("CREATE TRIGGER reject_create BEFORE INSERT ON groups BEGIN SELECT RAISE(ABORT,'synthetic create failure'); END;").unwrap();
    assert!(request(&commands, |r| NodeCommand::GroupCreateStored(
        "team".into(),
        vec![],
        None,
        r
    ))
    .await
    .is_err());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM groups", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER reject_create").unwrap();
    request(&commands, |r| {
        NodeCommand::GroupCreateStored("team".into(), vec![], None, r)
    })
    .await
    .unwrap();
    let groups = request(&commands, NodeCommand::QueryGroups).await;
    assert_eq!(groups.len(), 1);
    let group: [u8; 32] = hex::decode(&groups[0].group_id)
        .unwrap()
        .try_into()
        .unwrap();

    db.execute_batch("CREATE TRIGGER reject_send BEFORE INSERT ON group_messages BEGIN SELECT RAISE(ABORT,'synthetic send failure'); END;").unwrap();
    assert!(request(&commands, |r| NodeCommand::GroupSendStored(
        group,
        "keep draft".into(),
        r
    ))
    .await
    .is_err());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM group_messages", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    db.execute_batch("DROP TRIGGER reject_send").unwrap();
    request(&commands, |r| {
        NodeCommand::GroupSendStored(group, "committed".into(), r)
    })
    .await
    .unwrap();

    let store = ME55_messenger::storage::MessageStore::open(dir.path(), [9; 32]).unwrap();
    for i in 0..530 {
        store
            .group_message_store(&group, &own.to_bytes(), i.to_string().as_bytes(), 3600)
            .unwrap();
    }
    let mut before = None;
    let mut ids = Vec::new();
    loop {
        let rows = request(&commands, |r| {
            NodeCommand::QueryGroupMessagePage(group, before, r)
        })
        .await
        .unwrap();
        if rows.is_empty() {
            break;
        }
        assert!(rows.len() <= 60);
        before = rows.first().map(|m| (m.timestamp, m.id));
        ids.extend(rows.into_iter().map(|m| m.id));
    }
    let legacy = request(&commands, |r| NodeCommand::QueryGroupMessages(group, r)).await;
    assert_eq!(legacy.len(), 500);
    ids.sort_unstable();
    assert_eq!(ids, (1..=531).collect::<Vec<_>>());

    let friend = Identity::generate().peer_id();
    request(&commands, |r| {
        NodeCommand::SendStored(friend, "saved DM".into(), r)
    })
    .await
    .unwrap();
    let page = request(&commands, |r| {
        NodeCommand::QueryMessagePage(friend, None, r)
    })
    .await
    .unwrap();
    assert_eq!(page.len(), 1);
    assert!(page[0].delivery.is_some());

    db.execute_batch("CREATE TRIGGER reject_leave BEFORE DELETE ON group_members BEGIN SELECT RAISE(ABORT,'synthetic leave failure'); END;").unwrap();
    assert!(
        request(&commands, |r| NodeCommand::GroupLeaveStored(group, r))
            .await
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM group_members", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    db.execute_batch("DROP TRIGGER reject_leave").unwrap();
    request(&commands, |r| NodeCommand::GroupLeaveStored(group, r))
        .await
        .unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM group_members", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    task.abort();
    let _ = task.await;
}
