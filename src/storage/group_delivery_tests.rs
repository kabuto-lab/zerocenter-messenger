use super::*;
use crate::core::Identity;

fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [8; 32]).unwrap()
}

fn count(store: &MessageStore, table: &str) -> i64 {
    store
        .conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn outgoing_group_chain_history_and_fanout_roll_back_at_every_write() {
    for table in [
        "my_sender_keys",
        "group_own_generation",
        "group_bundle_epoch",
        "group_messages",
        "contacts",
        "outbox",
        "dm_deliveries",
        "group_fanout",
        "commit",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let alice = Identity::generate();
        let bob = Identity::generate();
        let carol = Identity::generate();
        let me = alice.peer_id().to_bytes();
        let group = [1; 32];
        store
            .group_create_atomic(
                &group,
                "cold",
                &me,
                &[
                    me.clone(),
                    bob.peer_id().to_bytes(),
                    carol.peer_id().to_bytes(),
                ],
                0,
            )
            .unwrap();
        if table == "commit" {
            store.conn.execute_batch("PRAGMA foreign_keys = ON;
                CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_write AFTER INSERT ON group_messages BEGIN INSERT INTO fault_child VALUES (1); END;").unwrap();
        } else {
            store.conn.execute_batch(&format!("CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'injected'); END;")).unwrap();
        }
        assert!(
            store
                .queue_group_message(
                    &group,
                    &me,
                    b"one message",
                    alice.keypair(),
                    chrono_time() + 600
                )
                .is_err(),
            "{table}"
        );
        for empty in [
            "my_sender_keys",
            "group_messages",
            "contacts",
            "outbox",
            "dm_deliveries",
            "group_fanout",
        ] {
            assert_eq!(count(&store, empty), 0, "{table}: partial {empty}");
        }
        store
            .conn
            .execute_batch("DROP TRIGGER fail_write;")
            .unwrap();
        store
            .queue_group_message(
                &group,
                &me,
                b"one message",
                alice.keypair(),
                chrono_time() + 600,
            )
            .unwrap();
        assert_eq!(count(&store, "group_messages"), 1);
        assert_eq!(count(&store, "outbox"), 4, "two SKDs and two payloads");
    }
}

#[test]
fn group_receive_rolls_back_receipt_outer_inner_history_otpk_and_commit() {
    for table in [
        "dm_receipts",
        "their_sender_keys",
        "group_messages",
        "ratchet_sessions",
        "my_otpks",
        "commit",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let alice = Identity::generate();
        let bob = Identity::generate();
        let sender = alice.peer_id().to_bytes();
        let me = bob.peer_id().to_bytes();
        let group = [2; 32];
        store
            .group_create_atomic(&group, "crew", &sender, &[sender.clone(), me.clone()], 0)
            .unwrap();
        let mut chain = SenderChain::new();
        let bundle = chain.current_bundle();
        let receiver = ReceiverChain::from_bundle(&bundle).to_json().unwrap();
        store
            .their_sender_key_install_atomic(
                &group,
                &sender,
                &receiver,
                0,
                bundle.gen,
                &bundle.verify_pub,
            )
            .unwrap();
        store.save_session(&sender, b"old outer state").unwrap();
        let id = store.add_my_otpk(&[1; 32], &[2; 32], &[3; 64]).unwrap();
        store.pop_unused_otpk().unwrap().unwrap();
        let msg = chain.encrypt_v2(
            b"private group text",
            &crate::protocol::group::build_group_ad_v2(
                &group,
                &sender,
                0,
                bundle.gen,
                &bundle.verify_pub,
            ),
        );
        let body = GroupMessageEnvelope {
            ver: 2,
            epoch: 0,
            generation: bundle.gen,
            verify_pub: bundle.verify_pub,
            group_id: group,
            msg,
        }
        .to_bytes()
        .unwrap();
        if table == "commit" {
            store.conn.execute_batch("PRAGMA foreign_keys = ON;
                CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_write AFTER INSERT ON group_messages BEGIN INSERT INTO fault_child VALUES (1); END;").unwrap();
        } else {
            let op = if table == "my_otpks" {
                "DELETE"
            } else {
                "INSERT"
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fail_write BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT, 'injected'); END;")).unwrap();
        }
        let expires_at = chrono_time() + 600;
        let attempt = || GroupReceived {
            sender: &sender,
            recipient: &me,
            payload: b"canonical-payload",
            content: &body,
            kind: 2,
            state: Some(ReceiveState::Active(b"new outer state")),
            otpk_id: Some(id),
            expires_at,
        };
        assert!(
            store
                .commit_received_group(attempt(), bob.keypair())
                .is_err(),
            "{table}"
        );
        assert_eq!(
            store.load_session(&sender).unwrap().unwrap(),
            b"old outer state",
            "{table}"
        );
        assert_eq!(
            store
                .their_sender_key_load(&group, &sender)
                .unwrap()
                .unwrap(),
            receiver,
            "{table}"
        );
        assert_eq!(count(&store, "dm_receipts"), 0);
        assert_eq!(count(&store, "group_messages"), 0);
        assert_eq!(count(&store, "my_otpks"), 1);
        store
            .conn
            .execute_batch("DROP TRIGGER fail_write;")
            .unwrap();
        assert!(
            store
                .commit_received_group(attempt(), bob.keypair())
                .unwrap()
                .inserted
        );
        assert_eq!(
            store.load_session(&sender).unwrap().unwrap(),
            b"new outer state"
        );
        assert_eq!(count(&store, "my_otpks"), 0);
        assert!(
            !store
                .commit_received_group(attempt(), bob.keypair())
                .unwrap()
                .inserted
        );
        drop(store);
        let store = open(&dir);
        assert!(store
            .has_dm_receipt(&sender, &me, b"canonical-payload")
            .unwrap());
        assert_eq!(
            store.group_messages_get(&group).unwrap()[0].plaintext,
            b"private group text"
        );
        assert_eq!(count(&store, "group_messages"), 1);
    }
}

#[test]
fn membership_rotation_and_followup_jobs_share_outer_commit() {
    for table in ["contacts", "outbox", "dm_deliveries", "group_fanout"] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let alice = Identity::generate();
        let bob = Identity::generate();
        let carol = Identity::generate();
        let founder = alice.peer_id().to_bytes();
        let me = bob.peer_id().to_bytes();
        let removed = carol.peer_id().to_bytes();
        let group = [3; 32];
        store
            .group_create_atomic(
                &group,
                "crew",
                &founder,
                &[founder.clone(), me.clone(), removed.clone()],
                0,
            )
            .unwrap();
        let old_chain = SenderChain::new().to_json().unwrap();
        store.my_sender_key_save(&group, &old_chain).unwrap();
        store.save_session(&founder, b"old outer").unwrap();
        let ctrl = GroupControl::new_membership_update(
            group,
            vec![],
            vec![removed.clone()],
            1,
            alice.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        store.conn.execute_batch(&format!("CREATE TRIGGER fail_jobs BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'injected'); END;")).unwrap();
        let expires_at = chrono_time() + 600;
        let input = || GroupReceived {
            sender: &founder,
            recipient: &me,
            payload: b"membership-payload",
            content: &ctrl,
            kind: 1,
            state: Some(ReceiveState::Active(b"new outer")),
            otpk_id: None,
            expires_at,
        };
        assert!(
            store.commit_received_group(input(), bob.keypair()).is_err(),
            "{table}"
        );
        assert_eq!(store.group_get(&group).unwrap().unwrap().epoch, 0);
        assert!(store.group_members(&group).unwrap().contains(&removed));
        assert_eq!(
            store.my_sender_key_load(&group).unwrap().unwrap(),
            old_chain
        );
        assert_eq!(store.load_session(&founder).unwrap().unwrap(), b"old outer");
        assert_eq!(count(&store, "dm_receipts"), 0);
        assert_eq!(count(&store, "outbox"), 0);
        store.conn.execute_batch("DROP TRIGGER fail_jobs;").unwrap();
        store.commit_received_group(input(), bob.keypair()).unwrap();
        assert_eq!(store.group_get(&group).unwrap().unwrap().epoch, 1);
        assert_eq!(
            count(&store, "outbox"),
            1,
            "only remaining founder receives our replacement key"
        );
        assert!(store.outbox_get_for(&removed).unwrap().is_empty());
    }
}

#[test]
fn local_create_does_not_commit_without_all_delivery_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let alice = Identity::generate();
    let bob = Identity::generate();
    let me = alice.peer_id().to_bytes();
    let group = [4; 32];
    let ctrl = GroupControl::new_create_group(
        group,
        "crew".into(),
        me.clone(),
        vec![me.clone(), bob.peer_id().to_bytes()],
        0,
        alice.keypair(),
    )
    .unwrap();
    store.conn.execute_batch("CREATE TRIGGER fail_jobs BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    assert!(store
        .commit_local_group_control(&ctrl, &me, alice.keypair(), chrono_time() + 600)
        .is_err());
    assert!(store.group_get(&group).unwrap().is_none());
    assert!(store.group_members(&group).unwrap().is_empty());
    assert_eq!(count(&store, "contacts"), 0);
}

#[test]
fn removed_recipient_never_receives_queued_keys_or_group_payload() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let alice = Identity::generate();
    let bob = Identity::generate();
    let me = alice.peer_id().to_bytes();
    let peer = bob.peer_id().to_bytes();
    let group = [5; 32];
    store
        .group_create_atomic(&group, "crew", &me, &[me.clone(), peer.clone()], 0)
        .unwrap();
    store
        .queue_group_message(
            &group,
            &me,
            b"before removal",
            alice.keypair(),
            chrono_time() + 600,
        )
        .unwrap();
    let rows = store.outbox_get_for(&peer).unwrap();
    assert_eq!(rows.len(), 2);
    store.group_member_remove(&group, &peer).unwrap();
    for (id, _, _) in rows {
        assert!(!store.group_delivery_allowed(id, &me, &peer).unwrap());
        assert_eq!(
            store
                .delivery_for_outbox(id)
                .unwrap()
                .unwrap()
                .error_code
                .as_deref(),
            Some("membership_changed")
        );
    }
}
