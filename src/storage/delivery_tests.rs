use super::*;

fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [7; 32]).unwrap()
}

fn count(store: &MessageStore, table: &str) -> i64 {
    store
        .conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn history_and_outbox_ids_are_linked_not_assumed_equal_and_ack_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    store
        .store_message(b"bob", b"alice", b"earlier incoming", 600)
        .unwrap();
    let id = store.queue_dm(b"alice", b"bob", b"queued", 600).unwrap();
    let delivery = store.delivery_for_outbox(id).unwrap().unwrap();
    let history_id = delivery.history_id.unwrap();
    assert_ne!(id, history_id);
    assert_eq!(
        store.delivery_for_history(history_id).unwrap(),
        Some(delivery)
    );
    store
        .prepare_outbox_dm(id, b"bob", b"immutable-wire", b"ratchet-state")
        .unwrap();
    assert!(store.delivery_begin_send(id).unwrap());
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store
            .delivery_for_history(history_id)
            .unwrap()
            .unwrap()
            .state,
        DeliveryState::Sending
    );
    assert_eq!(
        store.outbox_get_for(b"bob").unwrap(),
        [(id, b"immutable-wire".to_vec(), true)]
    );
    store.acknowledge_outbox_dm(id).unwrap();
    store.acknowledge_outbox_dm(id).unwrap();
    drop(store);
    let store = open(&dir);
    let final_state = store.delivery_for_history(history_id).unwrap().unwrap();
    assert_eq!(final_state.state, DeliveryState::Acknowledged);
    assert_eq!(final_state.attempts, 1);
    assert!(store.outbox_get_for(b"bob").unwrap().is_empty());
    assert_eq!(count(&store, "messages"), 2);
}

#[test]
fn status_write_failure_rolls_back_intent_history_and_contacts() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    store.conn.execute_batch("CREATE TRIGGER fail_status BEFORE INSERT ON dm_deliveries BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    assert!(store
        .queue_dm(b"alice", b"bob", b"draft remains", 600)
        .is_err());
    for table in ["messages", "outbox", "dm_deliveries", "contacts"] {
        assert_eq!(count(&store, table), 0, "partial write to {table}");
    }
}

#[test]
fn ack_delete_failure_never_claims_delivery_or_loses_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    store
        .prepare_outbox_dm(id, b"bob", b"same-wire", b"state")
        .unwrap();
    store.delivery_begin_send(id).unwrap();
    store.conn.execute_batch("CREATE TRIGGER fail_retire BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    assert!(store.acknowledge_outbox_dm(id).is_err());
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Sending
    );
    assert_eq!(
        store.outbox_get_for(b"bob").unwrap(),
        [(id, b"same-wire".to_vec(), true)]
    );
    store
        .conn
        .execute_batch("DROP TRIGGER fail_retire")
        .unwrap();
    store.acknowledge_outbox_dm(id).unwrap();
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Acknowledged
    );
}

#[test]
fn expiry_is_checked_before_send_without_waiting_for_sweep() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"expired", 600).unwrap();
    let original = store.delivery_for_outbox(id).unwrap().unwrap();
    let now = chrono_time();
    store
        .conn
        .execute(
            "UPDATE outbox SET created_at = ?1, ttl = 1 WHERE id = ?2",
            params![now - 1, id],
        )
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE dm_deliveries SET expires_at = ?1 WHERE outbox_id = ?2",
            params![now, id],
        )
        .unwrap();
    assert!(!store.delivery_can_attempt(id).unwrap());
    assert!(!store.delivery_begin_send(id).unwrap());
    assert_eq!(
        store
            .delivery_for_history(original.history_id.unwrap())
            .unwrap()
            .unwrap()
            .state,
        DeliveryState::Expired
    );
    assert!(store.retry_delivery(original.history_id.unwrap()).is_err());
    assert_eq!(store.outbox_cleanup_expired().unwrap(), 1);
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Expired
    );
}

#[test]
fn migration_keeps_legacy_rows_unlinked_and_never_fabricates_ack() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let history_id = store
        .store_message(b"alice", b"bob", b"old history", 600)
        .unwrap();
    let id = store.outbox_add_wire(b"bob", b"legacy-wire", 600).unwrap();
    store
        .conn
        .execute_batch("DROP TABLE dm_deliveries; PRAGMA user_version = 3;")
        .unwrap();
    drop(store);
    let store = open(&dir);
    let delivery = store.delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(delivery.history_id, None);
    assert_eq!(delivery.state, DeliveryState::Queued);
    assert_eq!(store.delivery_for_history(history_id).unwrap(), None);
    assert_eq!(
        store.outbox_get_for(b"bob").unwrap(),
        [(id, b"legacy-wire".to_vec(), true)]
    );
    drop(store);
    assert_eq!(count(&open(&dir), "dm_deliveries"), 1);
}

#[test]
fn bounded_retry_and_manual_retry_preserve_id_wire_and_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    let initial = store.delivery_for_outbox(id).unwrap().unwrap();
    store
        .prepare_outbox_dm(id, b"bob", b"same-wire", b"state")
        .unwrap();
    for attempt in 1..=MAX_DELIVERY_ATTEMPTS {
        store
            .conn
            .execute(
                "UPDATE dm_deliveries SET next_attempt_at = 0 WHERE outbox_id = ?1",
                [id],
            )
            .unwrap();
        assert!(store.delivery_begin_send(id).unwrap());
        store
            .delivery_failed_attempt(id, "transport_failed")
            .unwrap();
        assert_eq!(
            store.delivery_for_outbox(id).unwrap().unwrap().attempts,
            attempt
        );
    }
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Failed
    );
    assert!(!store.delivery_can_attempt(id).unwrap());
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Failed
    );
    assert_eq!(
        store.retry_delivery(initial.history_id.unwrap()).unwrap(),
        b"bob"
    );
    assert!(store.delivery_can_attempt(id).unwrap());
    let retry = store.delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(retry.expires_at, initial.expires_at);
    assert_eq!(retry.history_id, initial.history_id);
    assert_eq!(
        store.outbox_get_for(b"bob").unwrap(),
        [(id, b"same-wire".to_vec(), true)]
    );
    assert_eq!(count(&store, "messages"), 1);
}

#[test]
fn prekey_failure_has_persistent_budget_and_success_preserves_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    store.delivery_awaiting_keys(id).unwrap();
    store.delivery_prekey_result(b"bob", false).unwrap();
    let failure = store.delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(failure.attempts, 1);
    assert_eq!(failure.error_code.as_deref(), Some("prekey_failed"));
    assert!(!store.delivery_can_attempt(id).unwrap());
    store.delivery_awaiting_keys(id).unwrap();
    store.delivery_prekey_result(b"bob", true).unwrap();
    let success = store.delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(success.attempts, 1);
    assert_eq!(success.error_code, None);
    assert!(store.delivery_can_attempt(id).unwrap());
}

#[test]
fn final_crashed_attempt_recovers_as_failed_and_future_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    store
        .conn
        .execute(
            "UPDATE dm_deliveries SET attempts = ?1, state = 'sending' WHERE outbox_id = ?2",
            params![MAX_DELIVERY_ATTEMPTS, id],
        )
        .unwrap();
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Failed
    );
    store
        .conn
        .execute_batch("PRAGMA user_version = 12;")
        .unwrap();
    drop(store);
    assert!(MessageStore::open(dir.path(), [7; 32]).is_err());
    let db = rusqlite::Connection::open(dir.path().join("messages.db")).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        12
    );
}

#[test]
fn failed_migration_keeps_version_and_existing_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    store.outbox_add_wire(b"bob", b"wire", 600).unwrap();
    store.conn.execute_batch("PRAGMA user_version = 3;
        CREATE TRIGGER fail_migration BEFORE INSERT ON dm_deliveries BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    drop(store);
    assert!(MessageStore::open(dir.path(), [7; 32]).is_err());
    let db = rusqlite::Connection::open(dir.path().join("messages.db")).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    db.execute_batch("DROP TRIGGER fail_migration;").unwrap();
    let store = open(&dir);
    assert_eq!(store.outbox_get_for(b"bob").unwrap().len(), 1);
}

#[test]
fn attempt_write_failure_blocks_send_and_exhausted_ack_failure_is_recoverable() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    store.conn.execute_batch("CREATE TRIGGER fail_attempt BEFORE UPDATE ON dm_deliveries BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    assert!(store.delivery_begin_send(id).is_err());
    assert_eq!(store.delivery_for_outbox(id).unwrap().unwrap().attempts, 0);
    assert_eq!(store.outbox_get_for(b"bob").unwrap().len(), 1);
    store
        .conn
        .execute_batch("DROP TRIGGER fail_attempt;")
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE dm_deliveries SET state = 'sending', attempts = ?1 WHERE outbox_id = ?2",
            params![MAX_DELIVERY_ATTEMPTS, id],
        )
        .unwrap();
    store.delivery_recover_exhausted(id).unwrap();
    assert_eq!(
        store.delivery_for_outbox(id).unwrap().unwrap().state,
        DeliveryState::Failed
    );
}

#[test]
fn negative_commit_response_keeps_bootstrap_retry_short_after_prior_transport_failures() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
    store
        .conn
        .execute(
            "UPDATE dm_deliveries SET attempts = 4, state = 'sending' WHERE outbox_id = ?1",
            [id],
        )
        .unwrap();
    let before = chrono_time();
    store
        .delivery_failed_attempt(id, "recipient_rejected")
        .unwrap();
    let row = store.delivery_for_outbox(id).unwrap().unwrap();
    // A false commit response can simply mean the receiver is fetching our
    // prekey. It must not inherit a long network-failure exponential delay.
    assert!(row.next_attempt_at >= before + 5);
    assert!(row.next_attempt_at <= chrono_time() + 5);
    assert_eq!(row.attempts, 4);
    assert_eq!(row.state, DeliveryState::Queued);
}
