use super::*;
use crate::crypto::ratchet::RatchetState;
use x25519_dalek::PublicKey;
fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [91; 32]).unwrap()
}
fn state() -> Vec<u8> {
    RatchetState::new_initiator([5; 32], PublicKey::from([7; 32]))
        .with_establishment_suite(Suite::HybridX25519MlKem768)
        .to_json()
        .unwrap()
        .into_bytes()
}

#[test]
fn suite_is_not_inferred_and_encrypted_proof_binds_row_wire_recipient_expiry_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let peer = b"peer";
    let id = store.queue_dm(b"me", peer, b"history", 600).unwrap();
    store
        .prepare_outbox_dm(id, peer, b"immutable wire", &state())
        .unwrap();
    assert_eq!(store.outbox_suite(id).unwrap(), Suite::HybridX25519MlKem768);
    assert!(store.outbox_suite_for_wire(id, b"different wire").is_err());
    let other = store.queue_dm(b"me", peer, b"other", 600).unwrap();
    store
        .prepare_outbox_dm(other, peer, b"immutable wire", &state())
        .unwrap();
    let proof: Vec<u8> = store
        .conn
        .query_row(
            "SELECT establishment_suite FROM outbox WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!proof.windows(6).any(|s| s == b"Hybrid"));
    let recipient: Vec<u8> = store
        .conn
        .query_row("SELECT peer_id FROM outbox WHERE id=?1", [id], |r| r.get(0))
        .unwrap();
    for case in 0..4 {
        let tx = store.conn.unchecked_transaction().unwrap();
        match case {
            0 => {
                tx.execute(
                    "UPDATE outbox SET establishment_suite=?1 WHERE id=?2",
                    params![&proof, other],
                )
                .unwrap();
                assert!(store.outbox_suite(other).is_err());
            }
            1 => {
                tx.execute(
                    "UPDATE outbox SET ciphertext=?1 WHERE id=?2",
                    params![store.encrypt_at_rest(b"different wire"), id],
                )
                .unwrap();
                assert!(store.outbox_suite(id).is_err());
            }
            2 => {
                tx.execute(
                    "UPDATE outbox SET peer_id=?1 WHERE id=?2",
                    params![b"another peer", id],
                )
                .unwrap();
                assert!(store.outbox_suite(id).is_err());
            }
            _ => {
                tx.execute("UPDATE outbox SET ttl=ttl+1 WHERE id=?1", [id])
                    .unwrap();
                assert!(store.outbox_suite(id).is_err());
            }
        }
        tx.rollback().unwrap();
    }
    let mail = store
        .mailbox_drop_record_with_suite(
            &recipient,
            1,
            b"immutable wire",
            chrono_time() + 600,
            Suite::HybridX25519MlKem768,
        )
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE mailbox_drops SET establishment_suite=?1 WHERE id=?2",
            params![proof, mail],
        )
        .unwrap();
    assert!(store.mailbox_drop_suite(mail).is_err());
    store
        .conn
        .execute(
            "UPDATE outbox SET establishment_suite=NULL WHERE id=?1",
            [id],
        )
        .unwrap();
    assert_eq!(store.outbox_suite(id).unwrap(), Suite::Unknown);
    drop(store);
    let store = open(&dir);
    assert_eq!(store.outbox_suite(id).unwrap(), Suite::Unknown);
    assert!(store.peer_requires_pq(peer).unwrap());
    // Even loss of old cache/pin rows cannot erase a protected Hybrid anchor.
    store
        .conn
        .execute_batch("DELETE FROM pq_peer_watermarks; DELETE FROM prekeys_seen;")
        .unwrap();
    assert!(store.peer_requires_pq(peer).unwrap());
    store
        .conn
        .execute_batch("DROP TABLE pq_peer_watermarks")
        .unwrap();
    assert!(store.peer_requires_pq(b"fresh").is_err());
}

#[test]
fn prepare_suite_pin_and_ratchet_roll_back_at_every_write_and_commit() {
    for table in [
        "outbox",
        "ratchet_sessions",
        "pq_peer_watermarks",
        "session_anchors",
        "COMMIT",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let id = store
            .queue_dm(b"me", b"peer", b"unchanged history", 600)
            .unwrap();
        let before = store.outbox_get_for(b"peer").unwrap();
        let expiry = store.outbox_expires_at(id).unwrap();
        if table == "COMMIT" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER fault AFTER INSERT ON session_anchors BEGIN INSERT INTO child VALUES(1);END;").unwrap();
        } else {
            let op = if table == "outbox" {
                "UPDATE"
            } else {
                "INSERT"
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        assert!(
            store
                .prepare_outbox_dm(id, b"peer", b"wire", &state())
                .is_err(),
            "{table}"
        );
        assert_eq!(store.outbox_get_for(b"peer").unwrap(), before);
        assert_eq!(store.outbox_expires_at(id).unwrap(), expiry);
        assert!(store.load_session(b"peer").unwrap().is_none());
        assert!(!store.peer_requires_pq(b"peer").unwrap());
        assert_eq!(store.outbox_suite(id).unwrap(), Suite::Unknown);
        store.conn.execute_batch("DROP TRIGGER fault").unwrap();
        store
            .prepare_outbox_dm(id, b"peer", b"wire", &state())
            .unwrap();
        assert_eq!(store.outbox_suite(id).unwrap(), Suite::HybridX25519MlKem768);
    }
}

#[test]
fn mailbox_suite_write_failure_never_leaves_an_unclassified_new_drop() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    store.conn.execute_batch("CREATE TRIGGER fault BEFORE UPDATE OF establishment_suite ON mailbox_drops BEGIN SELECT RAISE(ABORT,'fault');END;").unwrap();
    assert!(store
        .mailbox_drop_record_with_suite(
            b"peer",
            1,
            b"wire",
            chrono_time() + 600,
            Suite::HybridX25519MlKem768
        )
        .is_err());
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM mailbox_drops", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn v9_migration_preserves_legacy_bytes_unknown_and_committed_candidate_and_rolls_back_commit() {
    for fault in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let id = store
            .outbox_add_wire(b"peer", b"original legacy wire", 600)
            .unwrap();
        let before = store.outbox_get_for(b"peer").unwrap();
        for (tag, committed) in [(b"pre".as_slice(), 0), (b"post".as_slice(), 1)] {
            store.conn.execute("INSERT INTO session_repair_pending(tag,expires_at,commit_sent,body) VALUES(?1,?2,?3,?4)",params![tag,chrono_time()+120,committed,store.encrypt_at_rest(b"original candidate")]).unwrap();
        }
        store.save_prekey(b"peer", &[7; 32], &[8; 64]).unwrap();
        store.save_pq_prekey(b"peer", &[9; 1184]).unwrap();
        store.conn.execute_batch("ALTER TABLE outbox DROP COLUMN establishment_suite;ALTER TABLE mailbox_drops DROP COLUMN establishment_suite;DROP TABLE pq_peer_watermarks;PRAGMA user_version=8;").unwrap();
        if fault {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);CREATE TRIGGER fault AFTER DELETE ON session_repair_pending BEGIN INSERT INTO child VALUES(1);END;").unwrap();
            assert!(store.migrate_pq_policy().is_err());
            assert_eq!(
                store
                    .conn
                    .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                8
            );
            assert_eq!(
                store
                    .conn
                    .query_row("SELECT count(*) FROM session_repair_pending", [], |r| r
                        .get::<_, i64>(0))
                    .unwrap(),
                2
            );
            assert_eq!(store.conn.query_row("SELECT count(*) FROM pragma_table_info('outbox') WHERE name='establishment_suite'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
            store.conn.execute_batch("DROP TRIGGER fault").unwrap();
        }
        drop(store);
        let store = open(&dir);
        assert_eq!(store.outbox_get_for(b"peer").unwrap(), before);
        assert_eq!(store.outbox_suite(id).unwrap(), Suite::Unknown);
        assert!(store.peer_requires_pq(b"peer").unwrap());
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM session_repair_pending", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        let body: Vec<u8> = store
            .conn
            .query_row("SELECT body FROM session_repair_pending", [], |r| r.get(0))
            .unwrap();
        assert_eq!(store.decrypt_at_rest(&body).unwrap(), b"original candidate");
    }
}
