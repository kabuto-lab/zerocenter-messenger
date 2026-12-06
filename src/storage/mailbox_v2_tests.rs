use super::*;
use crate::{crypto::ratchet::RatchetState, protocol::EnvelopeV2};
use libp2p::identity::Keypair;
use x25519_dalek::PublicKey;

fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [92; 32]).unwrap()
}
fn wire(sender: &Keypair, recipient: &Keypair, index: u8) -> Vec<u8> {
    let now = chrono_time();
    ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: recipient.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            expires_at: now + 600,
            timestamp: now,
            deniable: false,
        },
        vec![index; 32],
        sender,
    )
    .unwrap()
    .to_bytes()
    .unwrap()
}
fn prepared(store: &MessageStore, a: &Keypair, b: &Keypair, i: u8) -> (i64, Vec<u8>) {
    let peer = b.public().to_peer_id().to_bytes();
    let id = store
        .queue_dm(
            &a.public().to_peer_id().to_bytes(),
            &peer,
            b"history stays",
            600,
        )
        .unwrap();
    let expiry = store.outbox_expires_at(id).unwrap();
    let wire = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: peer.clone(),
            recipient_prekey: None,
            expires_at: expiry,
            timestamp: expiry - 600,
            deniable: false,
        },
        vec![i; 32],
        a,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let state = RatchetState::new_initiator([5; 32], PublicKey::from([7; 32]))
        .with_establishment_suite(Suite::HybridX25519MlKem768)
        .to_json()
        .unwrap();
    store
        .prepare_outbox_dm(id, &peer, &wire, state.as_bytes())
        .unwrap();
    (id, wire)
}
fn rewind(store: &MessageStore) {
    store
        .conn
        .execute_batch(
            "DROP TABLE mailbox_replicas;DROP TABLE mailbox_jobs;DROP TABLE mailbox_cursors;
        DROP TABLE mailbox_fetch;DROP TABLE mailbox_ack_intents;PRAGMA user_version=9;",
        )
        .unwrap();
}

#[test]
fn v10_migration_keeps_exact_wire_expiry_unknown_suite_and_invalid_legacy_source() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let now = chrono_time();
    let (id, original) = prepared(&store, &a, &b, 1);
    let legacy = store
        .mailbox_drop_record(
            &b.public().to_peer_id().to_bytes(),
            1,
            &wire(&a, &b, 2),
            now + 300,
        )
        .unwrap();
    let bad = store
        .mailbox_drop_record(b"old peer", 1, b"invalid legacy bytes", now + 400)
        .unwrap();
    rewind(&store);
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        10
    );
    let jobs = store.mailbox_jobs_due(&a, now, 128).unwrap();
    assert_eq!(jobs.len(), 2);
    let out = jobs
        .iter()
        .find(|j| j.source_kind == 0 && j.source_id == id)
        .unwrap();
    assert_eq!(out.record.wire, original);
    assert_eq!(out.suite, Suite::HybridX25519MlKem768);
    let migrated = jobs
        .iter()
        .find(|j| j.source_kind == 1 && j.source_id == legacy)
        .unwrap();
    assert_eq!(migrated.suite, Suite::Unknown);
    assert_eq!(migrated.expires_at, now + 300);
    assert_eq!(migrated.record.expires_at, now + 300);
    migrated.record.validate(now, None).unwrap();
    assert_eq!(
        store.mailbox_drop_by_id(bad).unwrap().unwrap().2,
        b"invalid legacy bytes"
    );
    let state: String = store
        .conn
        .query_row(
            "SELECT state FROM mailbox_jobs WHERE source_kind=1 AND source_id=?1",
            [bad],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(state, "requires_resend");
    drop(store);
    let store = open(&dir);
    let again = store.mailbox_jobs_due(&a, now + 1, 128).unwrap();
    assert_eq!(again.len(), 2);
    assert_eq!(
        again
            .iter()
            .find(|j| j.source_kind == 0)
            .unwrap()
            .record
            .wire,
        original
    );
}

#[test]
fn v10_migration_decrypt_failure_rolls_back_ddl_and_version_without_losing_outbox() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let (id, original) = prepared(&store, &a, &b, 1);
    rewind(&store);
    store
        .conn
        .execute("UPDATE outbox SET ciphertext=X'00' WHERE id=?1", [id])
        .unwrap();
    assert!(store.migrate_mailbox_v2().is_err());
    assert_eq!(
        store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        9
    );
    assert_eq!(
        store
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='mailbox_jobs'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        0
    );
    store
        .conn
        .execute(
            "UPDATE outbox SET ciphertext=?2 WHERE id=?1",
            params![id, store.encrypt_at_rest(&original)],
        )
        .unwrap();
    store.migrate_mailbox_v2().unwrap();
    assert_eq!(
        store.mailbox_jobs_due(&a, chrono_time(), 128).unwrap()[0]
            .record
            .wire,
        original
    );
}

#[test]
fn v10_migration_job_insert_update_and_commit_failure_preserve_sources_and_retry() {
    for fault in ["INSERT", "UPDATE", "COMMIT"] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let (id, original) = prepared(&store, &a, &b, 1);
        store.conn.execute_batch("PRAGMA user_version=9;").unwrap();
        if fault == "COMMIT" {
            store.conn.execute_batch("CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fault AFTER INSERT ON mailbox_jobs BEGIN INSERT INTO fault_child VALUES(1);END;").unwrap();
        } else {
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {fault} ON mailbox_jobs BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        assert!(store.migrate_mailbox_v2().is_err(), "{fault}");
        assert_eq!(
            store
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            9
        );
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM mailbox_jobs", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .outbox_get_for(&b.public().to_peer_id().to_bytes())
                .unwrap()[0]
                .0,
            id
        );
        assert_eq!(
            store.outbox_suite_for_wire(id, &original).unwrap(),
            Suite::HybridX25519MlKem768
        );
        store.conn.execute_batch("DROP TRIGGER fault;").unwrap();
        store.migrate_mailbox_v2().unwrap();
        assert_eq!(
            store.mailbox_jobs_due(&a, chrono_time(), 128).unwrap()[0]
                .record
                .wire,
            original
        );
    }
}

#[test]
fn offline_job_is_immutable_encrypted_bound_to_row_and_storage_receipt_is_not_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k = Keypair::generate_ed25519();
    let now = chrono_time();
    let (source, wire) = prepared(&store, &a, &b, 1);
    let record = MailboxRecord::new(wire.clone(), &a, now).unwrap();
    let id = store
        .mailbox_enqueue_outbox(source, record.clone(), now)
        .unwrap();
    assert_eq!(
        store
            .mailbox_enqueue_outbox(source, record.clone(), now)
            .unwrap(),
        id
    );
    let other = MailboxRecord::new(self::wire(&a, &b, 2), &a, now).unwrap();
    assert!(store.mailbox_enqueue_outbox(source, other, now).is_err());
    let receipt = StoreReceipt::committed(&record, &k, now).unwrap();
    let kp = k.public().to_peer_id().to_bytes();
    assert!(store
        .mailbox_record_replica(id, &receipt, &b.public().to_peer_id().to_bytes(), now)
        .is_err());
    store
        .mailbox_record_replica(id, &receipt, &kp, now)
        .unwrap();
    store
        .mailbox_record_replica(id, &receipt, &kp, now)
        .unwrap();
    assert_ne!(
        store.delivery_for_outbox(source).unwrap().unwrap().state,
        crate::storage::DeliveryState::Acknowledged
    );
    let blob: Vec<u8> = store
        .conn
        .query_row("SELECT body FROM mailbox_jobs WHERE id=?1", [id], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!blob.windows(32).any(|w| w == &wire[..32]));
    let (source2, wire2) = prepared(&store, &a, &b, 2);
    let id2 = store
        .mailbox_enqueue_outbox(source2, MailboxRecord::new(wire2, &a, now).unwrap(), now)
        .unwrap();
    store
        .conn
        .execute(
            "UPDATE mailbox_jobs SET body=?2 WHERE id=?1",
            params![id2, blob],
        )
        .unwrap();
    assert!(store.load_offline_body(id2).is_err());
}

#[test]
fn sender_retry_and_two_replicas_survive_restart_without_extending_expiry_and_ack_is_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let now = chrono_time();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k1 = Keypair::generate_ed25519();
    let k2 = Keypair::generate_ed25519();
    let (source, wire) = prepared(&store, &a, &b, 1);
    let record = MailboxRecord::new(wire.clone(), &a, now).unwrap();
    let id = store
        .mailbox_enqueue_outbox(source, record.clone(), now)
        .unwrap();
    for k in [&k1, &k2] {
        store
            .mailbox_record_replica(
                id,
                &StoreReceipt::committed(&record, k, now).unwrap(),
                &k.public().to_peer_id().to_bytes(),
                now,
            )
            .unwrap();
    }
    assert_eq!(store.mailbox_begin_attempt(id, now).unwrap(), Some(0));
    assert_eq!(store.mailbox_begin_attempt(id, now).unwrap(), None);
    let next: i64 = store
        .conn
        .query_row(
            "SELECT next_attempt FROM mailbox_jobs WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    let expiry = store.load_offline_body(id).unwrap().expires_at;
    drop(store);
    let store = open(&dir);
    assert_eq!(store.mailbox_begin_attempt(id, now).unwrap(), None);
    assert_eq!(store.mailbox_begin_attempt(id, next).unwrap(), Some(1));
    for k in [&k1, &k2] {
        assert!(store
            .mailbox_replica_exists(id, &k.public().to_peer_id().to_bytes(), next)
            .unwrap());
    }
    let refreshed = StoreReceipt::committed(&record, &k1, next).unwrap();
    store
        .mailbox_record_replica(id, &refreshed, &k1.public().to_peer_id().to_bytes(), next)
        .unwrap();
    assert_eq!(store.load_offline_body(id).unwrap().expires_at, expiry);
    let ack = crate::protocol::mailbox::RecipientAck::applied(&record, &b).unwrap();
    let short = MailboxRecord::with_deadline(wire.clone(), &a, now, now + 300).unwrap();
    let legacy = store
        .mailbox_drop_record_with_suite(
            &b.public().to_peer_id().to_bytes(),
            1,
            &wire,
            short.expires_at,
            Suite::HybridX25519MlKem768,
        )
        .unwrap();
    let tx = store.conn.unchecked_transaction().unwrap();
    let legacy_job = store
        .insert_offline_job_in(
            &tx,
            JobBody {
                version: 1,
                id: 0,
                source_kind: 1,
                source_id: legacy,
                expires_at: short.expires_at,
                suite: Suite::HybridX25519MlKem768,
                content: Content::Signed {
                    record: short.clone(),
                },
            },
            "queued",
        )
        .unwrap();
    tx.commit().unwrap();
    let mut invalid = ack.clone();
    invalid.expires_at -= 1;
    invalid.signature = b
        .sign(&invalid.signing_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    assert!(store.mailbox_finish_sender(id, &invalid).is_err());
    store
        .conn
        .execute_batch(
            "CREATE TRIGGER fault BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT,'fault');END;",
        )
        .unwrap();
    assert!(store.mailbox_finish_sender(id, &ack).is_err());
    assert_eq!(
        store
            .conn
            .query_row("SELECT state FROM mailbox_jobs WHERE id=?1", [id], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
        "queued"
    );
    assert_eq!(
        store.outbox_suite_for_wire(source, &wire).unwrap(),
        Suite::HybridX25519MlKem768
    );
    store.conn.execute_batch("DROP TRIGGER fault;").unwrap();
    store.mailbox_finish_sender(id, &ack).unwrap();
    assert_eq!(
        store
            .conn
            .query_row(
                "SELECT state FROM mailbox_jobs WHERE id=?1",
                [legacy_job],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "queued"
    );
    store
        .mailbox_finish_sender(
            legacy_job,
            &crate::protocol::mailbox::RecipientAck::applied(&short, &b).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store.delivery_for_outbox(source).unwrap().unwrap().state,
        crate::storage::DeliveryState::Acknowledged
    );
    assert!(store
        .outbox_get_for(&b.public().to_peer_id().to_bytes())
        .unwrap()
        .is_empty());
    store.mailbox_finish_sender(id, &ack).unwrap();
    store.mailbox_cleanup(expiry).unwrap();
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM mailbox_replicas", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn corrupted_job_is_isolated_without_dropping_source_or_stalling_other_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let (bad, _) = prepared(&store, &a, &b, 1);
    let (good, wire) = prepared(&store, &a, &b, 2);
    store
        .conn
        .execute("UPDATE outbox SET ciphertext=X'00' WHERE id=?1", [bad])
        .unwrap();
    store.mailbox_import_prepared(128, chrono_time()).unwrap();
    let jobs = store.mailbox_jobs_due(&a, chrono_time(), 128).unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].source_id, good);
    assert_eq!(jobs[0].record.wire, wire);
    let original: Vec<u8> = store
        .conn
        .query_row("SELECT ciphertext FROM outbox WHERE id=?1", [bad], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(original, [0]);
    store
        .conn
        .execute(
            "UPDATE mailbox_jobs SET body=X'00' WHERE source_id=?1 AND source_kind=0",
            [good],
        )
        .unwrap();
    assert!(store
        .mailbox_jobs_due(&a, chrono_time(), 128)
        .unwrap()
        .is_empty());
    assert_eq!(
        store
            .conn
            .query_row(
                "SELECT count(*) FROM mailbox_jobs WHERE state='requires_resend'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
        2
    );
}
