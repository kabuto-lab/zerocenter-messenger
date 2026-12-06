use super::*;
use crate::protocol::{mailbox::ListPage, EncryptedPayload, EnvelopeV2, ProtocolMessage};
use libp2p::identity::Keypair;
fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [98; 32]).unwrap()
}
fn record(a: &Keypair, b: &Keypair, i: u32) -> MailboxRecord {
    record_at(a, b, i, chrono_time(), 600)
}
fn record_at(a: &Keypair, b: &Keypair, i: u32, now: i64, ttl: i64) -> MailboxRecord {
    let payload = EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(now),
        recipient_prekey: None,
        x3dh_identity: None,
        x3dh_responder: None,
        dh: [7; 32],
        pn: 0,
        n: i,
        ct: vec![4; 32],
        x3dh_eph: None,
        otpk_id: None,
        kind: 0,
        ml_kem_ct: None,
        repair_tag: None,
    };
    let envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: b.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            timestamp: now,
            expires_at: now + ttl,
            deniable: false,
        },
        payload.to_bytes().unwrap(),
        a,
    )
    .unwrap();
    MailboxRecord::new(envelope.to_bytes().unwrap(), a, now).unwrap()
}
fn entry(record: &MailboxRecord, sequence: u64) -> IndexEntry {
    IndexEntry {
        sequence,
        sender: record.sender.clone(),
        drop_id: record.drop_id,
        record_key: record.record_key(),
        expires_at: record.expires_at,
        wire_len: record.wire.len() as u32,
    }
}
fn page(
    store: &MessageStore,
    k: &Keypair,
    b: &Keypair,
    epoch: [u8; 32],
    entries: Vec<IndexEntry>,
    head: u64,
) -> (MailboxRequest, MailboxResponse) {
    let cursor = store
        .mailbox_cursor(
            &k.public().to_peer_id().to_bytes(),
            &b.public().to_peer_id().to_bytes(),
        )
        .unwrap();
    let request = MailboxRequest::new(
        k.public().to_peer_id().to_bytes(),
        RequestBody::List {
            recipient: b.public().to_peer_id().to_bytes(),
            after: cursor.after,
            upper: cursor.upper,
            limit: 128,
        },
        b,
        chrono_time(),
    )
    .unwrap();
    let response = MailboxResponse::new(
        &request,
        ResponseBody::Page {
            page: ListPage {
                db_epoch: epoch,
                after: cursor.after,
                upper: head,
                entries,
            },
        },
        k,
        chrono_time(),
    )
    .unwrap();
    (request, response)
}
fn discover(store: &MessageStore, k: &Keypair, b: &Keypair, record: &MailboxRecord) -> FetchKey {
    let (req, res) = page(store, k, b, [1; 32], vec![entry(record, 1)], 1);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    store
        .mailbox_due_fetches(&b.public().to_peer_id().to_bytes(), chrono_time(), 128)
        .unwrap()
        .remove(0)
        .key
}
fn count(store: &MessageStore, table: &str) -> i64 {
    store
        .conn
        .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

#[test]
fn cursor_advances_only_with_all_durable_jobs_and_empty_snapshot_does_not_hide_future_append() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k = Keypair::generate_ed25519();
    let records: Vec<_> = (0..20).map(|i| record(&a, &b, i)).collect();
    let (req, res) = page(
        &store,
        &k,
        &b,
        [1; 32],
        records
            .iter()
            .enumerate()
            .map(|(i, r)| entry(r, i as u64 + 1))
            .collect(),
        20,
    );
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    assert_eq!(count(&store, "mailbox_fetch"), 20);
    let cursor = store
        .mailbox_cursor(
            &k.public().to_peer_id().to_bytes(),
            &b.public().to_peer_id().to_bytes(),
        )
        .unwrap();
    assert_eq!(cursor.after, 20);
    let (req, res) = page(&store, &k, &b, [1; 32], vec![], 40);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    assert_eq!(
        store
            .mailbox_cursor(&cursor.keeper, &cursor.recipient)
            .unwrap()
            .after,
        20
    );
    let last = record(&a, &b, 20);
    let (req, res) = page(&store, &k, &b, [1; 32], vec![entry(&last, 41)], 41);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store
            .mailbox_cursor(&cursor.keeper, &cursor.recipient)
            .unwrap()
            .after,
        41
    );
    assert_eq!(
        store
            .mailbox_due_fetches(&cursor.recipient, chrono_time(), 128)
            .unwrap()
            .len(),
        21
    );
}

#[test]
fn page_insert_cursor_update_and_commit_faults_leave_cursor_and_backlog_unchanged() {
    for fault in ["FETCH", "CURSOR", "COMMIT"] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let k = Keypair::generate_ed25519();
        let (req, res) = page(&store, &k, &b, [1; 32], vec![], 0);
        store
            .mailbox_commit_page(&req, &res, chrono_time())
            .unwrap();
        if fault == "COMMIT" {
            store.conn.execute_batch("CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fault AFTER INSERT ON mailbox_fetch BEGIN INSERT INTO child VALUES(1);END;").unwrap();
        } else {
            let (op, table) = if fault == "FETCH" {
                ("INSERT", "mailbox_fetch")
            } else {
                ("UPDATE", "mailbox_cursors")
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        let (req, res) = page(
            &store,
            &k,
            &b,
            [1; 32],
            vec![entry(&record(&a, &b, 1), 1)],
            1,
        );
        assert!(
            store
                .mailbox_commit_page(&req, &res, chrono_time())
                .is_err(),
            "{fault}"
        );
        assert_eq!(count(&store, "mailbox_fetch"), 0);
        assert_eq!(
            store
                .mailbox_cursor(&req.keeper, &req.requester)
                .unwrap()
                .after,
            0
        );
        store.conn.execute_batch("DROP TRIGGER fault;").unwrap();
        store
            .mailbox_commit_page(&req, &res, chrono_time())
            .unwrap();
        assert_eq!(count(&store, "mailbox_fetch"), 1);
    }
}

#[test]
fn epoch_change_and_same_epoch_index_regression_preserve_pending_records_even_when_sequence_reused()
{
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k = Keypair::generate_ed25519();
    let old = record(&a, &b, 1);
    discover(&store, &k, &b, &old);
    store
        .mailbox_reset_cursor(
            &k.public().to_peer_id().to_bytes(),
            &b.public().to_peer_id().to_bytes(),
        )
        .unwrap();
    let newer = record(&a, &b, 2);
    let (req, res) = page(&store, &k, &b, [1; 32], vec![entry(&newer, 1)], 1);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    assert_eq!(count(&store, "mailbox_fetch"), 2);
    let newest = record(&a, &b, 3);
    let (req, res) = page(&store, &k, &b, [2; 32], vec![entry(&newest, 2)], 2);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    assert_eq!(
        store
            .mailbox_cursor(&req.keeper, &req.requester)
            .unwrap()
            .after,
        0
    );
    assert_eq!(count(&store, "mailbox_fetch"), 2);
    let (req, res) = page(&store, &k, &b, [2; 32], vec![entry(&newest, 2)], 2);
    store
        .mailbox_commit_page(&req, &res, chrono_time())
        .unwrap();
    assert_eq!(count(&store, "mailbox_fetch"), 3);
}

#[test]
fn signed_storage_and_sql_applied_flag_cannot_create_ack_without_application_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k = Keypair::generate_ed25519();
    let record = record(&a, &b, 1);
    let key = discover(&store, &k, &b, &record);
    store
        .mailbox_save_fetched(&key, record, chrono_time())
        .unwrap();
    store
        .conn
        .execute_batch("UPDATE mailbox_fetch SET state='applied';")
        .unwrap();
    assert!(store
        .mailbox_ack_committed_fetch(&key, &b, chrono_time())
        .is_err());
    assert_eq!(count(&store, "mailbox_ack_intents"), 0);
    assert_eq!(count(&store, "mailbox_fetch"), 1);
}

#[test]
fn application_commit_ack_intent_and_fetch_removal_recover_from_every_write_and_commit_fault() {
    for fault in ["ACK", "DELETE", "COMMIT"] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let k = Keypair::generate_ed25519();
        let record = record(&a, &b, 1);
        let key = discover(&store, &k, &b, &record);
        store
            .mailbox_save_fetched(&key, record.clone(), chrono_time())
            .unwrap();
        let envelope = ProtocolMessage::from_bytes(&record.wire).unwrap();
        let payload = EncryptedPayload::from_bytes(&envelope.payload)
            .unwrap()
            .to_bytes()
            .unwrap();
        store
            .commit_received_dm(
                &record.sender,
                &record.recipient,
                &payload,
                b"committed once",
                None,
                None,
                envelope.timestamp + envelope.ttl,
            )
            .unwrap();
        if fault == "COMMIT" {
            store.conn.execute_batch("CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER fault AFTER DELETE ON mailbox_fetch BEGIN INSERT INTO child VALUES(1);END;").unwrap();
        } else {
            let (op, table) = if fault == "ACK" {
                ("INSERT", "mailbox_ack_intents")
            } else {
                ("DELETE", "mailbox_fetch")
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        assert!(
            store
                .mailbox_ack_committed_fetch(&key, &b, chrono_time())
                .is_err(),
            "{fault}"
        );
        assert_eq!(count(&store, "messages"), 1);
        assert_eq!(count(&store, "mailbox_fetch"), 1);
        assert_eq!(count(&store, "mailbox_ack_intents"), 0);
        store.conn.execute_batch("DROP TRIGGER fault;").unwrap();
        drop(store);
        let store = open(&dir);
        store
            .mailbox_ack_committed_fetch(&key, &b, chrono_time())
            .unwrap();
        assert_eq!(count(&store, "mailbox_fetch"), 0);
        let task = store
            .mailbox_due_acks(&record.recipient, chrono_time(), 128)
            .unwrap()
            .remove(0);
        task.ack.verify(&record).unwrap();
        assert!(store.mailbox_ack_attempt(&task, chrono_time()).unwrap());
        drop(store);
        let store = open(&dir);
        let next: i64 = store
            .conn
            .query_row("SELECT next_attempt FROM mailbox_ack_intents", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(store
            .mailbox_due_acks(&record.recipient, chrono_time(), 128)
            .unwrap()
            .is_empty());
        let task = store
            .mailbox_due_acks(&record.recipient, next, 128)
            .unwrap()
            .remove(0);
        task.ack.verify(&record).unwrap();
        store.mailbox_ack_stored(&task).unwrap();
        assert_eq!(count(&store, "mailbox_ack_intents"), 0);
    }
}

#[test]
fn provisional_empty_fetch_table_upgrades_but_unknown_nonempty_data_is_preserved() {
    for occupied in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store.conn.execute_batch("DROP TABLE mailbox_fetch; CREATE TABLE mailbox_fetch (keeper_tag BLOB,db_epoch BLOB,sequence INTEGER,expires_at INTEGER,next_attempt INTEGER,attempts INTEGER,state TEXT,body BLOB,PRIMARY KEY(keeper_tag,db_epoch,sequence));").unwrap();
        if occupied {
            store.conn.execute_batch("INSERT INTO mailbox_fetch VALUES(X'01',zeroblob(32),1,9999999999,0,0,'pending',X'1234');").unwrap();
        }
        drop(store);
        let result = MessageStore::open(dir.path(), [98; 32]);
        if occupied {
            assert!(result.is_err());
            let db = Connection::open(dir.path().join("messages.db")).unwrap();
            let blob: Vec<u8> = db
                .query_row("SELECT body FROM mailbox_fetch", [], |r| r.get(0))
                .unwrap();
            assert_eq!(blob, [0x12, 0x34]);
        } else {
            let store = result.unwrap();
            let has: bool = store.conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('mailbox_fetch') WHERE name='record_tag')",[],|r|r.get(0)).unwrap();
            assert!(has);
        }
    }
}

#[test]
fn two_day_sender_absence_keeper_restart_fetch_restart_and_original_expiry_use_controlled_clock() {
    use crate::storage::KeeperStore;
    let dir = tempfile::tempdir().unwrap();
    let keeper_dir = tempfile::tempdir().unwrap();
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let k = Keypair::generate_ed25519();
    let start = chrono_time();
    let later = start + 48 * 3600;
    let original = record_at(&a, &b, 1, start, 7 * 24 * 3600);
    let mut keeper =
        KeeperStore::open(keeper_dir.path(), [93; 32], k.public().to_peer_id()).unwrap();
    let put = MailboxRequest::new(
        k.public().to_peer_id().to_bytes(),
        RequestBody::Put {
            record: original.clone(),
        },
        &a,
        start,
    )
    .unwrap();
    keeper
        .handle(&put, a.public().to_peer_id(), &k, start)
        .unwrap()
        .verify(&put, &put.keeper, start)
        .unwrap();
    drop(a); // no publisher is needed for discovery, fetch or a recipient ACK
    drop(keeper);
    let mut keeper =
        KeeperStore::open(keeper_dir.path(), [93; 32], k.public().to_peer_id()).unwrap();
    let store = open(&dir);
    let list = MailboxRequest::new(
        k.public().to_peer_id().to_bytes(),
        RequestBody::List {
            recipient: b.public().to_peer_id().to_bytes(),
            after: 0,
            upper: None,
            limit: 128,
        },
        &b,
        later,
    )
    .unwrap();
    let page = keeper
        .handle(&list, b.public().to_peer_id(), &k, later)
        .unwrap();
    store.mailbox_commit_page(&list, &page, later).unwrap();
    drop(store);
    let store = open(&dir);
    let task = store
        .mailbox_due_fetches(&original.recipient, later, 16)
        .unwrap()
        .remove(0);
    let get = MailboxRequest::new(
        list.keeper.clone(),
        RequestBody::Get {
            locator: task.entry.locator(&original.recipient),
        },
        &b,
        later,
    )
    .unwrap();
    let response = keeper
        .handle(&get, b.public().to_peer_id(), &k, later)
        .unwrap();
    response.verify(&get, &list.keeper, later).unwrap();
    let ResponseBody::Record { record } = response.body else {
        panic!("record missing after 48h")
    };
    assert_eq!(record, original);
    store
        .mailbox_save_fetched(&task.key, record, later)
        .unwrap();
    drop(store);
    let store = open(&dir);
    let task = store
        .mailbox_due_fetches(&original.recipient, later, 16)
        .unwrap()
        .remove(0);
    assert_eq!(task.record.as_ref().unwrap(), &original);
    assert!(store
        .mailbox_ack_committed_fetch(&task.key, &b, later)
        .is_err());
    let envelope = ProtocolMessage::from_bytes(&original.wire).unwrap();
    let payload = EncryptedPayload::from_bytes(&envelope.payload)
        .unwrap()
        .to_bytes()
        .unwrap();
    store
        .commit_received_dm(
            &original.sender,
            &original.recipient,
            &payload,
            b"accepted by application",
            None,
            None,
            original.expires_at,
        )
        .unwrap();
    store
        .mailbox_ack_committed_fetch(&task.key, &b, later)
        .unwrap();
    let ack = store
        .mailbox_due_acks(&original.recipient, later, 16)
        .unwrap()
        .remove(0);
    let req = MailboxRequest::new(
        list.keeper.clone(),
        RequestBody::Ack {
            ack: ack.ack.clone(),
        },
        &b,
        later,
    )
    .unwrap();
    let res = keeper
        .handle(&req, b.public().to_peer_id(), &k, later)
        .unwrap();
    res.verify(&req, &list.keeper, later).unwrap();
    assert!(matches!(res.body, ResponseBody::AckStored { .. }));
    assert!(original.validate(original.expires_at, None).is_err());
    store.mailbox_cleanup(original.expires_at).unwrap();
    assert!(store
        .mailbox_due_acks(&original.recipient, original.expires_at, 16)
        .unwrap()
        .is_empty());
    assert_eq!(count(&store, "mailbox_fetch"), 0);
    assert_eq!(count(&store, "messages"), 1);
}
