use super::*;
use crate::core::Identity;
use crate::protocol::voice::{VoiceCodec, MAX_PENDING_PER_SENDER, MAX_PENDING_TOTAL, PART_DATA};
use libp2p::PeerId;

fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [9; 32]).unwrap()
}
fn count(store: &MessageStore, what: &str) -> i64 {
    store
        .conn
        .query_row(&format!("SELECT count(*) FROM {what}"), [], |r| r.get(0))
        .unwrap()
}
fn recording(len: usize, seed: u8) -> Vec<u8> {
    let mut file: Vec<u8> = (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    file[..4].copy_from_slice(&[0x1a, 0x45, 0xdf, 0xa3]);
    file
}
fn week() -> i64 {
    chrono_time() + 7 * 24 * 3600
}
fn send(chat: VoiceChat, id: u8, bytes: &[u8]) -> VoiceSend {
    VoiceSend {
        chat,
        client_id: [id; 16],
        codec: VoiceCodec::OpusWebm,
        duration_ms: 41_500,
        bytes: bytes.to_vec(),
    }
}
fn info(id: u8, file: &[u8]) -> VoiceInfo {
    VoiceInfo::for_file([id; 16], VoiceCodec::OpusWebm, 41_500, file).unwrap()
}
/// One direct part, as it looks after the ratchet has opened it.
fn receive(store: &MessageStore, sender: &[u8], payload: &[u8], content: &[u8]) -> VoiceCommit {
    let key = Keypair::generate_ed25519();
    store
        .commit_received_voice(
            VoiceReceived {
                sender,
                recipient: b"me",
                payload,
                content,
                kind: KIND_VOICE_DM,
                state: Some(ReceiveState::Active(payload)),
                otpk_id: None,
                expires_at: week(),
            },
            &key,
        )
        .unwrap()
}
const PART: VoiceCommit = VoiceCommit::Stored {
    ready: false,
    group: None,
};
const READY: VoiceCommit = VoiceCommit::Stored {
    ready: true,
    group: None,
};
fn own_file(store: &MessageStore) -> i64 {
    store
        .conn
        .query_row("SELECT max(id) FROM voice_files", [], |r| r.get(0))
        .unwrap()
}
fn state(store: &MessageStore) -> VoiceDeliveryState {
    store
        .voice_delivery_of(own_file(store))
        .unwrap()
        .unwrap()
        .state
}

#[test]
fn migration_keeps_queue_ids_rows_and_the_next_free_id() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let first = store.queue_dm(b"me", b"bob", b"waiting text", 600).unwrap();
    let last = store.queue_dm(b"me", b"bob", b"delivered", 600).unwrap();
    store.acknowledge_outbox_dm(last).unwrap();
    let before = store.outbox_get_for(b"bob").unwrap();
    // The exact schema 10 layout.
    store
        .conn
        .execute_batch(
            "DROP TRIGGER voice_history_deleted; DROP TRIGGER voice_group_history_deleted;
             DROP TABLE voice_outbox; DROP TABLE voice_targets; DROP TABLE voice_chunks;
             DROP TABLE voice_files; DROP TABLE voice_caps; DROP TABLE voice_chain_use;
             ALTER TABLE mailbox_fetch DROP COLUMN bulk; ALTER TABLE mailbox_fetch DROP COLUMN sender_tag;
             CREATE TABLE old (id INTEGER PRIMARY KEY AUTOINCREMENT, peer_id BLOB NOT NULL,
                ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL, ttl INTEGER NOT NULL,
                is_wire_bytes INTEGER NOT NULL DEFAULT 0,
                kind INTEGER NOT NULL DEFAULT 0 CHECK(kind BETWEEN 0 AND 2), establishment_suite BLOB);
             INSERT INTO old SELECT id,peer_id,ciphertext,created_at,ttl,is_wire_bytes,kind,establishment_suite FROM outbox;
             DROP TABLE outbox; ALTER TABLE old RENAME TO outbox;
             DELETE FROM sqlite_sequence WHERE name IN ('old','outbox');
             INSERT INTO sqlite_sequence(name,seq) VALUES('outbox',2);
             CREATE INDEX idx_outbox_peer ON outbox(peer_id);
             CREATE VIEW voice_files AS SELECT 1; PRAGMA user_version=10;",
        )
        .unwrap();
    drop(store);
    let path = dir.path().join("messages.db");
    // A wrong key must not change the file at all.
    let bytes = std::fs::read(&path).unwrap();
    assert!(MessageStore::open(dir.path(), [1; 32]).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // A failure in the middle leaves schema 10 and the queue as they were.
    assert!(MessageStore::open(dir.path(), [9; 32]).is_err());
    let raw = Connection::open(&path).unwrap();
    let version: i64 = raw
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    let sql: String = raw
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name='outbox'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 10);
    assert!(sql.contains("BETWEEN 0 AND 2"));
    raw.execute_batch("DROP VIEW voice_files;").unwrap();
    drop(raw);
    for _ in 0..2 {
        let store = open(&dir);
        assert_eq!(store.outbox_get_for(b"bob").unwrap(), before);
        assert_eq!(store.outbox_kind(first).unwrap(), 0);
    }
    let store = open(&dir);
    let next = store.queue_dm(b"me", b"bob", b"new", 600).unwrap();
    assert_eq!(next, last + 1, "an id of a delivered message was reused");
    assert_eq!(
        store.delivery_for_outbox(last).unwrap().unwrap().state,
        delivery::DeliveryState::Acknowledged
    );
}

#[test]
fn a_profile_with_only_voice_refuses_a_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(1000, 1);
    let parts = info(1, &recording(PART_DATA + 1, 1));
    let frame = parts.encode_part(&recording(PART_DATA + 1, 1), 0).unwrap();
    drop(file);
    assert_eq!(receive(&store, b"bob", b"p", &frame), PART);
    store
        .conn
        .execute_batch("DELETE FROM dek_fingerprint; DELETE FROM ratchet_sessions;")
        .unwrap();
    drop(store);
    assert!(MessageStore::open(dir.path(), [1; 32]).is_err());
    open(&dir);
}

#[test]
fn queueing_is_idempotent_by_chat_client_id_and_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = PeerId::random();
    let file = recording(PART_DATA + 100, 1);
    let voice = send(VoiceChat::Direct(bob), 1, &file);
    let (history, new) = store.voice_queue(b"me", &voice, week()).unwrap();
    assert!(new);
    // The label may differ, the first one stays.
    let mut again = send(VoiceChat::Direct(bob), 1, &file);
    again.duration_ms = 40_000;
    assert_eq!(
        store.voice_queue(b"me", &again, week()).unwrap(),
        (history, false)
    );
    let other = send(VoiceChat::Direct(bob), 1, &recording(PART_DATA + 100, 2));
    assert!(store.voice_queue(b"me", &other, week()).is_err());
    assert_eq!(count(&store, "voice_files"), 1);
    // The same id in another chat is another recording.
    let elsewhere = send(VoiceChat::Direct(PeerId::random()), 1, &file);
    assert!(store.voice_queue(b"me", &elsewhere, week()).unwrap().1);

    let row = &store.get_conversation(b"me", &bob.to_bytes(), 10).unwrap()[0];
    assert_eq!(row.id, history);
    assert_eq!(
        String::from_utf8(row.ciphertext.clone()).unwrap(),
        "Голосовое сообщение (0:42)"
    );
    let dto = store.voice_for_history(false, history).unwrap().unwrap();
    assert!(dto.ready && dto.duration_ms == 41_500);
    assert_eq!(dto.mime, "audio/webm;codecs=opus");
    let delivery = dto.delivery.unwrap();
    assert_eq!(delivery.state, VoiceDeliveryState::WaitingPeer);
    assert_eq!((delivery.total_parts, delivery.recipients), (2, 1));
    let blob = store.voice_blob(dto.voice_id.parse().unwrap()).unwrap();
    assert!(blob.bytes == file);
    assert!(store.voice_blob(999).is_err());
    assert!(store.voice_for_history(true, history).unwrap().is_none());
}

#[test]
fn no_audio_is_readable_in_the_database_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let mut file = recording(5000, 1);
    file[1000..1032].copy_from_slice(b"VERY-RECOGNISABLE-AUDIO-FRAGMENT");
    store
        .voice_queue(
            b"me",
            &send(VoiceChat::Direct(PeerId::random()), 1, &file),
            week(),
        )
        .unwrap();
    drop(store);
    let raw = std::fs::read(dir.path().join("messages.db")).unwrap();
    for needle in [&b"VERY-RECOGNISABLE-AUDIO"[..], b"MEVP"] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle));
    }
}

#[test]
fn parts_assemble_in_any_order_across_a_restart_and_only_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let file = recording(2 * PART_DATA + 500, 1);
    let voice = info(1, &file);
    let frame = |i| voice.encode_part(&file, i).unwrap();
    assert_eq!(receive(&store, b"bob", b"w2", &frame(2)), PART);
    drop(store);
    store = open(&dir);
    assert_eq!(receive(&store, b"bob", b"w0", &frame(0)), PART);
    // The same wire again, then the same part in a new wire.
    assert_eq!(
        receive(&store, b"bob", b"w0", &frame(0)),
        VoiceCommit::Duplicate
    );
    assert_eq!(receive(&store, b"bob", b"w0-again", &frame(0)), PART);
    assert!(store.has_dm_receipt(b"bob", b"me", b"w0-again").unwrap());
    assert_eq!(count(&store, "messages"), 0, "shown before it is complete");
    assert!(store.voice_blob(own_file(&store)).is_err());
    assert_eq!(receive(&store, b"bob", b"w1", &frame(1)), READY);
    assert_eq!(store.load_session(b"bob").unwrap().unwrap(), b"w1");
    // After completion nothing appears twice.
    assert_eq!(receive(&store, b"bob", b"w3", &frame(1)), PART);
    assert_eq!(count(&store, "messages"), 1);
    drop(store);
    let store = open(&dir);
    let row = &store.get_conversation(b"me", b"bob", 10).unwrap()[0];
    let dto = store.voice_for_history(false, row.id).unwrap().unwrap();
    assert!(dto.ready && dto.delivery.is_none());
    let blob = store.voice_blob(dto.voice_id.parse().unwrap()).unwrap();
    assert!(blob.bytes == file);
}

#[test]
fn a_damaged_recording_is_refused_without_receipt_history_or_ratchet_step() {
    let file = recording(PART_DATA + 500, 1);
    let mut changed = file.clone();
    changed[PART_DATA + 7] ^= 1;
    let mut not_webm = file.clone();
    not_webm[0] = 0;
    let mut hash_of_not_webm = info(1, &file);
    hash_of_not_webm.sha256 = <sha2::Sha256 as sha2::Digest>::digest(&not_webm).into();
    for (voice, sent) in [(info(1, &file), changed), (hash_of_not_webm, not_webm)] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let frame = |i| voice.encode_part(&sent, i).unwrap();
        assert_eq!(receive(&store, b"bob", b"w0", &frame(0)), PART);
        for _ in 0..2 {
            assert_eq!(
                receive(&store, b"bob", b"w1", &frame(1)),
                VoiceCommit::Invalid
            );
        }
        // The refusal is remembered for the parts that looked fine as well.
        assert_eq!(
            receive(&store, b"bob", b"w0-new", &frame(0)),
            VoiceCommit::Invalid
        );
        assert!(!store.has_dm_receipt(b"bob", b"me", b"w1").unwrap());
        assert_eq!(store.load_session(b"bob").unwrap().unwrap(), b"w0");
        assert_eq!(count(&store, "messages"), 0);
        assert_eq!(count(&store, "voice_chunks"), 0);
        let good = recording(100, 3);
        let part = info(2, &good).encode_part(&good, 0).unwrap();
        assert_eq!(receive(&store, b"bob", b"w2", &part), READY);
        // A one-part damaged recording leaves nothing behind.
        let mut bad = part.clone();
        bad[100] ^= 1;
        bad[22] ^= 1;
        assert_eq!(receive(&store, b"bob", b"w3", &bad), VoiceCommit::Invalid);
        assert_eq!(count(&store, "voice_files"), 2);
    }
}

#[test]
fn conflicting_parts_of_one_voice_id_never_replace_the_first_ones() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(PART_DATA + 500, 1);
    let voice = info(1, &file);
    assert_eq!(
        receive(&store, b"bob", b"w0", &voice.encode_part(&file, 0).unwrap()),
        PART
    );
    let other = recording(PART_DATA + 500, 2);
    let conflicting = [
        info(1, &other),
        info(1, &recording(PART_DATA + 501, 1)),
        VoiceInfo {
            duration_ms: 1,
            ..voice
        },
        VoiceInfo {
            codec: VoiceCodec::OpusOgg,
            ..voice
        },
    ];
    for (i, info) in conflicting.iter().enumerate() {
        let data = vec![0; info.part_len(1).unwrap()];
        let frame = info.encode_frame(1, &data).unwrap();
        let wire = [b'c', i as u8];
        assert_eq!(receive(&store, b"bob", &wire, &frame), VoiceCommit::Invalid);
        assert!(!store.has_dm_receipt(b"bob", b"me", &wire).unwrap());
    }
    // Same description, other audio: the first copy stays.
    let replaced = voice.encode_frame(0, &other[..PART_DATA]).unwrap();
    assert_eq!(receive(&store, b"bob", b"w0b", &replaced), PART);
    // Another sender may use the same voice_id for its own recording.
    let theirs = info(1, &other);
    assert_eq!(
        receive(
            &store,
            b"eve",
            b"e0",
            &theirs.encode_part(&other, 0).unwrap()
        ),
        PART
    );
    assert_eq!(
        receive(&store, b"bob", b"w1", &voice.encode_part(&file, 1).unwrap()),
        READY
    );
    let row = &store.get_conversation(b"me", b"bob", 10).unwrap()[0];
    let dto = store.voice_for_history(false, row.id).unwrap().unwrap();
    let blob = store.voice_blob(dto.voice_id.parse().unwrap()).unwrap();
    assert!(blob.bytes == file);
}

#[test]
fn a_flood_of_unfinished_recordings_is_bounded_and_does_not_block_others() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(PART_DATA + 500, 1);
    let first = |id| info(id, &file).encode_part(&file, 0).unwrap();
    let senders = MAX_PENDING_TOTAL / MAX_PENDING_PER_SENDER;
    for sender in 0..senders as u8 {
        store
            .add_contact(&[sender], &[sender], Some("known"))
            .unwrap();
        for id in 0..MAX_PENDING_PER_SENDER as u8 {
            assert_eq!(receive(&store, &[sender], &[sender, id], &first(id)), PART);
        }
        assert_eq!(
            receive(&store, &[sender], &[sender, 99], &first(99)),
            VoiceCommit::Busy
        );
        assert!(!store
            .has_dm_receipt(&[sender], b"me", &[sender, 99])
            .unwrap());
    }
    let before = count(&store, "voice_files");
    assert_eq!(receive(&store, b"new", b"n0", &first(1)), VoiceCommit::Busy);
    assert_eq!(count(&store, "voice_files"), before);
    assert_eq!(store.load_session(b"new").unwrap(), None);
    // Complete recordings and unfinished ones still make progress.
    let short = recording(100, 1);
    let one = info(7, &short).encode_part(&short, 0).unwrap();
    assert_eq!(receive(&store, b"new", b"n1", &one), READY);
    let second = info(0, &file).encode_part(&file, 1).unwrap();
    assert_eq!(receive(&store, &[0], b"last", &second), READY);
    assert_eq!(receive(&store, b"new", b"n0", &first(1)), PART);
    // Abandoned recordings free their places when they expire.
    store
        .conn
        .execute(
            "UPDATE voice_files SET expires_at=1 WHERE state='partial'",
            [],
        )
        .unwrap();
    assert_eq!(receive(&store, &[1], b"after", &first(50)), PART);
    store.cleanup_expired().unwrap();
    assert_eq!(count(&store, "voice_files WHERE state='partial'"), 1);
    assert_eq!(count(&store, "voice_chunks"), 4);
}

#[test]
fn refused_recordings_do_not_accumulate() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(PART_DATA + 500, 1);
    for id in 0..40 {
        let voice = VoiceInfo {
            sha256: [id; 32],
            ..info(id, &file)
        };
        receive(
            &store,
            b"eve",
            &[id, 0],
            &voice.encode_part(&file, 0).unwrap(),
        );
        assert_eq!(
            receive(
                &store,
                b"eve",
                &[id, 1],
                &voice.encode_part(&file, 1).unwrap()
            ),
            VoiceCommit::Invalid
        );
    }
    assert_eq!(count(&store, "voice_files"), MAX_REJECTED_PER_SENDER);
    assert_eq!(count(&store, "voice_chunks"), 0);
}

#[test]
fn the_256_mib_limit_counts_reservations_and_stops_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(PART_DATA + 500, 1);
    let voice = info(1, &file);
    assert_eq!(
        receive(&store, b"bob", b"w0", &voice.encode_part(&file, 0).unwrap()),
        PART
    );
    let reserved: i64 = store
        .conn
        .query_row("SELECT size FROM voice_files", [], |r| r.get(0))
        .unwrap();
    assert_eq!(reserved as usize, voice.stored_len(), "whole file reserved");
    store
        .conn
        .execute(
            "UPDATE voice_files SET size=?1",
            [wire::MAX_STORED_BYTES as i64],
        )
        .unwrap();
    let short = recording(100, 1);
    let one = info(2, &short).encode_part(&short, 0).unwrap();
    assert_eq!(receive(&store, b"eve", b"e0", &one), VoiceCommit::Busy);
    let own = send(VoiceChat::Direct(PeerId::random()), 3, &short);
    assert!(store.voice_queue(b"me", &own, week()).is_err());
    assert_eq!(count(&store, "messages"), 0);
    // What has been accepted can still be finished.
    assert_eq!(
        receive(&store, b"bob", b"w1", &voice.encode_part(&file, 1).unwrap()),
        READY
    );
}

#[test]
fn the_last_part_commits_everything_or_nothing() {
    let file = recording(PART_DATA + 500, 1);
    let voice = info(1, &file);
    for table in [
        "voice_chunks",
        "messages",
        "dm_receipts",
        "ratchet_sessions",
        "contacts",
        "voice_caps",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        receive(&store, b"bob", b"w0", &voice.encode_part(&file, 0).unwrap());
        // Make the last part write every one of these tables.
        store
            .conn
            .execute_batch(&format!(
                "DELETE FROM contacts; DELETE FROM voice_caps; DELETE FROM ratchet_sessions;
                 CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'injected'); END;"
            ))
            .unwrap();
        let key = Keypair::generate_ed25519();
        let last = voice.encode_part(&file, 1).unwrap();
        let commit = |store: &MessageStore| {
            store.commit_received_voice(
                VoiceReceived {
                    sender: b"bob",
                    recipient: b"me",
                    payload: b"w1",
                    content: &last,
                    kind: KIND_VOICE_DM,
                    state: Some(ReceiveState::Active(b"new")),
                    otpk_id: None,
                    expires_at: week(),
                },
                &key,
            )
        };
        assert!(commit(&store).is_err(), "{table}");
        assert_eq!(count(&store, "voice_chunks"), 1, "{table}");
        assert_eq!(count(&store, "messages"), 0, "{table}");
        assert!(!store.has_dm_receipt(b"bob", b"me", b"w1").unwrap());
        assert_eq!(store.load_session(b"bob").unwrap(), None, "{table}");
        store.conn.execute_batch("DROP TRIGGER fail_write").unwrap();
        assert_eq!(commit(&store).unwrap(), READY, "{table}");
    }
}

fn prepare(store: &MessageStore, t: &VoiceTarget, index: u16) -> i64 {
    let key = Keypair::generate_ed25519();
    let row = store.voice_enqueue_part(t, index, b"me", &key).unwrap();
    let wire = format!("wire {index}");
    store
        .prepare_outbox_dm(row.outbox_id, &t.peer, wire.as_bytes(), b"state")
        .unwrap();
    row.outbox_id
}
fn due(store: &MessageStore) -> Vec<VoiceTarget> {
    store.voice_due_targets(chrono_time(), 0).unwrap()
}

#[test]
fn delivery_goes_part_by_part_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let bob = PeerId::random();
    let file = recording(2 * PART_DATA + 1, 1);
    store
        .voice_queue(b"me", &send(VoiceChat::Direct(bob), 1, &file), week())
        .unwrap();
    assert!(due(&store).is_empty(), "support is not known yet");
    assert_eq!(state(&store), VoiceDeliveryState::WaitingPeer);
    assert!(store.voice_wants_connection(&bob.to_bytes()).unwrap());
    assert!(store.voice_set_capability(&bob.to_bytes(), true).unwrap());
    assert_eq!(state(&store), VoiceDeliveryState::Sending);
    for index in 0..3 {
        let target = due(&store).remove(0);
        let id = prepare(&store, &target, index);
        let digest = store.voice_part_digest(&target, index).unwrap();
        assert_eq!(count(&store, "outbox"), 1, "only one part is queued");
        // Voice is invisible to the text queue and the bulk mailbox import.
        assert!(store.outbox_get_for(&bob.to_bytes()).unwrap().is_empty());
        assert_eq!(store.mailbox_import_prepared(32, chrono_time()).unwrap(), 0);
        drop(store);
        store = open(&dir);
        let target = due(&store).remove(0);
        assert_eq!(
            store
                .voice_part_row(&target, index)
                .unwrap()
                .unwrap()
                .outbox_id,
            id
        );
        assert_eq!(store.voice_part_digest(&target, index).unwrap(), digest);
        assert!(digest.is_some());
        let (wire, prepared) = store.voice_outbox_content(id).unwrap();
        assert!(prepared && wire == format!("wire {index}").as_bytes());
        if index == 1 {
            store.voice_mark_stored(id, chrono_time()).unwrap();
            assert_eq!(due(&store)[0].stored, 0b10);
        }
        store.acknowledge_outbox_dm(id).unwrap();
        store.acknowledge_outbox_dm(id).unwrap();
        let delivery = store.voice_delivery_of(own_file(&store)).unwrap().unwrap();
        assert_eq!(delivery.sent_parts, u32::from(index) + 1);
    }
    assert_eq!(state(&store), VoiceDeliveryState::Acknowledged);
    assert!(!store.voice_wants_connection(&bob.to_bytes()).unwrap());
    for table in ["outbox", "dm_deliveries", "voice_outbox", "mailbox_jobs"] {
        assert_eq!(count(&store, table), 0, "{table}");
    }
    assert!(store.voice_retry(own_file(&store)).is_err());
}

#[test]
fn keeper_failure_retry_and_expiry_have_their_own_states() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = PeerId::random().to_bytes();
    store.voice_set_capability(&bob, true).unwrap();
    store
        .voice_queue(
            b"me",
            &send(
                VoiceChat::Direct(PeerId::from_bytes(&bob).unwrap()),
                1,
                &recording(100, 1),
            ),
            week(),
        )
        .unwrap();
    let target = due(&store).remove(0);
    let id = prepare(&store, &target, 0);
    let now = chrono_time();
    let (wire, _) = store.voice_outbox_content(id).unwrap();
    let job = store
        .conn
        .query_row("SELECT count(*) FROM mailbox_jobs", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap();
    assert_eq!((job, wire.as_slice()), (0, &b"wire 0"[..]));
    store.voice_mark_stored(id, 100).unwrap();
    assert_eq!(state(&store), VoiceDeliveryState::InMailbox);
    // One keeper has confirmed the record: only the other one may still get it,
    // and the text machinery, which repeats its uploads, never touches it.
    store
        .conn
        .execute_batch(&format!(
            "INSERT INTO mailbox_jobs(id,source_kind,source_id,wire_tag,body,state,attempts,next_attempt,expires_at)
             VALUES(7,0,{id},X'00',X'00','queued',0,0,{});",
            week()
        ))
        .unwrap();
    store
        .conn
        .execute(
            "INSERT INTO mailbox_replicas(job_id,keeper_tag,body) VALUES(7,?1,X'00')",
            [store.repair_index(b"mailbox-v2-keeper", b"first")],
        )
        .unwrap();
    assert!(store
        .voice_missing_replica(b"first", now)
        .unwrap()
        .is_none());
    let missing = store.voice_missing_replica(b"second", now).unwrap();
    assert_eq!(missing.unwrap().job_id, 7);
    assert_eq!(store.voice_next_poll(now).unwrap().unwrap().job_id, 7);
    let key = Keypair::generate_ed25519();
    assert!(store.mailbox_jobs_due(&key, now, 16).unwrap().is_empty());
    assert!(due(&store).is_empty());
    let stale = store.voice_due_targets(chrono_time(), 100).unwrap();
    assert_eq!(stale[0].stale, 1);
    store
        .voice_fail(target.file_id, &bob, "voice_requires_resend")
        .unwrap();
    let failed = store.voice_delivery_of(target.file_id).unwrap().unwrap();
    assert_eq!(failed.state, VoiceDeliveryState::Failed);
    assert_eq!(failed.error_code.as_deref(), Some("voice_requires_resend"));
    assert_eq!(count(&store, "outbox"), 0);
    store.voice_retry(target.file_id).unwrap();
    assert_eq!(state(&store), VoiceDeliveryState::Sending);
    // A replaced session: the part is encrypted again from the stored frame.
    let id = prepare(&store, &target, 0);
    store
        .delivery_rejected(id, crate::network::RejectionReason::SessionReplaced)
        .unwrap();
    assert_eq!(store.voice_reset_stale().unwrap(), 1);
    assert_eq!(store.voice_part_row(&target, 0).unwrap(), None);
    assert_ne!(prepare(&store, &target, 0), id);
    assert_eq!(store.voice_reset_stale().unwrap(), 0);
    store
        .conn
        .execute("UPDATE voice_files SET expires_at=1", [])
        .unwrap();
    assert_eq!(state(&store), VoiceDeliveryState::Expired);
    assert!(store.voice_retry(target.file_id).is_err());
    assert!(store.voice_blob(target.file_id).is_err());
    store.cleanup_expired().unwrap();
    for table in ["voice_files", "voice_chunks", "voice_targets", "outbox"] {
        assert_eq!(count(&store, table), 0, "{table}");
    }
}

#[test]
fn an_old_client_gets_exactly_one_stub_per_recording() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(&dir);
    let bob = PeerId::random();
    let file = recording(100, 1);
    let first = send(VoiceChat::Direct(bob), 1, &file);
    store.voice_queue(b"me", &first, week()).unwrap();
    assert!(store.voice_set_capability(&bob.to_bytes(), false).unwrap());
    for _ in 0..2 {
        drop(store);
        store = open(&dir);
        store.voice_set_capability(&bob.to_bytes(), false).unwrap();
        store.voice_queue(b"me", &first, week()).unwrap();
        let queued = store.outbox_get_for(&bob.to_bytes()).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(
            String::from_utf8(queued[0].1.clone()).unwrap(),
            "Голосовое сообщение (0:42). Чтобы его прослушать, обновите ME55."
        );
    }
    assert_eq!(state(&store), VoiceDeliveryState::NeedsUpdate);
    let stub = store.outbox_get_for(&bob.to_bytes()).unwrap()[0].0;
    store.acknowledge_outbox_dm(stub).unwrap();
    assert_eq!(state(&store), VoiceDeliveryState::NeedsUpdate);
    let failed = own_file(&store);
    store
        .voice_fail(failed, &bob.to_bytes(), "invalid_content")
        .unwrap();
    store.voice_retry(failed).unwrap();
    store.voice_set_capability(&bob.to_bytes(), false).unwrap();
    assert!(store.outbox_get_for(&bob.to_bytes()).unwrap().is_empty());
    // A second recording gets its own stub at once.
    store
        .voice_queue(b"me", &send(VoiceChat::Direct(bob), 2, &file), week())
        .unwrap();
    assert_eq!(store.outbox_get_for(&bob.to_bytes()).unwrap().len(), 1);
    assert_eq!(
        count(&store, "messages"),
        2,
        "the stub is not in our history"
    );
    // After an update both recordings go out.
    store.voice_set_capability(&bob.to_bytes(), true).unwrap();
    assert_eq!(due(&store).len(), 2);
}

#[test]
fn deleting_a_contact_removes_its_recordings_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = PeerId::random();
    let peer = bob.to_bytes();
    let file = recording(PART_DATA + 500, 1);
    store.voice_set_capability(&peer, true).unwrap();
    store
        .voice_queue(b"me", &send(VoiceChat::Direct(bob), 1, &file), week())
        .unwrap();
    let target = due(&store).remove(0);
    prepare(&store, &target, 0);
    let half = info(1, &file).encode_part(&file, 0).unwrap();
    assert_eq!(receive(&store, &peer, b"w0", &half), PART);
    let short = recording(100, 1);
    let one = info(2, &short).encode_part(&short, 0).unwrap();
    assert_eq!(receive(&store, &peer, b"w1", &one), READY);
    assert_eq!(receive(&store, b"eve", b"w2", &one), READY);
    store
        .conn
        .execute_batch("CREATE TRIGGER fail_delete BEFORE DELETE ON messages BEGIN SELECT RAISE(ABORT,'injected'); END;")
        .unwrap();
    assert!(store.delete_contact(&peer).is_err());
    assert_eq!(count(&store, "voice_files"), 4);
    assert_eq!(count(&store, "voice_chunks"), 5);
    store
        .conn
        .execute_batch("DROP TRIGGER fail_delete")
        .unwrap();
    store.delete_contact(&peer).unwrap();
    assert_eq!(
        count(&store, "voice_files WHERE state='ready'"),
        1,
        "another contact's voice stays"
    );
    // The mark that refuses the rest of the unfinished one, without its audio.
    assert_eq!(
        count(&store, "voice_files WHERE state='rejected' AND size=0"),
        1
    );
    assert_eq!(count(&store, "voice_files"), 2);
    assert_eq!(count(&store, "voice_chunks"), 1);
    for table in ["voice_targets", "voice_outbox", "outbox", "dm_deliveries"] {
        assert_eq!(count(&store, table), 0, "{table}");
    }
}

#[test]
fn deleting_a_contact_keeps_an_unconfirmed_session_opening_but_not_the_audio() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = PeerId::random();
    let peer = bob.to_bytes();
    store.voice_set_capability(&peer, true).unwrap();
    let file = recording(PART_DATA + 500, 1);
    store
        .voice_queue(b"me", &send(VoiceChat::Direct(bob), 1, &file), week())
        .unwrap();
    let id = prepare(&store, &due(&store).remove(0), 0);
    store
        .conn
        .execute(
            "INSERT INTO group_bootstrap_lane(peer_tag,outbox_id,ready) VALUES(?1,?2,0)",
            params![outbox_peer_tag(&store.dek, &peer), id],
        )
        .unwrap();
    store.delete_contact(&peer).unwrap();
    assert_eq!(count(&store, "messages"), 0);
    assert_eq!(count(&store, "voice_chunks"), 0);
    assert_eq!(store.voice_reset_stale().unwrap(), 0);
    let target = due(&store).remove(0);
    assert!(target.done(1) && !target.done(0));
    assert!(store.voice_outbox_content(id).unwrap().1);
    store.acknowledge_outbox_dm(id).unwrap();
    assert_eq!(count(&store, "voice_files"), 0);
    assert!(store.bootstrap_lane_ready(&peer).unwrap());
}

struct Crew {
    group: GroupId,
    alice: Identity,
    bob: Identity,
    _dirs: [tempfile::TempDir; 2],
    a: MessageStore,
    b: MessageStore,
}
impl Crew {
    fn new() -> Self {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let (a, b) = (open(&dirs[0]), open(&dirs[1]));
        let group = [5; 32];
        let members = [
            alice.peer_id().to_bytes(),
            bob.peer_id().to_bytes(),
            PeerId::random().to_bytes(),
        ];
        for store in [&a, &b] {
            store
                .group_create_atomic(&group, "Горы", &members[0], &members, 0)
                .unwrap();
            for member in &members {
                store.voice_set_capability(member, true).unwrap();
            }
        }
        Self {
            group,
            alice,
            bob,
            _dirs: dirs,
            a,
            b,
        }
    }
    fn queue(&self, id: u8, file: &[u8]) -> i64 {
        let voice = send(VoiceChat::Group(self.group), id, file);
        let me = self.alice.peer_id().to_bytes();
        self.a.voice_queue(&me, &voice, week()).unwrap().0
    }
    fn target(&self, peer: &[u8]) -> VoiceTarget {
        let mut all = due(&self.a);
        all.retain(|t| t.peer == peer);
        all.remove(0)
    }
    fn body(&self, peer: &[u8], index: u16) -> Vec<u8> {
        let target = self.target(peer);
        let row = self
            .a
            .voice_enqueue_part(
                &target,
                index,
                &self.alice.peer_id().to_bytes(),
                self.alice.keypair(),
            )
            .unwrap();
        self.a.voice_outbox_content(row.outbox_id).unwrap().0
    }
    /// Hand Bob every queued text-lane row (keys and texts), in order.
    fn deliver_text(&self) {
        let peer = self.bob.peer_id().to_bytes();
        for (id, body, _) in self.a.outbox_get_for(&peer).unwrap() {
            let kind = self.a.outbox_kind(id).unwrap();
            self.b
                .commit_received_group(
                    GroupReceived {
                        sender: &self.alice.peer_id().to_bytes(),
                        recipient: &peer,
                        payload: &id.to_be_bytes(),
                        content: &body,
                        kind,
                        state: None,
                        otpk_id: None,
                        expires_at: week(),
                    },
                    self.bob.keypair(),
                )
                .unwrap();
            self.a.acknowledge_outbox_dm(id).unwrap();
        }
    }
    fn receive(&self, payload: &[u8], content: &[u8]) -> VoiceCommit {
        self.b
            .commit_received_voice(
                VoiceReceived {
                    sender: &self.alice.peer_id().to_bytes(),
                    recipient: &self.bob.peer_id().to_bytes(),
                    payload,
                    content,
                    kind: KIND_VOICE_GROUP,
                    state: Some(ReceiveState::Active(payload)),
                    otpk_id: None,
                    expires_at: week(),
                },
                self.bob.keypair(),
            )
            .unwrap()
    }
    fn chain_index(&self) -> (u64, u32) {
        let blob = self.a.my_sender_key_load(&self.group).unwrap().unwrap();
        let chain = crate::crypto::megolm::SenderChain::from_json(&blob).unwrap();
        (chain.gen(), chain.current_bundle().index)
    }
    fn text(&self, content: &[u8]) {
        let me = self.alice.peer_id().to_bytes();
        self.a
            .queue_group_message(&self.group, &me, content, self.alice.keypair(), week())
            .unwrap();
    }
}

#[test]
fn group_parts_are_encrypted_once_for_all_members_and_assemble() {
    let crew = Crew::new();
    let bob = crew.bob.peer_id().to_bytes();
    let file = recording(PART_DATA + 500, 1);
    let history = crew.queue(1, &file);
    let dto = crew.a.voice_for_history(true, history).unwrap().unwrap();
    let delivery = dto.delivery.unwrap();
    assert_eq!((delivery.recipients, delivery.total_parts), (2, 4));
    let third = due(&crew.a)
        .into_iter()
        .find(|t| t.peer != bob)
        .unwrap()
        .peer;
    let first = crew.body(&bob, 0);
    assert!(
        crew.body(&third, 0) == first,
        "one ciphertext for everybody"
    );
    assert_eq!(crew.chain_index().1, 2);
    // Without the key the part waits at the sender, outside the text buffer.
    assert!(!crew.a.voice_group_ready(&crew.group, &bob, true).unwrap());
    assert_eq!(crew.receive(b"g0", &first), VoiceCommit::Busy);
    assert_eq!(count(&crew.b, "group_dependencies"), 0);
    assert_eq!(count(&crew.b, "group_recovery_requests"), 1);
    crew.deliver_text();
    assert!(crew.a.voice_group_ready(&crew.group, &bob, true).unwrap());

    let stored = |ready| VoiceCommit::Stored {
        ready,
        group: Some(crew.group),
    };
    let second = crew.body(&bob, 1);
    assert_eq!(crew.receive(b"g1", &second), stored(false));
    // The same body in a new pair envelope: its chain key is already spent.
    assert_eq!(crew.receive(b"g1-again", &second), stored(false));
    assert_eq!(crew.receive(b"g0", &first), stored(true));
    let rows = crew.b.group_messages_get(&crew.group).unwrap();
    assert_eq!(rows.len(), 1);
    let dto = crew.b.voice_for_history(true, rows[0].id).unwrap().unwrap();
    let blob = crew.b.voice_blob(dto.voice_id.parse().unwrap()).unwrap();
    assert!(blob.bytes == file);
    // Not a member any more: refused, and nothing is written.
    crew.b
        .conn
        .execute(
            "DELETE FROM group_members WHERE peer_id=?1",
            [crew.alice.peer_id().to_bytes()],
        )
        .unwrap();
    assert_eq!(crew.receive(b"g2", &second), VoiceCommit::NotAuthorized);
}

#[test]
fn a_changed_group_key_re_encrypts_the_unsent_parts_only() {
    let crew = Crew::new();
    let bob = crew.bob.peer_id().to_bytes();
    let file = recording(PART_DATA + 500, 1);
    crew.queue(1, &file);
    let old = crew.body(&bob, 0);
    crew.deliver_text();
    let row = crew
        .a
        .voice_part_row(&crew.target(&bob), 0)
        .unwrap()
        .unwrap();
    assert!(matches!(
        crew.receive(b"g0", &old),
        VoiceCommit::Stored { ready: false, .. }
    ));
    crew.a.acknowledge_outbox_dm(row.outbox_id).unwrap();
    let before = crew.body(&bob, 1);
    for store in [&crew.a, &crew.b] {
        store.conn.execute("UPDATE groups SET epoch=1", []).unwrap();
    }
    assert!(crew.a.voice_reset_stale().unwrap() > 0);
    assert_eq!(crew.a.voice_reset_stale().unwrap(), 0);
    assert!(
        crew.target(&bob).done(0),
        "a confirmed part is not sent again"
    );
    let after = crew.body(&bob, 1);
    assert!(before != after);
    crew.deliver_text();
    assert!(matches!(
        crew.receive(b"g1", &after),
        VoiceCommit::Stored { ready: true, .. }
    ));
}

#[test]
fn the_sender_chain_is_rotated_before_an_old_client_would_lose_texts() {
    let crew = Crew::new();
    let file = recording(100, 1);
    let bob = crew.bob.peer_id().to_bytes();
    let use_up = |used: i64| {
        crew.a
            .conn
            .execute("UPDATE voice_chain_use SET used=?1", [used])
            .unwrap();
    };
    crew.queue(1, &file);
    crew.body(&bob, 0);
    crew.deliver_text();
    let gen = crew.chain_index().0;
    use_up(ROTATE_AFTER - 1);
    crew.text(b"still the same key");
    assert_eq!(crew.chain_index().0, gen);
    // An undelivered text of this generation postpones the rotation.
    use_up(ROTATE_AFTER);
    crew.text(b"waits for the first text");
    assert_eq!(crew.chain_index().0, gen);
    crew.a
        .conn
        .execute("UPDATE dm_deliveries SET state='acknowledged'", [])
        .unwrap();
    crew.text(b"new key");
    assert_eq!(crew.chain_index(), (gen + 1, 1));
    assert_eq!(
        crew.a.voice_chain_used(&crew.a.conn, &crew.group).unwrap(),
        0
    );
    // The hard limit does not wait for anybody.
    crew.queue(2, &file);
    let third = due(&crew.a)
        .into_iter()
        .find(|t| t.info.voice_id == [2; 16])
        .unwrap();
    let me = crew.alice.peer_id().to_bytes();
    crew.a.voice_reset_stale().unwrap();
    crew.a
        .voice_enqueue_part(&third, 0, &me, crew.alice.keypair())
        .unwrap();
    assert_eq!(crew.chain_index().0, gen + 1);
    crew.text(b"pending");
    use_up(ROTATE_ALWAYS + 1);
    crew.text(b"must not be lost");
    assert_eq!(crew.chain_index().0, gen + 2);
}

/// A member without voice never opens kind 4, so every voice index is a gap
/// for it. Real ciphertext, real limits.
#[test]
fn a_text_after_the_maximum_voice_gap_still_opens() {
    use crate::crypto::megolm::{ReceiverChain, SenderChain};
    let mut chain = SenderChain::new();
    let mut receiver = ReceiverChain::from_bundle(&chain.current_bundle());
    for _ in 0..ROTATE_ALWAYS + i64::from(wire::MAX_PARTS) {
        chain.encrypt_v2(b"voice", b"ad");
    }
    let text = chain.encrypt_v2(b"text", b"ad");
    assert_eq!(receiver.decrypt_v2(&text, b"ad").unwrap(), b"text");
}

/// The choice itself is covered by the tests of the node, with real records.
#[test]
fn one_sender_cannot_fill_the_room_for_downloaded_voice() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let add = |tag: u8, sender: &[u8], state: &str, len: usize| {
        store
            .conn
            .execute(
                "INSERT INTO mailbox_fetch(keeper_tag,db_epoch,sequence,record_tag,expires_at,state,body,bulk,sender_tag)
                 VALUES(X'00',zeroblob(32),?1,?2,?3,?4,zeroblob(?5),1,?6)",
                params![tag as i64 + 1, &[tag; 32][..], week(), state, len as i64, store.voice_sender_tag(sender)],
            )
            .unwrap();
    };
    // Synthetic bodies cannot be decoded: an error means "a record was chosen".
    let chosen = || store.voice_due_fetches(b"me", 1, 16, false).is_err();
    add(0, b"eve", "deferred", 1024 * 1024);
    add(1, b"eve", "pending", 100);
    assert!(!chosen(), "this sender has used its quarter");
    add(2, b"bob", "pending", 100);
    assert!(chosen());
    add(3, b"mal", "deferred", 3 * 1024 * 1024);
    assert!(!chosen(), "all room is used");
    assert!(!store.voice_fetch_make_room(1).unwrap(), "not refused yet");
    store
        .conn
        .execute(
            "UPDATE mailbox_fetch SET attempts=?1",
            [REFUSALS_BEFORE_PUT_BACK],
        )
        .unwrap();
    assert!(store.voice_fetch_make_room(1).is_err(), "one is put back");
}

/// Finding 8: the recipient deletes the contact in the middle of a recording.
/// The rest must not look delivered.
#[test]
fn the_rest_of_a_recording_deleted_with_its_contact_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(5 * PART_DATA, 1);
    let voice = info(1, &file);
    let part = |index| voice.encode_part(&file, index).unwrap();
    for index in 0..2 {
        assert_eq!(receive(&store, b"bob", &[index as u8], &part(index)), PART);
    }
    store.delete_contact(b"bob").unwrap();
    assert_eq!(count(&store, "voice_chunks"), 0);
    let size: i64 = store
        .conn
        .query_row("SELECT coalesce(sum(size),0) FROM voice_files", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(size, 0, "the room is free");
    for index in 2..5 {
        assert_eq!(
            receive(&store, b"bob", &[index as u8], &part(index)),
            VoiceCommit::Invalid
        );
    }
    // The person may send another recording.
    let other = info(2, &file).encode_part(&file, 0).unwrap();
    assert_eq!(receive(&store, b"bob", b"other", &other), PART);
}

/// Finding 12: a repeat under a newer group key is accepted once and must be
/// recognised again in another pair envelope.
#[test]
fn a_repeated_group_part_is_recognised_in_every_envelope() {
    let crew = Crew::new();
    let peer = crew.bob.peer_id().to_bytes();
    let file = recording(PART_DATA + 500, 1);
    crew.queue(1, &file);
    let old = crew.body(&peer, 0);
    crew.deliver_text();
    let stored = || VoiceCommit::Stored {
        ready: false,
        group: Some(crew.group),
    };
    assert_eq!(crew.receive(b"e1", &old), stored());
    // The key of the group changes before the confirmation arrives.
    for store in [&crew.a, &crew.b] {
        store.conn.execute("UPDATE groups SET epoch=1", []).unwrap();
    }
    crew.a.voice_reset_stale().unwrap();
    let new = crew.body(&peer, 0);
    assert!(new != old);
    crew.deliver_text();
    assert_eq!(crew.receive(b"e2", &new), stored());
    assert_eq!(crew.receive(b"e3", &new), stored());
}

/// Findings 3: shares of the limits. Nobody takes the room of the others.
#[test]
fn strangers_and_single_senders_get_only_their_share() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let file = recording(PART_DATA + 500, 1);
    let first = |id| info(id, &file).encode_part(&file, 0).unwrap();
    // Unfinished recordings: strangers together may hold half of the places.
    for sender in 0..4u8 {
        for id in 0..2 {
            assert_eq!(receive(&store, &[sender], &[sender, id], &first(id)), PART);
        }
    }
    assert_eq!(receive(&store, b"eve", b"e", &first(1)), VoiceCommit::Busy);
    store.add_contact(b"bob", b"bob", Some("Bob")).unwrap();
    store
        .queue_dm(b"me", b"carol", b"we have talked", 600)
        .unwrap();
    assert_eq!(receive(&store, b"bob", b"b", &first(1)), PART);
    assert_eq!(receive(&store, b"carol", b"c", &first(1)), PART);
    // A contact that only wrote to us is still a stranger.
    store.add_contact(b"mal", b"mal", None).unwrap();
    assert_eq!(receive(&store, b"mal", b"m", &first(1)), VoiceCommit::Busy);

    // Stored audio. Each case: how much is taken, and who may add one more.
    let short = recording(100, 1);
    let take = |sender: &[u8], stranger: bool, bytes: u64| {
        store.conn.execute("DELETE FROM voice_files", []).unwrap();
        let sender = if sender.is_empty() { &b"x"[..] } else { sender };
        let one = info(9, &short).encode_part(&short, 0).unwrap();
        let payload = rand::random::<[u8; 8]>();
        assert_eq!(receive(&store, sender, &payload, &one), READY);
        store
            .conn
            .execute(
                "UPDATE voice_files SET size=?1,stranger=?2",
                params![bytes as i64, stranger],
            )
            .unwrap();
    };
    let id = std::cell::Cell::new(10u8);
    let accepted = |sender: &[u8]| {
        id.set(id.get() + 1);
        let one = info(id.get(), &short).encode_part(&short, 0).unwrap();
        receive(&store, sender, &[id.get()], &one) == READY
    };
    let own = || {
        id.set(id.get() + 1);
        let voice = send(VoiceChat::Direct(PeerId::random()), id.get(), &short);
        store.voice_queue(b"me", &voice, week()).is_ok()
    };
    take(b"eve", true, wire::MAX_STORED_PER_STRANGER);
    assert!(!accepted(b"eve") && accepted(b"mal") && accepted(b"bob") && own());
    take(b"", true, wire::MAX_STORED_STRANGERS);
    assert!(!accepted(b"eve") && accepted(b"bob") && accepted(b"carol") && own());
    take(b"bob", false, wire::MAX_STORED_PER_SENDER);
    assert!(!accepted(b"bob") && accepted(b"carol") && accepted(b"eve") && own());
    take(
        b"",
        false,
        wire::MAX_STORED_BYTES - wire::OWN_STORED_RESERVE,
    );
    assert!(!accepted(b"bob") && !accepted(b"eve") && own());
}

/// Finding 11: the encryption of a part may replace our group key. The part
/// must not overtake the new key.
#[test]
fn a_part_encrypted_under_a_new_group_key_waits_for_the_key() {
    let crew = Crew::new();
    let bob = crew.bob.peer_id().to_bytes();
    crew.queue(1, &recording(100, 1));
    crew.body(&bob, 0);
    crew.deliver_text();
    assert!(crew.a.voice_group_ready(&crew.group, &bob, true).unwrap());
    let sql = "UPDATE voice_chain_use SET used=?1";
    crew.a.conn.execute(sql, [ROTATE_ALWAYS + 1]).unwrap();
    crew.queue(2, &recording(100, 2));
    let mut targets = due(&crew.a);
    targets.retain(|t| t.peer == bob && t.info.voice_id == [2; 16]);
    let me = crew.alice.peer_id().to_bytes();
    assert!(crew.a.voice_group_ready(&crew.group, &bob, true).unwrap());
    crew.a
        .voice_enqueue_part(&targets[0], 0, &me, crew.alice.keypair())
        .unwrap();
    assert!(!crew.a.voice_group_ready(&crew.group, &bob, true).unwrap());
}

/// Finding 13: a stub that could not be delivered is queued again.
#[test]
fn a_failed_stub_is_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = PeerId::random();
    let peer = bob.to_bytes();
    let voice = send(VoiceChat::Direct(bob), 1, &recording(100, 1));
    store.voice_queue(b"me", &voice, week()).unwrap();
    store.voice_set_capability(&peer, false).unwrap();
    let stub = store.outbox_get_for(&peer).unwrap()[0].0;
    store
        .conn
        .execute("UPDATE dm_deliveries SET state='failed',attempts=8", [])
        .unwrap();
    store.voice_set_capability(&peer, false).unwrap();
    let rows = store.outbox_get_for(&peer).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, stub, "the same bytes: they may open the session");
    // Bytes of a replaced session are of no use any more.
    store
        .conn
        .execute(
            "UPDATE dm_deliveries SET state='failed',error_code='session_replaced_requires_resend'",
            [],
        )
        .unwrap();
    store.voice_set_capability(&peer, false).unwrap();
    let rows = store.outbox_get_for(&peer).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].0 != stub, "ids are never reused");
    let state: String = store
        .conn
        .query_row("SELECT state FROM dm_deliveries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, "queued");
    store.acknowledge_outbox_dm(rows[0].0).unwrap();
    store.voice_set_capability(&peer, false).unwrap();
    assert!(store.outbox_get_for(&peer).unwrap().is_empty());
}

/// Finding 14: a round of the scheduler does not read the whole queue.
#[test]
fn the_plan_of_a_round_is_bounded_per_recipient() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let peers: Vec<_> = (0..50).map(|_| PeerId::random()).collect();
    let file = recording(100, 1);
    let tx = store.conn.unchecked_transaction().unwrap();
    for peer in &peers {
        store
            .conn
            .execute(
                "INSERT INTO voice_caps(peer_tag,supported,checked_at) VALUES(?1,1,0)",
                [outbox_peer_tag(&store.dek, &peer.to_bytes())],
            )
            .unwrap();
    }
    tx.commit().unwrap();
    for id in 0..20 {
        let voice = send(VoiceChat::Direct(peers[0]), id, &file);
        store.voice_queue(b"me", &voice, week()).unwrap();
    }
    let other = send(VoiceChat::Direct(peers[1]), 99, &file);
    store.voice_queue(b"me", &other, week()).unwrap();
    let targets = due(&store);
    let of = |peer: &PeerId| targets.iter().filter(|t| t.peer == peer.to_bytes()).count();
    assert_eq!((of(&peers[0]), of(&peers[1])), (16, 1));
    let ids: Vec<u8> = targets.iter().map(|t| t.info.voice_id[0]).collect();
    assert_eq!(ids[..3], [0, 1, 2], "the oldest first");
    // Those that only wait for their receipt do not hide the others.
    for target in targets.iter().filter(|t| t.peer == peers[0].to_bytes()) {
        let id = prepare(&store, target, 0);
        store.voice_mark_stored(id, 1).unwrap();
    }
    let rest = store
        .voice_due_targets(chrono_time(), chrono_time())
        .unwrap();
    let ids: Vec<u8> = rest.iter().map(|t| t.info.voice_id[0]).collect();
    assert!((16..20).all(|id| ids.contains(&id)), "{ids:?}");
}

/// Refused session openings wait in a place of their own with shares of it.
#[test]
fn the_room_for_refused_openings_has_shares_and_marks_do_not_pile_up() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let content = vec![7; 90_000];
    let keep = |sender: &[u8], payload: &[u8], refused| {
        let part = VoiceReceived {
            sender,
            recipient: b"me",
            payload,
            content: &content,
            kind: KIND_VOICE_DM,
            state: Some(ReceiveState::Active(b"state")),
            otpk_id: None,
            expires_at: week(),
        };
        store.voice_keep_opening(part, refused, None).unwrap()
    };
    let waits = |kept: KeptOpening| matches!(kept, KeptOpening::Waiting { .. });
    // One sender has two places.
    assert!(waits(keep(b"s", b"0", false)));
    assert!(waits(keep(b"s", b"1", false)));
    assert_eq!(keep(b"s", b"2", false), KeptOpening::Dropped);
    let found = store.voice_kept_opening(b"s", b"me", b"1").unwrap();
    assert!(matches!(found, Some(KeptOpening::Waiting { content: c, .. }) if c == content));
    let found = store.voice_kept_opening(b"s", b"me", b"2").unwrap();
    assert_eq!(found, Some(KeptOpening::Dropped));
    assert_eq!(store.voice_kept_opening(b"t", b"me", b"1").unwrap(), None);
    // Strangers together get half of the room, a known contact the rest.
    let strangers = (0..40u8).filter(|i| waits(keep(&[b'a', *i], b"x", false)));
    assert_eq!(strangers.count(), 2 * 1024 * 1024 / 90_000 - 2);
    let mut known = 0;
    for i in 0..40u8 {
        let sender = [b'k', i];
        store.add_contact(&sender, &sender, Some("Friend")).unwrap();
        known += usize::from(waits(keep(&sender, b"x", false)));
    }
    let all = store.kept_openings_for_test();
    assert_eq!(all.0 as usize, 4 * 1024 * 1024 / 90_000);
    assert!(all.1 <= 4 * 1024 * 1024 && known >= 2 * 1024 * 1024 / 90_000);
    // Every session is committed all the same.
    assert!(store.load_session(&[b'a', 39]).unwrap().is_some());
    // Marks are bounded, and those of strangers go first.
    for i in 0..1100u32 {
        keep(b"flood", &i.to_be_bytes(), true);
    }
    assert!(count(&store, "voice_kept_openings") as usize <= 1024 + all.0 as usize);
    let friend = store.voice_kept_opening(&[b'k', 39], b"me", b"x").unwrap();
    assert_eq!(friend, Some(KeptOpening::Dropped));
    // Nothing is in the clear, and nothing outlives its envelope.
    let body: Vec<u8> = store
        .conn
        .query_row(
            "SELECT body FROM voice_kept_openings WHERE state='waiting' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!body.windows(16).any(|w| w == [7; 16]));
    store.voice_cleanup(week() + 1).unwrap();
    assert_eq!(count(&store, "voice_kept_openings"), 0);
}
