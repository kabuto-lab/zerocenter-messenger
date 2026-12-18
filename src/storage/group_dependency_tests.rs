use super::*;
use crate::network::{DirectMessageResponse as Ack, RejectionReason};

fn pid(k: &Keypair) -> Vec<u8> {
    k.public().to_peer_id().to_bytes()
}
fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [41; 32]).unwrap()
}
fn n(store: &MessageStore, table: &str) -> i64 {
    store
        .conn
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

struct Fixture {
    dir: tempfile::TempDir,
    owner: Keypair,
    me: Keypair,
    group: GroupId,
    chain: SenderChain,
}
impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            owner: Keypair::generate_ed25519(),
            me: Keypair::generate_ed25519(),
            group: [72; 32],
            chain: SenderChain::new(),
        }
    }
    fn input(&self, kind: u8, body: Vec<u8>, id: u8) -> BufferedGroup {
        BufferedGroup {
            sender: pid(&self.owner),
            recipient: pid(&self.me),
            payload: vec![id; 48],
            content: body,
            kind,
            expires_at: chrono_time() + 600,
        }
    }
    fn snapshot(&self, epoch: u64) -> BufferedGroup {
        self.input(
            1,
            GroupControl::new_membership_snapshot(
                self.group,
                "Личные разговоры".into(),
                pid(&self.owner),
                vec![pid(&self.owner), pid(&self.me)],
                epoch,
                pid(&self.me),
                &self.owner,
            )
            .unwrap()
            .to_bytes()
            .unwrap(),
            1,
        )
    }
    fn skd(&self, epoch: u64) -> BufferedGroup {
        self.input(
            1,
            GroupControl::new_sender_key_distribution_signed(
                self.group,
                self.chain.current_bundle(),
                epoch,
                &pid(&self.owner),
                &self.owner,
            )
            .unwrap()
            .to_bytes()
            .unwrap(),
            2,
        )
    }
    fn message(&mut self, epoch: u64) -> BufferedGroup {
        let b = self.chain.current_bundle();
        let ad = crate::protocol::group::build_group_ad_v2(
            &self.group,
            &pid(&self.owner),
            epoch,
            b.gen,
            &b.verify_pub,
        );
        let msg = self.chain.encrypt_v2(b"read after recovery", &ad);
        self.input(
            2,
            GroupMessageEnvelope {
                ver: 2,
                group_id: self.group,
                epoch,
                generation: b.gen,
                verify_pub: b.verify_pub,
                msg,
            }
            .to_bytes()
            .unwrap(),
            3,
        )
    }
    fn drain(&self, store: &MessageStore) {
        for _ in 0..4 {
            let mut progress = false;
            for row in store.buffered_groups().unwrap() {
                if store.group_dependency(&row.input()).unwrap().is_none() {
                    let result = store.commit_received_group(row.input(), &self.me).unwrap();
                    progress |= !result.deferred;
                }
            }
            if !progress {
                break;
            }
        }
    }
}

#[test]
fn every_snapshot_key_message_permutation_survives_restart_and_applies_once() {
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut f = Fixture::new();
        let inputs = [f.snapshot(0), f.skd(0), f.message(0)];
        for i in order {
            let store = open(&f.dir);
            let input = inputs[i].input();
            let outcome = store.commit_received_group(input, &f.me).unwrap();
            if outcome.deferred {
                assert!(!store
                    .has_dm_receipt(&inputs[i].sender, &inputs[i].recipient, &inputs[i].payload)
                    .unwrap());
            }
            drop(store);
            let store = open(&f.dir);
            f.drain(&store);
        }
        let store = open(&f.dir);
        f.drain(&store);
        assert_eq!(n(&store, "group_messages"), 1, "{order:?}");
        assert_eq!(n(&store, "group_dependencies"), 0);
        for row in &inputs {
            assert!(
                !store
                    .commit_received_group(row.input(), &f.me)
                    .unwrap()
                    .inserted
            );
        }
        assert_eq!(n(&store, "group_messages"), 1);
        assert_eq!(
            store.group_messages_get(&f.group).unwrap()[0].plaintext,
            b"read after recovery"
        );
    }
}

#[test]
fn future_epoch_key_and_message_wait_for_signed_roster_not_old_delta() {
    let mut f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(0).input(), &f.me)
        .unwrap();
    let key = f.skd(2);
    let message = f.message(2);
    assert!(
        store
            .commit_received_group(key.input(), &f.me)
            .unwrap()
            .deferred
    );
    assert!(
        store
            .commit_received_group(message.input(), &f.me)
            .unwrap()
            .deferred
    );
    assert!(store
        .their_sender_key_load(&f.group, &pid(&f.owner))
        .unwrap()
        .is_none());
    let mut snap = f.snapshot(2);
    snap.payload[0] = 4;
    store.commit_received_group(snap.input(), &f.me).unwrap();
    let delta = f.input(
        1,
        GroupControl::new_membership_update(f.group, vec![], vec![], 1, &f.owner)
            .unwrap()
            .to_bytes()
            .unwrap(),
        5,
    );
    store.commit_received_group(delta.input(), &f.me).unwrap();
    drop(store);
    let store = open(&f.dir);
    f.drain(&store);
    assert_eq!(store.group_get(&f.group).unwrap().unwrap().epoch, 2);
    assert_eq!(n(&store, "group_messages"), 1);
}

#[test]
fn dependency_receive_faults_never_partially_commit_outer_otpk_or_buffer() {
    for table in [
        "group_dependencies",
        "ratchet_sessions",
        "my_otpks",
        "commit",
    ] {
        let f = Fixture::new();
        let store = open(&f.dir);
        let row = f.skd(0);
        store
            .save_session(&row.sender, b"original session")
            .unwrap();
        let otpk = store.add_my_otpk(&[1; 32], &[2; 32], &[3; 64]).unwrap();
        store.pop_unused_otpk().unwrap();
        if table == "commit" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_write AFTER INSERT ON group_dependencies BEGIN INSERT INTO fault_child VALUES(1);END;").unwrap();
        } else {
            let op = if table == "my_otpks" {
                "DELETE"
            } else {
                "INSERT"
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fail_write BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'injected');END;")).unwrap();
        }
        let mut input = row.input();
        input.state = Some(ReceiveState::Active(b"advanced session"));
        input.otpk_id = Some(otpk);
        assert!(
            store.commit_received_group(input, &f.me).is_err(),
            "{table}"
        );
        assert_eq!(
            store.load_session(&row.sender).unwrap().unwrap(),
            b"original session"
        );
        assert_eq!(n(&store, "my_otpks"), 1);
        assert_eq!(n(&store, "group_dependencies"), 0);
        assert_eq!(n(&store, "dm_receipts"), 0);
        store
            .conn
            .execute_batch("DROP TRIGGER fail_write;")
            .unwrap();
        drop(store);
        let store = open(&f.dir);
        let mut input = row.input();
        input.state = Some(ReceiveState::Active(b"advanced session"));
        input.otpk_id = Some(otpk);
        assert!(store.commit_received_group(input, &f.me).unwrap().deferred);
        assert_eq!(n(&store, "my_otpks"), 0);
        assert_eq!(
            store.load_session(&row.sender).unwrap().unwrap(),
            b"advanced session"
        );
        assert_eq!(
            store
                .buffered_response(&row.sender, &row.recipient, &row.payload)
                .unwrap(),
            Some(Ack::Deferred { retry_after: 5 })
        );
        let blob: Vec<u8> = store
            .conn
            .query_row("SELECT body FROM group_dependencies", [], |r| r.get(0))
            .unwrap();
        assert!(!blob.windows(row.sender.len()).any(|w| w == row.sender));
        assert!(!blob.windows(row.content.len()).any(|w| w == row.content));
    }
}

#[test]
fn quotas_reject_without_consuming_dr_and_invalid_signature_never_buffers() {
    let mut f = Fixture::new();
    let store = open(&f.dir);
    for i in 0..32 {
        f.group = [i; 32];
        let mut row = f.skd(0);
        row.payload[0] = i;
        let mut input = row.input();
        input.state = Some(ReceiveState::Active(b"last accepted state"));
        assert!(store.commit_received_group(input, &f.me).unwrap().deferred);
    }
    f.group = [33; 32];
    let mut row = f.skd(0);
    row.payload[0] = 33;
    let mut input = row.input();
    input.state = Some(ReceiveState::Active(b"must not advance"));
    assert!(store.commit_received_group(input, &f.me).is_err());
    assert_eq!(n(&store, "group_dependencies"), 32);
    assert_eq!(
        store.load_session(&row.sender).unwrap().unwrap(),
        b"last accepted state"
    );
    let mut ctrl = GroupControl::from_bytes(&row.content).unwrap();
    if let GroupControl::SenderKeyDistribution { skd_sig, .. } = &mut ctrl {
        skd_sig.clear();
    }
    row.content = ctrl.to_bytes().unwrap();
    assert!(store.commit_received_group(row.input(), &f.me).is_err());
    assert_eq!(n(&store, "group_dependencies"), 32);
    store
        .conn
        .execute(
            "UPDATE group_dependencies SET expires_at=?1",
            [chrono_time() - 1],
        )
        .unwrap();
    let mut expired_payload = vec![2; 48];
    expired_payload[0] = 0;
    assert_eq!(
        store
            .buffered_response(&row.sender, &row.recipient, &expired_payload)
            .unwrap(),
        Some(Ack::Rejected {
            reason: RejectionReason::Expired
        })
    );
    store.prune_group_dependencies().unwrap();
    assert_eq!(n(&store, "group_dependencies"), 0);
}

#[test]
fn nonce_bound_roster_reply_faults_roll_back_request_ledger_outer_and_effects() {
    for table in [
        "dm_receipts",
        "groups",
        "group_recovery_seen",
        "group_recovery_requests",
        "ratchet_sessions",
        "commit",
    ] {
        let f = Fixture::new();
        let store = open(&f.dir);
        store
            .ensure_recovery_request(
                GroupDependency {
                    group: f.group,
                    responder: pid(&f.owner),
                    need: RecoveryNeed::Roster { known_epoch: None },
                },
                &f.me,
            )
            .unwrap();
        let request = store.due_recovery_requests().unwrap().remove(0);
        let ctrl = GroupControl::from_bytes(&f.snapshot(2).content).unwrap();
        let response = RecoveryResponse::new(&request, 2, &ctrl, &f.owner).unwrap();
        let row = f.input(
            1,
            GroupControl::RecoveryResponse {
                response: response.clone(),
            }
            .to_bytes()
            .unwrap(),
            7,
        );
        store.save_session(&row.sender, b"original").unwrap();
        if table == "commit" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_write AFTER INSERT ON group_recovery_seen BEGIN INSERT INTO fault_child VALUES(1);END;").unwrap();
        } else {
            let op = if table == "group_recovery_requests" {
                "DELETE"
            } else {
                "INSERT"
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fail_write BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'injected');END;")).unwrap();
        }
        let mut input = row.input();
        input.state = Some(ReceiveState::Active(b"advanced"));
        assert!(
            store.commit_received_group(input, &f.me).is_err(),
            "{table}"
        );
        assert_eq!(n(&store, "group_recovery_requests"), 1);
        assert_eq!(n(&store, "group_recovery_seen"), 0);
        assert_eq!(n(&store, "groups"), 0);
        assert_eq!(n(&store, "dm_receipts"), 0);
        assert_eq!(
            store.load_session(&row.sender).unwrap().unwrap(),
            b"original"
        );
        store.conn.execute_batch("DROP TRIGGER fail_write").unwrap();
        drop(store);
        let store = open(&f.dir);
        let mut input = row.input();
        input.state = Some(ReceiveState::Active(b"advanced"));
        assert!(!store.commit_received_group(input, &f.me).unwrap().deferred);
        assert_eq!(n(&store, "group_recovery_requests"), 0);
        assert_eq!(n(&store, "group_recovery_seen"), 1);
        assert!(
            !store
                .commit_received_group(row.input(), &f.me)
                .unwrap()
                .inserted,
            "lost ACK replay"
        );
        let mut replay = row.clone();
        replay.payload[0] ^= 1;
        assert!(
            store.commit_received_group(replay.input(), &f.me).is_err(),
            "nonce cannot authorize new outer content"
        );
    }
}

#[test]
fn real_key_loss_is_explicit_and_current_bundle_can_only_repair_forward() {
    let mut f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(0).input(), &f.me)
        .unwrap();
    store
        .commit_received_group(f.skd(0).input(), &f.me)
        .unwrap();
    let first = f.message(0);
    store.commit_received_group(first.input(), &f.me).unwrap();
    store
        .their_sender_key_delete(&f.group, &pid(&f.owner))
        .unwrap();
    let mut second = f.message(0);
    second.payload[0] = 8;
    assert!(
        store
            .commit_received_group(second.input(), &f.me)
            .unwrap()
            .deferred
    );
    let dep = store.group_dependency(&second.input()).unwrap().unwrap();
    store.ensure_recovery_request(dep, &f.me).unwrap();
    let request = store.due_recovery_requests().unwrap().remove(0);
    let bundle = f.chain.current_bundle();
    assert_eq!(bundle.index, 2);
    store
        .accept_recovery_status(
            &request,
            &RecoveryStatus::Unavailable {
                nonce: request.nonce,
                reason: RecoveryFailure::HistoryKeyUnavailable,
                available_index: Some(2),
            },
            &f.me,
        )
        .unwrap();
    assert_eq!(
        store
            .buffered_response(&second.sender, &second.recipient, &second.payload)
            .unwrap(),
        Some(Ack::Rejected {
            reason: RejectionReason::HistoryKeyUnavailable
        })
    );
    let current = store
        .due_recovery_requests()
        .unwrap()
        .into_iter()
        .find(|r| matches!(r.need, RecoveryNeed::Key { index: 2, .. }))
        .unwrap();
    let ctrl = GroupControl::new_sender_key_distribution_signed(
        f.group,
        bundle,
        0,
        &pid(&f.owner),
        &f.owner,
    )
    .unwrap();
    let reply = RecoveryResponse::new(&current, 0, &ctrl, &f.owner).unwrap();
    let row = f.input(
        1,
        GroupControl::RecoveryResponse { response: reply }
            .to_bytes()
            .unwrap(),
        9,
    );
    store.commit_received_group(row.input(), &f.me).unwrap();
    let mut third = f.message(0);
    third.payload[0] = 10;
    store.commit_received_group(third.input(), &f.me).unwrap();
    assert_eq!(
        n(&store, "group_messages"),
        2,
        "missing old payload must not become fictitious history"
    );
    let (epoch, generation, key) = store
        .their_sender_watermark_get(&f.group, &pid(&f.owner))
        .unwrap();
    assert_eq!((epoch, generation), (0, 0));
    assert_eq!(key, f.chain.current_bundle().verify_pub);
    assert_eq!(
        store
            .conn
            .query_row("SELECT next_index FROM their_sender_watermarks", [], |r| {
                r.get::<_, u32>(0)
            })
            .unwrap(),
        3
    );
}

#[test]
fn deferred_sender_polls_keep_wire_expiry_and_budget_across_restart() {
    let f = Fixture::new();
    let store = open(&f.dir);
    let peer = pid(&f.owner);
    let id = store
        .queue_dm(&pid(&f.me), &peer, b"unchanged", 600)
        .unwrap();
    store
        .prepare_outbox_dm(id, &peer, b"original wire", b"saved ratchet")
        .unwrap();
    let expiry = store.outbox_expires_at(id).unwrap();
    assert!(store.delivery_begin_send(id).unwrap());
    store.delivery_deferred(id, 0).unwrap();
    for _ in 0..20 {
        store
            .conn
            .execute(
                "UPDATE dm_deliveries SET next_attempt_at=0 WHERE outbox_id=?1",
                [id],
            )
            .unwrap();
        assert!(store.delivery_begin_send(id).unwrap());
        store
            .delivery_failed_attempt(id, "transport_failed")
            .unwrap();
        store.delivery_deferred(id, 5000).unwrap();
    }
    drop(store);
    let store = open(&f.dir);
    let status = store.delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(status.attempts, 0);
    assert_eq!(
        status.state,
        crate::storage::DeliveryState::WaitingDependency
    );
    assert_eq!(status.expires_at, expiry);
    assert_eq!(store.outbox_get_for(&peer).unwrap()[0].1, b"original wire");
    store.acknowledge_outbox_dm(id).unwrap();
    assert!(store.outbox_get_for(&peer).unwrap().is_empty());
}

#[test]
fn new_epoch_distribution_can_continue_same_chain_without_rewinding_index() {
    for snapshot_first in [true, false] {
        let mut f = Fixture::new();
        let store = open(&f.dir);
        store
            .commit_received_group(f.snapshot(0).input(), &f.me)
            .unwrap();
        store
            .commit_received_group(f.skd(0).input(), &f.me)
            .unwrap();
        store
            .commit_received_group(f.message(0).input(), &f.me)
            .unwrap();
        let mut snapshot = f.snapshot(2);
        snapshot.payload[0] = 13;
        let mut skd = f.skd(2);
        skd.payload[0] = 14;
        let mut message = f.message(2);
        message.payload[0] = 15;
        let order = if snapshot_first {
            vec![snapshot, skd, message]
        } else {
            vec![message, skd, snapshot]
        };
        for item in order {
            store.commit_received_group(item.input(), &f.me).unwrap();
            f.drain(&store);
        }
        assert_eq!(n(&store, "group_messages"), 2);
        assert_eq!(n(&store, "group_dependencies"), 0);
        assert_eq!(
            store
                .conn
                .query_row("SELECT next_index FROM their_sender_watermarks", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap(),
            2
        );
    }
}

#[test]
fn owner_generation_survives_local_exclusion_and_readd() {
    let f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(0).input(), &f.me)
        .unwrap();
    let before = SenderChain::from_json(&store.my_sender_key_load(&f.group).unwrap().unwrap())
        .unwrap()
        .gen();
    let remove = f.input(
        1,
        GroupControl::new_membership_update(f.group, vec![], vec![pid(&f.me)], 1, &f.owner)
            .unwrap()
            .to_bytes()
            .unwrap(),
        20,
    );
    store.commit_received_group(remove.input(), &f.me).unwrap();
    assert!(store.my_sender_key_load(&f.group).unwrap().is_none());
    drop(store);
    let store = open(&f.dir);
    let mut snapshot = f.snapshot(2);
    snapshot.payload[0] = 21;
    store
        .commit_received_group(snapshot.input(), &f.me)
        .unwrap();
    let after = SenderChain::from_json(&store.my_sender_key_load(&f.group).unwrap().unwrap())
        .unwrap()
        .gen();
    assert!(after > before);
    let old = f.skd(0);
    store.commit_received_group(old.input(), &f.me).unwrap();
    assert!(
        store
            .their_sender_key_load(&f.group, &pid(&f.owner))
            .unwrap()
            .is_none(),
        "old signed keys do not revive after readd"
    );
}

#[test]
fn recovery_server_nonce_and_jobs_rollback_together_and_nonmembers_get_no_keys() {
    for table in [
        "outbox",
        "dm_deliveries",
        "group_fanout",
        "group_recovery_seen",
        "commit",
    ] {
        let f = Fixture::new();
        let store = open(&f.dir);
        store
            .group_create_atomic(
                &f.group,
                "team",
                &pid(&f.owner),
                &[pid(&f.owner), pid(&f.me)],
                0,
            )
            .unwrap();
        let request = RecoveryRequest::new(
            f.group,
            pid(&f.owner),
            RecoveryNeed::Roster { known_epoch: None },
            &f.me,
            chrono_time(),
        )
        .unwrap();
        if table == "commit" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_write AFTER INSERT ON group_recovery_seen BEGIN INSERT INTO fault_child VALUES(1);END;").unwrap();
        } else {
            store.conn.execute_batch(&format!("CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'injected');END;")).unwrap();
        }
        assert!(
            store
                .answer_group_recovery(&request, &pid(&f.me), &pid(&f.owner), &f.owner)
                .is_err(),
            "{table}"
        );
        assert_eq!(n(&store, "outbox"), 0);
        assert_eq!(n(&store, "group_recovery_seen"), 0);
        store.conn.execute_batch("DROP TRIGGER fail_write").unwrap();
        drop(store);
        let store = open(&f.dir);
        assert!(matches!(
            store
                .answer_group_recovery(&request, &pid(&f.me), &pid(&f.owner), &f.owner)
                .unwrap(),
            RecoveryStatus::Queued { .. }
        ));
        assert_eq!(n(&store, "outbox"), 1);
        store
            .answer_group_recovery(&request, &pid(&f.me), &pid(&f.owner), &f.owner)
            .unwrap();
        assert_eq!(
            n(&store, "outbox"),
            1,
            "nonce replay cannot create duplicate replies"
        );
        let stranger = Keypair::generate_ed25519();
        let denied = RecoveryRequest::new(
            f.group,
            pid(&f.owner),
            request.need.clone(),
            &stranger,
            chrono_time(),
        )
        .unwrap();
        assert!(matches!(
            store
                .answer_group_recovery(&denied, &pid(&stranger), &pid(&f.owner), &f.owner)
                .unwrap(),
            RecoveryStatus::Unavailable {
                reason: RecoveryFailure::NotAuthorized,
                ..
            }
        ));
        assert_eq!(n(&store, "outbox"), 1);
        assert!(store
            .answer_group_recovery(&request, &pid(&stranger), &pid(&f.owner), &f.owner)
            .is_err());
    }
}

fn simulate_v5(store: &MessageStore) {
    // A real v5 file has no voice trigger (schema 11) on this table.
    store.conn.execute_batch("DROP TRIGGER voice_outbox_deleted;
        ALTER TABLE dm_deliveries RENAME TO discard_v6_deliveries;
        CREATE TABLE dm_deliveries(outbox_id INTEGER PRIMARY KEY,history_id INTEGER UNIQUE,
            state TEXT NOT NULL CHECK(state IN('queued','awaiting_keys','sending','acknowledged','failed','expired')),
            attempts INTEGER NOT NULL DEFAULT 0,expires_at INTEGER NOT NULL,next_attempt_at INTEGER NOT NULL DEFAULT 0,error_code TEXT);
        INSERT INTO dm_deliveries SELECT outbox_id,history_id,state,attempts,expires_at,next_attempt_at,error_code FROM discard_v6_deliveries;
        DROP TABLE discard_v6_deliveries;
        DROP TABLE group_dependencies;DROP TABLE group_recovery_requests;DROP TABLE group_recovery_seen;
        DROP TABLE group_authority;DROP TABLE group_bootstrap_lane;DROP TABLE group_key_jobs;DROP TABLE group_own_generation;DROP TABLE group_bundle_epoch;
        ALTER TABLE their_sender_watermarks DROP COLUMN next_index;
        PRAGMA user_version=5;").unwrap();
}

#[test]
fn v5_queue_migration_preserves_exact_wire_history_and_fails_closed_atomically() {
    for fail in [false, true] {
        let f = Fixture::new();
        let store = open(&f.dir);
        let peer = pid(&f.owner);
        let dm = store
            .queue_dm(&pid(&f.me), &peer, b"old personal history", 600)
            .unwrap();
        store
            .prepare_outbox_dm(dm, &peer, b"immutable personal wire", b"session")
            .unwrap();
        let group = store
            .queue_group_intent(
                &peer,
                2,
                &f.input(
                    2,
                    GroupMessageEnvelope {
                        ver: 0,
                        group_id: f.group,
                        epoch: 0,
                        generation: 0,
                        verify_pub: [0; 32],
                        msg: crate::crypto::megolm::EncryptedGroupMessage {
                            index: 0,
                            ciphertext: vec![1; 32],
                            signature: vec![2; 64],
                        },
                    }
                    .to_bytes()
                    .unwrap(),
                    4,
                )
                .content,
                chrono_time() + 600,
            )
            .unwrap();
        store
            .prepare_outbox_dm(
                group,
                &peer,
                b"immutable v4 group wire",
                b"advanced session",
            )
            .unwrap();
        let before = store.outbox_get_for(&peer).unwrap();
        let expiry = store.outbox_expires_at(group).unwrap();
        simulate_v5(&store);
        if fail {
            store
                .conn
                .execute_batch("CREATE TABLE group_dependencies(wrong INTEGER)")
                .unwrap();
        }
        let result = store.migrate_group_dependencies();
        if fail {
            assert!(result.is_err());
            assert_eq!(
                store
                    .conn
                    .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                5
            );
            assert_eq!(store.outbox_get_for(&peer).unwrap(), before);
            assert_eq!(store.conn.query_row("SELECT COUNT(*) FROM pragma_table_info('dm_deliveries') WHERE name='priority'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
            store
                .conn
                .execute_batch("DROP TABLE group_dependencies")
                .unwrap();
            store.migrate_group_dependencies().unwrap();
        } else {
            result.unwrap();
        }
        assert_eq!(store.outbox_get_for(&peer).unwrap(), before);
        assert_eq!(store.outbox_expires_at(group).unwrap(), expiry);
        assert_eq!(
            store
                .delivery_for_outbox(group)
                .unwrap()
                .unwrap()
                .error_code
                .as_deref(),
            Some("protocol_upgrade_requires_resend")
        );
        assert!(!store.delivery_can_attempt(group).unwrap());
        assert!(store.delivery_can_attempt(dm).unwrap());
        assert_eq!(n(&store, "messages"), 1);
        drop(store);
        let store = open(&f.dir);
        assert_eq!(store.outbox_get_for(&peer).unwrap(), before);
    }
}

#[test]
fn global_entry_and_byte_caps_include_terminal_records() {
    let f = Fixture::new();
    let store = open(&f.dir);
    let mut first = None;
    for _ in 0..8 {
        let peer = Keypair::generate_ed25519();
        let ctrl = GroupControl::new_sender_key_distribution_signed(
            f.group,
            SenderChain::new().current_bundle(),
            0,
            &pid(&peer),
            &peer,
        )
        .unwrap();
        for id in 0..32 {
            let mut row = f.input(1, ctrl.to_bytes().unwrap(), id);
            row.sender = pid(&peer);
            store.commit_received_group(row.input(), &f.me).unwrap();
            if first.is_none() {
                first = Some(row);
            }
        }
    }
    assert_eq!(n(&store, "group_dependencies"), 256);
    store
        .terminal_dependency(&first.unwrap().input(), "invalid_content")
        .unwrap();
    let next = f.skd(0);
    assert!(
        store.commit_received_group(next.input(), &f.me).is_err(),
        "terminal metadata still consumes an entry quota"
    );
    let other = Fixture::new();
    let store = open(&other.dir);
    let mut rejected = false;
    for id in 0..32 {
        let peer = Keypair::generate_ed25519();
        let sender = pid(&peer);
        let mut chain = SenderChain::new();
        let bundle = chain.current_bundle();
        let ad = crate::protocol::group::build_group_ad_v2(
            &other.group,
            &sender,
            0,
            0,
            &bundle.verify_pub,
        );
        let message = chain.encrypt_v2(&vec![b'x'; 45_000], &ad);
        let body = GroupMessageEnvelope {
            ver: 2,
            group_id: other.group,
            epoch: 0,
            generation: 0,
            verify_pub: bundle.verify_pub,
            msg: message,
        }
        .to_bytes()
        .unwrap();
        assert!(body.len() < 256 * 1024);
        let mut row = other.input(2, body, id);
        row.sender = sender;
        if store.commit_received_group(row.input(), &other.me).is_err() {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "byte quota must fire before 32 peers");
    let count = n(&store, "group_dependencies");
    assert!(count > 1 && count < 32);
    let bytes: i64 = store
        .conn
        .query_row("SELECT SUM(size) FROM group_dependencies", [], |r| r.get(0))
        .unwrap();
    assert!(bytes <= 8 * 1024 * 1024);
}

#[test]
fn nonce_bound_key_cannot_rewind_even_when_owner_signs_old_bundle() {
    let mut f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(0).input(), &f.me)
        .unwrap();
    let old = f.chain.current_bundle();
    store
        .commit_received_group(f.skd(0).input(), &f.me)
        .unwrap();
    store
        .commit_received_group(f.message(0).input(), &f.me)
        .unwrap();
    store
        .their_sender_key_delete(&f.group, &pid(&f.owner))
        .unwrap();
    store
        .ensure_recovery_request(
            GroupDependency {
                group: f.group,
                responder: pid(&f.owner),
                need: RecoveryNeed::Key {
                    epoch: 0,
                    sender: pid(&f.owner),
                    generation: old.gen,
                    verify_pub: old.verify_pub,
                    index: 1,
                },
            },
            &f.me,
        )
        .unwrap();
    let request = store.due_recovery_requests().unwrap().remove(0);
    let ctrl =
        GroupControl::new_sender_key_distribution_signed(f.group, old, 0, &pid(&f.owner), &f.owner)
            .unwrap();
    let response = RecoveryResponse::new(&request, 0, &ctrl, &f.owner).unwrap();
    let row = f.input(
        1,
        GroupControl::RecoveryResponse { response }
            .to_bytes()
            .unwrap(),
        30,
    );
    assert!(store.commit_received_group(row.input(), &f.me).is_err());
    assert!(store
        .their_sender_key_load(&f.group, &pid(&f.owner))
        .unwrap()
        .is_none());
    assert_eq!(n(&store, "group_recovery_requests"), 1);
    assert_eq!(n(&store, "group_recovery_seen"), 0);
    let stranger = Keypair::generate_ed25519();
    let ctrl = GroupControl::new_sender_key_distribution_signed(
        f.group,
        f.chain.current_bundle(),
        0,
        &pid(&stranger),
        &stranger,
    )
    .unwrap();
    let response = RecoveryResponse::new(&request, 0, &ctrl, &stranger).unwrap();
    assert!(
        response
            .verify(&request, &pid(&stranger), &pid(&f.me), chrono_time())
            .is_err(),
        "valid foreign signature is still the wrong responder"
    );
}

#[test]
fn recovery_response_is_not_sent_to_a_member_removed_after_queueing() {
    let f = Fixture::new();
    let store = open(&f.dir);
    store
        .group_create_atomic(
            &f.group,
            "team",
            &pid(&f.owner),
            &[pid(&f.owner), pid(&f.me)],
            0,
        )
        .unwrap();
    let request = RecoveryRequest::new(
        f.group,
        pid(&f.owner),
        RecoveryNeed::Roster { known_epoch: None },
        &f.me,
        chrono_time(),
    )
    .unwrap();
    store
        .answer_group_recovery(&request, &pid(&f.me), &pid(&f.owner), &f.owner)
        .unwrap();
    let id = store.outbox_get_for(&pid(&f.me)).unwrap()[0].0;
    store.group_member_remove(&f.group, &pid(&f.me)).unwrap();
    assert!(!store
        .group_delivery_allowed(id, &pid(&f.owner), &pid(&f.me))
        .unwrap());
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

#[test]
fn delayed_leave_is_idempotent_after_readd_and_does_not_evict_member() {
    let f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(2).input(), &f.me)
        .unwrap();
    let leave = GroupControl::new_leave(f.group, pid(&f.owner), 1, &f.owner).unwrap();
    let row = f.input(1, leave.to_bytes().unwrap(), 44);
    assert!(
        !store
            .commit_received_group(row.input(), &f.me)
            .unwrap()
            .deferred
    );
    assert!(store
        .group_members(&f.group)
        .unwrap()
        .contains(&pid(&f.owner)));
    assert_eq!(store.group_get(&f.group).unwrap().unwrap().epoch, 2);
    assert!(store
        .has_dm_receipt(&row.sender, &row.recipient, &row.payload)
        .unwrap());
}

#[test]
fn response_nonce_quota_failure_rolls_back_all_application_changes() {
    let f = Fixture::new();
    let store = open(&f.dir);
    store
        .ensure_recovery_request(
            GroupDependency {
                group: f.group,
                responder: pid(&f.owner),
                need: RecoveryNeed::Roster { known_epoch: None },
            },
            &f.me,
        )
        .unwrap();
    let request = store.due_recovery_requests().unwrap().remove(0);
    let ctrl = GroupControl::from_bytes(&f.snapshot(0).content).unwrap();
    let response = RecoveryResponse::new(&request, 0, &ctrl, &f.owner).unwrap();
    let row = f.input(
        1,
        GroupControl::RecoveryResponse { response }
            .to_bytes()
            .unwrap(),
        45,
    );
    for id in 0_u8..16 {
        store
            .conn
            .execute(
                "INSERT INTO group_recovery_seen(tag,peer_tag,expires_at) VALUES(?1,?2,?3)",
                params![
                    vec![id; 32],
                    store.dependency_tag(b"peer", &[&pid(&f.owner)]),
                    chrono_time() + 120
                ],
            )
            .unwrap();
    }
    assert!(store.commit_received_group(row.input(), &f.me).is_err());
    assert_eq!(n(&store, "group_recovery_seen"), 16);
    assert_eq!(n(&store, "group_recovery_requests"), 1);
    assert_eq!(n(&store, "groups"), 0);
    assert_eq!(n(&store, "dm_receipts"), 0);
    assert_eq!(n(&store, "outbox"), 0);
}

#[test]
fn invalid_or_unreadable_watermark_is_never_treated_as_first_install() {
    let f = Fixture::new();
    let store = open(&f.dir);
    store
        .commit_received_group(f.snapshot(0).input(), &f.me)
        .unwrap();
    store
        .commit_received_group(f.skd(0).input(), &f.me)
        .unwrap();
    store
        .conn
        .execute("UPDATE their_sender_watermarks SET gen=-1", [])
        .unwrap();
    assert!(store
        .their_sender_watermark_get(&f.group, &pid(&f.owner))
        .is_err());
    store
        .conn
        .execute_batch("DROP TABLE their_sender_watermarks")
        .unwrap();
    assert!(store
        .their_sender_watermark_get(&f.group, &pid(&f.owner))
        .is_err());
}
