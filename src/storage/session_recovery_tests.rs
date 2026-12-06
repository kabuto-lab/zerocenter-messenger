use super::*;
use crate::crypto::ratchet::Header;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

fn branch() -> ReceiveOnlyChain {
    let secret = StaticSecret::random_from_rng(OsRng);
    let mut sender = RatchetState::new_initiator([8; 32], PublicKey::from(&secret));
    let mut receiver = RatchetState::new_responder([8; 32], secret);
    let packet = sender.encrypt(b"first", b"ad").unwrap();
    receiver.decrypt(&packet, b"ad").unwrap();
    ReceiveOnlyChain::from_authenticated_bootstrap(&receiver, &packet.header).unwrap()
}
fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [43; 32]).unwrap()
}

#[test]
fn branch_commit_faults_preserve_winner_receipt_history_and_otpk() {
    for table in [
        "dm_receipts",
        "receive_branches",
        "messages",
        "my_otpks",
        "contacts",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store.save_session(b"peer", b"winner").unwrap();
        let otpk = store.add_my_otpk(&[9; 32], &[10; 32], &[11; 64]).unwrap();
        let operation = if table == "my_otpks" {
            "DELETE"
        } else {
            "INSERT"
        };
        store.conn.execute_batch(&format!("CREATE TRIGGER fail BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'fault'); END;")).unwrap();
        let bytes = branch().to_json().unwrap();
        assert!(store
            .commit_received_dm_state(
                b"peer",
                b"me",
                b"wire",
                b"first",
                Some(ReceiveState::Branch(&bytes)),
                Some(otpk),
                chrono_time() + 600
            )
            .is_err());
        assert_eq!(store.load_session(b"peer").unwrap().unwrap(), b"winner");
        assert!(store.load_receive_branch(b"peer").unwrap().is_none());
        assert!(!store.has_dm_receipt(b"peer", b"me", b"wire").unwrap());
        assert!(store.load_otpk_private(otpk).unwrap().is_some());
        drop(store);
        let store = open(&dir);
        store.conn.execute_batch("DROP TRIGGER fail").unwrap();
        assert!(store
            .commit_received_dm_state(
                b"peer",
                b"me",
                b"wire",
                b"first",
                Some(ReceiveState::Branch(&bytes)),
                Some(otpk),
                chrono_time() + 600
            )
            .unwrap());
        assert_eq!(store.load_session(b"peer").unwrap().unwrap(), b"winner");
        assert!(store.load_receive_branch(b"peer").unwrap().is_some());
        assert!(store.load_otpk_private(otpk).unwrap().is_none());
    }
}

#[test]
fn branch_expiry_is_immutable_and_another_chain_cannot_replace_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bytes = branch().to_json().unwrap();
    let expiry = chrono_time() + 600;
    let tx = store.conn.unchecked_transaction().unwrap();
    store
        .save_receive_state_in(&tx, b"peer", ReceiveState::Branch(&bytes), expiry)
        .unwrap();
    tx.commit().unwrap();
    let tx = store.conn.unchecked_transaction().unwrap();
    store
        .save_receive_state_in(&tx, b"peer", ReceiveState::Branch(&bytes), expiry + 1000)
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(
        store.load_receive_branch(b"peer").unwrap().unwrap().1,
        expiry
    );
    let other = branch().to_json().unwrap();
    let tx = store.conn.unchecked_transaction().unwrap();
    assert!(store
        .save_receive_state_in(&tx, b"peer", ReceiveState::Branch(&other), expiry)
        .is_err());
    drop(tx);
    let raw: Vec<u8> = store
        .conn
        .query_row("SELECT body FROM receive_branches", [], |r| r.get(0))
        .unwrap();
    assert!(!raw.windows(8).any(|w| w == b"chain_ke"));
    drop(store);
    let store = open(&dir);
    assert!(store
        .load_receive_branch(b"peer")
        .unwrap()
        .unwrap()
        .0
        .same_chain(&ReceiveOnlyChain::from_json(&bytes).unwrap()));
    assert_eq!(store.receive_branch_session_ids().unwrap().len(), 1);
    assert!(!store
        .load_receive_branch(b"peer")
        .unwrap()
        .unwrap()
        .0
        .matches_header(&Header {
            dh: [0; 32],
            pn: 0,
            n: 0
        }));
}

#[test]
fn known_session_anchor_survives_missing_or_corrupt_ratchet_blob() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let state = RatchetState::new_initiator([5; 32], PublicKey::from([7; 32]));
    store
        .save_session(b"peer", state.to_json().unwrap().as_bytes())
        .unwrap();
    let anchor = store.session_anchor(b"peer").unwrap().unwrap();
    assert_eq!(anchor.commitment, session_commitment(&state.session_id()));
    store.delete_session(b"peer").unwrap();
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store.session_anchor(b"peer").unwrap().unwrap().commitment,
        anchor.commitment
    );
    assert!(store.session_anchor(b"stranger").unwrap().is_none());
}

#[test]
fn repair_commit_rolls_back_each_write_and_commit_and_preserves_wire() {
    use crate::protocol::session_repair::{RepairBody as B, RepairFrame as F};
    use libp2p::identity::Keypair;
    for (table, operation) in [
        ("ratchet_sessions", "INSERT"),
        ("session_anchors", "UPDATE"),
        ("pq_peer_watermarks", "INSERT"),
        ("session_repair_commits", "INSERT"),
        ("dm_deliveries", "UPDATE"),
        ("my_otpks", "DELETE"),
        ("prekeys_seen", "INSERT"),
        ("prekeys_seen", "UPDATE"),
        ("session_repair_pending", "DELETE"),
        ("COMMIT", "INSERT"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let remote = Keypair::generate_ed25519();
        let me = Keypair::generate_ed25519();
        let peer = remote.public().to_peer_id().to_bytes();
        let mine = me.public().to_peer_id().to_bytes();
        let old = RatchetState::new_initiator([5; 32], PublicKey::from([7; 32]));
        // The core supplies this mark only after validated hybrid derivation.
        // Exercise the extra protected-state/pin writes in the same commit.
        let next = RatchetState::new_initiator([6; 32], PublicKey::from([7; 32]))
            .with_establishment_suite(
                crate::crypto::ratchet::EstablishmentSuite::HybridX25519MlKem768,
            );
        let old_bytes = old.to_json().unwrap();
        let next_bytes = next.to_json().unwrap();
        store.save_session(&peer, old_bytes.as_bytes()).unwrap();
        let anchor = store.session_anchor(&peer).unwrap().unwrap();
        let id = store
            .queue_dm(&mine, &peer, b"original history", 600)
            .unwrap();
        store
            .prepare_outbox_dm(id, &peer, b"original wire", old_bytes.as_bytes())
            .unwrap();
        let before = store.outbox_get_for(&peer).unwrap();
        let expiry = store.outbox_expires_at(id).unwrap();
        let otpk = store.add_my_otpk(&[9; 32], &[10; 32], &[11; 64]).unwrap();
        let bundle = crate::network::PrekeyResponse {
            prekey: None,
            x25519_public: [7; 32],
            signature: [0; 64],
            otpk: None,
            pq_prekey: Some(crate::network::MlKemPrekey {
                ek: vec![1; 1184],
                signature: [0; 64],
            }),
            suites: 0,
            capability_sig: None,
        };
        let offer = F::new(
            crate::protocol::session_repair::RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: mine.clone(),
                old_commitment: anchor.commitment,
                generation: 1,
                nonce_a: [1; 32],
                nonce_b: [2; 32],
                expires_at: chrono_time() + 120,
            },
            B::Offer {
                bundle: bundle.clone(),
            },
            &remote,
        )
        .unwrap();
        let challenge = F::new(
            crate::protocol::session_repair::RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: peer.clone(),
                old_commitment: anchor.commitment,
                generation: 1,
                nonce_a: [1; 32],
                nonce_b: [2; 32],
                expires_at: offer.expires_at,
            },
            B::Challenge {
                offer_hash: offer.hash().unwrap(),
                bundle,
            },
            &me,
        )
        .unwrap();
        let packet = {
            let mut sender = next.clone();
            sender.encrypt(b"initialization", b"ad").unwrap()
        };
        let commit = F::new(
            crate::protocol::session_repair::RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: mine.clone(),
                old_commitment: anchor.commitment,
                generation: 1,
                nonce_a: [1; 32],
                nonce_b: [2; 32],
                expires_at: offer.expires_at,
            },
            B::Commit {
                offer: Box::new(offer.clone()),
                challenge: Box::new(challenge.clone()),
                ephemeral: [3; 32],
                otpk_id: Some(otpk),
                pq_ciphertext: None,
                transcript: [4; 32],
                confirmation: [5; 32],
                ratchet_init: packet,
            },
            &remote,
        )
        .unwrap();
        let ack = F::new(
            crate::protocol::session_repair::RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: peer.clone(),
                old_commitment: anchor.commitment,
                generation: 1,
                nonce_a: [1; 32],
                nonce_b: [2; 32],
                expires_at: offer.expires_at,
            },
            B::Ack {
                commit_hash: commit.hash().unwrap(),
                transcript: [4; 32],
                confirmation: [6; 32],
            },
            &me,
        )
        .unwrap();
        store
            .save_pending_repair(&PendingRepair {
                peer: peer.clone(),
                outgoing: challenge,
                offer: Some(offer),
                challenge: None,
                commit: None,
                candidate: None,
                confirmation_key: None,
            })
            .unwrap();
        if table == "COMMIT" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fault AFTER INSERT ON session_repair_commits BEGIN INSERT INTO fault_child VALUES(1); END;").unwrap();
        } else {
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'fault'); END;")).unwrap();
        }
        assert!(
            store
                .commit_session_repair(&peer, next_bytes.as_bytes(), &commit, &ack, Some(otpk))
                .is_err(),
            "{table}"
        );
        assert_eq!(
            store.load_session(&peer).unwrap().unwrap(),
            old_bytes.as_bytes()
        );
        assert_eq!(store.session_anchor(&peer).unwrap().unwrap().generation, 0);
        assert!(store.repair_receipt(&peer).unwrap().is_none());
        assert!(store.pending_repair(&peer).unwrap().is_some());
        assert!(store.load_otpk_private(otpk).unwrap().is_some());
        assert_eq!(store.outbox_get_for(&peer).unwrap(), before);
        drop(store);
        let store = open(&dir);
        store.conn.execute_batch("DROP TRIGGER fault").unwrap();
        store
            .commit_session_repair(&peer, next_bytes.as_bytes(), &commit, &ack, Some(otpk))
            .unwrap();
        assert_eq!(store.session_anchor(&peer).unwrap().unwrap().generation, 1);
        assert!(store.pending_repair(&peer).unwrap().is_none());
        assert!(store.load_otpk_private(otpk).unwrap().is_none());
        assert_eq!(store.outbox_get_for(&peer).unwrap(), before);
        assert_eq!(store.outbox_expires_at(id).unwrap(), expiry);
        assert_eq!(
            store
                .delivery_for_history(id)
                .unwrap()
                .unwrap()
                .error_code
                .as_deref(),
            Some("session_replaced_requires_resend")
        );
        assert!(store.retry_delivery(id).is_err());
        assert!(store
            .commit_session_repair(&peer, next_bytes.as_bytes(), &commit, &ack, None)
            .is_err());
    }
}

#[test]
fn collision_branch_count_expiry_and_keyless_terminal_marker_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let chain = branch();
    let header = chain.bound_header();
    let bytes = chain.to_json().unwrap();
    for i in 0..64u8 {
        let tx = store.conn.unchecked_transaction().unwrap();
        store
            .save_receive_state_in(&tx, &[i], ReceiveState::Branch(&bytes), chrono_time() + 600)
            .unwrap();
        tx.commit().unwrap();
    }
    let tx = store.conn.unchecked_transaction().unwrap();
    assert!(store
        .save_receive_state_in(
            &tx,
            b"overflow",
            ReceiveState::Branch(&bytes),
            chrono_time() + 600
        )
        .is_err());
    drop(tx);
    store
        .conn
        .execute(
            "UPDATE receive_branches SET expires_at=?1",
            [chrono_time() - 1],
        )
        .unwrap();
    assert!(store.expired_branch_matches(&[0], &header).unwrap());
    store.prune_receive_branches().unwrap();
    assert!(store.load_receive_branch(&[0]).unwrap().is_none());
    assert_eq!(
        store
            .conn
            .query_row("SELECT COUNT(*) FROM receive_branches", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    let body: Vec<u8> = store
        .conn
        .query_row(
            "SELECT body FROM receive_branch_tombstones LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let text = String::from_utf8(store.decrypt_at_rest(&body).unwrap()).unwrap();
    assert!(
        !text.contains("chain_key") && !text.contains("skipped") && !text.contains("session_id")
    );
    drop(store);
    let store = open(&dir);
    assert!(store.expired_branch_matches(&[0], &header).unwrap());
    assert_eq!(
        store
            .conn
            .query_row("SELECT COUNT(*) FROM receive_branch_tombstones", [], |r| {
                r.get::<_, i64>(0)
            })
            .unwrap(),
        64
    );
}

#[test]
fn collision_branch_byte_cap_counts_serialized_skipped_keys() {
    let secret = StaticSecret::random_from_rng(OsRng);
    let mut sender = RatchetState::new_initiator([8; 32], PublicKey::from(&secret));
    let mut receiver = RatchetState::new_responder([8; 32], secret);
    let packet = (0..=1000)
        .map(|_| sender.encrypt(b"burst", b"ad").unwrap())
        .last()
        .unwrap();
    receiver.decrypt(&packet, b"ad").unwrap();
    let bytes = ReceiveOnlyChain::from_authenticated_bootstrap(&receiver, &packet.header)
        .unwrap()
        .to_json()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let tx = store.conn.unchecked_transaction().unwrap();
    store
        .save_receive_state_in(
            &tx,
            b"first",
            ReceiveState::Branch(&bytes),
            chrono_time() + 600,
        )
        .unwrap();
    tx.commit().unwrap();
    let size: i64 = store
        .conn
        .query_row("SELECT size FROM receive_branches", [], |r| r.get(0))
        .unwrap();
    assert!(size >= bytes.len() as i64);
    // Reserve all but one byte below the next actual serialized branch size.
    store
        .conn
        .execute(
            "UPDATE receive_branches SET size=?1",
            [16 * 1024 * 1024 - size + 1],
        )
        .unwrap();
    let tx = store.conn.unchecked_transaction().unwrap();
    assert!(store
        .save_receive_state_in(
            &tx,
            b"other",
            ReceiveState::Branch(&bytes),
            chrono_time() + 600
        )
        .is_err());
    drop(tx);
    assert_eq!(
        store
            .conn
            .query_row("SELECT COUNT(*) FROM receive_branches", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn migration_seven_backfills_only_valid_anchors_and_failure_is_atomic() {
    for fail in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let state = RatchetState::new_initiator([5; 32], PublicKey::from([7; 32]));
        store
            .save_session(b"valid", state.to_json().unwrap().as_bytes())
            .unwrap();
        store
            .save_session(b"corrupt", b"unreadable old session")
            .unwrap();
        store.conn.execute_batch("DROP TABLE session_anchors;DROP TABLE receive_branches;DROP TABLE receive_branch_tombstones;
            DROP TABLE session_repair_pending;DROP TABLE session_repair_commits;PRAGMA user_version=6;").unwrap();
        if fail {
            store
                .conn
                .execute_batch("CREATE TABLE session_anchors(wrong INTEGER)")
                .unwrap();
        }
        let result = store.migrate_session_recovery();
        if fail {
            assert!(result.is_err());
            assert_eq!(
                store
                    .conn
                    .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                    .unwrap(),
                6
            );
            assert_eq!(
                store
                    .conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE name='receive_branches'",
                        [],
                        |r| r.get::<_, i64>(0)
                    )
                    .unwrap(),
                0
            );
            store
                .conn
                .execute_batch("DROP TABLE session_anchors")
                .unwrap();
            store.migrate_session_recovery().unwrap();
        } else {
            result.unwrap();
        }
        assert!(store.session_anchor(b"valid").unwrap().is_some());
        assert!(store.session_anchor(b"corrupt").unwrap().is_none());
        assert_eq!(
            store.load_session(b"corrupt").unwrap().unwrap(),
            b"unreadable old session"
        );
    }
}

#[test]
fn pending_repair_quota_and_persist_failure_leave_existing_candidates_intact() {
    use crate::protocol::session_repair::{RepairBody as B, RepairContext, RepairFrame as F};
    use libp2p::identity::Keypair;
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let me = Keypair::generate_ed25519();
    for i in 0..17 {
        let peer = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
        let frame = F::new(
            RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: peer.clone(),
                old_commitment: [1; 32],
                generation: 1,
                nonce_a: [2; 32],
                nonce_b: [0; 32],
                expires_at: chrono_time() + 120,
            },
            B::Probe,
            &me,
        )
        .unwrap();
        let pending = PendingRepair {
            peer: peer.clone(),
            outgoing: frame,
            offer: None,
            challenge: None,
            commit: None,
            candidate: None,
            confirmation_key: None,
        };
        if i < 16 {
            assert!(store.repair_pending_capacity(&peer).unwrap());
            store.save_pending_repair(&pending).unwrap();
        } else {
            assert!(!store.repair_pending_capacity(&peer).unwrap());
            assert!(store.save_pending_repair(&pending).is_err());
        }
    }
    store.conn.execute_batch("CREATE TRIGGER fault BEFORE UPDATE ON session_repair_pending BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
    let mut pending = store.due_session_repairs().unwrap().pop().unwrap();
    let before = pending.outgoing.clone();
    pending.outgoing.expires_at -= 1;
    assert!(store.save_pending_repair(&pending).is_err());
    assert_eq!(
        store
            .pending_repair(&pending.peer)
            .unwrap()
            .unwrap()
            .outgoing,
        before
    );
    drop(store);
    let store = open(&dir);
    assert_eq!(store.due_session_repairs().unwrap().len(), 16);
}

#[test]
fn group_defer_commits_branch_and_otpk_atomically_without_applied_receipt() {
    use crate::{crypto::megolm::SenderChain, protocol::GroupControl, storage::GroupReceived};
    use libp2p::identity::Keypair;
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let me = Keypair::generate_ed25519();
    let sender = Keypair::generate_ed25519();
    let peer = sender.public().to_peer_id().to_bytes();
    let mine = me.public().to_peer_id().to_bytes();
    let ctrl = GroupControl::new_sender_key_distribution_signed(
        [7; 32],
        SenderChain::new().current_bundle(),
        0,
        &peer,
        &sender,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    store
        .save_session(&peer, b"winning active session")
        .unwrap();
    let id = store.add_my_otpk(&[9; 32], &[10; 32], &[11; 64]).unwrap();
    let branch = branch().to_json().unwrap();
    store.conn.execute_batch("CREATE TRIGGER fault BEFORE INSERT ON receive_branches BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
    let input = || GroupReceived {
        sender: &peer,
        recipient: &mine,
        payload: b"first group hello",
        content: &ctrl,
        kind: 1,
        state: Some(ReceiveState::Branch(&branch)),
        otpk_id: Some(id),
        expires_at: chrono_time() + 600,
    };
    assert!(store.commit_received_group(input(), &me).is_err());
    assert!(store
        .buffered_response(&peer, &mine, b"first group hello")
        .unwrap()
        .is_none());
    assert!(store.load_otpk_private(id).unwrap().is_some());
    store.conn.execute_batch("DROP TRIGGER fault").unwrap();
    assert!(store.commit_received_group(input(), &me).unwrap().deferred);
    assert!(store.load_receive_branch(&peer).unwrap().is_some());
    assert_eq!(
        store.load_session(&peer).unwrap().unwrap(),
        b"winning active session"
    );
    assert!(!store
        .has_dm_receipt(&peer, &mine, b"first group hello")
        .unwrap());
    assert!(store.load_otpk_private(id).unwrap().is_none());
    drop(store);
    let store = open(&dir);
    assert!(matches!(
        store
            .buffered_response(&peer, &mine, b"first group hello")
            .unwrap(),
        Some(crate::network::DirectMessageResponse::Deferred { .. })
    ));
}
