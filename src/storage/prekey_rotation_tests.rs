use super::*;
use crate::core::identity::{Identity, SUITE_CLASSICAL, SUITE_PQ};
use crate::network::MlKemPrekey;

fn bundle(identity: &Identity) -> PrekeyResponse {
    let mut result = PrekeyResponse {
        prekey: None,
        x25519_public: *identity.x25519_public().as_bytes(),
        signature: identity.x25519_signature().to_bytes(),
        otpk: None,
        pq_prekey: Some(MlKemPrekey {
            ek: identity.ml_kem_ek_bytes().to_vec(),
            signature: identity.ml_kem_signature().to_bytes(),
        }),
        suites: SUITE_CLASSICAL | SUITE_PQ,
        capability_sig: None,
    };
    identity.attest_prekey_bundle(&mut result).unwrap();
    result
}
fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [42; 32]).unwrap()
}

#[test]
fn signed_return_address_survives_restart_without_fabricating_bundle_or_pq_suite() {
    use crate::crypto::ratchet::{EstablishmentSuite, RatchetState};
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let identity = Identity::generate();
    let peer = identity.peer_id().to_bytes();
    let reference = bundle(&identity).prekey.unwrap();
    // A signed address alone cannot create a session or capability proof.
    store
        .remember_return_prekey(&peer, &reference, chrono_time())
        .unwrap();
    assert!(store.return_prekey(&peer, chrono_time()).unwrap().is_none());
    let state = RatchetState::new_initiator([9; 32], *identity.x25519_public())
        .with_establishment_suite(EstablishmentSuite::HybridX25519MlKem768)
        .to_json()
        .unwrap();
    store.save_session(&peer, state.as_bytes()).unwrap();
    store
        .remember_return_prekey(&peer, &reference, chrono_time())
        .unwrap();
    assert!(store.load_verified_prekey_bundle(&peer).unwrap().is_none());
    assert_eq!(
        store.load_session(&peer).unwrap().unwrap(),
        state.as_bytes()
    );
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store.return_prekey(&peer, chrono_time()).unwrap(),
        Some(reference.locator)
    );
    assert_eq!(
        store
            .session_anchor(&peer)
            .unwrap()
            .unwrap()
            .establishment_suite,
        EstablishmentSuite::HybridX25519MlKem768
    );
    assert!(store
        .return_prekey(&peer, reference.locator.send_until + 1)
        .is_err());
    let mut forged = reference.clone();
    forged.signature[0] ^= 1;
    assert!(store
        .remember_return_prekey(&peer, &forged, chrono_time())
        .is_err());
    assert!(store
        .remember_return_prekey(
            &Identity::generate().peer_id().to_bytes(),
            &reference,
            chrono_time()
        )
        .is_err());
    assert_eq!(
        store.return_prekey(&peer, chrono_time()).unwrap(),
        Some(reference.locator)
    );
}

#[test]
fn return_address_floor_and_encrypted_anchor_roll_back_together_on_write_or_commit_failure() {
    use crate::crypto::ratchet::RatchetState;
    for fault in ["floor", "anchor", "commit"] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let identity = Identity::generate();
        let peer = identity.peer_id().to_bytes();
        let reference = bundle(&identity).prekey.unwrap();
        let state = RatchetState::new_initiator([8; 32], *identity.x25519_public())
            .to_json()
            .unwrap();
        store.save_session(&peer, state.as_bytes()).unwrap();
        if fault == "commit" {
            store.conn.execute_batch("CREATE TABLE parent(id INTEGER PRIMARY KEY);CREATE TABLE child(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fault AFTER UPDATE ON session_anchors BEGIN INSERT INTO child VALUES(1);END;").unwrap();
        } else {
            let (op, table) = if fault == "floor" {
                ("INSERT", "prekey_generation_floor")
            } else {
                ("UPDATE", "session_anchors")
            };
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT,'fault');END;")).unwrap();
        }
        assert!(
            store
                .remember_return_prekey(&peer, &reference, chrono_time())
                .is_err(),
            "{fault}"
        );
        assert!(store
            .session_anchor(&peer)
            .unwrap()
            .unwrap()
            .return_prekey
            .is_none());
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM prekey_generation_floor", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        store.conn.execute_batch("DROP TRIGGER fault;").unwrap();
        store
            .remember_return_prekey(&peer, &reference, chrono_time())
            .unwrap();
        assert_eq!(
            store.return_prekey(&peer, chrono_time()).unwrap(),
            Some(reference.locator)
        );
        assert_eq!(
            store.load_session(&peer).unwrap().unwrap(),
            state.as_bytes()
        );
    }
}

#[test]
fn v8_migration_commit_failure_restores_ddl_version_and_precommit_rows() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    store
        .conn
        .execute(
            "INSERT INTO session_repair_pending(tag,expires_at,body) VALUES(?1,?2,?3)",
            params![
                b"prior",
                chrono_time() + 120,
                store.encrypt_at_rest(b"prior exchange")
            ],
        )
        .unwrap();
    store.conn.execute_batch("DROP TABLE prekey_bundle_cache; DROP TABLE prekey_generation_floor; PRAGMA user_version=7;
        PRAGMA foreign_keys=ON;
        CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER fault AFTER DELETE ON session_repair_pending BEGIN INSERT INTO fault_child VALUES(1); END;").unwrap();
    assert!(store.migrate_prekey_rotation().is_err());
    assert_eq!(
        store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        7
    );
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM session_repair_pending", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(store.conn.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('prekey_bundle_cache','prekey_generation_floor')",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    store.conn.execute_batch("DROP TRIGGER fault").unwrap();
    store.migrate_prekey_rotation().unwrap();
    assert_eq!(
        store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        8
    );
}

#[test]
fn verified_cache_floor_survives_reopen_corruption_and_conflicting_signed_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let mut remote = Identity::generate();
    let peer = remote.peer_id().to_bytes();
    let first = bundle(&remote);
    store.save_verified_prekey_bundle(&peer, &first).unwrap();
    remote.rotate_signed_prekey().unwrap();
    let next = bundle(&remote);
    store.save_verified_prekey_bundle(&peer, &next).unwrap();
    assert!(store.save_verified_prekey_bundle(&peer, &first).is_err());
    for case in 0..3 {
        let mut conflict = next.clone();
        let mut locator = conflict.prekey.as_ref().unwrap().locator;
        match case {
            0 => {
                locator.issued_at += 1;
                locator.send_until += 1;
            }
            1 => locator.generation += 1, // A fresh generation cannot reuse the public key.
            _ => locator.public = first.x25519_public,
        }
        conflict.prekey =
            Some(crate::protocol::prekey::SignedPrekeyRef::new(locator, remote.keypair()).unwrap());
        if case == 2 {
            conflict.x25519_public = locator.public;
        }
        assert!(
            store.save_verified_prekey_bundle(&peer, &conflict).is_err(),
            "case {case}"
        );
    }
    drop(store);
    let store = open(&dir);
    assert_eq!(
        store
            .load_verified_prekey_bundle(&peer)
            .unwrap()
            .unwrap()
            .prekey,
        next.prekey
    );
    let bytes: Vec<u8> = store
        .conn
        .query_row("SELECT body FROM prekey_bundle_cache", [], |r| r.get(0))
        .unwrap();
    assert!(!bytes.windows(10).any(|w| w == b"generation"));
    store
        .conn
        .execute("UPDATE prekey_bundle_cache SET body=?1", [vec![0_u8; 30]])
        .unwrap();
    assert!(store.load_verified_prekey_bundle(&peer).is_err());
    assert!(store.save_verified_prekey_bundle(&peer, &first).is_err());
    store.save_verified_prekey_bundle(&peer, &next).unwrap();
}

#[test]
fn verified_cache_rolls_back_all_writes_and_commit() {
    for (table, operation) in [
        ("prekeys_seen", "INSERT"),
        ("prekeys_seen", "UPDATE"), // PQ pin, after inserting the base key.
        ("prekey_generation_floor", "INSERT"),
        ("prekey_bundle_cache", "INSERT"),
        ("COMMIT", "INSERT"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let remote = Identity::generate();
        let peer = remote.peer_id().to_bytes();
        let response = bundle(&remote);
        if table == "COMMIT" {
            store.conn.execute_batch("PRAGMA foreign_keys=ON;
                CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fault AFTER INSERT ON prekey_bundle_cache BEGIN INSERT INTO fault_child VALUES(1); END;").unwrap();
        } else {
            store.conn.execute_batch(&format!("CREATE TRIGGER fault BEFORE {operation} ON {table} BEGIN SELECT RAISE(ABORT,'fault'); END;")).unwrap();
        }
        assert!(
            store.save_verified_prekey_bundle(&peer, &response).is_err(),
            "{table}"
        );
        for name in [
            "prekeys_seen",
            "prekey_generation_floor",
            "prekey_bundle_cache",
        ] {
            let count: i64 = store
                .conn
                .query_row(&format!("SELECT count(*) FROM {name}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 0, "{table}: partial {name}");
        }
        store.conn.execute_batch("DROP TRIGGER fault").unwrap();
        store.save_verified_prekey_bundle(&peer, &response).unwrap();
        assert_eq!(
            store.load_pq_prekey(&peer).unwrap().unwrap(),
            remote.ml_kem_ek_bytes()
        );
    }
}

#[test]
fn v8_migration_is_atomic_fences_only_legacy_hello_and_preserves_pending_commit() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let me = Identity::generate();
    let remote = Identity::generate();
    let peer = remote.peer_id().to_bytes();
    let mut payload = EncryptedPayload::from_bytes(
        &serde_json::to_vec(&serde_json::json!({
            "dh":vec![1;32],"pn":0,"n":0,"ct":[1],"x3dh_eph":vec![2;32]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut expected = Vec::new();
    for kind in 0..3 {
        if kind == 1 {
            payload.x3dh_eph = None;
        }
        if kind == 2 {
            payload.x3dh_eph = Some([2; 32]);
            payload.ad_ver = 2;
        }
        let wire = ProtocolMessage::new_direct_signed(
            peer.clone(),
            me.peer_id().to_bytes(),
            payload.to_bytes().unwrap(),
            me.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        let id = store
            .queue_dm(&me.peer_id().to_bytes(), &peer, b"preserved history", 600)
            .unwrap();
        store
            .prepare_outbox_dm(id, &peer, &wire, b"unchanged session")
            .unwrap();
        expected.push((id, wire, store.outbox_expires_at(id).unwrap()));
    }
    // Raw encrypted opaque fixtures prove migration preserves post-commit data
    // without parsing/re-signing the legacy frame or candidate.
    for (tag, committed) in [(b"before".as_slice(), 0), (b"after".as_slice(), 1)] {
        store.conn.execute("INSERT INTO session_repair_pending(tag,expires_at,commit_sent,body) VALUES(?1,?2,?3,?4)",params![tag,chrono_time()+120,committed,store.encrypt_at_rest(b"legacy candidate")]).unwrap();
    }
    store
        .save_prekey(
            &peer,
            remote.x25519_public().as_bytes(),
            &remote.x25519_signature().to_bytes(),
        )
        .unwrap();
    store.conn.execute_batch("DROP TABLE prekey_bundle_cache; DROP TABLE prekey_generation_floor; PRAGMA user_version=7;
        CREATE TRIGGER fault BEFORE UPDATE ON dm_deliveries BEGIN SELECT RAISE(ABORT,'fault'); END;").unwrap();
    assert!(store.migrate_prekey_rotation().is_err());
    let version: i64 = store
        .conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 7);
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM session_repair_pending", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        2
    );
    store.conn.execute_batch("DROP TRIGGER fault").unwrap();
    drop(store);
    let store = open(&dir);
    for (index, (id, wire, expiry)) in expected.iter().enumerate() {
        assert_eq!(
            store
                .outbox_get_for(&peer)
                .unwrap()
                .iter()
                .find(|r| r.0 == *id)
                .unwrap()
                .1,
            *wire
        );
        assert_eq!(store.outbox_expires_at(*id).unwrap(), *expiry);
        let status = store.delivery_for_outbox(*id).unwrap().unwrap();
        assert_eq!(
            status.error_code.as_deref(),
            if index == 0 {
                Some("protocol_upgrade_requires_resend")
            } else {
                None
            }
        );
        if index == 0 {
            assert!(!store.delivery_can_attempt(*id).unwrap());
        }
    }
    assert!(store.load_verified_prekey_bundle(&peer).unwrap().is_none());
    assert_eq!(
        store.load_session(&peer).unwrap().unwrap(),
        b"unchanged session"
    );
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM messages", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
    let body: Vec<u8> = store
        .conn
        .query_row(
            "SELECT body FROM session_repair_pending WHERE commit_sent=1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(store.decrypt_at_rest(&body).unwrap(), b"legacy candidate");
    assert_eq!(
        store
            .conn
            .query_row("SELECT count(*) FROM session_repair_pending", [], |r| r
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
}
