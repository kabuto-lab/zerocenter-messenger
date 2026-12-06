use super::*;
use crate::core::profile::{write_identity_with, IdentityWriteStage as Stage};

#[test]
fn scheduler_rotates_once_persists_and_prunes_without_changing_peer_or_session_keys() {
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileLock::acquire(dir.path()).unwrap();
    let mut identity = Identity::generate();
    identity.save(&profile).unwrap();
    let old = identity.prekey_locator();
    let peer = identity.peer_id();
    let pq = identity.ml_kem_ek_bytes().to_vec();
    assert!(!identity
        .maintain_prekeys_at(&profile, old.send_until - 1)
        .unwrap());
    assert!(identity
        .maintain_prekeys_at(&profile, old.send_until)
        .unwrap());
    assert_eq!(identity.signed_prekey_gen(), 1);
    assert!(identity
        .secret_for_locator(&old, old.send_until + MAX_ENVELOPE_LIFETIME)
        .is_ok());
    let loaded = Identity::load_or_create(&profile).unwrap();
    assert_eq!(loaded.prekey_locator(), identity.prekey_locator());
    // Early rotation makes the old retained key expire before current is due.
    let later = old.send_until + MAX_ENVELOPE_LIFETIME - 100;
    identity.rotate_and_save_at(&profile, later).unwrap();
    assert!(identity
        .maintain_prekeys_at(&profile, old.send_until + MAX_ENVELOPE_LIFETIME + 1)
        .unwrap());
    assert!(identity
        .secret_for_locator(&old, old.send_until + MAX_ENVELOPE_LIFETIME + 1)
        .is_err());
    let generation = identity.signed_prekey_gen();
    let resume_at = later + PREKEY_PERIOD * 4;
    assert!(identity.maintain_prekeys_at(&profile, resume_at).unwrap());
    assert_eq!(identity.signed_prekey_gen(), generation + 1);
    assert_eq!(identity.retained_prekey_count(), 0);
    assert!(!identity.maintain_prekeys_at(&profile, resume_at).unwrap());
    assert_eq!(identity.peer_id(), peer);
    assert_eq!(identity.ml_kem_ek_bytes(), pq);
    assert_eq!(
        Identity::load_or_create(&profile).unwrap().prekey_locator(),
        identity.prekey_locator()
    );
}

#[test]
fn multiple_rotations_retain_exact_operands_until_original_accept_until() {
    let mut identity = Identity::generate();
    let start = identity.prekey_locator().issued_at;
    let initial = identity.prekey_locator();
    let peer = identity.peer_id();
    let mut locators = vec![initial];
    for i in 1..=3 {
        identity.rotate_prekey_at(start + i).unwrap();
        locators.push(identity.prekey_locator());
    }
    for locator in &locators {
        let secret = identity.secret_for_locator(locator, start + 4).unwrap();
        assert_eq!(X25519Public::from(secret).as_bytes(), &locator.public);
    }
    assert_eq!(identity.peer_id(), peer);
    assert_eq!(identity.retained_prekey_count(), 3);
    assert!(identity
        .secret_for_locator(&initial, initial.send_until + MAX_ENVELOPE_LIFETIME)
        .is_ok());
    assert!(identity
        .secret_for_locator(&initial, initial.send_until + MAX_ENVELOPE_LIFETIME + 1)
        .is_err());
    let mut wrong = initial;
    wrong.generation += 1;
    assert!(identity.secret_for_locator(&wrong, start + 4).is_err());
    let mut wrong = initial;
    wrong.send_until += 1;
    assert!(identity.secret_for_locator(&wrong, start + 4).is_err());
    let reference = identity.signed_prekey_ref().unwrap();
    reference.verify(&peer, start + 4).unwrap();
    let mut wrong = reference;
    wrong.locator.generation += 1;
    assert!(wrong.verify(&peer, start + 4).is_err());
}

#[test]
fn missed_periods_rotate_once_and_ring_pressure_never_deletes_valid_keys() {
    let mut identity = Identity::generate();
    let at = identity.prekey_locator().issued_at;
    for i in 1..=8 {
        identity.rotate_prekey_at(at + i).unwrap();
    }
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&identity.to_file()).unwrap());
    assert!(identity.rotate_prekey_at(at + 9).is_err());
    assert!(serde_json::to_vec(&identity.to_file()).unwrap() == *bytes);
    assert!(identity.rotate_prekey_at(at - 1).is_err());
    assert_eq!(identity.signed_prekey_gen(), 8);
    let later = at + PREKEY_PERIOD * 4;
    assert!(identity.rotation_due_at(later));
    identity.rotate_prekey_at(later).unwrap();
    assert_eq!(identity.signed_prekey_gen(), 9);
    assert_eq!(identity.retained_prekey_count(), 0);
    assert_eq!(identity.prekey_locator().issued_at, later);
    let before = serde_json::to_vec(&identity.to_file()).unwrap();
    assert!(identity.rotate_prekey_at(i64::MAX).is_err());
    assert!(serde_json::to_vec(&identity.to_file()).unwrap() == before);
}

#[test]
fn legacy_ring_migration_is_fixed_once_and_preserves_identity_and_prekeys() {
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileLock::acquire(dir.path()).unwrap();
    let mut identity = Identity::generate();
    let first = identity.prekey_locator();
    let secret = identity.x25519_secret().to_bytes();
    let signature = identity.x25519_signature().to_bytes();
    identity.rotate_signed_prekey().unwrap();
    let mut old = identity.to_file();
    old.prekey_format = None;
    old.prekey_lifetime = None;
    old.retained_prekeys = None;
    old.prev_x25519_private = Some(secret);
    old.prev_x25519_public = Some(first.public);
    old.prev_x25519_signature = Some(signature);
    let path = dir.path().join("identity.json");
    std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
    let loaded = Identity::load_or_create(&profile).unwrap();
    assert_eq!(loaded.peer_id(), identity.peer_id());
    assert_eq!(loaded.x25519_public(), identity.x25519_public());
    assert_eq!(loaded.retained_prekey_count(), 1);
    assert_eq!(
        loaded.prev_x25519_public().unwrap().as_bytes(),
        &first.public
    );
    let migrated = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
    let reloaded = Identity::load_or_create(&profile).unwrap();
    assert!(std::fs::read(path).unwrap() == *migrated);
    assert_eq!(
        reloaded.retained_prekeys[0].lifetime.accept_until,
        loaded.retained_prekeys[0].lifetime.accept_until
    );
}

#[test]
fn malformed_current_retained_or_pq_keys_never_regenerate_any_identity_material() {
    for case in 0..8 {
        let dir = tempfile::tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let mut identity = Identity::generate();
        identity.rotate_signed_prekey().unwrap();
        let mut file = identity.to_file();
        match case {
            0 => file.x25519_private = None,
            1 => file.x25519_public.as_mut().unwrap()[0] ^= 1,
            2 => file.x25519_signature.as_mut().unwrap()[0] ^= 1,
            3 => file.retained_prekeys.as_mut().unwrap()[0].secret[0] ^= 16,
            4 => {
                let duplicate = file.retained_prekeys.as_ref().unwrap()[0].clone();
                file.retained_prekeys.as_mut().unwrap().push(duplicate);
            }
            5 => file.ml_kem_dk.as_mut().unwrap().fill(0),
            6 => file.prekey_format = Some(3),
            _ => file.prekey_lifetime.as_mut().unwrap().accept_until += 1,
        }
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&file).unwrap());
        let path = dir.path().join("identity.json");
        std::fs::write(&path, &*bytes).unwrap();
        assert!(Identity::load_or_create(&profile).is_err(), "case {case}");
        assert!(std::fs::read(path).unwrap() == *bytes);
    }
}

#[test]
fn atomic_rotation_reconciles_ram_after_every_failed_write_boundary() {
    for stage in [
        Stage::Created,
        Stage::Protected,
        Stage::PartialWrite,
        Stage::Written,
        Stage::Synced,
        Stage::Replaced,
        Stage::DirectorySynced,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let mut identity = Identity::load_or_create(&profile).unwrap();
        let peer = identity.peer_id();
        let at = identity.prekey_locator().issued_at + 1;
        let result = identity.rotate_and_save_with(&profile, at, |candidate, profile| {
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&candidate.to_file())?);
            write_identity_with(profile, &bytes, |current, _| {
                ensure!(current != stage, "injected failure");
                Ok(())
            })
        });
        assert!(result.is_err());
        let loaded = Identity::load_or_create(&profile).unwrap();
        let installed = matches!(stage, Stage::Replaced | Stage::DirectorySynced);
        assert_eq!(identity.peer_id(), peer);
        assert_eq!(identity.prekey_locator(), loaded.prekey_locator());
        assert_eq!(identity.signed_prekey_gen(), u64::from(installed));
        assert_eq!(identity.retained_prekey_count(), usize::from(installed));
    }
}
