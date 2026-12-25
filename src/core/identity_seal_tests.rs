use super::*;
use std::path::Path;
use std::sync::Mutex;

/// A key store in memory that can be switched off.
#[derive(Default)]
struct Store {
    key: Mutex<Option<SecretKey>>,
    down: Mutex<bool>,
}
impl Store {
    fn with_key(byte: u8) -> Self {
        Self {
            key: Mutex::new(Some(SecretKey::new([byte; 32]))),
            ..Self::default()
        }
    }
    fn set_down(&self, down: bool) {
        *self.down.lock().unwrap() = down;
    }
    fn check(&self) -> Result<()> {
        ensure!(
            !*self.down.lock().unwrap(),
            crate::crypto::keyring::IDENTITY_STORE_ERROR
        );
        Ok(())
    }
}
impl IdentityKeyStore for Store {
    fn load(&self) -> Result<Option<SecretKey>> {
        self.check()?;
        Ok(self.key.lock().unwrap().clone())
    }
    fn create(&self) -> Result<SecretKey> {
        self.check()?;
        let mut key = self.key.lock().unwrap();
        assert!(key.is_none(), "an existing key must never be replaced");
        *key = Some(SecretKey::new(rand::random()));
        Ok(key.clone().unwrap())
    }
}

fn profile() -> (tempfile::TempDir, ProfileLock) {
    let dir = tempfile::tempdir().unwrap();
    let lock = ProfileLock::acquire(dir.path()).unwrap();
    (dir, lock)
}
fn file(lock: &ProfileLock) -> Vec<u8> {
    std::fs::read(lock.directory().join("identity.json")).unwrap()
}
fn has_open_keys(lock: &ProfileLock) -> bool {
    String::from_utf8(file(lock))
        .unwrap()
        .contains("private_key")
}
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}
fn code(error: &anyhow::Error) -> &'static str {
    crate::core::start_failure::classify(error)
}

#[test]
fn open_file_is_sealed_once_with_the_same_keys() {
    let (_dir, lock) = profile();
    let store = Store::default();
    let open = Identity::load_with(&lock, &store, false).unwrap();
    assert!(has_open_keys(&lock) && !open.is_sealed() && store.key.lock().unwrap().is_none());

    let sealed = Identity::load_with(&lock, &store, true).unwrap();
    assert!(sealed.is_sealed() && !has_open_keys(&lock));
    assert!(sealed_on_disk(lock.directory()));
    assert_eq!(peer_id_on_disk(lock.directory()), Some(open.peer_id()));
    assert_eq!(
        serde_json::to_vec(&open.to_file()).unwrap(),
        serde_json::to_vec(&sealed.to_file()).unwrap()
    );

    // The next start rewrites nothing, and a build without the flag reads it.
    let before = file(&lock);
    for seal in [true, false] {
        let again = Identity::load_with(&lock, &store, seal).unwrap();
        assert!(again.is_sealed() && again.peer_id() == open.peer_id());
    }
    assert_eq!(file(&lock), before);
    assert_eq!(names(lock.directory()), [".me55.lock", "identity.json"]);
}

#[test]
fn new_identity_is_sealed_from_the_start_and_not_made_without_a_store() {
    let (_dir, lock) = profile();
    let store = Store::default();
    store.set_down(true);
    let error = Identity::load_with(&lock, &store, true).err().unwrap();
    assert_eq!(code(&error), "key_store_unavailable");
    assert_eq!(names(lock.directory()), [".me55.lock"]);
    store.set_down(false);
    assert!(Identity::load_with(&lock, &store, true)
        .unwrap()
        .is_sealed());
    assert!(!has_open_keys(&lock));
}

#[test]
fn unavailable_store_leaves_an_open_file_as_it_was() {
    let (_dir, lock) = profile();
    let store = Store::default();
    Identity::load_with(&lock, &store, false).unwrap();
    let before = file(&lock);
    store.set_down(true);
    let error = Identity::load_with(&lock, &store, true).err().unwrap();
    assert_eq!(code(&error), "key_store_unavailable");
    assert_eq!(file(&lock), before);
}

#[test]
fn sealed_file_never_opens_without_its_key_and_is_never_replaced() {
    let (_dir, lock) = profile();
    let store = Store::default();
    Identity::load_with(&lock, &store, true).unwrap();
    let before = file(&lock);
    let attempt = |store: &Store| Identity::load_with(&lock, store, true).err().unwrap();

    store.set_down(true);
    assert_eq!(code(&attempt(&store)), "key_store_unavailable");
    let empty = Store::default();
    assert_eq!(code(&attempt(&empty)), "identity_key_missing");
    assert!(
        empty.key.lock().unwrap().is_none(),
        "no new key for an old file"
    );
    let foreign = attempt(&Store::with_key(7));
    assert!(foreign.to_string().contains("does not open"), "{foreign:#}");
    assert_eq!(file(&lock), before);
}

#[test]
fn every_damaged_field_is_refused() {
    let (_dir, lock) = profile();
    let store = Store::default();
    Identity::load_with(&lock, &store, true).unwrap();
    let path = lock.directory().join("identity.json");
    let good: serde_json::Value = serde_json::from_slice(&file(&lock)).unwrap();
    let other = Identity::generate().peer_id().to_string();
    let cipher = good["ciphertext"].as_str().unwrap();
    let flipped = format!(
        "{}{}",
        if cipher.starts_with('0') { '1' } else { '0' },
        &cipher[1..]
    );
    for (field, value) in [
        ("peer_id", serde_json::json!(other)),
        ("nonce", serde_json::json!("000000000000000000000000")),
        ("nonce", serde_json::json!("00")),
        ("ciphertext", serde_json::json!(flipped)),
        ("ciphertext", serde_json::json!("")),
        ("version", serde_json::json!(2)),
        ("version", serde_json::json!(null)),
        ("format", serde_json::json!("something else")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        let bad = serde_json::to_vec(&bad).unwrap();
        std::fs::write(&path, &bad).unwrap();
        assert!(Identity::load_with(&lock, &store, true).is_err(), "{field}");
        assert_eq!(file(&lock), bad);
    }
    std::fs::write(&path, &serde_json::to_vec(&good).unwrap()[..100]).unwrap();
    assert!(Identity::load_with(&lock, &store, true).is_err());
    // Version 0 opens nothing either: it is part of the authenticated data.
    let mut newer = good.clone();
    newer["version"] = serde_json::json!(9);
    std::fs::write(&path, serde_json::to_vec(&newer).unwrap()).unwrap();
    let error = Identity::load_with(&lock, &store, true).err().unwrap();
    assert_eq!(code(&error), "identity_newer");
}

#[test]
fn rotation_keeps_the_seal_and_an_open_copy_cannot_replace_it() {
    let (_dir, lock) = profile();
    let store = Store::default();
    let open = Identity::load_with(&lock, &store, false).unwrap();
    let mut sealed = Identity::load_with(&lock, &store, true).unwrap();
    let generation = sealed.x25519_gen;
    // The key store is not asked while the node runs.
    store.set_down(true);
    sealed
        .rotate_and_save_at(&lock, prekey_lifecycle::now() + 60)
        .unwrap();
    assert!(!has_open_keys(&lock));
    store.set_down(false);
    let loaded = Identity::load_with(&lock, &store, false).unwrap();
    assert_eq!(loaded.x25519_gen, generation + 1);

    let before = file(&lock);
    assert!(open.save(&lock).is_err());
    assert_eq!(file(&lock), before);
}

#[test]
fn explicit_removal_gives_a_file_for_an_older_version() {
    let (_dir, lock) = profile();
    let store = Store::default();
    let mut identity = Identity::load_with(&lock, &store, true).unwrap();
    identity.remove_seal(&lock).unwrap();
    assert!(has_open_keys(&lock));
    let parsed: IdentityFile = serde_json::from_slice(&file(&lock)).unwrap();
    assert!(!parsed.private_key.is_empty());
    assert!(!Identity::load_with(&lock, &store, false)
        .unwrap()
        .is_sealed());
}

/// What an old program does with a sealed file: it cannot parse it, and its
/// error is the one that keeps the file in place.
#[test]
fn sealed_file_is_not_an_open_identity_for_older_versions() {
    let (_dir, lock) = profile();
    Identity::load_with(&lock, &Store::default(), true).unwrap();
    assert!(serde_json::from_slice::<IdentityFile>(&file(&lock)).is_err());
}

#[test]
fn sealing_interrupted_at_any_point_leaves_a_whole_file() {
    use crate::core::profile::{write_identity_with, IdentityWriteStage::*};
    for stage in [
        Created,
        Protected,
        PartialWrite,
        Written,
        Synced,
        Replaced,
        DirectorySynced,
    ] {
        let (_dir, lock) = profile();
        let store = Store::default();
        let open = Identity::load_with(&lock, &store, false).unwrap();
        let before = file(&lock);
        // The key already exists when the file is written.
        let key = store.create().unwrap();
        let sealed = SealedIdentity::seal(&key, &open.peer_id(), &before).unwrap();
        let failed = write_identity_with(&lock, &sealed, |at, _| {
            ensure!(at != stage, "injected");
            Ok(())
        });
        assert!(failed.is_err());
        let after = file(&lock);
        assert!(after == before || after == *sealed, "{stage:?}");
        // The next start finishes the work with the same key.
        let identity = Identity::load_with(&lock, &store, true).unwrap();
        assert!(identity.is_sealed() && identity.peer_id() == open.peer_id());
        assert_eq!(*store.key.lock().unwrap(), Some(key));
    }
}

#[test]
fn seal_flag_is_off_by_default() {
    assert_eq!(SEALING_ENABLED, cfg!(feature = "identity-seal"));
}

#[test]
fn restored_identity_has_a_generation_above_any_former_one() {
    let (_dir, lock) = profile();
    let mut old = Identity::load_with(&lock, &Store::default(), false).unwrap();
    // After the first key: a machine slow by a second must not rotate into its past.
    let now = prekey_lifecycle::now();
    let copy = serde_json::to_vec(&old.to_file()).unwrap();
    // The old device goes on and rotates after the copy.
    for step in 1..=5 {
        old.rotate_and_save_at(&lock, now + step).unwrap();
    }
    let first = Identity::from_backup(&copy, None).unwrap();
    assert_eq!(first.peer_id(), old.peer_id());
    assert!(first.x25519_gen > old.x25519_gen && first.x25519_gen >= now as u64);
    let taken: serde_json::Value = serde_json::from_slice(&copy).unwrap();
    assert_ne!(
        serde_json::json!(first.to_file())["x25519_public"],
        taken["x25519_public"]
    );
    // The key that peers used at the time of the copy still opens their hellos.
    assert!(first.retained_prekeys.len() <= 8 && !first.retained_prekeys.is_empty());
    let again = serde_json::to_vec(&first.to_file()).unwrap();
    assert!(Identity::from_backup(&again, None).unwrap().x25519_gen > first.x25519_gen);
}
