use super::*;
use crate::core::voice_api::VoiceDeliveryState;
use crate::crypto::megolm::{ReceiverChain, SenderChain};
use crate::crypto::ratchet::RatchetState;
use crate::storage::{DeliveryState, SessionAnchor};
use rusqlite::Connection;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const PASSWORD: &str = "correct horse battery";
const DAY: i64 = 24 * 3600;

/// Key store in memory: entries live under the profile name, as on Windows.
#[derive(Default)]
struct Keys {
    deks: Mutex<HashMap<String, SecretKey>>,
    identities: Arc<Mutex<HashMap<String, SecretKey>>>,
    down: Mutex<bool>,
    seal: bool,
}
struct IdentityKeys(Arc<Mutex<HashMap<String, SecretKey>>>, String);
impl IdentityKeyStore for IdentityKeys {
    fn load(&self) -> anyhow::Result<Option<SecretKey>> {
        Ok(self.0.lock().unwrap().get(&self.1).cloned())
    }
    fn create(&self) -> anyhow::Result<SecretKey> {
        let key = SecretKey::new(rand::random());
        assert!(self
            .0
            .lock()
            .unwrap()
            .insert(self.1.clone(), key.clone())
            .is_none());
        Ok(key)
    }
}
impl ProfileKeys for Keys {
    fn dek(&self, profile: &str, _: &Path) -> anyhow::Result<Option<SecretKey>> {
        anyhow::ensure!(!*self.down.lock().unwrap(), "injected: no key store");
        Ok(self.deks.lock().unwrap().get(profile).cloned())
    }
    fn create_dek(&self, profile: &str, _: &Path) -> anyhow::Result<SecretKey> {
        let key = SecretKey::new(rand::random());
        assert!(self
            .deks
            .lock()
            .unwrap()
            .insert(profile.into(), key.clone())
            .is_none());
        Ok(key)
    }
    fn identity(&self, profile: &str, _: &Path) -> Box<dyn IdentityKeyStore> {
        Box::new(IdentityKeys(self.identities.clone(), profile.into()))
    }
    fn seals(&self) -> bool {
        self.seal
    }
}

/// One computer: a directory with profiles and a key store.
struct Computer {
    root: tempfile::TempDir,
    keys: Keys,
}
impl Computer {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            keys: Keys::default(),
        }
    }
    fn dir(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    fn dek(&self, name: &str) -> [u8; 32] {
        **self
            .keys
            .deks
            .lock()
            .unwrap()
            .entry(name.into())
            .or_insert_with(|| SecretKey::new(rand::random()))
    }
    fn store(&self, name: &str) -> MessageStore {
        MessageStore::open(self.dir(name), self.dek(name)).unwrap()
    }
    /// What the first start of the program does.
    fn start_new(&self, name: &str) -> Identity {
        let identity =
            Identity::load_or_create(&ProfileLock::acquire(self.dir(name)).unwrap()).unwrap();
        drop(self.store(name));
        identity
    }
    fn service(&self) -> Service<'_> {
        Service::for_test(&self.keys)
    }
    fn restore(&self, name: &str, file: &Path) -> Outcome<RestoreStarted> {
        self.service()
            .restore(&self.dir(name), file, PASSWORD, false)
    }
    fn finish(&self, name: &str) -> anyhow::Result<()> {
        finish_restore(&ProfileLock::acquire(self.dir(name)).unwrap())
    }
    fn restored(&self, name: &str, file: &Path) -> Identity {
        self.restore(name, file).unwrap();
        self.finish(name).unwrap();
        assert_eq!(leftovers(&self.dir(name)), Vec::<String>::new());
        Identity::load_or_create(&ProfileLock::acquire(self.dir(name)).unwrap()).unwrap()
    }
}
fn code<T>(result: Outcome<T>) -> &'static str {
    result.err().expect("must fail").code()
}
/// Our temporary things that must not stay behind.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| {
            n.starts_with(STAGING) || n.starts_with(SCRATCH) || n.ends_with(".part") || n == JOURNAL
        })
        .collect()
}
fn raw(dir: &Path) -> Connection {
    Connection::open(dir.join("messages.db")).unwrap()
}
fn number(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
fn peer() -> Vec<u8> {
    Identity::generate().peer_id().to_bytes()
}
fn recording() -> Vec<u8> {
    let mut file: Vec<u8> = (0..200_000u32).map(|i| (i * 31) as u8).collect();
    file[..4].copy_from_slice(&[0x1a, 0x45, 0xdf, 0xa3]);
    file
}

struct Old {
    computer: Computer,
    me: Identity,
    bob: libp2p::PeerId,
    group: [u8; 32],
    file: PathBuf,
}

/// A profile that has been in use, with something in every table that matters.
fn used() -> Old {
    let computer = Computer::new();
    let me = computer.start_new("old");
    let my = me.peer_id().to_bytes();
    let bob = Identity::generate().peer_id();
    let store = computer.store("old");
    store
        .add_contact(&bob.to_bytes(), &bob.to_bytes(), Some("Боб"))
        .unwrap();
    store.set_display_name("Анна").unwrap();
    store
        .set_verified_number(&bob.to_bytes(), Some("1234 5678"))
        .unwrap();
    store
        .store_message(&bob.to_bytes(), &my, b"hello from bob", 30 * DAY)
        .unwrap();
    let done = store
        .queue_dm(&my, &bob.to_bytes(), b"delivered text", 7 * DAY)
        .unwrap();
    store.acknowledge_outbox_dm(done).unwrap();
    store
        .queue_dm(&my, &bob.to_bytes(), b"waiting text", 7 * DAY)
        .unwrap();

    let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
    let session = RatchetState::new_initiator([8; 32], x25519_dalek::PublicKey::from(&secret));
    store
        .save_session(&bob.to_bytes(), session.to_json().unwrap().as_bytes())
        .unwrap();
    store
        .add_my_otpk(&[0xA1; 32], &[0xA2; 32], &[0xA3; 64])
        .unwrap();

    let group = [0x5A; 32];
    store
        .group_create_atomic(&group, "Дача", &my, &[my.clone(), bob.to_bytes()], 3)
        .unwrap();
    store
        .my_sender_key_save(&group, &SenderChain::rotated(4).to_json().unwrap())
        .unwrap();
    let theirs = ReceiverChain::from_bundle(&SenderChain::rotated(0).current_bundle());
    let verify = [6; 32];
    store
        .their_sender_key_install_atomic(
            &group,
            &bob.to_bytes(),
            &theirs.to_json().unwrap(),
            3,
            1,
            &verify,
        )
        .unwrap();
    store
        .group_message_store(&group, &bob.to_bytes(), b"group text", 30 * DAY)
        .unwrap();
    store
        .voice_queue(
            &my,
            &crate::core::voice_api::VoiceSend {
                chat: crate::core::voice_api::VoiceChat::Direct(bob),
                client_id: [3; 16],
                codec: crate::protocol::voice::VoiceCodec::OpusWebm,
                duration_ms: 9000,
                bytes: recording(),
            },
            unix_now() + 7 * DAY,
        )
        .unwrap();
    drop(store);
    let file = computer.root.path().join("copy.me55backup");
    computer
        .service()
        .create(&computer.dir("old"), &file, PASSWORD, true, false)
        .unwrap();
    Old {
        computer,
        me,
        bob,
        group,
        file,
    }
}

#[test]
fn clean_import_brings_history_and_leaves_every_sending_key_behind() {
    let old = used();
    let old_generation =
        Identity::load_or_create(&ProfileLock::acquire(old.computer.dir("old")).unwrap())
            .unwrap()
            .signed_prekey_gen();
    let new = Computer::new();
    let before = unix_now();
    let info = inspect(&old.file, PASSWORD).unwrap();
    assert_eq!(info.peer_id, old.me.peer_id().to_string());
    assert_eq!(
        info.counts,
        Counts {
            contacts: 1,
            messages: 4,
            groups: 1,
            group_messages: 1,
            voice_messages: 1,
            skipped: 0
        }
    );
    let identity = new.restored("fresh", &old.file);
    assert_eq!(identity.peer_id(), old.me.peer_id());
    assert!(
        identity.signed_prekey_gen() > old_generation
            && identity.signed_prekey_gen() >= before as u64
    );

    let (my, bob) = (old.me.peer_id().to_bytes(), old.bob.to_bytes());
    let store = new.store("fresh");
    assert_eq!(store.get_contacts().unwrap()[0].2.as_deref(), Some("Боб"));
    assert_eq!(store.display_name().unwrap().as_deref(), Some("Анна"));
    let verified = store.verified_number(&bob).unwrap();
    assert_eq!(verified.as_deref(), Some("1234 5678"));
    let history = store.get_conversation(&my, &bob, 50).unwrap();
    let texts: Vec<_> = history
        .iter()
        .map(|m| String::from_utf8_lossy(&m.ciphertext).into_owned())
        .collect();
    for text in ["hello from bob", "delivered text", "waiting text"] {
        assert!(
            texts.iter().any(|t| t == text),
            "{text} is missing in {texts:?}"
        );
    }
    let id = |text: &str| {
        history
            .iter()
            .find(|m| m.ciphertext == text.as_bytes())
            .unwrap()
            .id
    };
    let delivered = store
        .delivery_for_history(id("delivered text"))
        .unwrap()
        .unwrap();
    assert_eq!(delivered.state, DeliveryState::Acknowledged);
    let waiting = store
        .delivery_for_history(id("waiting text"))
        .unwrap()
        .unwrap();
    assert_eq!(waiting.state, DeliveryState::Failed);
    assert_eq!(
        waiting.error_code.as_deref(),
        Some("session_replaced_requires_resend")
    );

    let row = store.group_get(&old.group).unwrap().unwrap();
    assert_eq!((row.name.as_str(), row.epoch), ("Дача", 3));
    assert_eq!(store.group_members(&old.group).unwrap().len(), 2);
    assert_eq!(
        store.group_messages_get(&old.group).unwrap()[0].plaintext,
        b"group text"
    );
    assert!(store
        .their_sender_key_load(&old.group, &bob)
        .unwrap()
        .is_some());
    assert_eq!(
        store.their_sender_watermark_get(&old.group, &bob).unwrap(),
        (3, 1, vec![6; 32])
    );

    // The automatic repair of a lost session starts from exactly this state.
    let there: SessionAnchor = old
        .computer
        .store("old")
        .session_anchor(&bob)
        .unwrap()
        .unwrap();
    let here = store.session_anchor(&bob).unwrap().unwrap();
    assert_eq!(
        (here.commitment, here.generation),
        (there.commitment, there.generation)
    );
    assert!(store.needs_session_repair(&bob).unwrap());
    assert!(store.load_session(&bob).unwrap().is_none());
    assert!(store.my_sender_key_load(&old.group).unwrap().is_none());

    // The recording is whole and offers to be sent again.
    let db = raw(&new.dir("fresh"));
    let (voice, history_id): (i64, i64) = db
        .query_row("SELECT id,history_id FROM voice_files", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert!(store
        .voice_for_history(false, history_id)
        .unwrap()
        .is_some());
    assert_eq!(
        store.voice_delivery_of(voice).unwrap().unwrap().state,
        VoiceDeliveryState::Failed
    );
    store.voice_retry(voice).unwrap();

    for table in [
        "ratchet_sessions",
        "receive_branches",
        "session_repair_pending",
        "my_sender_keys",
        "my_otpks",
        "outbox",
        "group_fanout",
        "group_key_jobs",
        "group_bundle_epoch",
        "mailbox_jobs",
        "mailbox_drops",
        "dm_receipts",
        "prekeys_seen",
        "prekey_bundle_cache",
        "voice_outbox",
    ] {
        assert_eq!(
            number(&db, &format!("SELECT count(*) FROM {table}")),
            0,
            "{table}"
        );
    }
    assert!(number(&db, "SELECT gen FROM group_own_generation") >= before);
    let otpk = store.add_my_otpk(&[1; 32], &[2; 32], &[3; 64]).unwrap();
    assert!(otpk > before, "ids of one-time keys must not repeat");
    let outbox = store.queue_dm(&my, &bob, b"new", 600).unwrap();
    assert_eq!(
        outbox,
        number(&db, "SELECT max(outbox_id) FROM dm_deliveries")
    );
}

/// Whatever the export forgets to leave out must be found by this test.
#[test]
fn no_secret_that_encrypts_is_in_the_plaintext_of_the_copy() {
    let old = used();
    let session = old
        .computer
        .store("old")
        .load_session(&old.bob.to_bytes())
        .unwrap()
        .unwrap();
    let chain = old
        .computer
        .store("old")
        .my_sender_key_load(&old.group)
        .unwrap()
        .unwrap();
    let mut reader = Reader::open(File::open(&old.file).unwrap(), PASSWORD).unwrap();
    let mut all = Vec::new();
    while let Some((_, body)) = reader.record().unwrap() {
        all.extend_from_slice(&body);
    }
    let holds = |needle: &[u8]| all.windows(needle.len()).any(|w| w == needle);
    assert!(holds(b"hello from bob"), "the search itself works");
    assert!(!holds(&session) && !holds(&chain));
    assert!(!holds(&[0xA1; 32]), "one-time private key");
    assert!(!holds(&old.computer.dek("old")));
    // And nothing of it is readable in the file.
    let file = std::fs::read(&old.file).unwrap();
    for text in [
        &b"hello from bob"[..],
        old.me.peer_id().to_string().as_bytes(),
        &old.me.peer_id().to_bytes(),
    ] {
        assert!(!file.windows(text.len()).any(|w| w == text));
    }
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| !path.ends_with(".me55.lock"))
        .map(|path| (file_name(&path), std::fs::read(path).unwrap()))
        .collect();
    all.sort();
    all
}

#[test]
fn a_copy_for_an_older_version_takes_only_what_is_allowed_and_changes_nothing() {
    let old = used();
    let (from, to) = (old.computer.dir("old"), old.computer.dir(".old.tmp"));
    std::fs::write(from.join("transport-settings.json"), "{}").unwrap();
    std::fs::write(from.join("messages.db.before-something"), "stray").unwrap();
    let db = raw(&from);
    db.execute_batch(
        "CREATE TABLE of_a_later_version(state TEXT);
         INSERT INTO of_a_later_version VALUES('state of a later version');",
    )
    .unwrap();
    // As they lie in the file: every one of them is found there before the copy.
    let mut secrets = vec![b"state of a later version".to_vec()];
    for (column, table) in [
        ("state_blob", "ratchet_sessions"),
        ("state_blob", "my_sender_keys"),
        ("x25519_priv", "my_otpks"),
        ("ciphertext", "outbox"),
    ] {
        let sql = format!("SELECT {column} FROM {table} LIMIT 1");
        let mut blob: Vec<u8> = db.query_row(&sql, [], |r| r.get(0)).unwrap();
        blob.truncate(40);
        secrets.push(blob);
    }
    drop(db);
    // A power cut in the middle of a change: the file alone is not consistent.
    let live = raw(&from);
    live.execute_batch(
        "PRAGMA cache_size=1; PRAGMA cache_spill=1; BEGIN IMMEDIATE;
         UPDATE messages SET ciphertext=randomblob(9000); UPDATE contacts SET alias='half';",
    )
    .unwrap();
    let cut = old.computer.root.path().join("cut").join("old");
    std::fs::create_dir_all(&cut).unwrap();
    for (file, data) in files(&from) {
        std::fs::write(cut.join(file), data).unwrap();
    }
    drop(live);
    assert!(cut.join("messages.db-journal").exists());
    let before = files(&cut);
    let holds = |file: &[u8], what: &[u8]| file.windows(what.len()).any(|w| w == what);
    let database = |all: &[(String, Vec<u8>)]| {
        let found = all.iter().find(|(file, _)| file == "messages.db");
        found.unwrap().1.clone()
    };
    for secret in &secrets {
        assert!(holds(&database(&before), secret), "the search itself works");
    }

    old.computer.service().copy_for_older(&cut, &to).unwrap();
    assert!(files(&cut) == before, "the profile was changed");
    let copy = files(&to);
    let names: Vec<_> = copy.iter().map(|(file, _)| file.as_str()).collect();
    assert_eq!(names, ["identity.json", "messages.db", "transport-settings.json"]);
    for secret in &secrets {
        assert!(!holds(&database(&copy), secret));
    }

    let db = raw(&to);
    let mut query = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .unwrap();
    let tables = query.query_map([], |r| r.get::<_, String>(0)).unwrap();
    let mut filled: Vec<_> = tables
        .map(Result::unwrap)
        .filter(|table| number(&db, &format!("SELECT count(*) FROM {table}")) > 0)
        .collect();
    filled.sort();
    assert_eq!(
        filled,
        [
            "contacts",
            "dek_fingerprint",
            "dm_deliveries",
            "group_members",
            "group_messages",
            "group_own_generation",
            "groups",
            "local_profile",
            "messages",
            "session_anchors",
            "their_sender_keys",
            "their_sender_watermarks",
            "voice_chunks",
            "voice_files",
            "voice_targets",
        ]
    );
    drop(query);
    drop(db);

    // It opens with the same database key, and the identity is open.
    let store = MessageStore::open(&to, old.computer.dek("old")).unwrap();
    let (my, bob) = (old.me.peer_id().to_bytes(), old.bob.to_bytes());
    assert_eq!(store.get_conversation(&my, &bob, 50).unwrap().len(), 4);
    assert_eq!(store.get_contacts().unwrap()[0].2.as_deref(), Some("Боб"));
    assert!(!identity::sealed_on_disk(&to));
    let copied = Identity::load_or_create(&ProfileLock::acquire(&to).unwrap()).unwrap();
    assert_eq!(copied.peer_id(), old.me.peer_id());
    assert!(copied.signed_prekey_gen() > old.me.signed_prekey_gen());

    // Without the database key there is no copy.
    let nobody = Computer::new();
    let to = nobody.dir("copy");
    assert_eq!(code(nobody.service().copy_for_older(&cut, &to)), "profile_not_ready");
}

#[test]
fn wrong_password_and_damage_change_nothing() {
    let old = used();
    let new = Computer::new();
    let try_with = |file: &Path, password: &str| {
        code(new.service().restore(&new.dir("p"), file, password, true))
    };
    assert_eq!(
        try_with(&old.file, "correct horse batterY"),
        "backup_wrong_password"
    );
    assert_eq!(
        try_with(&old.file, " correct horse battery"),
        "backup_wrong_password"
    );
    assert_eq!(
        try_with(&new.dir("absent"), PASSWORD),
        "backup_file_unreadable"
    );
    let good = std::fs::read(&old.file).unwrap();
    let bad = new.root.path().join("bad");
    for at in [good.len() / 2, good.len() - 1] {
        let mut data = good.clone();
        data[at] ^= 1;
        std::fs::write(&bad, data).unwrap();
        assert_eq!(try_with(&bad, PASSWORD), "backup_damaged");
    }
    std::fs::write(&bad, &good[..good.len() - 70_000]).unwrap();
    assert_eq!(try_with(&bad, PASSWORD), "backup_damaged");
    std::fs::write(&bad, b"PK\x03\x04 not ours").unwrap();
    assert_eq!(try_with(&bad, PASSWORD), "backup_not_a_backup");
    let left: Vec<_> = std::fs::read_dir(new.dir("p")).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn second_import_and_an_old_copy_over_newer_data_are_refused() {
    let old = used();
    let same = "backup_same_identity_has_data";
    // Over the profile that it was made from: data newer than the copy.
    let before = std::fs::read(old.computer.dir("old").join("messages.db")).unwrap();
    assert_eq!(code(old.computer.restore("old", &old.file)), same);
    let forced =
        old.computer
            .service()
            .restore(&old.computer.dir("old"), &old.file, PASSWORD, true);
    assert_eq!(
        code(forced),
        same,
        "consent is only for a profile that does not open"
    );
    assert_eq!(
        std::fs::read(old.computer.dir("old").join("messages.db")).unwrap(),
        before
    );
    // Next to it, under another profile name.
    assert_eq!(
        code(old.computer.restore("second", &old.file)),
        "backup_identity_in_other_profile"
    );

    let new = Computer::new();
    new.restore("p", &old.file).unwrap();
    assert_eq!(code(new.restore("p", &old.file)), "backup_restore_pending");
    new.finish("p").unwrap();
    assert_eq!(code(new.restore("p", &old.file)), same);

    let other = Computer::new();
    other.start_new("p");
    other.store("p").add_contact(&peer(), b"key", None).unwrap();
    assert_eq!(
        code(other.restore("p", &old.file)),
        "backup_profile_has_data"
    );
    assert!(leftovers(&other.dir("p")).is_empty());
}

#[test]
fn identity_of_the_first_start_is_set_aside_not_deleted() {
    let old = used();
    let new = Computer::new();
    let first = new.start_new("p");
    let dek = new.dek("p");
    assert_eq!(new.restored("p", &old.file).peer_id(), old.me.peer_id());
    assert_eq!(
        new.dek("p"),
        dek,
        "the running program keeps its database key"
    );
    let result = backup_status(&new.dir("p")).last_restore.unwrap();
    assert_eq!(result.error_code, None);
    let aside = new.dir("p").join(result.previous_files.unwrap());
    assert_eq!(identity::peer_id_on_disk(&aside), Some(first.peer_id()));
    assert!(aside.join("messages.db").exists());
}

#[test]
fn unreadable_profile_is_replaced_only_with_consent_and_kept_whole() {
    let old = used();
    type Break = fn(&Computer);
    let breaks: [(&str, Break); 4] = [
        ("identity lost", |c| {
            std::fs::remove_file(c.dir("p").join("identity.json")).unwrap()
        }),
        ("identity damaged", |c| {
            std::fs::write(c.dir("p").join("identity.json"), b"{").unwrap()
        }),
        ("key lost", |c| {
            c.keys.deks.lock().unwrap().remove("p");
        }),
        ("database damaged", |c| {
            std::fs::write(c.dir("p").join("messages.db"), [0x41; 9000]).unwrap()
        }),
    ];
    for (name, damage) in breaks {
        let new = Computer::new();
        new.start_new("p");
        new.store("p").add_contact(&peer(), b"key", None).unwrap();
        damage(&new);
        let database = std::fs::read(new.dir("p").join("messages.db")).unwrap();
        assert_eq!(
            code(new.restore("p", &old.file)),
            "backup_profile_broken",
            "{name}"
        );
        new.service()
            .restore(&new.dir("p"), &old.file, PASSWORD, true)
            .unwrap();
        new.finish("p").unwrap();
        let aside = backup_status(&new.dir("p"))
            .last_restore
            .unwrap()
            .previous_files
            .unwrap();
        assert_eq!(
            std::fs::read(new.dir("p").join(aside).join("messages.db")).unwrap(),
            database,
            "{name}"
        );
        assert_eq!(new.store("p").get_contacts().unwrap().len(), 1, "{name}");
    }
}

#[test]
fn silent_key_store_is_not_a_broken_profile() {
    let old = used();
    let new = Computer::new();
    new.start_new("p");
    *new.keys.down.lock().unwrap() = true;
    let result = new
        .service()
        .restore(&new.dir("p"), &old.file, PASSWORD, true);
    assert_eq!(code(result), "key_store_unavailable");
    *old.computer.keys.down.lock().unwrap() = true;
    let copy = old.computer.root.path().join("second");
    let result =
        old.computer
            .service()
            .create(&old.computer.dir("old"), &copy, PASSWORD, true, false);
    assert_eq!(code(result), "key_store_unavailable");
    assert!(!copy.exists() && leftovers(old.computer.root.path()).is_empty());
}

#[test]
fn data_written_before_the_restart_wins() {
    let old = used();
    let new = Computer::new();
    let first = new.start_new("p");
    new.restore("p", &old.file).unwrap();
    assert!(backup_status(&new.dir("p")).restore_pending);
    new.store("p")
        .add_contact(&peer(), b"key", Some("written meanwhile"))
        .unwrap();
    new.finish("p").unwrap();
    let status = backup_status(&new.dir("p"));
    assert_eq!(
        status.last_restore.unwrap().error_code.as_deref(),
        Some("backup_profile_has_data")
    );
    assert!(!status.restore_pending && leftovers(&new.dir("p")).is_empty());
    assert_eq!(
        identity::peer_id_on_disk(&new.dir("p")),
        Some(first.peer_id())
    );
    assert_eq!(
        new.store("p").get_contacts().unwrap()[0].2.as_deref(),
        Some("written meanwhile")
    );
}

#[test]
fn activation_survives_a_crash_after_every_step() {
    let old = used();
    let mut step = 0;
    loop {
        let new = Computer::new();
        let first = new.start_new("p");
        new.restore("p", &old.file).unwrap();
        let mut seen = 0;
        let crashed = {
            let lock = ProfileLock::acquire(new.dir("p")).unwrap();
            finish_with(&lock, &mut |_| {
                seen += 1;
                if seen > step {
                    Err(fail("backup_failed", "injected"))
                } else {
                    Ok(())
                }
            })
            .is_err()
        };
        if !crashed {
            assert!(step >= 6, "only {step} steps were tried");
            break;
        }
        // The next ordinary start finishes and never makes a new identity.
        let lock = ProfileLock::acquire(new.dir("p")).unwrap();
        assert_eq!(
            Identity::load_or_create(&lock).unwrap().peer_id(),
            old.me.peer_id(),
            "step {step}"
        );
        drop(lock);
        assert_eq!(
            new.store("p").get_contacts().unwrap().len(),
            1,
            "step {step}"
        );
        let aside = backup_status(&new.dir("p"))
            .last_restore
            .unwrap()
            .previous_files
            .unwrap();
        assert_eq!(
            identity::peer_id_on_disk(&new.dir("p").join(aside)),
            Some(first.peer_id())
        );
        assert!(leftovers(&new.dir("p")).is_empty());
        step += 1;
    }
}

#[test]
fn sealed_profiles_are_copied_and_restored_sealed() {
    let old = used();
    let mut new = Computer::new();
    new.keys.seal = true;
    new.restore("p", &old.file).unwrap();
    new.finish("p").unwrap();
    assert!(identity::sealed_on_disk(&new.dir("p")));
    let status = backup_status(&new.dir("p"));
    assert!(status.identity_sealed);
    // A copy of the sealed profile opens on a computer without sealing.
    let second = new.root.path().join("second");
    let made = new
        .service()
        .create(&new.dir("p"), &second, PASSWORD, true, false)
        .unwrap();
    assert_eq!(made.counts.messages, 4);
    let third = Computer::new();
    assert_eq!(third.restored("p", &second).peer_id(), old.me.peer_id());
    assert!(!identity::sealed_on_disk(&third.dir("p")));
}

#[test]
fn copy_is_made_beside_a_writing_node_and_skips_what_cannot_be_read() {
    let old = used();
    let dir = old.computer.dir("old");
    let store = old.computer.store("old"); // the node has the database open
    let lock = ProfileLock::acquire(&dir).unwrap();
    raw(&dir)
        .execute("UPDATE messages SET ciphertext=X'0102' WHERE id=1", [])
        .unwrap();
    let copy = old.computer.root.path().join("second");
    let info = old
        .computer
        .service()
        .create(&dir, &copy, PASSWORD, false, false)
        .unwrap();
    assert_eq!(
        (
            info.counts.messages,
            info.counts.skipped,
            info.counts.voice_messages
        ),
        (3, 1, 0)
    );
    assert!(!info.includes_voice && info.bytes < std::fs::metadata(&old.file).unwrap().len());
    store.add_contact(&peer(), b"key", None).unwrap();
    assert_eq!(backup_status(&dir).last_backup_at, Some(info.created_at));
    drop(lock);
}

#[test]
fn creation_refuses_bad_places_and_short_passwords() {
    let old = used();
    let dir = old.computer.dir("old");
    let service = old.computer.service();
    let create = |path: &Path, password: &str, overwrite| {
        code(service.create(&dir, path, password, true, overwrite))
    };
    let there = std::fs::read(&old.file).unwrap();
    assert_eq!(create(&old.file, PASSWORD, false), "backup_file_exists");
    assert_eq!(std::fs::read(&old.file).unwrap(), there);
    assert_eq!(
        create(&old.computer.dir("x"), "девять зн", false),
        "backup_password_too_short"
    );
    assert_eq!(
        create(&dir.join("messages.db"), PASSWORD, true),
        "backup_write_failed"
    );
    assert_eq!(
        create(&old.computer.dir("no/such/folder"), PASSWORD, false),
        "backup_write_failed"
    );
    service
        .create(&dir, &old.file, PASSWORD, true, true)
        .unwrap();
    assert_ne!(std::fs::read(&old.file).unwrap(), there);
    let empty = Computer::new();
    std::fs::create_dir(empty.dir("p")).unwrap();
    let nothing = empty
        .service()
        .create(&empty.dir("p"), &empty.dir("x"), PASSWORD, true, false);
    assert_eq!(code(nothing), "profile_not_ready");
    assert!(leftovers(&dir).is_empty() && leftovers(old.computer.root.path()).is_empty());
}

#[test]
fn copies_from_the_future_are_refused() {
    let write = |manifest: serde_json::Value, extra: Option<u8>| {
        let old = Computer::new();
        let me = old.start_new("p");
        let mut manifest = manifest;
        manifest["peer_id"] = serde_json::json!(me.peer_id().to_string());
        let document = std::fs::read(old.dir("p").join("identity.json")).unwrap();
        let file = old.dir("copy");
        let cost = Cost {
            m_kib: 64,
            passes: 1,
            lanes: 1,
        };
        let (mut writer, _) = Writer::create(File::create(&file).unwrap(), PASSWORD, cost).unwrap();
        writer
            .record(MANIFEST, &serde_json::to_vec(&manifest).unwrap())
            .unwrap();
        writer.record(IDENTITY, &document).unwrap();
        if let Some(kind) = extra {
            writer
                .record(kind, &format::encode_row(&[Value::Integer(1)]))
                .unwrap();
        }
        writer
            .record(END, &serde_json::to_vec(&Counts::default()).unwrap())
            .unwrap();
        writer.finish().unwrap();
        let new = Computer::new();
        new.restore("p", &file).map(|_| ())
    };
    let manifest = |format: u32, schema: i64, created: i64| {
        serde_json::json!({"format": format, "app_version": "x", "schema": schema,
            "created_at": created, "peer_id": "", "includes_voice": false})
    };
    let now = unix_now();
    write(manifest(1, 11, now), None).unwrap();
    assert_eq!(
        code(write(manifest(2, 11, now), None)),
        "backup_newer_format"
    );
    assert_eq!(
        code(write(manifest(1, 12, now), None)),
        "backup_newer_format"
    );
    assert_eq!(
        code(write(manifest(1, 11, now), Some(99))),
        "backup_newer_format"
    );
    assert_eq!(
        code(write(manifest(1, 11, now + DAY), None)),
        "clock_moved_back"
    );
}

#[test]
fn commands_are_off_without_the_feature() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(BACKUP_ENABLED, cfg!(feature = "profile-backup"));
    assert_eq!(backup_status(dir.path()).enabled, BACKUP_ENABLED);
    if !BACKUP_ENABLED {
        let (profile, file) = (dir.path().join("p"), dir.path().join("f"));
        assert_eq!(
            code(backup_create(&profile, &file, PASSWORD, true, true)),
            "backup_disabled"
        );
        assert_eq!(code(backup_inspect(&file, PASSWORD)), "backup_disabled");
        assert_eq!(
            code(backup_restore(&profile, &file, PASSWORD, true)),
            "backup_disabled"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
