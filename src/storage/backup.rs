//! Encrypted backup of a profile and its restoration.
//!
//! Decision record, limits and reasons: plans/RELEASE_100/reports/R1_ADR.md.
//! Off unless built with the feature `profile-backup`. All functions block
//! (Argon2, disk): call them through `spawn_blocking`.
//!
//! Restoring never touches the files of a running node. It builds a complete
//! new profile in `.restore-*`, writes `restore.json`, and the next start puts
//! the files in place under the profile lock ([`finish_restore`]).
use super::store::backup_rows::{look_inside, snapshot, Inside};
use super::MessageStore;
use crate::core::{identity, profile_name, Identity, ProfileLock};
use crate::crypto::keyring::{self, IdentityKeyStore, OsIdentityKeyStore, SecretKey};
use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[path = "backup_format.rs"]
mod format;
use format::{Cost, Reader, Writer, COST, MIN_PASSWORD_CHARS};

pub const BACKUP_ENABLED: bool = cfg!(feature = "profile-backup");

const JOURNAL: &str = "restore.json";
const STATE: &str = "backup-state.json";
const TRANSPORT_SETTINGS: &str = "transport-settings.json";
const STAGING: &str = ".restore-";
const SCRATCH: &str = ".backup-";
/// Everything that belongs to one identity. The identity is last: until it is
/// in place the profile does not open.
const PROFILE_FILES: [&str; 8] = [
    "dek.key",
    "dek.kek",
    "identity.kek",
    "messages.db-wal",
    "messages.db-shm",
    "messages.db-journal",
    "messages.db",
    "identity.json",
];
const KEY_FILES: usize = 3;

const MANIFEST: u8 = 1;
const IDENTITY: u8 = 2;
const END: u8 = 3;
const CONTENT_FORMAT: u32 = 1;
const SCHEMA: i64 = 11;

// -------------------------------------------------------------------- errors

/// `code` is for the program and stable, `detail` is for the log only.
#[derive(Debug)]
pub struct BackupError {
    code: &'static str,
    detail: String,
}
pub type Outcome<T> = std::result::Result<T, BackupError>;

/// Placeholder of an I/O error until the caller says which file it was.
const IO: &str = "backup_io";

pub(super) fn fail(code: &'static str, detail: impl Into<String>) -> BackupError {
    BackupError {
        code,
        detail: detail.into(),
    }
}

impl BackupError {
    pub fn code(&self) -> &'static str {
        if self.code == IO {
            "backup_failed"
        } else {
            self.code
        }
    }
    fn io_as(mut self, code: &'static str) -> Self {
        if self.code == IO {
            self.code = code;
        }
        self
    }
}
impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail)
    }
}
impl std::error::Error for BackupError {}

impl From<std::io::Error> for BackupError {
    fn from(error: std::io::Error) -> Self {
        let full = error.kind() == std::io::ErrorKind::StorageFull;
        fail(if full { "disk_full" } else { IO }, error.to_string())
    }
}
impl From<rusqlite::Error> for BackupError {
    fn from(error: rusqlite::Error) -> Self {
        let full = error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull);
        fail(
            if full { "disk_full" } else { "backup_failed" },
            error.to_string(),
        )
    }
}
impl From<anyhow::Error> for BackupError {
    fn from(error: anyhow::Error) -> Self {
        let full = error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::StorageFull)
                || cause
                    .downcast_ref::<rusqlite::Error>()
                    .is_some_and(|e| e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull))
        });
        fail(
            if full { "disk_full" } else { "backup_failed" },
            format!("{error:#}"),
        )
    }
}
impl From<serde_json::Error> for BackupError {
    fn from(error: serde_json::Error) -> Self {
        fail("backup_failed", error.to_string())
    }
}

// ---------------------------------------------------------------- public API

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub contacts: u64,
    pub messages: u64,
    pub groups: u64,
    pub group_messages: u64,
    pub voice_messages: u64,
    /// Rows that were already unreadable on the old device.
    pub skipped: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct BackupInfo {
    pub peer_id: String,
    pub created_at: i64,
    pub app_version: String,
    pub includes_voice: bool,
    pub bytes: u64,
    pub counts: Counts,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreStarted {
    pub peer_id: String,
    /// Always true: the files are put in place by the next start.
    pub restart_required: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub at: i64,
    pub peer_id: String,
    /// `None`: restored. Otherwise the code why the profile was left as it was.
    pub error_code: Option<String>,
    /// Folder inside the profile that holds the replaced files, if there were any.
    pub previous_files: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BackupStatus {
    pub enabled: bool,
    pub identity_sealed: bool,
    pub restore_pending: bool,
    pub last_backup_at: Option<i64>,
    pub last_restore: Option<RestoreOutcome>,
}

/// Cheap, works in every build.
pub fn backup_status(directory: &Path) -> BackupStatus {
    let state = State::load(directory);
    BackupStatus {
        enabled: BACKUP_ENABLED,
        identity_sealed: identity::sealed_on_disk(directory),
        restore_pending: directory.join(JOURNAL).exists(),
        last_backup_at: state.last_backup_at,
        last_restore: state.last_restore,
    }
}

/// Write a backup of the profile in `directory` to `path`. The node may run.
pub fn backup_create(
    directory: &Path,
    path: &Path,
    password: &str,
    include_voice: bool,
    overwrite: bool,
) -> Outcome<BackupInfo> {
    enabled()?;
    Service::system().create(directory, path, password, include_voice, overwrite)
}

/// Read a whole backup and tell what is in it. Changes nothing.
pub fn backup_inspect(path: &Path, password: &str) -> Outcome<BackupInfo> {
    enabled()?;
    inspect(path, password)
}

/// Prepare the profile in `directory` from a backup; it takes effect after a
/// restart. `set_aside_unreadable` is the user's consent to replace a profile
/// that does not open (`backup_profile_broken`). Files are kept, never deleted.
pub fn backup_restore(
    directory: &Path,
    path: &Path,
    password: &str,
    set_aside_unreadable: bool,
) -> Outcome<RestoreStarted> {
    enabled()?;
    Service::system().restore(directory, path, password, set_aside_unreadable)
}

/// Make `target`, a profile for a version that cannot read a sealed identity.
/// It carries what a backup carries, so that putting it to work later repeats no
/// key; see `backup_rows.rs`. `directory` is only read, the caller holds its lock.
/// `target` keeps the name of the profile: the database key is found by it.
pub fn copy_for_older(directory: &Path, target: &Path) -> Outcome<()> {
    Service::system().copy_for_older(directory, target)
}

fn enabled() -> Outcome<()> {
    if BACKUP_ENABLED {
        Ok(())
    } else {
        Err(fail(
            "backup_disabled",
            "built without the feature profile-backup",
        ))
    }
}

// ---------------------------------------------------------------------- keys

/// Keys of the profile, replaceable in tests.
#[doc(hidden)]
pub trait ProfileKeys: Send + Sync {
    /// Existing DEK; must not create one.
    fn dek(&self, profile: &str, directory: &Path) -> anyhow::Result<Option<SecretKey>>;
    /// New DEK. Its file, if it has one, goes into `directory`.
    fn create_dek(&self, profile: &str, directory: &Path) -> anyhow::Result<SecretKey>;
    fn identity(&self, profile: &str, directory: &Path) -> Box<dyn IdentityKeyStore>;
    /// Whether a new identity file is sealed.
    fn seals(&self) -> bool {
        identity::SEALING_ENABLED
    }
}

struct SystemKeys;
impl ProfileKeys for SystemKeys {
    fn dek(&self, profile: &str, directory: &Path) -> anyhow::Result<Option<SecretKey>> {
        Ok(keyring::existing_dek(profile, directory)?.map(|handle| SecretKey::new(handle.dek)))
    }
    fn create_dek(&self, profile: &str, directory: &Path) -> anyhow::Result<SecretKey> {
        Ok(SecretKey::new(
            keyring::load_or_create_dek(profile, directory, false)?.dek,
        ))
    }
    fn identity(&self, profile: &str, directory: &Path) -> Box<dyn IdentityKeyStore> {
        Box::new(OsIdentityKeyStore::new(profile, directory))
    }
}

fn no_store(error: anyhow::Error) -> BackupError {
    fail("key_store_unavailable", format!("{error:#}"))
}

// ------------------------------------------------------------------- service

/// The operations without the feature gate and with replaceable keys.
#[doc(hidden)]
pub struct Service<'a> {
    keys: &'a dyn ProfileKeys,
    cost: Cost,
}

/// One operation at a time: they clean up scratch directories of each other.
static BUSY: Mutex<()> = Mutex::new(());

impl Service<'static> {
    fn system() -> Self {
        Self {
            keys: &SystemKeys,
            cost: COST,
        }
    }
}

impl<'a> Service<'a> {
    #[doc(hidden)]
    pub fn for_test(keys: &'a dyn ProfileKeys) -> Self {
        Self {
            keys,
            cost: Cost {
                m_kib: 64,
                passes: 1,
                lanes: 1,
            },
        }
    }

    pub fn create(
        &self,
        directory: &Path,
        path: &Path,
        password: &str,
        include_voice: bool,
        overwrite: bool,
    ) -> Outcome<BackupInfo> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(fail(
                "backup_password_too_short",
                format!("fewer than {MIN_PASSWORD_CHARS} characters"),
            ));
        }
        let _busy = BUSY.lock().unwrap_or_else(|e| e.into_inner());
        if path.exists() && !overwrite {
            return Err(fail("backup_file_exists", "the file exists"));
        }
        let not_ready = |detail: String| fail("profile_not_ready", detail);
        let directory = directory
            .canonicalize()
            .map_err(|e| not_ready(e.to_string()))?;
        let no_place = |e: std::io::Error| BackupError::from(e).io_as("backup_write_failed");
        let folder = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.canonicalize(),
            _ => Path::new(".").canonicalize(),
        }
        .map_err(no_place)?;
        if folder.starts_with(&directory) {
            // It would vanish together with the profile, or replace a part of it.
            return Err(fail(
                "backup_write_failed",
                "the backup may not lie inside the profile",
            ));
        }
        let name = profile_name(&directory);
        for file in ["identity.json", "messages.db"] {
            if !directory.join(file).exists() {
                return Err(not_ready(format!("{file} is missing")));
            }
        }
        let dek = self
            .keys
            .dek(&name, &directory)
            .map_err(no_store)?
            .ok_or_else(|| not_ready("the profile has no lasting database key".into()))?;
        let (peer, document) =
            Identity::export(&directory, &*self.keys.identity(&name, &directory)).map_err(
                |error| {
                    if keyring::is_identity_store_error(&error) {
                        no_store(error)
                    } else {
                        not_ready(format!("{error:#}"))
                    }
                },
            )?;

        remove_ours(&directory, SCRATCH);
        let scratch = Scratch::new(&directory, SCRATCH)?;
        snapshot(
            &directory.join("messages.db"),
            &scratch.0.join("messages.db"),
        )?;
        let store =
            MessageStore::open(&scratch.0, *dek).map_err(|e| not_ready(format!("{e:#}")))?;

        let now = unix_now();
        let part = Part(folder.join(format!(".me55-backup-{}.part", random_name())));
        let file = File::create_new(&part.0).map_err(no_place)?;
        let manifest = Manifest {
            format: CONTENT_FORMAT,
            app_version: env!("CARGO_PKG_VERSION").into(),
            schema: SCHEMA,
            created_at: now,
            peer_id: peer.to_string(),
            includes_voice: include_voice,
        };
        let mut counts = Counts::default();
        let write = || -> Outcome<_> {
            let (mut writer, key) = Writer::create(BufWriter::new(file), password, self.cost)?;
            writer.record(MANIFEST, &serde_json::to_vec(&manifest)?)?;
            writer.record(IDENTITY, &document)?;
            let skipped = store.backup_export(include_voice, now, &mut |kind, row| {
                counts.add(kind);
                writer.record(kind, &format::encode_row(row))
            })?;
            counts.skipped = skipped;
            writer.record(END, &serde_json::to_vec(&counts)?)?;
            let file = writer.finish()?.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
            Ok(key)
        };
        let key = write().map_err(|e| e.io_as("backup_write_failed"))?;
        drop(store);

        // The user will rely on this file: read it back before saying "done".
        let check = || -> Outcome<u64> {
            let file = File::open(&part.0)?;
            let bytes = file.metadata()?.len();
            let mut backup = Backup::start(Reader::with_key(BufReader::new(file), &key)?)?;
            while backup.row()?.is_some() {}
            if backup.counts != counts || backup.document.as_slice() != document.as_slice() {
                return Err(fail("backup_write_failed", "the written file differs"));
            }
            Ok(bytes)
        };
        let bytes = check().map_err(|e| fail("backup_write_failed", e.to_string()))?;
        if path.exists() && !overwrite {
            return Err(fail("backup_file_exists", "the file appeared meanwhile"));
        }
        std::fs::rename(&part.0, path).map_err(no_place)?;
        sync_directory(&folder);
        State::update(&directory, |state| state.last_backup_at = Some(now));
        Ok(manifest.info(bytes, counts))
    }

    pub fn restore(
        &self,
        directory: &Path,
        path: &Path,
        password: &str,
        set_aside_unreadable: bool,
    ) -> Outcome<RestoreStarted> {
        let _busy = BUSY.lock().unwrap_or_else(|e| e.into_inner());
        std::fs::create_dir_all(directory)?;
        let directory = directory.canonicalize()?;
        let name = profile_name(&directory);
        if directory.join(JOURNAL).exists() {
            return Err(fail(
                "backup_restore_pending",
                "restart to finish the previous restore",
            ));
        }
        let (mut backup, _) = open_backup(path, password)?;
        let now = unix_now();
        if backup.manifest.created_at > now + crate::protocol::prekey::CLOCK_SKEW {
            return Err(fail(
                "clock_moved_back",
                "this clock is behind the time of the backup",
            ));
        }
        let peer = backup.manifest.peer_id.clone();
        if lives_next_to(&directory, &peer) {
            return Err(fail(
                "backup_identity_in_other_profile",
                "another profile has this identity",
            ));
        }
        let dek = self.keys.dek(&name, &directory).map_err(no_store)?;
        let identity_keys = self.keys.identity(&name, &directory);
        let confirmed = match look_at(&directory, dek.as_ref(), &*identity_keys)? {
            Target::Empty => false,
            Target::Used(id) if id == peer => {
                return Err(fail(
                    "backup_same_identity_has_data",
                    "the profile is newer than the backup",
                ));
            }
            Target::Used(_) => {
                return Err(fail("backup_profile_has_data", "the profile is in use"))
            }
            Target::Broken if set_aside_unreadable => true,
            Target::Broken => {
                return Err(fail(
                    "backup_profile_broken",
                    "the present profile does not open",
                ))
            }
        };

        remove_ours(&directory, STAGING); // without a journal they are leftovers
        let staging = Scratch::new(&directory, STAGING)?;
        let dek = match dek {
            Some(dek) => dek,
            None => self.keys.create_dek(&name, &staging.0).map_err(no_store)?,
        };
        let seal = if self.keys.seals() || identity::sealed_on_disk(&directory) {
            Some(match identity_keys.load().map_err(no_store)? {
                Some(key) => key,
                None => self
                    .keys
                    .identity(&name, &staging.0)
                    .create()
                    .map_err(no_store)?,
            })
        } else {
            None
        };
        {
            let store = MessageStore::open(&staging.0, *dek)?;
            store
                .backup_import(now, &mut || backup.row())
                .map_err(|e| e.io_as("backup_file_unreadable"))?;
        }
        let identity = Identity::from_backup(&backup.document, seal)
            .map_err(|e| fail("backup_damaged", format!("{e:#}")))?;
        if identity.peer_id().to_string() != peer {
            return Err(fail(
                "backup_damaged",
                "the identity differs from the manifest",
            ));
        }
        identity.save(&ProfileLock::acquire(&staging.0)?)?;

        Journal {
            version: 1,
            phase: Phase::Ready,
            staging: file_name(&staging.0),
            aside: format!("replaced-{now}-{}", random_name()),
            peer_id: peer.clone(),
            confirmed,
        }
        .save(&directory)?;
        staging.keep();
        Ok(RestoreStarted {
            peer_id: peer,
            restart_required: true,
        })
    }

    /// See [`copy_for_older`].
    pub fn copy_for_older(&self, directory: &Path, target: &Path) -> Outcome<()> {
        let _busy = BUSY.lock().unwrap_or_else(|e| e.into_inner());
        let name = profile_name(directory);
        std::fs::create_dir(target)?;
        if directory.join("messages.db").exists() {
            let dek = self
                .keys
                .dek(&name, directory)
                .map_err(no_store)?
                .ok_or_else(|| fail("profile_not_ready", "no lasting database key"))?;
            // Opening a database may roll back its journal and update the schema,
            // so that happens to a copy of the files. The rows then go into a new
            // database: a cleaned one could keep the old keys in its free pages.
            let raw = Scratch::new(target, SCRATCH)?;
            for file in ["messages.db", "messages.db-wal", "messages.db-journal"] {
                if directory.join(file).exists() {
                    std::fs::copy(directory.join(file), raw.0.join(file))?;
                }
            }
            let old = MessageStore::open(&raw.0, *dek)?;
            let skipped =
                MessageStore::open(target, *dek)?.backup_import_store(unix_now(), &old)?;
            if skipped > 0 {
                tracing::warn!("{skipped} unreadable rows are not in the copy of the profile");
            }
            drop(old);
            std::fs::remove_dir_all(&raw.0)?;
        }
        if directory.join(TRANSPORT_SETTINGS).exists() {
            std::fs::copy(
                directory.join(TRANSPORT_SETTINGS),
                target.join(TRANSPORT_SETTINGS),
            )?;
        }
        let (_, document) = Identity::export(directory, &*self.keys.identity(&name, directory))?;
        let lock = ProfileLock::acquire(target)?;
        Identity::from_backup(&document, None)?.save(&lock)?;
        drop(lock);
        std::fs::remove_file(target.join(".me55.lock"))?;
        Ok(())
    }
}

fn inspect(path: &Path, password: &str) -> Outcome<BackupInfo> {
    let (mut backup, bytes) = open_backup(path, password)?;
    while backup
        .row()
        .map_err(|e| e.io_as("backup_file_unreadable"))?
        .is_some()
    {}
    Ok(backup.manifest.info(bytes, backup.counts))
}

// ------------------------------------------------------- reading of a backup

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: u32,
    app_version: String,
    schema: i64,
    created_at: i64,
    peer_id: String,
    includes_voice: bool,
}
impl Manifest {
    fn info(self, bytes: u64, counts: Counts) -> BackupInfo {
        BackupInfo {
            peer_id: self.peer_id,
            created_at: self.created_at,
            app_version: self.app_version,
            includes_voice: self.includes_voice,
            bytes,
            counts,
        }
    }
}

struct Backup<R: Read> {
    reader: Reader<R>,
    manifest: Manifest,
    document: zeroize::Zeroizing<Vec<u8>>,
    counts: Counts,
    ended: bool,
}

fn open_backup(path: &Path, password: &str) -> Outcome<(Backup<BufReader<File>>, u64)> {
    let open = || -> Outcome<_> {
        let file = File::open(path)?;
        let bytes = file.metadata()?.len();
        Ok((
            Backup::start(Reader::open(BufReader::new(file), password)?)?,
            bytes,
        ))
    };
    open().map_err(|e| e.io_as("backup_file_unreadable"))
}

impl<R: Read> Backup<R> {
    fn start(mut reader: Reader<R>) -> Outcome<Self> {
        let mut expect = |kind: u8| match reader.record()? {
            Some((found, body)) if found == kind => Ok(body),
            _ => Err(fail("backup_damaged", format!("record {kind} is missing"))),
        };
        #[derive(Deserialize)]
        struct Probe {
            format: u32,
        }
        let bad = |e: serde_json::Error| fail("backup_damaged", format!("manifest: {e}"));
        let manifest = expect(MANIFEST)?;
        if serde_json::from_slice::<Probe>(&manifest)
            .map_err(bad)?
            .format
            > CONTENT_FORMAT
        {
            return Err(fail("backup_newer_format", "content format"));
        }
        let manifest: Manifest = serde_json::from_slice(&manifest).map_err(bad)?;
        if manifest.schema > SCHEMA {
            return Err(fail("backup_newer_format", "database schema"));
        }
        let document = expect(IDENTITY)?;
        Ok(Self {
            reader,
            manifest,
            document,
            counts: Counts::default(),
            ended: false,
        })
    }

    /// The next database row; `None` only after a complete, consistent file.
    fn row(&mut self) -> Outcome<Option<(u8, Vec<Value>)>> {
        if self.ended {
            return Ok(None);
        }
        let Some((kind, body)) = self.reader.record()? else {
            return Err(fail("backup_damaged", "no end record"));
        };
        if kind != END {
            self.counts.add(kind);
            return Ok(Some((kind, format::decode_row(&body)?)));
        }
        let told: Counts = serde_json::from_slice(&body)
            .map_err(|e| fail("backup_damaged", format!("end record: {e}")))?;
        self.counts.skipped = told.skipped;
        if told != self.counts || self.reader.record()?.is_some() {
            return Err(fail("backup_damaged", "end record does not match"));
        }
        self.ended = true;
        Ok(None)
    }
}

// ----------------------------------------------------- what is in the profile

enum Target {
    /// Nothing the user would miss: at most an identity made by the first start.
    Empty,
    /// PeerId of the profile.
    Used(String),
    Broken,
}

fn look_at(
    directory: &Path,
    dek: Option<&SecretKey>,
    keys: &dyn IdentityKeyStore,
) -> Outcome<Target> {
    if !PROFILE_FILES
        .iter()
        .any(|file| directory.join(file).exists())
    {
        return Ok(Target::Empty);
    }
    let peer = match Identity::export(directory, keys) {
        Ok((peer, _)) => peer.to_string(),
        Err(error) if keyring::is_identity_store_error(&error) => return Err(no_store(error)),
        Err(_) => return Ok(Target::Broken),
    };
    Ok(match inside(directory, dek)? {
        Inside::Nothing => Target::Empty,
        Inside::Data => Target::Used(peer),
        Inside::Unreadable => Target::Broken,
    })
}

fn inside(directory: &Path, dek: Option<&SecretKey>) -> Outcome<Inside> {
    let database = directory.join("messages.db");
    if !database.exists() {
        return Ok(Inside::Nothing);
    }
    look_inside(&database, dek.map(|key| &**key))
}

/// Two profiles of one identity on one computer would fight for its sessions.
fn lives_next_to(directory: &Path, peer: &str) -> bool {
    let Some(entries) = directory
        .parent()
        .and_then(|parent| std::fs::read_dir(parent).ok())
    else {
        return false;
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path != directory)
        .any(|path| identity::peer_id_on_disk(&path).is_some_and(|id| id.to_string() == peer))
}

// ---------------------------------------------------------------- activation

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// The new profile is complete; nothing has been moved.
    Ready,
    /// Old files are on their way to `aside`.
    Clearing,
    /// All old files are away, new ones are on their way in.
    Installing,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    version: u32,
    phase: Phase,
    staging: String,
    aside: String,
    peer_id: String,
    /// The user agreed to replace a profile that does not open.
    confirmed: bool,
}
impl Journal {
    fn save(&self, directory: &Path) -> Outcome<()> {
        write_atomic(directory, JOURNAL, &serde_json::to_vec_pretty(self)?)
    }
}

/// Put a prepared restore in place. Runs before the identity is read, under the
/// profile lock. Every step can be repeated after a crash; on an error the
/// profile must not start, the next start tries again.
pub(crate) fn finish_restore(profile: &ProfileLock) -> anyhow::Result<()> {
    if !profile.directory().join(JOURNAL).exists() {
        return Ok(());
    }
    finish_with(profile, &mut |_| Ok(()))
        .map_err(|error| anyhow::Error::new(error).context("finish the restore of a backup"))
}

fn finish_with(
    profile: &ProfileLock,
    checkpoint: &mut dyn FnMut(&str) -> Outcome<()>,
) -> Outcome<()> {
    let directory = profile.directory();
    let mut journal: Journal = serde_json::from_slice(&std::fs::read(directory.join(JOURNAL))?)?;
    let plain =
        |name: &str, prefix: &str| name.starts_with(prefix) && !name.contains(['/', '\\', ':']);
    if journal.version != 1
        || !plain(&journal.staging, STAGING)
        || !plain(&journal.aside, "replaced-")
    {
        return Err(fail("backup_failed", "unknown restore journal"));
    }
    let staging = directory.join(&journal.staging);
    let aside = directory.join(&journal.aside);
    let mut result = RestoreOutcome {
        at: unix_now(),
        peer_id: journal.peer_id.clone(),
        ..RestoreOutcome::default()
    };
    // The node was running since: perhaps somebody has written meanwhile.
    let refused = journal.phase == Phase::Ready
        && !journal.confirmed
        && !matches!(inside(directory, None)?, Inside::Nothing);
    if refused {
        result.error_code = Some("backup_profile_has_data".into());
    } else {
        if journal.phase == Phase::Ready {
            journal.phase = Phase::Clearing;
            journal.save(directory)?;
            checkpoint("clearing")?;
        }
        if journal.phase == Phase::Clearing {
            for (index, file) in PROFILE_FILES.iter().enumerate() {
                // A key file that the restored profile goes on using stays.
                if index < KEY_FILES && !staging.join(file).exists() {
                    continue;
                }
                move_into(directory, file, &aside)?;
                checkpoint(file)?;
            }
            journal.phase = Phase::Installing;
            journal.save(directory)?;
            checkpoint("installing")?;
        }
        for file in PROFILE_FILES {
            if staging.join(file).exists() {
                move_into(directory, file, &aside)?; // put there by an older ME55 meanwhile
                std::fs::rename(staging.join(file), directory.join(file))?;
                sync_directory(directory);
                checkpoint(file)?;
            }
        }
        result.previous_files = aside.exists().then(|| journal.aside.clone());
    }
    State::update(directory, |state| state.last_restore = Some(result));
    std::fs::remove_file(directory.join(JOURNAL))?;
    sync_directory(directory);
    let _ = std::fs::remove_dir_all(&staging);
    Ok(())
}

/// Move `file` out of the way without ever replacing anything there.
fn move_into(directory: &Path, file: &str, aside: &Path) -> Outcome<()> {
    let from = directory.join(file);
    if !from.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(aside)?;
    let mut to = aside.join(file);
    if to.exists() {
        to = aside.join(format!("{file}.{}", random_name()));
    }
    std::fs::rename(from, to)?;
    sync_directory(aside);
    sync_directory(directory);
    Ok(())
}

// --------------------------------------------------------------------- files

/// Times and results for the user interface. Loss of it harms nothing.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    last_backup_at: Option<i64>,
    last_restore: Option<RestoreOutcome>,
}
impl State {
    fn load(directory: &Path) -> Self {
        std::fs::read(directory.join(STATE))
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }
    fn update(directory: &Path, change: impl FnOnce(&mut Self)) {
        let mut state = Self::load(directory);
        change(&mut state);
        let saved = serde_json::to_vec_pretty(&state)
            .map_err(BackupError::from)
            .and_then(|data| write_atomic(directory, STATE, &data));
        if let Err(error) = saved {
            tracing::warn!("Backup state was not saved: {error}");
        }
    }
}

fn write_atomic(directory: &Path, name: &str, data: &[u8]) -> Outcome<()> {
    let part = Part(directory.join(format!(".{name}-{}.part", random_name())));
    let mut file = File::create_new(&part.0)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&part.0, directory.join(name))?;
    sync_directory(directory);
    Ok(())
}

/// Removed on drop unless it has been renamed.
struct Part(PathBuf);
impl Drop for Part {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Directory of ours inside the profile, removed on drop unless kept.
struct Scratch(PathBuf);
impl Scratch {
    fn new(directory: &Path, prefix: &str) -> Outcome<Self> {
        let path = directory.join(format!("{prefix}{}", random_name()));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
    fn keep(self) {
        std::mem::forget(self);
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn remove_ours(directory: &Path, prefix: &str) {
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(prefix) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn sync_directory(_directory: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = File::open(_directory) {
        let _ = handle.sync_all();
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn random_name() -> String {
    hex::encode(rand::random::<[u8; 8]>())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
