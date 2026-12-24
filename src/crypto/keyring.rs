//! Per-profile data-encryption-key (DEK) management.
//!
//! The DEK is a 32-byte random symmetric key used to AEAD-encrypt all
//! at-rest blobs (ratchet sessions today; more later). **The at-rest blob
//! format is platform-independent and byte-identical across desktop and
//! Android** — M4 changes only *where/how the DEK itself is protected*,
//! never the DEK's nature (still 32 random bytes) nor the at-rest layout.
//!
//! ## Windows / macOS (`keyring` crate)
//! The DEK is **stored in the OS-native secret store** so the bytes never
//! touch disk in our data directory:
//!
//! - **Windows:** Credential Manager (DPAPI-backed).
//! - **macOS:** Keychain.
//!
//! Service / account convention:
//! - service = `"ME55-messenger"` (constant)
//! - account = the profile name (e.g. `"alice"`)
//!
//! The DEK is encoded as lowercase hex (64 chars) inside the keyring.
//!
//! ## Linux / other unixes (Ubuntu Touch, headless servers)
//! The DEK is a **plaintext hex file** `dek.key` (mode 0600) in the
//! per-profile data dir. Rationale: the `keyring` crate's Linux backends are
//! either not reboot-durable (`linux-native` = kernel keyutils, per-boot) or
//! require a running Secret Service daemon (absent on Ubuntu Touch, headless
//! boxes, and most non-GNOME/KDE setups) — and with *no* backend feature
//! enabled the crate silently uses an in-memory mock that reports success,
//! which is exactly the F14 corruption trap. A 0600 file is durable and is
//! honest about the actual protection boundary: the OS user account. Reports
//! [`DekSource::PlainFile`] (durable, so the DEK-fingerprint gate applies).
//!
//! ## Android (`cfg(target_os = "android")`)
//! The `keyring` crate has **no Android backend** (Android has no
//! secret-service), so a different protection scheme is used — the
//! Signal/WhatsApp "hardware-wraps-the-DB-key" pattern:
//!
//! 1. A **non-exportable AES-256-GCM key-encryption key (KEK)** lives in
//!    the `AndroidKeyStore` under alias `ME55-dek-kek-<profile>`,
//!    StrongBox-backed when the device advertises
//!    `FEATURE_STRONGBOX_KEYSTORE`, else TEE-backed. The KEK bytes can
//!    never leave the secure element.
//! 2. The 32-byte DEK is **AES-GCM-wrapped** with the KEK and the wrapped
//!    blob (`iv || ciphertext || tag`) is written to the app-private files
//!    dir as `dek.kek`. Later runs read the blob and unwrap it via the KEK.
//!
//! The wrapped blob holds no usable key material without the in-hardware
//! KEK; the DEK plaintext only ever exists in process memory. Because a
//! Keystore-backed DEK is **durable across restart**, it reports
//! [`DekSource::AndroidKeystore`], which the store treats exactly like
//! [`DekSource::Keyring`] for the DEK-fingerprint gate.

use anyhow::{anyhow, Context, Result};
use rand::RngCore;
use std::path::Path;
use tracing::warn;
// `info!` is only used by the desktop keyring/file paths; the Android path
// has its own `use tracing::info` inside the `android` submodule.
#[cfg(not(target_os = "android"))]
use tracing::info;

#[cfg(any(target_os = "windows", target_os = "macos"))]
const KEYRING_SERVICE: &str = "ME55-messenger";
const DEK_LEN: usize = 32;

/// Provenance of a DEK returned by [`load_or_create_dek`] (WP-K / F14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DekSource {
    /// Loaded from / freshly stored in the OS keyring — durable across restart.
    Keyring,
    /// Loaded from / freshly wrapped under a non-exportable Android Keystore
    /// KEK — durable across restart, same as [`DekSource::Keyring`] for the
    /// purpose of the store's fingerprint gate.
    AndroidKeystore,
    /// Loaded from / freshly written to a 0600 plaintext key file in the
    /// per-profile data dir (Linux and other unixes with no reboot-durable OS
    /// secret store) — durable across restart, so the fingerprint gate applies.
    PlainFile,
    /// Ephemeral fallback (keyring unreachable; only with `allow_ephemeral`).
    /// At-rest blobs written under this DEK are unrecoverable after restart, so
    /// the store skips the DEK-fingerprint gate for an explicitly-ephemeral run.
    Ephemeral,
}

impl DekSource {
    /// Whether this DEK survives a process/device restart. Both the OS keyring
    /// and the Android Keystore are durable; only `Ephemeral` is not. The store
    /// enforces the DEK-fingerprint gate for any durable source.
    pub fn is_durable(self) -> bool {
        matches!(
            self,
            DekSource::Keyring | DekSource::AndroidKeystore | DekSource::PlainFile
        )
    }
}

/// A DEK plus its provenance. Callers use `source` to decide whether to trust
/// at-rest persistence; the store uses it to bypass the fingerprint gate for an
/// explicitly-ephemeral run.
pub struct DekHandle {
    pub dek: [u8; DEK_LEN],
    pub source: DekSource,
}

/// Look up the DEK for `profile`. If none is stored yet, generate a fresh
/// 32-byte random DEK and persist it under the platform's durable secret store.
///
/// - **Desktop:** the OS keyring (`data_dir` is unused).
/// - **Android:** a Keystore-KEK-wrapped blob under `data_dir/dek.kek`.
///
/// On a system where the durable store is unreachable (e.g. headless Linux
/// with no secret-service daemon), this returns a fresh DEK but **without
/// persisting it** and emits a loud warning — but only if `allow_ephemeral`
/// is set; otherwise it hard-fails (F14 fail-closed). The implication of an
/// ephemeral DEK: every restart produces a different DEK, so any
/// encrypted-at-rest blobs become unreadable. That deliberate "fail loud"
/// beats silently falling back to plaintext-at-rest.
///
/// `data_dir` is the per-profile app-private directory; it is the same
/// directory the identity and SQLite store live in. The Android path stores
/// the Keystore-wrapped DEK blob there and the Linux path stores the plain
/// key file there; on Windows/macOS it is ignored (OS keyring).
pub fn load_or_create_dek(
    profile: &str,
    data_dir: &Path,
    allow_ephemeral: bool,
) -> Result<DekHandle> {
    #[cfg(target_os = "android")]
    {
        load_or_create_dek_android(profile, data_dir, allow_ephemeral)
    }
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let _ = data_dir; // these desktops use the OS keyring, not a file blob
        load_or_create_dek_keyring(profile, allow_ephemeral)
    }
    #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
    {
        load_or_create_dek_file(profile, data_dir, allow_ephemeral)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Windows/macOS backend: OS-native keyring (unchanged behaviour).
// ─────────────────────────────────────────────────────────────────────────
#[cfg(any(target_os = "windows", target_os = "macos"))]
fn load_or_create_dek_keyring(profile: &str, allow_ephemeral: bool) -> Result<DekHandle> {
    let entry = match keyring::Entry::new(KEYRING_SERVICE, profile) {
        Ok(e) => e,
        Err(e) => return ephemeral_or_fail(allow_ephemeral, format!("OS keyring unavailable: {e}")),
    };

    match entry.get_password() {
        Ok(hex_str) => {
            let bytes = hex::decode(hex_str.trim())
                .map_err(|e| anyhow!("DEK in keyring is not valid hex: {}", e))?;
            if bytes.len() != DEK_LEN {
                return Err(anyhow!(
                    "DEK in keyring has wrong length {} (expected {})",
                    bytes.len(),
                    DEK_LEN
                ));
            }
            let mut dek = [0u8; DEK_LEN];
            dek.copy_from_slice(&bytes);
            info!("Loaded DEK from OS keyring for profile '{}'", profile);
            Ok(DekHandle { dek, source: DekSource::Keyring })
        }
        Err(keyring::Error::NoEntry) => {
            let dek = random_dek();
            let encoded = hex::encode(dek);
            entry
                .set_password(&encoded)
                .map_err(|e| anyhow!("Failed to store DEK in OS keyring: {}", e))?;
            info!(
                "Generated new DEK and stored in OS keyring for profile '{}'",
                profile
            );
            Ok(DekHandle { dek, source: DekSource::Keyring })
        }
        Err(e) => ephemeral_or_fail(allow_ephemeral, format!("OS keyring read failed: {e}")),
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Linux / other-unix backend: plaintext 0600 key file in the profile dir.
//
// See the module docs for why this exists instead of the `keyring` crate:
// keyutils is per-boot, Secret Service needs a daemon Ubuntu Touch and
// headless boxes don't run, and the featureless mock backend is the F14
// trap. The protection boundary is the OS user account — same boundary
// that already protects the identity key sitting in the same directory.
// ─────────────────────────────────────────────────────────────────────────
#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
const DEK_FILE_NAME: &str = "dek.key";

#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
fn load_or_create_dek_file(
    profile: &str,
    data_dir: &Path,
    allow_ephemeral: bool,
) -> Result<DekHandle> {
    let path = data_dir.join(DEK_FILE_NAME);

    if path.exists() {
        // A present-but-unreadable/corrupt key file is a HARD error, never
        // ephemeral: silently rotating the DEK here is exactly the at-rest
        // corruption F14 exists to prevent.
        //
        // ssh-style permission check: a backup/rsync/chmod that widened the
        // mode would otherwise go unnoticed forever. Warn, don't fail — a
        // restored profile shouldn't brick, but the operator must know.
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&path) {
                let mode = meta.permissions().mode();
                if mode & 0o077 != 0 {
                    warn!(
                        "DEK file {path:?} is group/other-accessible (mode {:o}); \
                         tighten it with chmod 600",
                        mode & 0o777
                    );
                }
            }
        }
        let hex_str = std::fs::read_to_string(&path)
            .map_err(|e| anyhow!("failed to read DEK file {path:?}: {e}"))?;
        let bytes = hex::decode(hex_str.trim())
            .map_err(|e| anyhow!("DEK file {path:?} is not valid hex: {e}"))?;
        if bytes.len() != DEK_LEN {
            return Err(anyhow!(
                "DEK file {path:?} has wrong length {} (expected {DEK_LEN})",
                bytes.len()
            ));
        }
        let mut dek = [0u8; DEK_LEN];
        dek.copy_from_slice(&bytes);
        info!("Loaded DEK from key file for profile '{profile}'");
        return Ok(DekHandle { dek, source: DekSource::PlainFile });
    }

    // First run: generate and persist. Write to a 0600 temp sibling first,
    // then rename, so a crash mid-write can't leave a truncated key that a
    // later run would reject (and the mode is set before any bytes land).
    let dek = random_dek();
    let write = || -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::create_dir_all(data_dir)?;
        let tmp = path.with_extension("key.tmp");
        // Unlink any stale tmp (crash leftover — or a pre-planted symlink /
        // wide-mode file), then O_EXCL-create so we never write key material
        // through a pre-existing inode and 0600 is guaranteed to apply.
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let res: std::io::Result<()> = (|| {
            f.write_all(hex::encode(dek).as_bytes())?;
            f.sync_all()
        })();
        drop(f);
        if let Err(e) = res.and_then(|()| std::fs::rename(&tmp, &path)) {
            // Don't leave a tmp holding a full valid DEK behind on failure.
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    };
    if let Err(e) = write() {
        // Couldn't persist — same situation as an unreachable keyring:
        // fail closed unless the operator explicitly allowed ephemeral.
        return ephemeral_or_fail(
            allow_ephemeral,
            format!("failed to persist DEK file {path:?}: {e}"),
        );
    }
    warn!(
        "Generated new DEK for profile '{profile}' and stored it as a plaintext 0600 \
         key file ({path:?}) — no OS secret store on this platform; at-rest encryption \
         is only as strong as this file's filesystem protection."
    );
    Ok(DekHandle { dek, source: DekSource::PlainFile })
}

// ─────────────────────────────────────────────────────────────────────────
// Android backend: Keystore-KEK-wrapped DEK blob on app-private storage.
// ─────────────────────────────────────────────────────────────────────────
#[cfg(target_os = "android")]
fn load_or_create_dek_android(
    profile: &str,
    data_dir: &Path,
    allow_ephemeral: bool,
) -> Result<DekHandle> {
    // The Keystore JNI backend reaches the JavaVM/Activity via tao, which is
    // only present when the Tauri (`gui`) feature is enabled. The real Android
    // app is always built `--features gui`; a hypothetical Android build without
    // it has no way to reach the Keystore, so fall back to the ephemeral gate.
    #[cfg(feature = "gui")]
    {
        let blob_path = data_dir.join("dek.kek");
        let alias = format!("ME55-dek-kek-{profile}");

        match android::run(profile, &alias, &blob_path) {
            Ok(dek) => Ok(DekHandle { dek, source: DekSource::AndroidKeystore }),
            Err(e) => {
                ephemeral_or_fail(allow_ephemeral, format!("Android Keystore DEK failed: {e:#}"))
            }
        }
    }
    #[cfg(not(feature = "gui"))]
    {
        let _ = data_dir;
        ephemeral_or_fail(
            allow_ephemeral,
            "Android build without the `gui` (Tauri) feature cannot reach the Android Keystore"
                .to_string(),
        )
    }
}

/// F14 (WP-K) fail-closed default: refuse to start with an ephemeral DEK unless
/// the operator explicitly opted in (`--allow-ephemeral-dek`). Silently using a
/// throwaway DEK corrupts at-rest after restart — the very bug F14 fixes.
fn ephemeral_or_fail(allow_ephemeral: bool, why: String) -> Result<DekHandle> {
    if !allow_ephemeral {
        return Err(anyhow!(
            "{why}; refusing to start with an ephemeral DEK (at-rest data would be \
             unrecoverable after restart). Pass --allow-ephemeral-dek to override."
        ));
    }
    warn!(
        "{why}; using an EPHEMERAL DEK (--allow-ephemeral-dek). At-rest blobs will \
         NOT survive restart."
    );
    Ok(DekHandle {
        dek: random_dek(),
        source: DekSource::Ephemeral,
    })
}

fn random_dek() -> [u8; DEK_LEN] {
    let mut dek = [0u8; DEK_LEN];
    rand::rngs::OsRng.fill_bytes(&mut dek);
    dek
}

// ─────────────────────────────────────────────────────────────────────────
// Reading keys without creating them, and the key that seals identity.json.
// ─────────────────────────────────────────────────────────────────────────

/// A key of the OS key store, wiped from memory on drop.
pub type SecretKey = zeroize::Zeroizing<[u8; DEK_LEN]>;

/// The existing DEK of a profile, or `None` if there is none. Unlike
/// [`load_or_create_dek`] this never creates a key.
pub fn existing_dek(profile: &str, data_dir: &Path) -> Result<Option<DekHandle>> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    let (found, source) = {
        let _ = data_dir;
        (keyring_load(KEYRING_SERVICE, profile)?, DekSource::Keyring)
    };
    #[cfg(target_os = "android")]
    let (found, source) = (
        android_peek(&format!("ME55-dek-kek-{profile}"), &data_dir.join("dek.kek"))?,
        DekSource::AndroidKeystore,
    );
    #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
    let (found, source) = {
        let _ = profile;
        (key_file_load(&data_dir.join(DEK_FILE_NAME))?, DekSource::PlainFile)
    };
    Ok(found.map(|key| DekHandle { dek: *key, source }))
}

/// Where the key of a sealed `identity.json` lives. A trait so that tests can
/// fail it at will and never touch the real store.
pub trait IdentityKeyStore: Send + Sync {
    /// `None`: the store answered and has no key for this profile.
    fn load(&self) -> Result<Option<SecretKey>>;
    /// Store a new random key and return it as read back.
    fn create(&self) -> Result<SecretKey>;
}

/// The key store of this OS. A key separate from the DEK: a lost DEK entry is
/// silently replaced by a new one, which must never happen to the identity.
pub struct OsIdentityKeyStore {
    profile: String,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    data_dir: std::path::PathBuf,
}

impl OsIdentityKeyStore {
    /// `data_dir` receives the wrapped key on Android; it is the profile
    /// directory, or the staging directory of a restore.
    pub fn new(profile: &str, data_dir: &Path) -> Self {
        Self {
            profile: profile.to_owned(),
            data_dir: data_dir.to_owned(),
        }
    }
}

pub(crate) const IDENTITY_STORE_ERROR: &str = "identity key store unavailable";

/// The store did not answer, as opposed to "it has no such key".
pub(crate) fn is_identity_store_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.to_string() == IDENTITY_STORE_ERROR)
}

impl IdentityKeyStore for OsIdentityKeyStore {
    fn load(&self) -> Result<Option<SecretKey>> {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let found = keyring_load(IDENTITY_KEYRING_SERVICE, &self.profile);
        #[cfg(target_os = "android")]
        let found = android_peek(
            &format!("ME55-identity-kek-{}", self.profile),
            &self.data_dir.join("identity.kek"),
        );
        #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
        let found = identity_key_path(&self.profile).and_then(|path| key_file_load(&path));
        found.context(IDENTITY_STORE_ERROR)
    }

    fn create(&self) -> Result<SecretKey> {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let created = keyring_create(IDENTITY_KEYRING_SERVICE, &self.profile);
        #[cfg(target_os = "android")]
        let created = android_create(
            &format!("ME55-identity-kek-{}", self.profile),
            &self.data_dir.join("identity.kek"),
        );
        #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
        let created = identity_key_path(&self.profile).and_then(|path| {
            let key = key_file_create(&path)?;
            warn!(
                "The identity key is a plain 0600 file ({path:?}): this system has no lasting key \
                 store. It helps only when the profile directory leaks without the rest of the home."
            );
            Ok(key)
        });
        created.context(IDENTITY_STORE_ERROR)
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
const IDENTITY_KEYRING_SERVICE: &str = "ME55-identity";

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn keyring_load(service: &str, account: &str) -> Result<Option<SecretKey>> {
    match keyring::Entry::new(service, account)?.get_password() {
        Ok(text) => parse_hex_key(&zeroize::Zeroizing::new(text)).map(Some),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn keyring_create(service: &str, account: &str) -> Result<SecretKey> {
    let key = SecretKey::new(random_dek());
    let text = zeroize::Zeroizing::new(hex::encode(*key));
    keyring::Entry::new(service, account)?.set_password(&text)?;
    // A store that only pretends to save must not become the reason why the
    // open file disappears.
    let saved = keyring_load(service, account)?;
    anyhow::ensure!(saved.as_ref() == Some(&key), "the key store did not keep the new key");
    Ok(key)
}

#[cfg(all(target_os = "android", feature = "gui"))]
fn android_peek(alias: &str, blob: &Path) -> Result<Option<SecretKey>> {
    Ok(android::peek(alias, blob)?.map(SecretKey::new))
}
#[cfg(all(target_os = "android", feature = "gui"))]
fn android_create(alias: &str, blob: &Path) -> Result<SecretKey> {
    android::create(alias, blob).map(SecretKey::new)
}
#[cfg(all(target_os = "android", not(feature = "gui")))]
fn android_peek(_: &str, _: &Path) -> Result<Option<SecretKey>> {
    Err(anyhow!("Android build without the `gui` feature cannot reach the Keystore"))
}
#[cfg(all(target_os = "android", not(feature = "gui")))]
fn android_create(_: &str, _: &Path) -> Result<SecretKey> {
    Err(anyhow!("Android build without the `gui` feature cannot reach the Keystore"))
}

fn parse_hex_key(text: &str) -> Result<SecretKey> {
    let mut key = SecretKey::new([0; DEK_LEN]);
    hex::decode_to_slice(text.trim(), &mut *key).map_err(|_| anyhow!("stored key is malformed"))?;
    Ok(key)
}

/// Outside the profile directory on purpose, see R1_ADR.md section 1.
#[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
fn identity_key_path(profile: &str) -> Result<std::path::PathBuf> {
    Ok(dirs::config_dir()
        .ok_or_else(|| anyhow!("no configuration directory for the key file"))?
        .join("ME55")
        .join("keys")
        .join(format!("{profile}.identity.key")))
}

// The key file backend is built everywhere so that its logic is tested
// everywhere; only Linux and other unixes use it.
#[cfg_attr(any(target_os = "android", target_os = "windows", target_os = "macos"), allow(dead_code))]
fn key_file_load(path: &Path) -> Result<Option<SecretKey>> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_hex_key(&zeroize::Zeroizing::new(text)).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("read key file"),
    }
}

#[cfg_attr(any(target_os = "android", target_os = "windows", target_os = "macos"), allow(dead_code))]
fn key_file_create(path: &Path) -> Result<SecretKey> {
    use std::io::Write;
    let directory = path.parent().ok_or_else(|| anyhow!("key file has no directory"))?;
    std::fs::create_dir_all(directory).context("create key directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
    }
    let key = SecretKey::new(random_dek());
    let temporary = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).context("create key file")?;
    let written = file
        .write_all(zeroize::Zeroizing::new(hex::encode(*key)).as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    // A hard link, unlike a rename, never replaces a key that already exists.
    let installed = written.and_then(|()| std::fs::hard_link(&temporary, path));
    let _ = std::fs::remove_file(&temporary);
    installed.context("save key file")?;
    #[cfg(unix)]
    std::fs::File::open(directory)?.sync_all()?;
    Ok(key)
}

// ─────────────────────────────────────────────────────────────────────────
// Wrapped-blob framing (`iv || ciphertext || tag`).
//
// Factored out and platform-independent so the split/parse logic is unit-
// testable off-device. AES-GCM here uses a 12-byte IV and a 16-byte tag;
// the ciphertext is exactly DEK_LEN bytes (GCM is a stream cipher, no
// padding), so the wrapped blob is always 12 + 32 + 16 = 60 bytes.
// ─────────────────────────────────────────────────────────────────────────
const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const WRAPPED_DEK_LEN: usize = GCM_IV_LEN + DEK_LEN + GCM_TAG_LEN;

/// Assemble the on-disk wrapped-DEK blob from its parts: `iv || ciphertext || tag`.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn frame_wrapped_dek(iv: &[u8], ciphertext_and_tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(iv.len() + ciphertext_and_tag.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(ciphertext_and_tag);
    out
}

/// Split an on-disk wrapped-DEK blob into `(iv, ciphertext_and_tag)`.
///
/// `Cipher.doFinal` on Android returns the GCM ciphertext with the
/// authentication tag appended, so we keep ciphertext+tag together for the
/// reverse `doFinal` call. Validates the total length so a truncated/garbage
/// blob fails loudly rather than producing a wrong-length key.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn parse_wrapped_dek(blob: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if blob.len() != WRAPPED_DEK_LEN {
        return Err(anyhow!(
            "wrapped DEK blob has wrong length {} (expected {})",
            blob.len(),
            WRAPPED_DEK_LEN
        ));
    }
    let (iv, ct_and_tag) = blob.split_at(GCM_IV_LEN);
    Ok((iv.to_vec(), ct_and_tag.to_vec()))
}

/// True when a profile directory already holds encrypted / key material that
/// must not be paired with a freshly minted DEK.
#[cfg_attr(not(all(target_os = "android", feature = "gui")), allow(dead_code))]
fn profile_dir_has_protected_state(dir: &Path) -> bool {
    ["messages.db", "messages.db-wal", "messages.db-shm", "dek.key"]
        .iter()
        .any(|name| dir.join(name).exists())
}

// ─────────────────────────────────────────────────────────────────────────
// Android Keystore JNI backend.
//
// Implements the wrap/unwrap of the DEK using a non-exportable AES-256-GCM
// KEK held in the `AndroidKeyStore`. Everything here is JNI and therefore
// only compiled/linked for `target_os = "android"`; none of it is reachable
// from a desktop build, and the JNI calls themselves can only run on-device.
// Gated on `gui` too: the JavaVM/Activity come from tao (re-exported by
// `tauri`), which is only in the graph when the Tauri feature is enabled.
// ─────────────────────────────────────────────────────────────────────────
#[cfg(all(target_os = "android", feature = "gui"))]
mod android {
    use super::{
        frame_wrapped_dek, parse_wrapped_dek, random_dek, DEK_LEN, GCM_IV_LEN, GCM_TAG_LEN,
    };
    use anyhow::{anyhow, Context, Result};
    use jni::objects::{JByteArray, JObject, JValue};
    use jni::JNIEnv;
    use std::path::Path;
    use std::time::{Duration, Instant};
    use tracing::info;

    /// GCM authentication-tag length advertised to `GCMParameterSpec`, in BITS.
    const GCM_TAG_BITS: i32 = (GCM_TAG_LEN * 8) as i32;

    /// How long to wait for the process Application context (or tao Activity
    /// promotion) before giving up. Service cold-start installs the context
    /// before Keystore; Tauri setup promotes tao's Activity once.
    const CONTEXT_WAIT: Duration = Duration::from_secs(5);
    const CONTEXT_POLL_INTERVAL: Duration = Duration::from_millis(50);

    /// Ensure [`crate::android_ctx`] holds the Application context. Prefers an
    /// already-installed process context (Service path); otherwise promotes
    /// tao's Activity handle via getApplicationContext().
    fn ensure_application_context() -> Result<()> {
        if crate::android_ctx::is_installed() {
            return Ok(());
        }
        let deadline = Instant::now() + CONTEXT_WAIT;
        loop {
            match crate::android_ctx::install_from_tao_activity() {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(anyhow!(
                            "Android application context unavailable after {:?}: {e:#}",
                            CONTEXT_WAIT
                        ));
                    }
                    std::thread::sleep(CONTEXT_POLL_INTERVAL);
                }
            }
        }
    }

    // KeyProperties constants (stable integer values from the Android SDK; we
    // hardcode them to avoid extra JNI static-field reads):
    //   KeyProperties.PURPOSE_ENCRYPT (1) | PURPOSE_DECRYPT (2) = 3
    const PURPOSE_ENCRYPT_DECRYPT: i32 = 3;

    /// Entry point for the Android DEK flow. Returns the 32-byte DEK,
    /// generating + wrapping a fresh one (and creating the KEK) on first run,
    /// or unwrapping the persisted blob on subsequent runs.
    ///
    /// Fail-closed:
    /// - wrapped blob present but Keystore alias missing → refuse (do not
    ///   create a replacement KEK that cannot unwrap the blob);
    /// - protected profile state present but blob missing → refuse (do not
    ///   mint a new DEK over an existing encrypted DB).
    pub fn run(profile: &str, alias: &str, blob_path: &Path) -> Result<[u8; DEK_LEN]> {
        ensure_application_context()?;
        crate::android_ctx::with_application(|env, app| {
            if blob_path.exists() {
                if !alias_exists(env, alias)? {
                    return Err(anyhow!(
                        "wrapped DEK blob exists at {blob_path:?} but Keystore alias '{alias}' \
                         is missing; refusing to create a new KEK (existing at-rest data would \
                         be unrecoverable). Restore the Keystore key or the profile backup."
                    ));
                }
                let blob = std::fs::read(blob_path)
                    .with_context(|| format!("failed to read wrapped DEK at {blob_path:?}"))?;
                let dek = unwrap_dek(env, alias, &blob)
                    .context("failed to unwrap DEK with Keystore KEK")?;
                info!("Unwrapped DEK via Android Keystore KEK for profile '{profile}'");
                Ok(dek)
            } else {
                if profile_has_protected_state(blob_path) {
                    return Err(anyhow!(
                        "profile at {:?} has encrypted state but no dek.kek blob; refusing to \
                         create a new DEK (would orphan existing messages.db). Restore dek.kek \
                         or the full profile backup.",
                        blob_path.parent().unwrap_or_else(|| Path::new("."))
                    ));
                }
                ensure_kek(env, app, alias)
                    .with_context(|| format!("failed to ensure Keystore KEK '{alias}'"))?;
                let dek = random_dek();
                let blob = wrap_dek(env, alias, &dek)
                    .context("failed to wrap fresh DEK with Keystore KEK")?;
                write_wrapped_blob_atomic(blob_path, &blob)?;
                info!(
                    "Generated DEK and wrapped it via Android Keystore KEK for profile '{profile}'"
                );
                Ok(dek)
            }
        })
    }

    /// The key wrapped in `blob_path`, or `None` when the blob or its Keystore
    /// key does not exist. Never creates anything.
    pub fn peek(alias: &str, blob_path: &Path) -> Result<Option<[u8; DEK_LEN]>> {
        ensure_application_context()?;
        crate::android_ctx::with_application(|env, _app| {
            if !blob_path.exists() || !alias_exists(env, alias)? {
                return Ok(None);
            }
            let blob = std::fs::read(blob_path).context("read wrapped key")?;
            unwrap_dek(env, alias, &blob).map(Some)
        })
    }

    /// Wrap a new random key into `blob_path`. The caller has checked that
    /// nothing is encrypted with a previous one.
    pub fn create(alias: &str, blob_path: &Path) -> Result<[u8; DEK_LEN]> {
        ensure_application_context()?;
        crate::android_ctx::with_application(|env, app| {
            ensure_kek(env, app, alias).context("create Keystore key")?;
            let blob = wrap_dek(env, alias, &random_dek())?;
            write_wrapped_blob_atomic(blob_path, &blob)?;
            unwrap_dek(env, alias, &std::fs::read(blob_path)?)
        })
    }

    fn profile_has_protected_state(blob_path: &Path) -> bool {
        let Some(dir) = blob_path.parent() else {
            return false;
        };
        super::profile_dir_has_protected_state(dir)
    }

    fn write_wrapped_blob_atomic(blob_path: &Path, blob: &[u8]) -> Result<()> {
        use std::io::Write;
        let tmp = blob_path.with_extension("kek.tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("failed to open wrapped DEK temp {tmp:?}"))?;
        file.write_all(blob)
            .with_context(|| format!("failed to write wrapped DEK to {tmp:?}"))?;
        file.sync_all()
            .with_context(|| format!("failed to sync wrapped DEK temp {tmp:?}"))?;
        drop(file);
        std::fs::rename(&tmp, blob_path)
            .with_context(|| format!("failed to finalize wrapped DEK at {blob_path:?}"))?;
        Ok(())
    }

    fn alias_exists(env: &mut JNIEnv, alias: &str) -> Result<bool> {
        let ks = keystore_instance(env)?;
        let j_alias = env.new_string(alias)?;
        let contains = env
            .call_method(
                &ks,
                "containsAlias",
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&j_alias)],
            )?
            .z()?;
        Ok(contains)
    }

    /// Create the AES-256-GCM KEK in the `AndroidKeyStore` if it does not
    /// already exist. StrongBox-backed when the device advertises
    /// `FEATURE_STRONGBOX_KEYSTORE`, else TEE-backed.
    fn ensure_kek(env: &mut JNIEnv, app: &JObject, alias: &str) -> Result<()> {
        if alias_exists(env, alias)? {
            return Ok(());
        }

        let j_alias = env.new_string(alias)?;
        let strongbox = has_strongbox_feature(env, app).unwrap_or(false);
        info!("Creating Android Keystore KEK (strongbox={strongbox})");

        // KeyGenParameterSpec.Builder builder =
        //   new KeyGenParameterSpec.Builder(alias, PURPOSE_ENCRYPT|DECRYPT)
        //     .setKeySize(256)
        //     .setBlockModes("GCM")
        //     .setEncryptionPaddings("NoPadding")
        //     [.setIsStrongBoxBacked(true)];
        let builder = env.new_object(
            "android/security/keystore/KeyGenParameterSpec$Builder",
            "(Ljava/lang/String;I)V",
            &[JValue::Object(&JObject::from(j_alias)), JValue::Int(PURPOSE_ENCRYPT_DECRYPT)],
        )?;
        // .setKeySize(256)
        env.call_method(&builder, "setKeySize", "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;", &[JValue::Int(256)])?;
        // .setBlockModes(new String[]{"GCM"})
        let gcm = env.new_string("GCM")?;
        let block_modes = env.new_object_array(1, "java/lang/String", &gcm)?;
        env.call_method(
            &builder,
            "setBlockModes",
            "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
            &[JValue::Object(&JObject::from(block_modes))],
        )?;
        // .setEncryptionPaddings(new String[]{"NoPadding"})
        let no_pad = env.new_string("NoPadding")?;
        let paddings = env.new_object_array(1, "java/lang/String", &no_pad)?;
        env.call_method(
            &builder,
            "setEncryptionPaddings",
            "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
            &[JValue::Object(&JObject::from(paddings))],
        )?;
        if strongbox {
            // .setIsStrongBoxBacked(true)  (API 28+)
            env.call_method(
                &builder,
                "setIsStrongBoxBacked",
                "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Bool(true as u8)],
            )?;
        }
        // KeyGenParameterSpec spec = builder.build();
        let spec = env
            .call_method(&builder, "build", "()Landroid/security/keystore/KeyGenParameterSpec;", &[])?
            .l()?;

        // KeyGenerator kg = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        let aes = env.new_string("AES")?;
        let provider = env.new_string("AndroidKeyStore")?;
        let kg = env
            .call_static_method(
                "javax/crypto/KeyGenerator",
                "getInstance",
                "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
                &[JValue::Object(&JObject::from(aes)), JValue::Object(&JObject::from(provider))],
            )?
            .l()?;
        // kg.init(spec);
        env.call_method(
            &kg,
            "init",
            "(Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[JValue::Object(&spec)],
        )?;
        // kg.generateKey();  — installs the non-exportable key under `alias`.
        env.call_method(&kg, "generateKey", "()Ljavax/crypto/SecretKey;", &[])?;
        check_exception(env, "KEK generation")?;
        Ok(())
    }

    /// Wrap (encrypt) the DEK with the Keystore KEK. Returns `iv || ct || tag`.
    fn wrap_dek(env: &mut JNIEnv, alias: &str, dek: &[u8; DEK_LEN]) -> Result<Vec<u8>> {
        let key = load_secret_key(env, alias)?;
        // Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        let cipher = cipher_instance(env)?;
        // c.init(Cipher.ENCRYPT_MODE /*=1*/, key);  — Keystore picks a random IV.
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;)V",
            &[JValue::Int(1), JValue::Object(&key)],
        )?;
        check_exception(env, "Cipher.init(ENCRYPT)")?;

        // byte[] iv = c.getIV();
        let iv = byte_array_field(env, &cipher, "getIV")?;
        if iv.len() != GCM_IV_LEN {
            return Err(anyhow!(
                "Keystore returned a {}-byte GCM IV (expected {GCM_IV_LEN})",
                iv.len()
            ));
        }
        // byte[] out = c.doFinal(dek);  — ciphertext with tag appended.
        let input = env.byte_array_from_slice(dek)?;
        let out = env
            .call_method(
                &cipher,
                "doFinal",
                "([B)[B",
                &[JValue::Object(&JObject::from(input))],
            )?
            .l()?;
        check_exception(env, "Cipher.doFinal(ENCRYPT)")?;
        let ct_and_tag = env.convert_byte_array(JByteArray::from(out))?;
        Ok(frame_wrapped_dek(&iv, &ct_and_tag))
    }

    /// Unwrap (decrypt) the DEK from `iv || ct || tag` using the Keystore KEK.
    fn unwrap_dek(env: &mut JNIEnv, alias: &str, blob: &[u8]) -> Result<[u8; DEK_LEN]> {
        let (iv, ct_and_tag) = parse_wrapped_dek(blob)?;
        let key = load_secret_key(env, alias)?;
        let cipher = cipher_instance(env)?;

        // GCMParameterSpec gps = new GCMParameterSpec(GCM_TAG_BITS, iv);
        let j_iv = env.byte_array_from_slice(&iv)?;
        let gps = env.new_object(
            "javax/crypto/spec/GCMParameterSpec",
            "(I[B)V",
            &[JValue::Int(GCM_TAG_BITS), JValue::Object(&JObject::from(j_iv))],
        )?;
        // c.init(Cipher.DECRYPT_MODE /*=2*/, key, gps);
        env.call_method(
            &cipher,
            "init",
            "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[JValue::Int(2), JValue::Object(&key), JValue::Object(&gps)],
        )?;
        check_exception(env, "Cipher.init(DECRYPT)")?;

        // byte[] dek = c.doFinal(ct_and_tag);  — fails if the tag is wrong.
        let j_ct = env.byte_array_from_slice(&ct_and_tag)?;
        let out = env
            .call_method(
                &cipher,
                "doFinal",
                "([B)[B",
                &[JValue::Object(&JObject::from(j_ct))],
            )?
            .l()?;
        check_exception(env, "Cipher.doFinal(DECRYPT)")?;
        let bytes = env.convert_byte_array(JByteArray::from(out))?;
        if bytes.len() != DEK_LEN {
            return Err(anyhow!(
                "unwrapped DEK has wrong length {} (expected {DEK_LEN})",
                bytes.len()
            ));
        }
        let mut dek = [0u8; DEK_LEN];
        dek.copy_from_slice(&bytes);
        Ok(dek)
    }

    // (no extra helpers below; the per-call JNI helpers follow)
    // ── small JNI helpers ────────────────────────────────────────────────

    /// `KeyStore ks = KeyStore.getInstance("AndroidKeyStore"); ks.load(null);`
    fn keystore_instance<'a>(env: &mut JNIEnv<'a>) -> Result<JObject<'a>> {
        let provider = env.new_string("AndroidKeyStore")?;
        let ks = env
            .call_static_method(
                "java/security/KeyStore",
                "getInstance",
                "(Ljava/lang/String;)Ljava/security/KeyStore;",
                &[JValue::Object(&JObject::from(provider))],
            )?
            .l()?;
        // ks.load(null) — required before use; loads the (empty-param) store.
        env.call_method(
            &ks,
            "load",
            "(Ljava/security/KeyStore$LoadStoreParameter;)V",
            &[JValue::Object(&JObject::null())],
        )?;
        check_exception(env, "KeyStore.load")?;
        Ok(ks)
    }

    /// `Cipher.getInstance("AES/GCM/NoPadding")`
    fn cipher_instance<'a>(env: &mut JNIEnv<'a>) -> Result<JObject<'a>> {
        let transform = env.new_string("AES/GCM/NoPadding")?;
        let cipher = env
            .call_static_method(
                "javax/crypto/Cipher",
                "getInstance",
                "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                &[JValue::Object(&JObject::from(transform))],
            )?
            .l()?;
        Ok(cipher)
    }

    /// Load the non-exportable KEK handle: `(SecretKey) ks.getKey(alias, null)`.
    /// Returns an opaque key reference; the raw bytes never enter the process.
    fn load_secret_key<'a>(env: &mut JNIEnv<'a>, alias: &str) -> Result<JObject<'a>> {
        let ks = keystore_instance(env)?;
        let j_alias = env.new_string(alias)?;
        let key = env
            .call_method(
                &ks,
                "getKey",
                "(Ljava/lang/String;[C)Ljava/security/Key;",
                &[JValue::Object(&JObject::from(j_alias)), JValue::Object(&JObject::null())],
            )?
            .l()?;
        check_exception(env, "KeyStore.getKey")?;
        if key.is_null() {
            return Err(anyhow!("Keystore alias '{alias}' has no key after ensure_kek"));
        }
        Ok(key)
    }

    /// Read a `byte[]`-returning no-arg method (e.g. `Cipher.getIV()`).
    fn byte_array_field(env: &mut JNIEnv, obj: &JObject, method: &str) -> Result<Vec<u8>> {
        let arr = env.call_method(obj, method, "()[B", &[])?.l()?;
        Ok(env.convert_byte_array(JByteArray::from(arr))?)
    }

    /// Detect StrongBox via the provided Application context.
    fn has_strongbox_feature(env: &mut JNIEnv, context: &JObject) -> Result<bool> {
        let pm = env
            .call_method(
                context,
                "getPackageManager",
                "()Landroid/content/pm/PackageManager;",
                &[],
            )?
            .l()?;
        let feature = env.new_string("android.hardware.strongbox_keystore")?;
        let has = env
            .call_method(
                &pm,
                "hasSystemFeature",
                "(Ljava/lang/String;)Z",
                &[JValue::Object(&JObject::from(feature))],
            )?
            .z()?;
        Ok(has)
    }

    /// Convert a pending Java exception into a Rust `Err` (and clear it), so a
    /// Keystore failure surfaces as a normal error instead of a JNI abort.
    fn check_exception(env: &mut JNIEnv, what: &str) -> Result<()> {
        if env.exception_check()? {
            env.exception_describe().ok();
            env.exception_clear().ok();
            return Err(anyhow!("Java exception during {what}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_fails_closed_without_flag() {
        // F14: keyring-unreachable must HARD-FAIL by default (no silent ephemeral).
        assert!(ephemeral_or_fail(false, "test".into()).is_err());
    }

    #[test]
    fn ephemeral_allowed_with_flag_is_tagged() {
        let h = ephemeral_or_fail(true, "test".into()).expect("flag permits ephemeral");
        assert_eq!(h.source, DekSource::Ephemeral);
    }

    #[test]
    fn keyring_and_keystore_are_durable_ephemeral_is_not() {
        // The store keys its fingerprint gate off durability; Keystore and
        // plain-file DEKs must be treated exactly like a keyring DEK.
        assert!(DekSource::Keyring.is_durable());
        assert!(DekSource::AndroidKeystore.is_durable());
        assert!(DekSource::PlainFile.is_durable());
        assert!(!DekSource::Ephemeral.is_durable());
    }

    /// The plain-file backend must round-trip: first call creates + persists,
    /// second call loads the identical DEK (this is the property whose absence
    /// was the F14 mock-store corruption). Unix-only — the backend itself is.
    #[cfg(not(any(target_os = "android", target_os = "windows", target_os = "macos")))]
    #[test]
    fn plain_file_dek_roundtrips_across_calls() {
        let dir = std::env::temp_dir().join(format!("me55-dek-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let first = load_or_create_dek_file("t", &dir, false).expect("create");
        assert_eq!(first.source, DekSource::PlainFile);
        let second = load_or_create_dek_file("t", &dir, false).expect("reload");
        assert_eq!(second.source, DekSource::PlainFile);
        assert_eq!(first.dek, second.dek, "DEK must survive a second load");

        // 0600: no group/other bits on the persisted key file.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(DEK_FILE_NAME))
            .expect("key file exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "key file must not be group/other readable");

        // Corrupt file ⇒ hard error, never a silent rotate.
        std::fs::write(dir.join(DEK_FILE_NAME), "not-hex").unwrap();
        assert!(load_or_create_dek_file("t", &dir, true).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Keychain must really hold the key: the featureless `keyring` crate
    /// falls back to an in-memory mock, so the item is also looked up with
    /// Apple's own tool. macos.yml runs this on a runner; the default Keychain
    /// must be unlocked.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes one temporary item to the default Keychain"]
    fn keychain_dek_survives_a_second_load() {
        struct Item(String);
        impl Item {
            fn entry(&self) -> keyring::Entry {
                keyring::Entry::new(KEYRING_SERVICE, &self.0).expect("Keychain entry")
            }
            fn seen_by_security_tool(&self) -> bool {
                std::process::Command::new("/usr/bin/security")
                    .args(["find-generic-password", "-s", KEYRING_SERVICE, "-a", &self.0])
                    .output()
                    .expect("run security")
                    .status
                    .success()
            }
        }
        impl Drop for Item {
            fn drop(&mut self) {
                let _ = self.entry().delete_credential();
            }
        }
        let item = Item(format!("claude-r7-test-{}", std::process::id()));
        assert!(!item.seen_by_security_tool(), "stale test item");

        let first = load_or_create_dek(&item.0, Path::new("."), false).expect("create");
        assert_eq!(first.source, DekSource::Keyring);
        assert!(item.seen_by_security_tool(), "the DEK is not in the Keychain");
        let second = load_or_create_dek(&item.0, Path::new("."), false).expect("reload");
        assert!(first.dek == second.dek, "DEK must survive a second load");

        // Corrupt item: hard error, never a silent rotate or an ephemeral key.
        item.entry().set_password("not-hex").expect("corrupt the item");
        assert!(load_or_create_dek(&item.0, Path::new("."), true).is_err());
    }

    #[test]
    fn wrapped_dek_roundtrips_through_framing() {
        // Pure framing logic (iv || ct || tag) — desktop-runnable surrogate
        // for the on-device wrap/unwrap. Verifies the split is the exact
        // inverse of the assemble and that lengths are enforced.
        let iv = [0xABu8; GCM_IV_LEN];
        // ciphertext (DEK_LEN) + tag (GCM_TAG_LEN) appended, as Android's
        // Cipher.doFinal returns it.
        let mut ct_and_tag = vec![0u8; DEK_LEN + GCM_TAG_LEN];
        for (i, b) in ct_and_tag.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        let blob = frame_wrapped_dek(&iv, &ct_and_tag);
        assert_eq!(blob.len(), WRAPPED_DEK_LEN);

        let (iv2, ct2) = parse_wrapped_dek(&blob).expect("well-formed blob parses");
        assert_eq!(iv2, iv);
        assert_eq!(ct2, ct_and_tag);
    }

    #[test]
    fn parse_wrapped_dek_rejects_wrong_length() {
        assert!(parse_wrapped_dek(&[0u8; WRAPPED_DEK_LEN - 1]).is_err());
        assert!(parse_wrapped_dek(&[0u8; WRAPPED_DEK_LEN + 1]).is_err());
        assert!(parse_wrapped_dek(&[]).is_err());
    }

    #[test]
    fn key_file_is_created_once_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("p.identity.key");
        assert!(key_file_load(&path).unwrap().is_none());
        let key = key_file_create(&path).unwrap();
        assert_eq!(key_file_load(&path).unwrap(), Some(key.clone()));
        assert!(key_file_create(&path).is_err());
        assert_eq!(key_file_load(&path).unwrap(), Some(key));
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
        }
        for damaged in ["", "00", "not hex"] {
            std::fs::write(&path, damaged).unwrap();
            assert!(key_file_load(&path).is_err());
        }
    }

    /// Touches the real key store of the current user, under a random name that
    /// it deletes: `cargo test real_key_store -- --ignored`.
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    #[test]
    #[ignore = "writes one temporary entry to the OS key store"]
    fn real_key_store_keeps_identity_and_dek_apart() {
        struct Entry(&'static str, String);
        impl Drop for Entry {
            fn drop(&mut self) {
                let _ = keyring::Entry::new(self.0, &self.1).and_then(|e| e.delete_credential());
            }
        }
        let profile = format!("claude-r1-{}", hex::encode(rand::random::<[u8; 8]>()));
        let _identity = Entry(IDENTITY_KEYRING_SERVICE, profile.clone());
        let _dek = Entry(KEYRING_SERVICE, profile.clone());
        let store = OsIdentityKeyStore::new(&profile, Path::new("."));
        assert!(store.load().unwrap().is_none());
        assert!(existing_dek(&profile, Path::new(".")).unwrap().is_none());
        let key = store.create().unwrap();
        assert_eq!(store.load().unwrap(), Some(key.clone()));
        assert!(existing_dek(&profile, Path::new(".")).unwrap().is_none());
        let dek = load_or_create_dek(&profile, Path::new("."), false).unwrap();
        assert_eq!(existing_dek(&profile, Path::new(".")).unwrap().unwrap().dek, dek.dek);
        assert_ne!(*key, dek.dek);
    }

    #[test]
    fn protected_profile_without_blob_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!profile_dir_has_protected_state(dir.path()));
        std::fs::write(dir.path().join("messages.db"), b"x").unwrap();
        assert!(profile_dir_has_protected_state(dir.path()));
    }
}
