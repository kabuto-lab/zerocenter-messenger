//! Application updates: find a newer release, prove it comes from the owner,
//! download it and hand it to the system installer.
//!
//! What grants trust is one Ed25519 signature by [`RELEASE_PUBKEY`]; servers,
//! mirrors and TLS do not. The key is separate from the bootstrap
//! `MAINTAINER_PUBKEY`: whoever may publish a server list must not be able to
//! publish a program.
//!
//! Nothing here installs silently. Every step is a call made after the user
//! pressed something, and the installer shows its own windows.
//!
//! While [`RELEASE_PUBKEY`] is the zero placeholder or [`UPDATE_ORIGINS`] is
//! empty, every operation refuses with [`UpdateError::Disabled`].

#[cfg(feature = "https-transport")]
mod download;
mod install;
mod manifest;
mod state;
#[cfg(test)]
mod tests;

#[cfg(feature = "https-transport")]
pub use download::Updater;
pub use install::{ReadyUpdate, BACKUP_MAX_AGE_SECS};
pub use manifest::{
    assess, verify_release, Assessment, Installed, Offer, Platform, ReleaseFile, ReleaseManifest,
    FORMAT, MAX_FILE_BYTES, MAX_LIFETIME_SECS, MAX_MANIFEST_BYTES,
};

/// Public half of the release key. PLACEHOLDER: all zeroes means the owner has
/// not created the key yet and updates are off. See `release/SIGNING.md`.
pub const RELEASE_PUBKEY: [u8; 32] = [0; 32];

/// Where a release may be found, best first. PLACEHOLDER: empty means off.
/// Origins need no trust, see the module description.
pub const UPDATE_ORIGINS: &[Origin] = &[];

/// Name of the signed description inside an origin's directory; the signature is
/// next to it with `.sig` appended.
pub const MANIFEST_NAME: &str = "release.json";

/// Newest `messages.db` schema this build can open (`PRAGMA user_version`).
/// A release with a higher one needs a backup first. A test compares this with a
/// freshly created database, so a migration cannot forget it.
pub const DB_SCHEMA: i64 = 11;

/// Raise by one whenever anything else in the profile directory changes so that
/// the previous release could no longer read it (identity file, keys, settings).
pub const PROFILE_FORMAT: u32 = 1;

/// A directory on an HTTPS server; the port is always 443.
#[derive(Clone, Copy, Debug)]
pub struct Origin {
    pub host: &'static str,
    /// Starts with `/`, no trailing slash.
    pub directory: &'static str,
}

/// Which build this is, for the "about" screen and for bug reports.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct BuildInfo {
    pub version: &'static str,
    pub version_code: Option<u32>,
    /// Git commit of an official build; `None` for a developer build.
    pub source_id: Option<&'static str>,
    /// Time of that commit, unix seconds. Not the time of the build: that would
    /// make two builds of one commit differ.
    pub source_date: Option<i64>,
    pub updates_enabled: bool,
}

pub fn build_info() -> BuildInfo {
    let version = env!("CARGO_PKG_VERSION");
    BuildInfo {
        version,
        version_code: semver::Version::parse(version).ok().and_then(|v| version_code(&v)),
        source_id: option_env!("ME55_SOURCE_ID"),
        source_date: option_env!("SOURCE_DATE_EPOCH").and_then(|date| date.parse().ok()),
        updates_enabled: updates_enabled(),
    }
}

/// Finds the source commit in a finished binary without running it:
/// `me55-source:` and 40 characters, dashes in a developer build. Exported by
/// name, so the linker keeps it in the Android library.
#[no_mangle]
pub static ME55_SOURCE_MARKER: [u8; 52] = source_marker();

const fn source_marker() -> [u8; 52] {
    let mut marker = *b"me55-source:----------------------------------------";
    if let Some(id) = option_env!("ME55_SOURCE_ID") {
        let id = id.as_bytes();
        assert!(id.len() == 40, "ME55_SOURCE_ID must be a full git commit");
        let mut at = 0;
        while at < 40 {
            assert!(matches!(id[at], b'0'..=b'9' | b'a'..=b'f'), "ME55_SOURCE_ID must be lowercase hex");
            marker[12 + at] = id[at];
            at += 1;
        }
    }
    marker
}

/// Whether to show anything about updates at all.
pub fn updates_enabled() -> bool {
    usable_key(&RELEASE_PUBKEY) && !UPDATE_ORIGINS.is_empty()
}

fn usable_key(key: &[u8; 32]) -> bool {
    *key != [0; 32] && *key != crate::network::bootstrap::MAINTAINER_PUBKEY
}

/// One number that grows with every release, candidates included. Android refuses
/// to install a lower one. `major * 1_000_000 + minor * 10_000 + patch * 100 + n`,
/// where `n` is 1..=98 for `-rc.n` and 99 for the release itself.
/// `release/version.cjs` computes the same for `tauri.conf.json`.
pub fn version_code(version: &semver::Version) -> Option<u32> {
    let last = if version.pre.is_empty() {
        99
    } else {
        let number = version.pre.as_str().strip_prefix("rc.")?.parse().ok()?;
        (1..=98).contains(&number).then_some(number)?
    };
    if version.major > 2000 || version.minor > 99 || version.patch > 99 || !version.build.is_empty() {
        return None;
    }
    let code = version.major * 1_000_000 + version.minor * 10_000 + version.patch * 100 + last;
    u32::try_from(code).ok()
}

/// Why an update was refused. `code` is stable and meant for the interface;
/// neither it nor `user_text` ever contains a path, an address or server text.
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    #[error("updates are not configured in this build")]
    Disabled,
    #[error("no update server answered: {0}")]
    Network(String),
    #[error("the release description is not signed by the release key")]
    Signature,
    #[error("the release description has expired")]
    Expired,
    #[error("the release description is dated in the future")]
    NotYetValid,
    #[error("the server offers an older release description than the one already seen")]
    RolledBack,
    #[error("invalid release description: {0}")]
    Invalid(String),
    #[error("the release has no file for this system")]
    NoFile,
    #[error("the new release cannot read this profile")]
    Incompatible,
    #[error("the package is signed with a key that cannot replace this installation")]
    SignerChanged,
    #[error("the downloaded file does not match the signed description")]
    Damaged,
    #[error("a recent profile backup is required first")]
    BackupRequired,
    #[error("the user cancelled the download")]
    Cancelled,
    #[error("not enough disk space")]
    DiskFull,
    #[error("the update record in this profile is damaged")]
    StateDamaged,
    #[error("local file error: {0}")]
    Io(String),
    #[error("the installer did not start: {0}")]
    Launch(String),
}

impl UpdateError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Disabled => "update_disabled",
            Self::Network(_) => "update_network",
            Self::Signature => "update_signature",
            Self::Expired => "update_expired",
            Self::NotYetValid => "update_clock",
            Self::RolledBack => "update_rolled_back",
            Self::Invalid(_) => "update_invalid",
            Self::NoFile => "update_no_file",
            Self::Incompatible => "update_incompatible",
            Self::SignerChanged => "update_signer_changed",
            Self::Damaged => "update_damaged",
            Self::BackupRequired => "update_backup_required",
            Self::Cancelled => "update_cancelled",
            Self::DiskFull => "update_disk_full",
            Self::StateDamaged => "update_state_damaged",
            Self::Io(_) => "update_io",
            Self::Launch(_) => "update_launch",
        }
    }

    pub fn user_text(&self) -> &'static str {
        match self {
            Self::Disabled => "В этой сборке обновления выключены. Новую версию берите там же, где взяли эту.",
            Self::Network(_) => "Не удалось связаться с сервером обновлений. Проверьте интернет и повторите.",
            Self::Signature => "Сервер прислал обновление без подписи ME55. Оно не установлено. Повторите позже.",
            Self::Expired => "Сведения об обновлениях устарели, поэтому неизвестно, последняя ли у вас версия. Проверьте дату на устройстве и повторите позже.",
            Self::NotYetValid => "Дата обновления в будущем. Проверьте дату и время на устройстве.",
            Self::RolledBack => "Сервер прислал старые сведения об обновлениях. Они отклонены. Повторите позже.",
            Self::Invalid(_) => "Сведения об обновлении составлены неверно. Обновление не установлено.",
            Self::NoFile => "Для этой системы в новом выпуске нет файла.",
            Self::Incompatible => "Эта версия не сможет открыть вашу переписку. Обновление не установлено.",
            Self::SignerChanged => "Новая версия подписана другим ключом, поверх этой она не встанет. Не удаляйте приложение: вместе с ним сотрётся переписка. Сначала сделайте резервную копию.",
            Self::Damaged => "Файл обновления скачался с ошибкой или подменён. Он удалён, ничего не установлено. Скачайте ещё раз.",
            Self::BackupRequired => "Новая версия меняет хранение переписки, вернуться назад будет нельзя. Сначала сделайте резервную копию.",
            Self::Cancelled => "Загрузка отменена.",
            Self::DiskFull => "На диске не хватает места для обновления.",
            Self::StateDamaged => "Запись о прошлых обновлениях повреждена, автоматическое обновление остановлено. Скачайте новую версию со страницы загрузки и сверьте подпись.",
            Self::Io(_) => "Не удалось сохранить обновление на диск.",
            Self::Launch(_) => "Не удалось запустить установку. Повторите или скачайте новую версию вручную.",
        }
    }

    fn io(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::StorageFull => Self::DiskFull,
            _ => Self::Io(error.to_string()),
        }
    }
}

/// What a Tauri command returns to the page: `{"code": …, "text": …}`. The details
/// stay in the local log.
impl serde::Serialize for UpdateError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut reply = serializer.serialize_struct("UpdateError", 2)?;
        reply.serialize_field("code", self.code())?;
        reply.serialize_field("text", self.user_text())?;
        reply.end()
    }
}

type Result<T> = std::result::Result<T, UpdateError>;
