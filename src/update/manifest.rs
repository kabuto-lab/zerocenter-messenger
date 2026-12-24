//! The signed description of a release and the decision what it means here.

use super::{usable_key, version_code, Result, UpdateError};
use semver::Version;
use serde::{Deserialize, Serialize};

/// Required first field. It also keeps the signature from meaning anything as
/// another kind of ME55 document, should two keys ever be mixed up.
pub const FORMAT: &str = "me55-release/1";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// 300 MiB; today's largest package is about 45 MiB.
pub const MAX_FILE_BYTES: u64 = 300 * 1024 * 1024;
/// A server that keeps showing an old description can hide a new release only
/// until this one expires.
pub const MAX_LIFETIME_SECS: i64 = 90 * 24 * 3600;
const CLOCK_SKEW_SECS: i64 = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub format: String,
    /// Also the order of descriptions: an earlier one is never accepted again.
    pub issued_at: i64,
    pub expires_at: i64,
    pub version: String,
    pub version_code: u32,
    /// `update::DB_SCHEMA` and `update::PROFILE_FORMAT` of the new release.
    pub db_schema: i64,
    pub profile_format: u32,
    /// Git commit the files were built from.
    pub source_id: String,
    /// What changed, plain text for the user.
    pub notes: String,
    pub files: Vec<ReleaseFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    /// `windows-x86_64`, `android`; others are for the download page.
    pub platform: String,
    pub name: String,
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
    /// Android only: SHA-256 of every signing certificate this package can be
    /// installed over. More than one after a key rotation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_signers: Vec<String>,
}

/// Verify signature, lifetime and shape. Says nothing about whether this release
/// is newer than anything, see [`assess`] and the stored state.
pub fn verify_release(
    body: &[u8],
    signature: &[u8],
    pinned: &[u8; 32],
    now: i64,
) -> Result<ReleaseManifest> {
    if !usable_key(pinned) {
        return Err(UpdateError::Disabled);
    }
    if body.len() > MAX_MANIFEST_BYTES {
        return Err(invalid("too large"));
    }
    let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| UpdateError::Signature)?;
    ed25519_dalek::VerifyingKey::from_bytes(pinned)
        .and_then(|key| key.verify_strict(body, &signature))
        .map_err(|_| UpdateError::Signature)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(body).map_err(|error| UpdateError::Invalid(error.to_string()))?;
    manifest.check_shape()?;
    if manifest.issued_at > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(UpdateError::NotYetValid);
    }
    if manifest.expires_at <= now {
        return Err(UpdateError::Expired);
    }
    Ok(manifest)
}

fn invalid(reason: &str) -> UpdateError {
    UpdateError::Invalid(reason.to_owned())
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl ReleaseManifest {
    /// Everything that does not depend on the clock.
    fn check_shape(&self) -> Result<()> {
        let ensure = |good: bool, reason: &str| if good { Ok(()) } else { Err(invalid(reason)) };
        ensure(self.format == FORMAT, "unknown format")?;
        ensure(
            self.issued_at > 0
                && self.expires_at > self.issued_at
                && self.expires_at - self.issued_at <= MAX_LIFETIME_SECS,
            "bad lifetime",
        )?;
        let version = self.parsed_version()?;
        ensure(version_code(&version) == Some(self.version_code), "version_code does not match version")?;
        ensure(self.db_schema > 0 && self.profile_format > 0, "bad data formats")?;
        ensure(is_hex(&self.source_id, 40), "bad source_id")?;
        ensure(
            self.notes.chars().count() <= 4000
                && !self.notes.chars().any(|c| c.is_control() && c != '\n'),
            "bad notes",
        )?;
        ensure((1..=16).contains(&self.files.len()), "bad number of files")?;
        let mut names = std::collections::HashSet::new();
        for file in &self.files {
            file.check_shape()?;
            // Case-insensitive: Windows would treat such names as one file.
            ensure(names.insert(file.name.to_ascii_lowercase()), "duplicate file name")?;
        }
        for platform in ["windows-x86_64", "android"] {
            let count = self.files.iter().filter(|file| file.platform == platform).count();
            ensure(count <= 1, "several files for one platform")?;
        }
        Ok(())
    }

    fn parsed_version(&self) -> Result<Version> {
        Version::parse(&self.version).map_err(|_| invalid("bad version"))
    }
}

impl ReleaseFile {
    fn check_shape(&self) -> Result<()> {
        // The name becomes a local path and part of a URL.
        let name_ok = (1..=100).contains(&self.name.len())
            && self.name.as_bytes()[0].is_ascii_alphanumeric()
            && !self.name.contains("..")
            && self.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        let kind_ok = match self.platform.as_str() {
            "windows-x86_64" => self.name.ends_with(".exe"),
            "android" => self.name.ends_with(".apk") && !self.android_signers.is_empty(),
            other => (1..=32).contains(&other.len()),
        };
        let good = name_ok
            && kind_ok
            && (1..=MAX_FILE_BYTES).contains(&self.size)
            && is_hex(&self.sha256, 64)
            && self.android_signers.len() <= 8
            && self.android_signers.iter().all(|signer| is_hex(signer, 64));
        if good { Ok(()) } else { Err(invalid("bad file entry")) }
    }
}

/// The system this copy runs on, as far as choosing a file is concerned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Platform {
    Windows,
    Android {
        /// Lowercase hex SHA-256 of the certificate the installed package is
        /// signed with, from `PackageManager`.
        signer: String,
    },
    /// No in-app updates here.
    Other,
}

impl Platform {
    fn id(&self) -> Option<&'static str> {
        match self {
            Self::Windows => Some("windows-x86_64"),
            Self::Android { .. } => Some("android"),
            Self::Other => None,
        }
    }
}

/// What is installed now.
#[derive(Clone, Debug)]
pub struct Installed {
    pub version: Version,
    pub db_schema: i64,
    pub profile_format: u32,
    pub platform: Platform,
}

impl Installed {
    pub fn current(platform: Platform) -> Result<Self> {
        Ok(Self {
            version: Version::parse(env!("CARGO_PKG_VERSION")).map_err(|_| invalid("own version"))?,
            db_schema: super::DB_SCHEMA,
            profile_format: super::PROFILE_FORMAT,
            platform,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Assessment {
    /// Nothing newer. `latest` may be lower than the installed version.
    UpToDate { latest: String },
    Available(Offer),
}

/// A newer release that can be installed over this one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Offer {
    pub version: String,
    pub notes: String,
    pub size: u64,
    /// The new release changes stored data; the old one will not open it again.
    pub needs_backup: bool,
    #[serde(skip)]
    pub(super) file: ReleaseFile,
}

/// Decide what a verified release means for this installation.
pub fn assess(manifest: &ReleaseManifest, installed: &Installed) -> Result<Assessment> {
    let version = manifest.parsed_version()?;
    let up_to_date = Assessment::UpToDate { latest: manifest.version.clone() };
    if !version.cmp_precedence(&installed.version).is_gt() {
        return Ok(up_to_date);
    }
    // Candidates are only for those who already run one.
    if !version.pre.is_empty() && installed.version.pre.is_empty() {
        return Ok(up_to_date);
    }
    if manifest.db_schema < installed.db_schema || manifest.profile_format < installed.profile_format {
        return Err(UpdateError::Incompatible);
    }
    let platform = installed.platform.id().ok_or(UpdateError::NoFile)?;
    let file = manifest.files.iter().find(|file| file.platform == platform).ok_or(UpdateError::NoFile)?;
    if let Platform::Android { signer } = &installed.platform {
        if !file.android_signers.contains(signer) {
            return Err(UpdateError::SignerChanged);
        }
    }
    Ok(Assessment::Available(Offer {
        version: manifest.version.clone(),
        notes: manifest.notes.clone(),
        size: file.size,
        needs_backup: manifest.db_schema != installed.db_schema
            || manifest.profile_format != installed.profile_format,
        file: file.clone(),
    }))
}
