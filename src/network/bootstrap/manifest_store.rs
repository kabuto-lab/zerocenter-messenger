//! Last known good signed manifest: local cache, file import and mirror fetch.
//!
//! A cached or imported list is exactly as trustworthy as a downloaded one,
//! because only the owner's signature grants trust. It is verified again on every
//! load, including its expiry, so keeping a copy never extends the owner's term.

use super::{
    fetch_signed_inner, unix_now, verify_manifest_bytes_inner, BootstrapManifest, ManifestError,
    ManifestSource, MAX_MANIFEST_BYTES,
};
use anyhow::{Context, Result};
use futures::{stream::FuturesUnordered, StreamExt};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

/// One file holding the detached signature followed by the manifest body, so
/// the pair is replaced atomically and can be handed around as a single file.
pub const MANIFEST_CACHE_FILE: &str = "bootstrap-manifest.me55";
const SIGNATURE_BYTES: usize = 64;
const MAX_BUNDLE_BYTES: usize = SIGNATURE_BYTES + MAX_MANIFEST_BYTES;

/// All mirrors together may delay startup by at most this much.
pub(crate) const DISCOVERY_DEADLINE: Duration = Duration::from_secs(12);
/// A silent mirror gets this head start before the next one is asked as well.
const MIRROR_HEDGE: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub(crate) struct SignedManifest {
    pub(crate) manifest: BootstrapManifest,
    body: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
}

impl SignedManifest {
    pub(crate) fn verify(
        body: &[u8],
        signature: &[u8],
        pinned: &[u8; 32],
        now: i64,
        allow_lab_ports: bool,
    ) -> Result<Self> {
        let manifest = verify_manifest_bytes_inner(body, signature, pinned, now, allow_lab_ports)?;
        Ok(Self {
            manifest,
            body: body.to_vec(),
            signature: signature
                .try_into()
                .map_err(|_| ManifestError::Signature)?,
        })
    }

    fn from_bundle(bundle: &[u8], pinned: &[u8; 32], now: i64, lab: bool) -> Result<Self> {
        anyhow::ensure!(
            bundle.len() > SIGNATURE_BYTES && bundle.len() <= MAX_BUNDLE_BYTES,
            ManifestError::Invalid("signed manifest file has an invalid size".into())
        );
        let (signature, body) = bundle.split_at(SIGNATURE_BYTES);
        Self::verify(body, signature, pinned, now, lab)
    }
}

/// What an import changed, in terms a settings screen can show directly.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ImportedManifest {
    pub issued_at: i64,
    pub expires_at: i64,
    pub https_endpoints: usize,
    pub bootstraps: usize,
    /// The same list was already stored; nothing was written.
    pub already_current: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestImportError {
    #[error("the server list is not signed by the ME55 owner")]
    Signature,
    #[error("the server list has expired or is not valid yet")]
    Expired,
    #[error("a newer server list is already installed")]
    Older,
    #[error("the file is not a valid signed server list: {0}")]
    Invalid(String),
    #[error("cannot read or save the server list: {0}")]
    Io(String),
}

impl ManifestImportError {
    /// Stable identifier for UI text lookup; never parse the display string.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Signature => "manifest_signature",
            Self::Expired => "manifest_expired",
            Self::Older => "manifest_older",
            Self::Invalid(_) => "manifest_invalid",
            Self::Io(_) => "manifest_io",
        }
    }

    fn from_verification(error: anyhow::Error) -> Self {
        match error.downcast_ref::<ManifestError>() {
            Some(ManifestError::Signature) => Self::Signature,
            Some(ManifestError::Lifetime(_)) => Self::Expired,
            _ => Self::Invalid(error.to_string()),
        }
    }
}

/// Import one signed-list file (64-byte signature followed by the JSON body)
/// into a profile directory. Safe while the node runs: the file is replaced
/// atomically and takes effect at the next start or connection restart.
pub fn import_manifest_bundle(
    directory: &Path,
    bundle: &[u8],
) -> std::result::Result<ImportedManifest, ManifestImportError> {
    import_bundle(directory, bundle, &super::MAINTAINER_PUBKEY, unix_now())
}

/// Import from disk: either a single signed-list file, or `manifest.json` with
/// the detached `manifest.json.sig` next to it as produced by `me55-tools sign`.
pub fn import_manifest_file(
    directory: &Path,
    path: &Path,
) -> std::result::Result<ImportedManifest, ManifestImportError> {
    let bundle = read_import(path)?;
    import_manifest_bundle(directory, &bundle)
}

pub(super) fn read_import(path: &Path) -> std::result::Result<Vec<u8>, ManifestImportError> {
    let io = |error: anyhow::Error| ManifestImportError::Io(format!("{error:#}"));
    let main = read_limited(path, MAX_BUNDLE_BYTES).map_err(io)?;
    let mut detached = path.as_os_str().to_owned();
    detached.push(".sig");
    let detached = PathBuf::from(detached);
    if !detached.exists() {
        return Ok(main);
    }
    let mut bundle = read_limited(&detached, SIGNATURE_BYTES).map_err(io)?;
    if bundle.len() != SIGNATURE_BYTES {
        return Err(ManifestImportError::Signature);
    }
    bundle.extend_from_slice(&main);
    Ok(bundle)
}

pub(super) fn import_bundle(
    directory: &Path,
    bundle: &[u8],
    pinned: &[u8; 32],
    now: i64,
) -> std::result::Result<ImportedManifest, ManifestImportError> {
    let incoming = SignedManifest::from_bundle(bundle, pinned, now, false)
        .map_err(ManifestImportError::from_verification)?;
    // A damaged or expired cache is no reason to refuse a good list.
    let current = load(directory, pinned, now, false).ok().flatten();
    let already_current = match &current {
        Some(current) if current.body == incoming.body => true,
        Some(current) if current.manifest.issued_at > incoming.manifest.issued_at => {
            return Err(ManifestImportError::Older)
        }
        _ => false,
    };
    if !already_current {
        store(directory, &incoming)
            .map_err(|error| ManifestImportError::Io(format!("{error:#}")))?;
    }
    Ok(ImportedManifest {
        issued_at: incoming.manifest.issued_at,
        expires_at: incoming.manifest.expires_at,
        https_endpoints: incoming.manifest.https_endpoints.len(),
        bootstraps: incoming.manifest.bootstraps.len(),
        already_current,
    })
}

fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .context("open signed server list")?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read signed server list")?;
    anyhow::ensure!(bytes.len() <= limit, "signed server list is too large");
    Ok(bytes)
}

/// `Ok(None)` means no cache yet; a bad cache is an error the caller reports.
pub(super) fn load(
    directory: &Path,
    pinned: &[u8; 32],
    now: i64,
    lab: bool,
) -> Result<Option<SignedManifest>> {
    let path = directory.join(MANIFEST_CACHE_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let bundle = read_limited(&path, MAX_BUNDLE_BYTES)?;
    SignedManifest::from_bundle(&bundle, pinned, now, lab).map(Some)
}

pub(super) fn store(directory: &Path, signed: &SignedManifest) -> Result<()> {
    struct Temporary(PathBuf);
    impl Drop for Temporary {
        fn drop(&mut self) {
            // Only ever the file created by this call; gone after the rename.
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let nonce: [u8; 16] = rand::random();
    let temporary = Temporary(directory.join(format!(
        ".{MANIFEST_CACHE_FILE}-{}.tmp",
        hex::encode(nonce)
    )));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary.0)
        .context("create temporary server list")?;
    file.write_all(&signed.signature)?;
    file.write_all(&signed.body)?;
    file.sync_all().context("sync server list")?;
    drop(file);
    // Same-directory rename: readers see the old list or the new one, never half.
    std::fs::rename(&temporary.0, directory.join(MANIFEST_CACHE_FILE))
        .context("replace server list")?;
    #[cfg(unix)]
    std::fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManifestOrigin {
    Mirror,
    Cache,
}

/// Mirrors first, then the local copy. A mirror is not trusted, so it may
/// replay an older list that is still in date; the newer verified one wins.
pub(crate) async fn discover(
    source: &ManifestSource,
    directory: &Path,
) -> Result<(BootstrapManifest, ManifestOrigin)> {
    let trust = source.trust();
    let cached = load(directory, trust.pinned, unix_now(), trust.allow_lab_ports)
        .unwrap_or_else(|error| {
            tracing::info!("Stored server list ignored: {error:#}");
            None
        });
    let fetched = fetch_first_valid(source).await;
    // Verified before the fetch began; the wait must not outlive its expiry.
    let cached = cached.filter(|cached| cached.manifest.expires_at > unix_now());
    match (fetched, cached) {
        (Ok(fetched), Some(cached))
            if cached.manifest.issued_at > fetched.manifest.issued_at =>
        {
            tracing::warn!("Mirror served an older server list; keeping the stored newer one");
            Ok((cached.manifest, ManifestOrigin::Cache))
        }
        (Ok(fetched), cached) => {
            if cached.map_or(true, |cached| cached.body != fetched.body) {
                if let Err(error) = store(directory, &fetched) {
                    tracing::warn!("Cannot store the verified server list: {error:#}");
                }
            }
            Ok((fetched.manifest, ManifestOrigin::Mirror))
        }
        (Err(error), Some(cached)) => {
            tracing::info!("Server list mirrors unavailable, using the stored copy: {error:#}");
            Ok((cached.manifest, ManifestOrigin::Cache))
        }
        (Err(error), None) => Err(error),
    }
}

pub(super) async fn fetch_first_valid(source: &ManifestSource) -> Result<SignedManifest> {
    let trust = source.trust();
    let urls = source.urls();
    let race = async {
        let mut waiting = urls.iter();
        let mut running = FuturesUnordered::new();
        let mut last_error = anyhow::anyhow!("no manifest mirror configured");
        loop {
            if running.is_empty() {
                let Some(url) = waiting.next() else {
                    return Err(last_error);
                };
                running.push(fetch_signed_inner(url, &trust));
            }
            tokio::select! {
                Some(result) = running.next() => match result {
                    Ok(signed) => return Ok(signed),
                    Err(error) => {
                        tracing::debug!("Manifest mirror failed: {error:#}");
                        last_error = error;
                        if let Some(url) = waiting.next() {
                            running.push(fetch_signed_inner(url, &trust));
                        }
                    }
                },
                _ = tokio::time::sleep(MIRROR_HEDGE), if waiting.len() > 0 => {
                    if let Some(url) = waiting.next() {
                        running.push(fetch_signed_inner(url, &trust));
                    }
                }
            }
        }
    };
    tokio::time::timeout(DISCOVERY_DEADLINE, race)
        .await
        .context("manifest mirrors did not answer in time")?
}
