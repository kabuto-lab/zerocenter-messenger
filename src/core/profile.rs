//! Exclusive ownership of a profile and crash-safe identity replacement.

use anyhow::{Context, Result};
use rand::{rngs::OsRng, RngCore};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

/// An OS lock held from before identity/DEK access until the node is dropped.
/// Never unlink the lock file: another process may already have it open.
/// Closing the handle (including process termination) releases ownership.
#[derive(Debug)]
pub struct ProfileLock {
    directory: PathBuf,
    _file: File,
}

impl ProfileLock {
    pub fn acquire(directory: impl AsRef<Path>) -> Result<Self> {
        std::fs::create_dir_all(directory.as_ref()).context("create profile directory")?;
        let directory = directory
            .as_ref()
            .canonicalize()
            .context("resolve profile directory")?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_WRITE; disallow deleting/replacing
            // the lock file while any owner or contender has it open.
            options.share_mode(3);
        }
        let file = options
            .open(directory.join(".me55.lock"))
            .context("open profile lock")?;
        match file.try_lock() {
            Ok(()) => Ok(Self { directory, _file: file }),
            Err(TryLockError::WouldBlock) => anyhow::bail!(
                "ME55 profile is already in use: {}. Close its other instance or select a different profile.",
                directory.display()
            ),
            Err(TryLockError::Error(error)) => {
                // LD Player / some Android app-private mounts reject flock
                // (EOPNOTSUPP). One APK process still owns the profile via
                // NodeCoordinator; keep the open handle as a soft marker.
                #[cfg(target_os = "android")]
                {
                    let unsupported = error.kind() == std::io::ErrorKind::Unsupported
                        || matches!(error.raw_os_error(), Some(95) | Some(45)) // EOPNOTSUPP / ENOTSUP
                        || error.to_string().to_ascii_lowercase().contains("not supported");
                    if unsupported {
                        tracing::warn!(
                            "profile flock unsupported on this filesystem ({error}); using in-process exclusivity"
                        );
                        return Ok(Self {
                            directory,
                            _file: file,
                        });
                    }
                }
                Err(error).context("acquire exclusive profile lock")
            }
        }
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Missing identity in an existing/incompletely initialized profile must
    /// not silently create a new PeerId over the old encrypted history.
    pub(super) fn ensure_new_identity(&self) -> Result<()> {
        for entry in std::fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let has_profile_state = matches!(
                name.as_ref(),
                "messages.db" | "messages.db-wal" | "messages.db-shm" | "dek.key" | "dek.kek"
            ) || (name.starts_with(".identity-") && name.ends_with(".tmp"));
            anyhow::ensure!(
                !has_profile_state,
                "identity.json is missing from an existing or interrupted profile; restore the identity before starting ME55"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdentityWriteStage {
    Created,
    Protected,
    PartialWrite,
    Written,
    Synced,
    Replaced,
    DirectorySynced,
}

/// Own only the temporary file created by this invocation, never a stale one.
struct TemporaryIdentity {
    file: Option<File>,
    path: PathBuf,
}

impl Drop for TemporaryIdentity {
    fn drop(&mut self) {
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(super) fn write_identity(profile: &ProfileLock, data: &[u8]) -> Result<()> {
    write_identity_with(profile, data, |_, _| Ok(()))
}

// The callback is private, deterministic fault injection, not an environment
// switch in the application. Tests can fail/kill at actual write boundaries.
pub(super) fn write_identity_with(
    profile: &ProfileLock,
    data: &[u8],
    mut checkpoint: impl FnMut(IdentityWriteStage, &Path) -> Result<()>,
) -> Result<()> {
    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let path = profile
        .directory
        .join(format!(".identity-{}.tmp", hex::encode(random)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&path).context("create temporary identity")?;
    let mut temporary = TemporaryIdentity {
        file: Some(file),
        path,
    };
    checkpoint(IdentityWriteStage::Created, &temporary.path)?;
    protect_identity_file(&temporary.path)?;
    checkpoint(IdentityWriteStage::Protected, &temporary.path)?;

    let file = temporary.file.as_mut().expect("temporary identity is open");
    let (first, rest) = data.split_at(data.len() / 2);
    file.write_all(first).context("write temporary identity")?;
    checkpoint(IdentityWriteStage::PartialWrite, &temporary.path)?;
    file.write_all(rest).context("finish temporary identity")?;
    checkpoint(IdentityWriteStage::Written, &temporary.path)?;
    file.sync_all().context("sync temporary identity")?;
    checkpoint(IdentityWriteStage::Synced, &temporary.path)?;
    temporary.file.take();

    // Both paths are in the same canonical directory. Never remove the old
    // identity first: rename replaces it as one filesystem operation.
    replace_identity(&temporary.path, &profile.directory.join("identity.json"))
        .context("atomically replace identity.json")?;
    checkpoint(IdentityWriteStage::Replaced, &temporary.path)?;
    #[cfg(unix)]
    File::open(&profile.directory)?
        .sync_all()
        .context("sync identity directory")?;
    checkpoint(IdentityWriteStage::DirectorySynced, &temporary.path)?;
    Ok(())
}

#[cfg(not(windows))]
fn replace_identity(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::rename(from, to)
}

#[cfg(windows)]
fn replace_identity(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    // Same-volume replacement, with WRITE_THROUGH in addition to the earlier
    // FlushFileBuffers (File::sync_all). No copy/delete fallback is permitted.
    // https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-movefileexw
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both paths are canonical-directory children which were opened
    // successfully, with NUL-terminated UTF-16 buffers alive for this call.
    let result = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0x1 | 0x8) };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn protect_identity_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let user =
            std::env::var("USERNAME").context("USERNAME not set; cannot apply identity DACL")?;
        let principal = match std::env::var("USERDOMAIN") {
            Ok(domain) if !domain.is_empty() => format!("{domain}\\{user}"),
            _ => user,
        };
        // Protect the EMPTY file before writing any secret bytes. The DACL
        // follows this file when it replaces identity.json in the same folder.
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{principal}:F"))
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .output()
            .context("apply owner-only identity DACL")?;
        anyhow::ensure!(
            out.status.success(),
            "owner-only identity DACL failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}
