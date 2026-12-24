//! From a downloaded file to the system installer.

use super::{Offer, ReleaseFile, Result, UpdateError};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// How old the backup may be when the new release changes stored data.
pub const BACKUP_MAX_AGE_SECS: i64 = 24 * 3600;

/// A downloaded and verified package. It is verified again on every use: time
/// passes between the download and the user's decision.
#[derive(Clone, Debug)]
pub struct ReadyUpdate {
    path: PathBuf,
    file: ReleaseFile,
    needs_backup: bool,
}

impl ReadyUpdate {
    /// Only for a file that is there and matches the offer.
    pub(super) fn open(path: PathBuf, offer: &Offer) -> Result<Self> {
        open_verified(&path, &offer.file)?;
        Ok(Self { path, file: offer.file.clone(), needs_backup: offer.needs_backup })
    }

    /// `backup_made_at` must come from the code that wrote and checked the backup,
    /// never from the web page.
    fn check_backup(&self, backup_made_at: Option<i64>, now: i64) -> Result<()> {
        let fresh = backup_made_at.is_some_and(|made| (0..=BACKUP_MAX_AGE_SECS).contains(&(now - made)));
        if self.needs_backup && !fresh {
            return Err(UpdateError::BackupRequired);
        }
        Ok(())
    }

    /// Android: the package to give to the system installer through the app's
    /// `FileProvider`. The system asks the user and compares signatures itself.
    pub fn package_for_system_installer(&self, backup_made_at: Option<i64>, now: i64) -> Result<&Path> {
        if self.file.platform != "android" {
            return Err(UpdateError::NoFile);
        }
        self.check_backup(backup_made_at, now)?;
        open_verified(&self.path, &self.file)?;
        Ok(&self.path)
    }

    /// Windows: start the installer with its normal windows. The caller then
    /// closes ME55, the installer waits for that.
    #[cfg(windows)]
    pub fn start_installer(&self, backup_made_at: Option<i64>, now: i64) -> Result<()> {
        if self.file.platform != "windows-x86_64" {
            return Err(UpdateError::NoFile);
        }
        self.check_backup(backup_made_at, now)?;
        // Held open without write sharing until the process exists, so the bytes
        // that were checked are the bytes that run.
        let _held = open_verified(&self.path, &self.file)?;
        std::process::Command::new(&self.path)
            .spawn()
            .map(drop)
            .map_err(|error| UpdateError::Launch(error.to_string()))
    }
}

/// Open `path` and check that it is exactly the signed file.
pub(super) fn open_verified(path: &Path, expected: &ReleaseFile) -> Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ
    }
    let mut file = options.open(path).map_err(UpdateError::io)?;
    if file.metadata().map_err(UpdateError::io)?.len() != expected.size {
        return Err(UpdateError::Damaged);
    }
    let mut hash = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(UpdateError::io)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    if hex::encode(hash.finalize()) != expected.sha256 {
        return Err(UpdateError::Damaged);
    }
    Ok(file)
}
