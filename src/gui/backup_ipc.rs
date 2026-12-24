//! Backup commands of the window. The page never learns or gives a path to
//! restore from: it hands over the bytes of the file the person has chosen.
use crate::storage::backup::{self, BackupInfo, BackupStatus, RestoreStarted};
use crate::voice_ipc::base64_decode;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use tracing::error;

/// One part of a chosen file. JSON, because Android cannot pass raw bytes.
const MAX_PART: usize = 1024 * 1024;
/// The chosen file while it is being read. It is encrypted like the original.
const CHOSEN: &str = "chosen-backup.tmp";
const EXTENSION: &str = "me55backup";

type Outcome<T> = Result<T, String>;
type Folder = Box<dyn Fn() -> anyhow::Result<PathBuf> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct BackupPanel {
    inner: Arc<Panel>,
}
struct Panel {
    profile: Folder,
    /// Where a new backup goes.
    target: Folder,
    work: Mutex<Work>,
}
#[derive(Default)]
struct Work {
    chosen: Option<(File, u64)>,
    created: Option<PathBuf>,
}

#[derive(serde::Serialize)]
pub(crate) struct Created {
    #[serde(flatten)]
    info: BackupInfo,
    file_name: String,
    /// For the person to find the file. Empty on Android, where it still has to
    /// be put somewhere through the system's own window.
    folder: String,
}

/// The page gets a code, the reason goes to the log.
fn code(error: backup::BackupError) -> String {
    error!("Backup: {error}");
    error.code().into()
}
fn io(error: std::io::Error) -> String {
    code(error.into())
}
fn folder(find: &Folder) -> Outcome<PathBuf> {
    find().map_err(|error| {
        error!("Backup: no folder: {error:#}");
        "profile_not_ready".into()
    })
}

impl BackupPanel {
    pub(crate) fn new(
        profile: impl Fn() -> anyhow::Result<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        Self::with_target(profile, default_target)
    }
    fn with_target(
        profile: impl Fn() -> anyhow::Result<PathBuf> + Send + Sync + 'static,
        target: impl Fn() -> anyhow::Result<PathBuf> + Send + Sync + 'static,
    ) -> Self {
        Self {
            inner: Arc::new(Panel {
                profile: Box::new(profile),
                target: Box::new(target),
                work: Mutex::default(),
            }),
        }
    }
    fn work(&self) -> MutexGuard<'_, Work> {
        self.inner.work.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn profile(&self) -> Outcome<PathBuf> {
        folder(&self.inner.profile)
    }
    fn chosen(&self) -> Outcome<PathBuf> {
        Ok(self.profile()?.join(CHOSEN))
    }

    pub(crate) fn status(&self) -> Outcome<BackupStatus> {
        let profile = self.profile()?;
        // Left by a process that was killed. A busy lock means work goes on.
        if self.inner.work.try_lock().is_ok_and(|work| work.chosen.is_none()) {
            let _ = std::fs::remove_file(profile.join(CHOSEN));
        }
        Ok(backup::backup_status(&profile))
    }

    pub(crate) fn create(&self, password: &str, include_voice: bool) -> Outcome<Created> {
        let mut work = self.work();
        let folder = folder(&self.inner.target)?;
        #[cfg(target_os = "android")]
        clear(&folder);
        let path = free_name(&folder, &format!("ME55-{}", date(unix_now())));
        let info = backup::backup_create(&self.profile()?, &path, password, include_voice, false)
            .map_err(code)?;
        work.created = Some(path.clone());
        let shown = |part: Option<&std::ffi::OsStr>| {
            part.unwrap_or_default().to_string_lossy().into_owned()
        };
        Ok(Created {
            info,
            file_name: shown(path.file_name()),
            folder: if cfg!(target_os = "android") {
                String::new()
            } else {
                shown(Some(folder.as_os_str()))
            },
        })
    }

    /// The next part of the chosen file; `offset` 0 starts another file.
    pub(crate) fn choose(&self, offset: u64, part: &str) -> Outcome<u64> {
        let part = base64_decode(part, MAX_PART).map_err(|_| "backup_file_unreadable")?;
        let mut work = self.work();
        if offset == 0 {
            work.chosen = None;
            let mut options = OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            work.chosen = Some((options.open(self.chosen()?).map_err(io)?, 0));
        }
        let Some((file, length)) = &mut work.chosen else {
            return Err("backup_file_unreadable".into());
        };
        if *length != offset {
            work.chosen = None;
            return Err("backup_file_unreadable".into());
        }
        file.write_all(&part).map_err(io)?;
        *length += part.len() as u64;
        Ok(*length)
    }

    pub(crate) fn forget(&self) -> Outcome<()> {
        let mut work = self.work();
        work.chosen = None;
        let _ = std::fs::remove_file(self.chosen()?);
        Ok(())
    }

    fn with_chosen<T>(&self, read: impl FnOnce(&Path) -> Outcome<T>) -> Outcome<T> {
        let work = self.work();
        if work.chosen.is_none() {
            return Err("backup_file_unreadable".into());
        }
        read(&self.chosen()?)
    }

    pub(crate) fn inspect(&self, password: &str) -> Outcome<BackupInfo> {
        self.with_chosen(|path| backup::backup_inspect(path, password).map_err(code))
    }

    pub(crate) fn restore(&self, password: &str, set_aside: bool) -> Outcome<RestoreStarted> {
        let profile = self.profile()?;
        let started = self.with_chosen(|path| {
            backup::backup_restore(&profile, path, password, set_aside).map_err(code)
        })?;
        self.forget()?;
        Ok(started)
    }

    /// Show the backup just made in the file manager.
    pub(crate) fn reveal(&self) -> Outcome<()> {
        let work = self.work();
        let path = work.created.as_deref().filter(|path| path.exists());
        let path = path.ok_or("backup_file_unreadable")?;
        reveal(path).map_err(io)
    }
}

#[cfg(windows)]
fn reveal(path: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    // Explorer wants its own quoting: /select,"path". A file name has no quote.
    let mut command = std::process::Command::new("explorer.exe");
    command.raw_arg(format!("/select,\"{}\"", path.display()));
    command.spawn().map(drop)
}
#[cfg(target_os = "macos")]
fn reveal(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("open").arg("-R").arg(path).spawn().map(drop)
}
#[cfg(not(any(windows, target_os = "macos")))]
fn reveal(path: &Path) -> std::io::Result<()> {
    let folder = path.parent().unwrap_or(path);
    std::process::Command::new("xdg-open").arg(folder).spawn().map(drop)
}

#[cfg(not(target_os = "android"))]
fn default_target() -> anyhow::Result<PathBuf> {
    [dirs::document_dir(), dirs::download_dir(), dirs::home_dir()]
        .into_iter()
        .flatten()
        .find(|folder| folder.is_dir())
        .ok_or_else(|| anyhow::anyhow!("no documents folder"))
}
/// `cache/backup`, from where `BackupBridge.kt` copies the file to the place the
/// person chooses.
#[cfg(target_os = "android")]
fn default_target() -> anyhow::Result<PathBuf> {
    let files = crate::android_ctx::files_dir()?;
    let data = files.parent().ok_or_else(|| anyhow::anyhow!("no application folder"))?;
    let folder = data.join("cache").join("backup");
    std::fs::create_dir_all(&folder)?;
    Ok(folder)
}
#[cfg(target_os = "android")]
fn clear(folder: &Path) {
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let _ = std::fs::remove_file(entry.path());
    }
}

fn free_name(folder: &Path, name: &str) -> PathBuf {
    (1..)
        .map(|n| match n {
            1 => folder.join(format!("{name}.{EXTENSION}")),
            n => folder.join(format!("{name}-{n}.{EXTENSION}")),
        })
        .find(|path| !path.exists())
        .expect("endless names")
}

fn unix_now() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs() as i64)
}

/// `2026-12-25` in UTC.
fn date(unix: i64) -> String {
    let days = unix.div_euclid(86400) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voice_ipc::base64_encode;

    #[test]
    fn dates_and_names_are_plain_and_never_overwrite() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_798_156_800), "2026-12-25");
        let dir = tempfile::tempdir().unwrap();
        let first = free_name(dir.path(), "a");
        std::fs::write(&first, "").unwrap();
        assert_eq!(first, dir.path().join("a.me55backup"));
        assert_eq!(free_name(dir.path(), "a"), dir.path().join("a-2.me55backup"));
    }

    #[test]
    fn a_chosen_file_arrives_whole_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let panel = BackupPanel::new(move || Ok(path.clone()));
        let bytes: Vec<u8> = (0..=255).cycle().take(3000).collect();
        let part = |at: usize| base64_encode(&bytes[at..at + 1000]);
        assert!(panel.inspect("password123").is_err(), "nothing chosen");
        assert!(panel.choose(1000, &part(1000)).is_err(), "no beginning");
        for at in [0, 1000, 2000] {
            assert_eq!(panel.choose(at as u64, &part(at)), Ok(at as u64 + 1000));
        }
        assert_eq!(std::fs::read(dir.path().join(CHOSEN)).unwrap(), bytes);
        let refused = panel.inspect("password123").unwrap_err();
        let expected = if backup::BACKUP_ENABLED {
            "backup_not_a_backup"
        } else {
            "backup_disabled"
        };
        assert_eq!(refused, expected);
        assert!(panel.choose(1000, &part(0)).is_err(), "a part twice");
        assert!(panel.inspect("password123").is_err(), "an incomplete file");
        panel.choose(0, &part(0)).unwrap();
        panel.forget().unwrap();
        assert!(!dir.path().join(CHOSEN).exists());
        let large = base64_encode(&vec![0; MAX_PART + 1]);
        assert!(panel.choose(0, &large).is_err());
    }
}
