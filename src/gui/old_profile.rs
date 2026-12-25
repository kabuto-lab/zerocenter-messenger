//! The last step from which an older ME55 can still come back.
//!
//! The first start seals `identity.json` with a key of Windows, and versions
//! before 1.0.0 cannot read it any more. They cannot make a backup either, so
//! this asks before anything is changed and offers a copy they can open. The copy
//! is not the folder as it is: sessions put back to work would repeat their keys.
use crate::core::{identity, start_failure, ProfileLock};
use crate::storage::backup::{copy_for_older, Outcome};
use std::path::{Path, PathBuf};
use tracing::{error, info};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Copy,
    Open,
    Close,
}

/// Returns false when the person chose to close, or the copy failed: then the
/// profile is as it was.
pub(crate) fn allow_upgrade(profile: &ProfileLock) -> bool {
    allow_with(profile.directory(), copy_for_older, ask, tell)
}

fn allow_with(
    folder: &Path,
    copy: impl Fn(&Path, &Path) -> Outcome<()>,
    ask: impl Fn(&str) -> Answer,
    tell: impl Fn(&str),
) -> bool {
    if !identity::would_be_sealed(folder) {
        return true;
    }
    match ask(QUESTION) {
        Answer::Open => true,
        Answer::Close => false,
        Answer::Copy => match copy_beside(folder, copy) {
            Ok(copy) => {
                info!("Copied the profile of an older version");
                tell(&copied_text(&copy));
                true
            }
            Err(problem) => {
                error!("Profile copy: {problem}");
                let reason = match problem.code() {
                    code @ ("disk_full" | "key_store_unavailable") => code,
                    _ => start_failure::classify(&problem.into()),
                };
                tell(&format!(
                    "Копию сделать не удалось. {}\n\nПрофиль не изменён, ME55 закроется.",
                    start_failure::user_text(reason)
                ));
                false
            }
        },
    }
}

const QUESTION: &str = "Этот профиль сделан старой версией ME55. Сейчас новая версия закроет вашу личность ключом Windows, и старая этот профиль больше не откроет.\n\n\
Сохранить перед этим копию профиля?\n\n\
Да: сделать копию и открыть ME55.\n\
Нет: открыть без копии, вернуться на старую версию не получится.\n\
Отмена: закрыть и ничего не менять.";

fn copied_text(copy: &Path) -> String {
    let (profile, place) = (name(copy), copy.parent().map(name).unwrap_or_default());
    format!(
        "Копия готова:\n%LOCALAPPDATA%\\{place}\\{profile}\n\n\
Чтобы вернуться на старую версию, закройте ME55, уберите из папки %LOCALAPPDATA%\\ME55 папку {profile} и положите на её место эту копию. Убранную папку в работу больше не возвращайте.\n\n\
В копии личность, контакты, группы и переписка до этой минуты. Ключи бесед старая версия согласует с собеседниками заново, на это нужно, чтобы вы оба были в сети.\n\n\
Копия подходит только для этого компьютера, и личность в ней не закрыта ключом. Когда убедитесь, что новая версия работает, удалите её. На случай поломки сделайте в настройках резервную копию под паролем."
    )
}

fn name(folder: &Path) -> String {
    folder.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// Copy the profile into a folder next to `ME55`. Not inside it: there it would be
/// one more profile of the same person, and a restore refuses to make a second one.
/// The caller owns the profile, so nothing is writing to it. The profile's name
/// appears only when the copy is complete.
fn copy_beside(folder: &Path, copy: impl Fn(&Path, &Path) -> Outcome<()>) -> Outcome<PathBuf> {
    let home = folder.parent().ok_or(std::io::Error::from(std::io::ErrorKind::NotFound))?;
    let base = format!("{}-before-1.0.0", name(home));
    let target = (1..)
        .map(|n| home.with_file_name(if n == 1 { base.clone() } else { format!("{base}-{n}") }))
        .map(|place| place.join(name(folder)))
        .find(|path| !path.exists())
        .expect("endless names");
    let place = target.parent().expect("just joined");
    let partial = place.join(format!(".{}.tmp", name(folder)));
    std::fs::create_dir_all(place)?;
    if partial.exists() {
        std::fs::remove_dir_all(&partial)?; // of a copy that was interrupted
    }
    let copied = copy(folder, &partial).and_then(|()| Ok(std::fs::rename(&partial, &target)?));
    if copied.is_err() {
        let _ = std::fs::remove_dir_all(&partial);
        let _ = std::fs::remove_dir(place); // only if empty
    }
    copied.map(|()| target)
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBoxW(
        window: *mut core::ffi::c_void,
        text: *const u16,
        caption: *const u16,
        flags: u32,
    ) -> i32;
}

fn message(text: &str, flags: u32) -> i32 {
    let wide = |text: &str| text.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(text), wide("ME55"));
    // SAFETY: NUL-terminated UTF-16 buffers that live through the call.
    unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), flags) }
}
fn ask(text: &str) -> Answer {
    // MB_YESNOCANCEL | MB_ICONWARNING; "yes" is the default button.
    match message(text, 0x3 | 0x30) {
        6 => Answer::Copy,
        7 => Answer::Open,
        // Cancel, Escape, the cross, and a dialog that could not be shown.
        _ => Answer::Close,
    }
}
fn tell(text: &str) {
    message(text, 0x40); // MB_OK | MB_ICONINFORMATION
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Identity;
    use crate::crypto::keyring::{IdentityKeyStore, SecretKey};
    use crate::storage::backup::{ProfileKeys, Service};
    use crate::storage::MessageStore;
    use std::cell::RefCell;

    /// The database key of every profile here; the real key store is not touched.
    struct Keys;
    impl ProfileKeys for Keys {
        fn dek(&self, _: &str, _: &Path) -> anyhow::Result<Option<SecretKey>> {
            Ok(Some(SecretKey::new([7; 32])))
        }
        fn create_dek(&self, _: &str, _: &Path) -> anyhow::Result<SecretKey> {
            anyhow::bail!("a copy creates no keys")
        }
        fn identity(&self, _: &str, _: &Path) -> Box<dyn IdentityKeyStore> {
            Box::new(NoKey)
        }
    }
    struct NoKey;
    impl IdentityKeyStore for NoKey {
        fn load(&self) -> anyhow::Result<Option<SecretKey>> {
            Ok(None)
        }
        fn create(&self) -> anyhow::Result<SecretKey> {
            anyhow::bail!("a copy creates no keys")
        }
    }
    fn copy(from: &Path, to: &Path) -> Outcome<()> {
        Service::for_test(&Keys).copy_for_older(from, to)
    }

    /// An open identity, as every version before 1.0.0 wrote it.
    fn old_profile() -> (tempfile::TempDir, PathBuf) {
        let place = tempfile::tempdir().unwrap();
        let folder = place.path().join("ME55").join("main");
        let lock = ProfileLock::acquire(&folder).unwrap();
        Identity::load_or_create(&lock).unwrap();
        let store = MessageStore::open(&folder, [7; 32]).unwrap();
        store.add_contact(&[1; 38], &[2; 32], Some("Bob")).unwrap();
        (place, folder)
    }
    fn names(place: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(place).unwrap();
        let mut names: Vec<_> = entries.map(|e| name(&e.unwrap().path())).collect();
        names.sort();
        names
    }

    #[test]
    fn an_old_profile_is_copied_before_it_is_opened() {
        let (place, folder) = old_profile();
        let _held = ProfileLock::acquire(&folder).unwrap(); // as in a real start
        let told = RefCell::new(String::new());
        assert!(allow_with(&folder, copy, |_| Answer::Copy, |text| *told.borrow_mut() = text.into()));
        let made = place.path().join("ME55-before-1.0.0").join("main");
        assert_eq!(names(&made), ["identity.json", "messages.db"]);
        assert!(told.borrow().contains("%LOCALAPPDATA%\\ME55-before-1.0.0\\main"));
        // The copy opens and is the same person.
        let lock = ProfileLock::acquire(&made).unwrap();
        let again = Identity::load_or_create(&lock).unwrap();
        assert_eq!(Some(again.peer_id()), identity::peer_id_on_disk(&folder));
        let contacts = MessageStore::open(&made, [7; 32]).unwrap().get_contacts().unwrap();
        assert_eq!(contacts[0].2.as_deref(), Some("Bob"));

        assert!(allow_with(&folder, copy, |_| Answer::Copy, |_| ()));
        assert_eq!(names(place.path()), ["ME55", "ME55-before-1.0.0", "ME55-before-1.0.0-2"]);
    }

    #[test]
    fn closing_and_opening_without_a_copy_change_nothing() {
        let (place, folder) = old_profile();
        let before = std::fs::read(folder.join("identity.json")).unwrap();
        assert!(!allow_with(&folder, copy, |_| Answer::Close, |_| ()));
        assert!(allow_with(&folder, copy, |_| Answer::Open, |_| ()));
        assert_eq!(std::fs::read(folder.join("identity.json")).unwrap(), before);
        assert_eq!(names(place.path()), ["ME55"]);
    }

    #[test]
    fn a_failed_copy_leaves_no_remains_and_does_not_open() {
        use std::os::windows::fs::OpenOptionsExt;
        let (place, folder) = old_profile();
        let mut alone = std::fs::OpenOptions::new();
        let _held = alone.read(true).share_mode(0).open(folder.join("messages.db")).unwrap();
        let told = RefCell::new(String::new());
        assert!(!allow_with(&folder, copy, |_| Answer::Copy, |text| *told.borrow_mut() = text.into()));
        assert!(told.borrow().contains("Профиль не изменён"));
        assert_eq!(names(place.path()), ["ME55"]);
    }

    #[test]
    fn new_sealed_and_damaged_profiles_are_not_asked_about() {
        let place = tempfile::tempdir().unwrap();
        let never = |_: &str| -> Answer { panic!("asked") };
        assert!(allow_with(place.path(), copy, never, |_| ()));
        let path = place.path().join("identity.json");
        std::fs::write(&path, "{").unwrap();
        assert!(allow_with(place.path(), copy, never, |_| ()));
        std::fs::write(&path, r#"{"format":"ME55-identity-sealed","version":1}"#).unwrap();
        assert!(allow_with(place.path(), copy, never, |_| ()));
    }
}
