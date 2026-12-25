//! Why the node did not start, as a closed list of codes that is safe to show.
//!
//! The UI only ever receives one of these constants, never the error itself:
//! error text can carry profile paths, addresses or launch options. The full
//! chain goes to the local log.
use anyhow::Error;

pub const UNKNOWN: &str = "unknown";

/// Text that identifies a failure, and its code. Order matters: first match wins.
/// `tests` below produce the real errors, so a reworded message fails there.
const MESSAGES: &[(&str, &str)] = &[
    ("--seal-old-profile", "old_profile"),
    ("profile is already in use", "profile_in_use"),
    ("was created by a newer client", "database_newer"),
    ("identity prekey format is newer", "identity_newer"),
    ("identity seal format is newer", "identity_newer"),
    ("identity key store unavailable", "key_store_unavailable"),
    ("identity key is missing", "identity_key_missing"),
    ("at-rest DEK", "database_key_mismatch"),
    ("identity.json is missing", "identity_missing"),
    ("clock moved before", "clock_moved_back"),
    ("identity.json", "identity_damaged"),
    ("transport settings", "settings_invalid"),
    ("https-transport", "https_unsupported"),
    ("ephemeral DEK", "key_store_unavailable"),
    ("DEK in keyring", "key_store_unavailable"),
    ("DEK in OS keyring", "key_store_unavailable"),
    ("invalid launch options", "launch_options"),
];

/// Map a start-up error to a displayable code.
pub fn classify(error: &Error) -> &'static str {
    let text = format!("{error:#}");
    if let Some((_, code)) = MESSAGES.iter().find(|(part, _)| text.contains(part)) {
        return code;
    }
    for cause in error.chain() {
        if let Some(rusqlite::Error::SqliteFailure(failure, _)) = cause.downcast_ref() {
            use rusqlite::ErrorCode::*;
            return match failure.code {
                DiskFull => "disk_full",
                DatabaseBusy | DatabaseLocked => "database_busy",
                DatabaseCorrupt | NotADatabase => "database_damaged",
                CannotOpen | PermissionDenied | ReadOnly => "profile_unreadable",
                _ => "database_error",
            };
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind::*;
            match io.kind() {
                StorageFull => return "disk_full",
                PermissionDenied => return "profile_unreadable",
                AddrInUse => return "port_in_use",
                _ => {}
            }
        }
    }
    UNKNOWN
}

/// Text for the native dialog shown when no window could be opened. The web UI
/// has its own copy in `dist/app.js` (`startReasons`).
pub fn user_text(code: &str) -> &'static str {
    match code {
        "profile_in_use" => "Этот профиль уже открыт в другом окне ME55. Закройте его и запустите снова.",
        "database_newer" => "Переписка уже обновлена более новой версией ME55. Установите последнюю версию.",
        "identity_newer" => "Профиль создан более новой версией ME55. Установите последнюю версию.",
        "database_key_mismatch" => "Ключ в хранилище системы не подходит к переписке этого профиля. Не удаляйте папку профиля.",
        "old_profile" => "Профиль сделан старой версией ME55. Откройте его один раз обычным запуском с окном.",
        "identity_missing" => "В профиле есть переписка, но нет файла личности. Восстановите профиль из резервной копии. Не удаляйте папку профиля.",
        "identity_damaged" => "Файл личности повреждён. Восстановите профиль из резервной копии. Не удаляйте папку профиля.",
        "identity_key_missing" => "Ключ личности пропал из хранилища системы. Личность можно вернуть из резервной копии. Не удаляйте папку профиля.",
        "clock_moved_back" => "Часы компьютера отстают. Проверьте дату и время.",
        "settings_invalid" => "Файл настроек соединения повреждён. Выберите способ соединения заново.",
        "https_unsupported" => "Эта сборка не умеет подключаться через веб.",
        "key_store_unavailable" => "Системное хранилище ключей недоступно. Перезайдите в систему и повторите.",
        "launch_options" => "Параметры запуска указаны неверно. Проверьте ярлык или команду.",
        "disk_full" => "На диске нет места.",
        "database_busy" => "База переписки занята другой программой.",
        "database_damaged" => "База переписки повреждена. Не удаляйте папку профиля.",
        "database_error" => "Не удалось открыть базу переписки.",
        "profile_unreadable" => "Нет доступа к папке профиля.",
        "port_in_use" => "Сетевой порт занят другой программой.",
        _ => "Причина не распознана, подробности в журнале программы.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::transport_settings::TransportSettings;
    use crate::core::{Identity, ProfileLock};
    use crate::crypto::keyring::DekSource;
    use crate::storage::MessageStore;

    fn open(directory: &std::path::Path, dek: u8) -> anyhow::Result<MessageStore> {
        MessageStore::open_with_source(directory, [dek; 32], DekSource::Keyring)
    }

    #[test]
    fn real_failures_get_their_code_and_never_carry_a_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let mut seen = Vec::new();

        drop(open(path, 1).unwrap());
        seen.push((open(path, 2).err().unwrap(), "database_key_mismatch"));
        rusqlite::Connection::open(path.join("messages.db"))
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
        seen.push((open(path, 1).err().unwrap(), "database_newer"));
        std::fs::write(path.join("messages.db"), [7_u8; 4096]).unwrap();
        seen.push((open(path, 1).err().unwrap(), "database_damaged"));

        let lock = ProfileLock::acquire(path).unwrap();
        seen.push((ProfileLock::acquire(path).unwrap_err(), "profile_in_use"));
        seen.push((Identity::load_or_create(&lock).err().unwrap(), "identity_missing"));

        std::fs::write(path.join("transport-settings.json"), "{").unwrap();
        seen.push((TransportSettings::load(path).unwrap_err(), "settings_invalid"));

        let full = std::io::Error::from(std::io::ErrorKind::StorageFull);
        seen.push((Error::new(full).context("C:\\Users\\someone"), "disk_full"));
        seen.push((anyhow::anyhow!("secret C:\\Users\\someone"), UNKNOWN));

        for (error, expected) in seen {
            assert_eq!(classify(&error), expected, "{error:#}");
            let shown = user_text(expected);
            assert!(!shown.contains(['\\', '/']) && !shown.contains("someone"));
        }
    }

    #[test]
    fn every_code_has_its_own_text_in_both_interfaces() {
        let page = include_str!("../../dist/app.js");
        let io = ["disk_full", "database_busy", "database_damaged", "database_error",
            "profile_unreadable", "port_in_use"];
        for code in MESSAGES.iter().map(|(_, code)| *code).chain(io) {
            assert_ne!(user_text(code), user_text(UNKNOWN), "{code}");
            assert!(page.contains(&format!("{code}:'")), "dist/app.js lacks {code}");
        }
    }
}
