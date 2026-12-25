//! Windows notifications about incoming messages.
//!
//! The text is chosen here from fixed phrases. The message itself never reaches
//! this code, so it cannot end up on a lock screen or in the notification centre.

/// `sender` is given only if the user allowed names in notifications.
pub fn message_text(sender: Option<&str>, group: bool) -> (String, &'static str) {
    let clean = |name: &str| -> String {
        name.chars().filter(|c| !c.is_control()).take(60).collect::<String>().trim().to_string()
    };
    let title = sender.map(clean).filter(|name| !name.is_empty()).unwrap_or_else(|| "ME55".into());
    (title, if group { "Новое сообщение в группе" } else { "Новое сообщение" })
}

pub const SUPPORTED: bool = cfg!(windows);

#[cfg(windows)]
pub use toast::{name_process, post};

#[cfg(not(windows))]
pub fn post(_title: &str, _body: &str, _open: impl Fn() + Send + 'static) -> Result<(), String> {
    Err("Уведомлениями на этой системе управляет не приложение.".into())
}

#[cfg(windows)]
mod toast {
    use windows::core::{w, Result, HSTRING, PCWSTR};
    use windows::Foundation::TypedEventHandler;
    use windows::Win32::System::Registry::{
        RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_DWORD,
    };
    use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    use windows::UI::Notifications::{
        ToastNotification, ToastNotificationManager, ToastTemplateType,
    };

    /// Same as `identifier` in tauri.conf.json.
    const APP: &str = "network.me55.app";

    /// Before the first window. The installer puts the same name on the shortcut,
    /// so the window, a pinned icon and the notifications are one program to
    /// Windows, also when the EXE is started past the shortcut.
    pub fn name_process() {
        if let Err(error) = unsafe { SetCurrentProcessExplicitAppUserModelID(&HSTRING::from(APP)) } {
            tracing::warn!("The process has no application name: {error}");
        }
    }

    /// Windows shows toasts only for an application it knows by name. An
    /// installer registers it with a shortcut; this covers a bare EXE.
    fn register(app: &str) -> Result<()> {
        let key = HSTRING::from(format!("Software\\Classes\\AppUserModelId\\{app}"));
        let name: Vec<u16> = "ME55\0".encode_utf16().collect();
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                PCWSTR(key.as_ptr()),
                w!("DisplayName"),
                REG_SZ.0,
                Some(name.as_ptr().cast()),
                (name.len() * 2) as u32,
            )
        }
        .ok()
    }

    /// The switch for all applications in Windows settings. With it off Windows
    /// accepts a toast and silently drops it, so ask before showing.
    fn switched_off() -> bool {
        let (mut value, mut size) = (1u32, 4u32);
        let read = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\PushNotifications"),
                w!("ToastEnabled"),
                RRF_RT_REG_DWORD,
                None,
                Some((&mut value as *mut u32).cast()),
                Some(&mut size),
            )
        };
        read.is_ok() && value == 0
    }

    /// `open` runs when the user clicks the notification.
    pub fn post(title: &str, body: &str, open: impl Fn() + Send + 'static) -> std::result::Result<(), String> {
        if switched_off() {
            return Err("Уведомления выключены в Windows. Включите их: Параметры, Система, Уведомления и действия.".into());
        }
        show(APP, title, body, false, open).map_err(|error| {
            tracing::warn!("Windows notification was not shown: {error}");
            "Windows не показала уведомление. Проверьте, что уведомления включены в параметрах Windows.".into()
        })
    }

    fn show(app: &str, title: &str, body: &str, silent: bool, open: impl Fn() + Send + 'static) -> Result<()> {
        register(app)?;
        let xml = ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
        let lines = xml.GetElementsByTagName(&HSTRING::from("text"))?;
        for (index, text) in [title, body].into_iter().enumerate() {
            // A text node: markup in a contact's name stays plain text.
            let node = xml.CreateTextNode(&HSTRING::from(text))?;
            lines.Item(index as u32)?.AppendChild(&node)?;
        }
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        toast.SetSuppressPopup(silent)?;
        toast.Activated(&TypedEventHandler::new(move |_, _| {
            open();
            Ok(())
        }))?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(app))?.Show(&toast)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use windows::Win32::System::Registry::RegDeleteTreeW;
        use windows::Win32::UI::Shell::GetCurrentProcessExplicitAppUserModelID;

        #[test]
        fn program_and_shortcut_have_one_name() {
            name_process();
            let name = unsafe { GetCurrentProcessExplicitAppUserModelID() }.unwrap();
            assert_eq!(unsafe { name.to_string() }.unwrap(), APP);
            let config: serde_json::Value = serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
            assert_eq!(config["identifier"], APP);
            let installer = include_str!("../../release/windows/me55.nsi");
            assert!(installer.contains(&format!("!define AUMID \"{APP}\"")));
        }

        /// Touches the real notification centre of this account, silently and
        /// under its own name, and removes everything it made. Run by hand.
        #[test]
        #[ignore = "posts to the real Windows notification centre"]
        fn windows_accepts_the_toast_and_keeps_markup_as_text() {
            assert!(!switched_off(), "notifications are switched off in Windows settings");
            let app = format!("network.me55.test.{}", std::process::id());
            let result = show(&app, "<b>Анна</b> & Co", "Новое сообщение", true, || {});
            let history = ToastNotificationManager::History().unwrap();
            let id = HSTRING::from(app.as_str());
            let mut found = Vec::new();
            for _ in 0..50 {
                found = history.GetHistoryWithId(&id).unwrap().into_iter()
                    .map(|toast| toast.Content().unwrap().GetXml().unwrap().to_string()).collect();
                if !found.is_empty() { break; }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let _ = history.ClearWithId(&id);
            let key = HSTRING::from(format!("Software\\Classes\\AppUserModelId\\{app}"));
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(key.as_ptr())) }.ok().unwrap();
            result.unwrap();
            assert_eq!(found.len(), 1);
            assert!(found[0].contains("&lt;b&gt;Анна&lt;/b&gt; &amp; Co"), "{}", found[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_names_the_sender_only_when_allowed() {
        assert_eq!(message_text(None, false), ("ME55".into(), "Новое сообщение"));
        assert_eq!(message_text(Some(" \u{7} "), true), ("ME55".into(), "Новое сообщение в группе"));
        let (title, _) = message_text(Some(&"я".repeat(500)), false);
        assert_eq!(title.chars().count(), 60);
    }
}
