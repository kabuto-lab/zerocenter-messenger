//! `ME55AGUI` — GUI-defaulting binary entry point.
//!
//! Windows GUI subsystem on Windows so launching the exe (via
//! double-click or a `.bat`/`.lnk` shortcut) does NOT spawn an extra
//! console window alongside the Tauri webview. The trade-off: stdout
//! / stderr are not attached, so `println!` and `tracing` output goes
//! to /dev/null. Use the `ME55.exe` binary if you need console logs.
//!
//! Delegates straight to [`ME55_messenger::entry::run`], the same
//! body shared with `src/main.rs`. Only the subsystem attribute
//! differs.

#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    match ME55_messenger::entry::run().await {
        Ok(()) => Ok(()),
        Err(e) => {
            // WINDOWS subsystem has no console — surface Keystore/keyring and
            // other startup failures in a visible dialog (P15).
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                #[link(name = "user32")]
                extern "system" {
                    fn MessageBoxW(
                        hwnd: *mut core::ffi::c_void,
                        text: *const u16,
                        caption: *const u16,
                        flags: u32,
                    ) -> i32;
                }
                const MB_OK: u32 = 0;
                const MB_ICONERROR: u32 = 0x10;
                // Never the raw error: it can hold the full profile path. That
                // one goes to stderr, for a run with redirected output.
                use ME55_messenger::core::start_failure;
                let code = start_failure::classify(&e);
                let body = format!("{}\n\nКод: {code}", start_failure::user_text(code));
                let text: Vec<u16> = std::ffi::OsStr::new(&body)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let title: Vec<u16> = std::ffi::OsStr::new("ME55 не запустился")
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                // SAFETY: MessageBoxW with owned NUL-terminated UTF-16 buffers.
                unsafe {
                    MessageBoxW(
                        std::ptr::null_mut(),
                        text.as_ptr(),
                        title.as_ptr(),
                        MB_OK | MB_ICONERROR,
                    );
                }
            }
            #[cfg(target_os = "macos")]
            {
                // An application started from Finder has no console either.
                // Both texts come from our own table, so nothing to escape.
                use ME55_messenger::core::start_failure;
                let code = start_failure::classify(&e);
                let script = format!(
                    "display alert \"ME55 не запустился\" message \"{}\n\nКод: {code}\" as critical",
                    start_failure::user_text(code)
                );
                let _ = std::process::Command::new("/usr/bin/osascript")
                    .args(["-e", &script])
                    .status();
            }
            #[cfg(not(windows))]
            {
                eprintln!("ME55 failed to start: {e:#}");
            }
            Err(e)
        }
    }
}
