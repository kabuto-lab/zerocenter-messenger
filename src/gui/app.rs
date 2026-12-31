//! Tauri 2.x webview frontend.
//!
//! This module is gated on the `gui` Cargo feature. Enabling the
//! feature alone is **not enough** to build the GUI — `Cargo.toml`
//! also needs the `tauri` / `tauri-build` deps, a top-level
//! `build.rs`, and a `tauri.conf.json` migrated to the 2.x schema.
//! See `plans/phase4-gui.md` for the full integration checklist.
//!
//! ## Architecture
//!
//! - `main.rs` builds the node and gets back a `mpsc::Sender<NodeCommand>`.
//! - With `--gui`, instead of running the line-reader CLI, `main.rs`
//!   calls [`run`] (this file), handing over that sender.
//! - Tauri commands wrap each call as `NodeCommand::Query*` carrying
//!   a `oneshot::Sender` for the reply. The node loop processes the
//!   command, fills the reply channel, the Tauri command awaits the
//!   receiver and returns the result to the webview's `invoke()`.
//!
//! Messaging uses the existing async command channel. Non-secret transport
//! settings go through the same process owner, even when its worker is Failed.

use anyhow::Result;
use libp2p::PeerId;
use std::time::Duration;
use tauri::{Emitter, Manager};
use tokio::sync::{mpsc, oneshot};

use crate::core::transport_settings::{TransportControl, TransportSettings, TransportSettingsView};
use crate::core::{GuiEvent, NodeCommand};
use crate::gui::backup_ipc::BackupPanel;

/// Bounded lifetime for UI → node command send and oneshot reply.
const UI_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// State held by Tauri and made available to every `#[tauri::command]`.
struct AppState {
    cmd_tx: mpsc::Sender<NodeCommand>,
    transport: Option<TransportControl>,
    backup: Option<BackupPanel>,
    forwarder: std::sync::Mutex<Option<tauri::async_runtime::JoinHandle<()>>>,
}

#[derive(serde::Serialize)]
struct TransportSettingsReply {
    #[serde(flatten)]
    view: TransportSettingsView,
    load_error: Option<String>,
}

/// Build the fully-configured Tauri `Builder` shared by the desktop and
/// mobile entry points.
///
/// Centralizing the `invoke_handler` registration + the `GuiEvent`
/// forwarder here means the Android `mobile_entry_point` and the desktop
/// [`run`] use the *exact same* command surface and event wiring — no
/// drift between platforms. The caller is responsible for invoking
/// `.run(tauri::generate_context!())` (desktop blocks on it inside an
/// async fn; mobile calls it from the synchronous entry point that Tauri
/// drives).
///
/// `R` is the Tauri runtime — generic so this works for both the default
/// desktop `Wry` runtime and whatever runtime the mobile harness injects.
/// `on_ready` runs once after Tauri setup. Android installs an Application
/// context through `android_ctx` before Keystore access; this hook acquires the
/// UI's lease on its existing process owner. Desktop passes a no-op.
pub fn build_app<R, F>(
    cmd_tx: mpsc::Sender<NodeCommand>,
    gui_event_rx: mpsc::Receiver<GuiEvent>,
    on_ready: F,
    transport: Option<TransportControl>,
) -> tauri::Builder<R>
where
    R: tauri::Runtime,
    F: FnOnce() + Send + 'static,
{
    let backup = transport.clone().map(|control| BackupPanel::new(move || control.directory()));
    let state = AppState {
        cmd_tx,
        backup,
        transport,
        forwarder: std::sync::Mutex::new(None),
    };
    // The setup closure runs once at startup; it consumes `gui_event_rx`
    // into a forwarder task. Wrap in Mutex<Option<_>> so the FnMut
    // signature `setup` requires is satisfied even though we move out
    // exactly once.
    let rx_slot = std::sync::Mutex::new(Some(gui_event_rx));
    // Same one-shot pattern for the post-init hook.
    let ready_slot = std::sync::Mutex::new(Some(on_ready));

    tauri::Builder::<R>::new()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            cmd::get_peer_id,
            cmd::get_contacts,
            cmd::get_messages,
            cmd::get_message_page,
            cmd::get_node_status,
            cmd::get_runtime_status,
            cmd::ensure_node,
            cmd::get_transport_settings,
            cmd::set_transport_settings,
            cmd::retry_transport,
            cmd::get_delivery_status,
            cmd::retry_message,
            cmd::send_message,
            cmd::add_contact,
            cmd::delete_contact,
            cmd::get_display_name,
            cmd::set_display_name,
            cmd::get_safety,
            cmd::set_verified,
            cmd::get_app_info,
            cmd::notify_message,
            cmd::get_groups,
            cmd::get_group_messages,
            cmd::get_group_message_page,
            cmd::create_group,
            cmd::send_group_message,
            cmd::add_group_member,
            cmd::remove_group_member,
            cmd::leave_group,
            cmd::send_voice_message,
            cmd::get_voice_blob,
            cmd::retry_voice,
            cmd::backup_status,
            cmd::backup_create,
            cmd::backup_reveal,
            cmd::backup_choose,
            cmd::backup_forget,
            cmd::backup_inspect,
            cmd::backup_restore,
            cmd::restart_app,
        ])
        .setup(move |app| {
            // Ensure the main window is visible on startup. Tauri 2.x
            // sometimes defers showing if the dev tools attached. On
            // mobile there is no "main" *window* label, so this is a
            // harmless no-op there.
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
            }

            // Pump node-side GuiEvents onto the webview's event bus.
            // AppHandle is Clone+Send, so a tokio task can hold it for
            // the lifetime of the receiver. Use `tauri::async_runtime::spawn`
            // (NOT `tokio::spawn`): on Android the `setup` closure runs on the
            // platform main thread with no entered tokio runtime context, so a
            // bare `tokio::spawn` panics ("no reactor running"). The tauri
            // helper spawns on the handle registered via `async_runtime::set`,
            // which is correct on both desktop and mobile.
            if let Some(mut rx) = rx_slot.lock().ok().and_then(|mut g| g.take()) {
                let handle = app.handle().clone();
                let forwarder = tauri::async_runtime::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        emit_event(&handle, ev);
                    }
                });
                *app.state::<AppState>()
                    .forwarder
                    .lock()
                    .expect("UI forwarder mutex") = Some(forwarder);
            }

            // Acquire the UI lease after platform setup; the Android process
            // owner and Application context may already exist for the Service.
            if let Some(on_ready) = ready_slot.lock().ok().and_then(|mut g| g.take()) {
                on_ready();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if matches!(event, tauri::WindowEvent::Destroyed) {
                // A process-owned Android node may outlive this UI. Release the
                // old AppHandle and its subscription when the window dies.
                let state = window.state::<AppState>();
                if let Ok(mut slot) = state.forwarder.lock() {
                    if let Some(task) = slot.take() {
                        task.abort();
                    }
                };
            }
        })
}

/// One node event for the page. System notifications are not posted here: on
/// Android the process owns them, a new window must not repeat them.
pub(crate) fn emit_event<R: tauri::Runtime>(app: &tauri::AppHandle<R>, event: GuiEvent) {
    let _ = match event {
        GuiEvent::DmReceived { peer } => app.emit("dm-received", peer),
        GuiEvent::GroupMessageReceived { group_id, sender } => app.emit(
            "group-msg-received",
            serde_json::json!({ "group_id": group_id, "sender": sender }),
        ),
        GuiEvent::VoiceProgress {
            client_id,
            voice_id,
            sent_parts,
            total_parts,
        } => app.emit(
            "voice-send-progress",
            serde_json::json!({
                "client_id": client_id,
                "voice_id": voice_id,
                "sent_parts": sent_parts,
                "total_parts": total_parts,
            }),
        ),
        // The page learns of it from `dm-received`.
        GuiEvent::VoiceReceived { .. } => Ok(()),
    };
}

/// Launch the Tauri application (desktop). Returns when the webview
/// window is closed by the user. `cmd_tx` is the same channel `main.rs`
/// would otherwise hand to `run_cli_with_handlers`. `gui_event_rx`
/// carries node-side push events (e.g. inbound-DM-decrypted) that the
/// frontend listens for to refresh in real time.
pub async fn run(
    cmd_tx: mpsc::Sender<NodeCommand>,
    gui_event_rx: mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    // Desktop bootstraps the node before this call, so the post-init hook
    // is a no-op here.
    build_app::<tauri::Wry, _>(cmd_tx, gui_event_rx, || {}, None)
        .run(tauri::generate_context!())
        .map_err(|e| anyhow::anyhow!("tauri runtime error: {}", e))?;

    Ok(())
}

/// Desktop GUI backed by the same replaceable runtime owner as Android.
pub async fn run_with_transport(
    cmd_tx: mpsc::Sender<NodeCommand>,
    gui_event_rx: mpsc::Receiver<GuiEvent>,
    transport: TransportControl,
) -> Result<()> {
    build_app::<tauri::Wry, _>(cmd_tx, gui_event_rx, || {}, Some(transport))
        .run(tauri::generate_context!())
        .map_err(|e| anyhow::anyhow!("tauri runtime error: {e}"))
}

mod cmd {
    //! Tauri command handlers. Each one constructs a oneshot channel,
    //! sends the matching `NodeCommand::Query*` to the node loop, and
    //! awaits the reply.

    use super::*;
    use crate::voice_ipc::{base64_decode, check_size, parse_voice_id, VoiceMeta};
    use crate::core::voice_api::VoiceSend;
    use crate::gui::backup_ipc::Created;
    use crate::gui::windows_notify;
    use crate::protocol::voice::MAX_VOICE_BYTES;
    use tauri::http::HeaderMap;
    use tauri::ipc::InvokeBody;

    /// Convert any error type into the `String` Tauri expects in
    /// command error returns. We don't propagate structured errors to
    /// the webview yet — strings render fine in JS catches.
    fn err<E: std::fmt::Display>(e: E) -> String {
        e.to_string()
    }

    /// Send a command and await a oneshot reply with bounded send/reply waits.
    async fn round_trip<T, F>(state: &AppState, build: F) -> Result<T, String>
    where
        F: FnOnce(oneshot::Sender<T>) -> NodeCommand,
    {
        let (tx, rx) = oneshot::channel();
        tokio::time::timeout(UI_COMMAND_TIMEOUT, state.cmd_tx.send(build(tx)))
            .await
            .map_err(|_| "node command send timed out".to_string())?
            .map_err(err)?;
        tokio::time::timeout(UI_COMMAND_TIMEOUT, rx)
            .await
            .map_err(|_| "node command reply timed out".to_string())?
            .map_err(|_| "node command reply closed (node unavailable)".to_string())
    }

    #[tauri::command]
    pub async fn get_peer_id(state: tauri::State<'_, AppState>) -> Result<String, String> {
        round_trip(&state, NodeCommand::QueryPeerId).await
    }

    #[tauri::command]
    pub async fn get_contacts(
        state: tauri::State<'_, AppState>,
    ) -> Result<Vec<crate::core::ContactDto>, String> {
        round_trip(&state, NodeCommand::QueryContacts).await
    }

    #[tauri::command]
    pub async fn get_messages(
        state: tauri::State<'_, AppState>,
        contact: String,
    ) -> Result<Vec<crate::core::MessageDto>, String> {
        let peer = contact.parse::<PeerId>().map_err(err)?;
        round_trip(&state, |reply| NodeCommand::QueryMessages(peer, reply)).await
    }

    #[tauri::command]
    pub async fn get_node_status(
        state: tauri::State<'_, AppState>,
    ) -> Result<crate::core::NodeStatusDto, String> {
        round_trip(&state, NodeCommand::QueryStatus).await
    }

    /// Mobile diagnostics that do not require a Running command channel.
    #[tauri::command]
    pub async fn get_runtime_status(
        state: tauri::State<'_, AppState>,
    ) -> Result<serde_json::Value, String> {
        #[cfg(target_os = "android")]
        {
            let snap = crate::mobile::runtime_snapshot();
            return serde_json::to_value(snap).map_err(err);
        }
        #[cfg(not(target_os = "android"))]
        {
            if let Some(control) = &state.transport {
                return serde_json::to_value(control.runtime_status()).map_err(err);
            }
            Ok(serde_json::json!({
                "phase": "desktop",
                "generation": 0,
                "error_code": null,
                "last_error": null
            }))
        }
    }

    /// Re-acquire the Android Activity lease and wait for Running (or surface last_error).
    #[tauri::command]
    pub async fn ensure_node(
        state: tauri::State<'_, AppState>,
    ) -> Result<serde_json::Value, String> {
        #[cfg(target_os = "android")]
        {
            let snap = tokio::task::spawn_blocking(crate::mobile::ensure_activity_lease)
                .await
                .map_err(|e| format!("ensure_node join: {e}"))?
                .map_err(err)?;
            return serde_json::to_value(snap).map_err(err);
        }
        #[cfg(not(target_os = "android"))]
        {
            if let Some(control) = &state.transport {
                return serde_json::to_value(control.runtime_status()).map_err(err);
            }
            Ok(serde_json::json!({
                "phase": "desktop",
                "generation": 0,
                "error_code": null,
                "last_error": null
            }))
        }
    }

    fn transport_control(state: &AppState) -> Result<TransportControl, String> {
        state
            .transport
            .clone()
            .ok_or_else(|| "Настройки соединения недоступны в этом режиме запуска.".into())
    }

    // These commands deliberately bypass the node command channel: settings
    // and retry must remain available when a strict worker failed to start.
    #[tauri::command]
    pub async fn get_transport_settings(
        state: tauri::State<'_, AppState>,
    ) -> Result<TransportSettingsReply, String> {
        let control = transport_control(&state)?;
        tokio::task::spawn_blocking(move || match control.get() {
            Ok(view) => TransportSettingsReply {
                view,
                load_error: None,
            },
            Err(error) => TransportSettingsReply {
                view: control.recovery_view(),
                load_error: Some(format!(
                    "Не удалось прочитать настройку соединения: {error:#}"
                )),
            },
        })
        .await
        .map_err(err)
    }

    #[tauri::command]
    pub async fn set_transport_settings(
        state: tauri::State<'_, AppState>,
        settings: TransportSettings,
    ) -> Result<TransportSettingsView, String> {
        let control = transport_control(&state)?;
        tokio::task::spawn_blocking(move || control.apply(settings))
            .await
            .map_err(err)?
            .map_err(err)
    }

    #[tauri::command]
    pub async fn retry_transport(state: tauri::State<'_, AppState>) -> Result<(), String> {
        let control = transport_control(&state)?;
        tokio::task::spawn_blocking(move || control.retry())
            .await
            .map_err(err)?
            .map_err(err)
    }

    // Backup commands bypass the node as well: a profile that does not open is
    // exactly when a restore is needed. They block (Argon2, disk).
    async fn backup<T, F>(state: &AppState, work: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(BackupPanel) -> Result<T, String> + Send + 'static,
    {
        let panel = state.backup.clone().ok_or("backup_disabled")?;
        tokio::task::spawn_blocking(move || work(panel)).await.map_err(|error| {
            tracing::error!("Backup: {error}");
            "backup_failed".to_string()
        })?
    }

    #[tauri::command]
    pub async fn backup_status(
        state: tauri::State<'_, AppState>,
    ) -> Result<crate::storage::backup::BackupStatus, String> {
        backup(&state, |panel| panel.status()).await
    }

    #[tauri::command]
    pub async fn backup_create(
        state: tauri::State<'_, AppState>,
        password: String,
        include_voice: bool,
    ) -> Result<Created, String> {
        let password = zeroize::Zeroizing::new(password);
        backup(&state, move |panel| panel.create(&password, include_voice)).await
    }

    #[tauri::command]
    pub async fn backup_reveal(state: tauri::State<'_, AppState>) -> Result<(), String> {
        backup(&state, |panel| panel.reveal()).await
    }

    #[tauri::command]
    pub async fn backup_choose(
        state: tauri::State<'_, AppState>,
        offset: u64,
        part: String,
    ) -> Result<u64, String> {
        backup(&state, move |panel| panel.choose(offset, &part)).await
    }

    #[tauri::command]
    pub async fn backup_forget(state: tauri::State<'_, AppState>) -> Result<(), String> {
        backup(&state, |panel| panel.forget()).await
    }

    #[tauri::command]
    pub async fn backup_inspect(
        state: tauri::State<'_, AppState>,
        password: String,
    ) -> Result<crate::storage::backup::BackupInfo, String> {
        let password = zeroize::Zeroizing::new(password);
        backup(&state, move |panel| panel.inspect(&password)).await
    }

    #[tauri::command]
    pub async fn backup_restore(
        state: tauri::State<'_, AppState>,
        password: String,
        set_aside_unreadable: bool,
    ) -> Result<crate::storage::backup::RestoreStarted, String> {
        let password = zeroize::Zeroizing::new(password);
        backup(&state, move |panel| panel.restore(&password, set_aside_unreadable)).await
    }

    /// A restored profile is put in place by the next start. The desktop process
    /// keeps the old database key, so it has to be a new process; on Android the
    /// node reads its keys every time it starts.
    #[tauri::command]
    pub async fn restart_app<R: tauri::Runtime>(
        app: tauri::AppHandle<R>,
        state: tauri::State<'_, AppState>,
    ) -> Result<(), String> {
        let control = transport_control(&state)?;
        if cfg!(target_os = "android") {
            return tokio::task::spawn_blocking(move || control.retry())
                .await
                .map_err(err)?
                .map_err(err);
        }
        control.stop_node(crate::entry::GUI_OWNER).await.map_err(err)?;
        app.restart()
    }

    #[tauri::command]
    pub async fn get_message_page(
        state: tauri::State<'_, AppState>,
        contact: String,
        before_timestamp: Option<i64>,
        before_id: Option<i64>,
    ) -> Result<Vec<crate::core::MessageDto>, String> {
        let peer = contact.parse::<PeerId>().map_err(err)?;
        if before_timestamp.is_some() != before_id.is_some() {
            return Err("Incomplete history cursor".into());
        }
        round_trip(&state, |reply| {
            NodeCommand::QueryMessagePage(peer, before_timestamp.zip(before_id), reply)
        })
        .await?
    }

    #[tauri::command]
    pub async fn get_delivery_status(
        state: tauri::State<'_, AppState>,
        history_id: i64,
    ) -> Result<Option<crate::storage::DeliverySnapshot>, String> {
        if history_id <= 0 {
            return Err("Invalid history ID".into());
        }
        round_trip(&state, |reply| {
            NodeCommand::QueryDeliveryStatus(history_id, reply)
        })
        .await?
    }

    #[tauri::command]
    pub async fn retry_message(
        state: tauri::State<'_, AppState>,
        history_id: i64,
    ) -> Result<(), String> {
        if history_id <= 0 {
            return Err("Invalid history ID".into());
        }
        round_trip(&state, |reply| NodeCommand::RetryDm(history_id, reply)).await?
    }

    #[tauri::command]
    pub async fn send_message(
        state: tauri::State<'_, AppState>,
        recipient: String,
        content: String,
        request_id: Option<String>,
    ) -> Result<i64, String> {
        let peer = recipient.parse::<PeerId>().map_err(err)?;
        if let Some(request) = request_id.as_deref().map(crate::voice_ipc::parse_client_id).transpose()? {
            let chat = crate::core::voice_api::VoiceChat::Direct(peer);
            return round_trip(&state, |reply| NodeCommand::SendOnce(request, chat, content, reply))
                .await??.ok_or_else(|| "Message was not stored".to_string());
        }
        round_trip(&state, |reply| {
            NodeCommand::SendStored(peer, content, reply)
        })
        .await?
    }

    #[tauri::command]
    pub async fn add_contact(
        state: tauri::State<'_, AppState>,
        peer_id: String,
        alias: String,
    ) -> Result<(), String> {
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        let alias = if alias.trim().is_empty() {
            None
        } else {
            Some(alias.trim().to_string())
        };
        let result: Result<(), String> = round_trip(&state, |reply| NodeCommand::AddContact {
            peer_id: peer,
            alias,
            reply,
        })
        .await?;
        result
    }

    #[tauri::command]
    pub async fn delete_contact(
        state: tauri::State<'_, AppState>,
        peer_id: String,
    ) -> Result<(), String> {
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        let result: Result<(), String> = round_trip(&state, |reply| NodeCommand::DeleteContact {
            peer_id: peer,
            reply,
        })
        .await?;
        result
    }

    /// The owner's name on this device; nobody else receives it.
    #[tauri::command]
    pub async fn get_display_name(
        state: tauri::State<'_, AppState>,
    ) -> Result<Option<String>, String> {
        round_trip(&state, NodeCommand::QueryDisplayName).await?
    }

    #[tauri::command]
    pub async fn set_display_name(
        state: tauri::State<'_, AppState>,
        name: String,
    ) -> Result<Option<String>, String> {
        round_trip(&state, |reply| NodeCommand::SetDisplayName(name, reply)).await?
    }

    #[tauri::command]
    pub async fn get_safety(
        state: tauri::State<'_, AppState>,
        peer_id: String,
    ) -> Result<crate::core::safety::SafetyDto, String> {
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        round_trip(&state, |reply| NodeCommand::QuerySafety(peer, reply)).await?
    }

    /// `safety_number` is what the user compared; without it the mark is removed.
    #[tauri::command]
    pub async fn set_verified(
        state: tauri::State<'_, AppState>,
        peer_id: String,
        safety_number: Option<String>,
    ) -> Result<crate::core::safety::SafetyDto, String> {
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        round_trip(&state, |reply| NodeCommand::SetVerified(peer, safety_number, reply)).await?
    }

    #[tauri::command]
    pub fn get_app_info() -> crate::core::app_info::AppInfo {
        crate::core::app_info::AppInfo::current(windows_notify::SUPPORTED)
    }

    /// The page decides when; the wording is fixed here and never has the message.
    #[tauri::command]
    pub async fn notify_message<R: tauri::Runtime>(
        app: tauri::AppHandle<R>,
        sender: Option<String>,
        group: bool,
    ) -> Result<(), String> {
        let (title, body) = windows_notify::message_text(sender.as_deref(), group);
        tokio::task::spawn_blocking(move || {
            windows_notify::post(&title, body, move || {
                if let Some(window) = app.get_webview_window("main") {
                    // Tauri has no such call on Android, which posts no toasts either.
                    #[cfg(windows)]
                    let _ = window.unminimize();
                    let _ = window.set_focus();
                }
            })
        })
        .await
        .map_err(err)?
    }

    // ───────────────────── Phase 5 group commands ─────────────────────

    /// Decode a 64-char hex group id into raw 32 bytes. Shared by all
    /// group commands that take a group id from the webview.
    fn parse_gid(s: &str) -> Result<crate::protocol::GroupId, String> {
        let bytes =
            hex::decode(s.trim()).map_err(|e| format!("group id must be 64 hex chars: {}", e))?;
        if bytes.len() != 32 {
            return Err(format!(
                "group id must be exactly 32 bytes (64 hex chars); got {}",
                bytes.len()
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    #[tauri::command]
    pub async fn get_groups(
        state: tauri::State<'_, AppState>,
    ) -> Result<Vec<crate::core::GroupDto>, String> {
        round_trip(&state, NodeCommand::QueryGroups).await
    }

    #[tauri::command]
    pub async fn get_group_messages(
        state: tauri::State<'_, AppState>, group_id: String,
    ) -> Result<Vec<crate::core::GroupMessageDto>, String> {
        let gid = parse_gid(&group_id)?;
        round_trip(&state, |reply| NodeCommand::QueryGroupMessages(gid, reply)).await
    }

    #[tauri::command]
    pub async fn get_group_message_page(
        state: tauri::State<'_, AppState>, group_id: String,
        before_timestamp: Option<i64>, before_id: Option<i64>,
    ) -> Result<Vec<crate::core::GroupMessageDto>, String> {
        let gid = parse_gid(&group_id)?;
        if before_timestamp.is_some() != before_id.is_some() { return Err("Incomplete history cursor".into()); }
        round_trip(&state, |reply| NodeCommand::QueryGroupMessagePage(gid, before_timestamp.zip(before_id), reply)).await?
    }

    #[tauri::command]
    pub async fn create_group(
        state: tauri::State<'_, AppState>,
        name: String,
        members: Vec<String>,
        request_id: Option<String>,
    ) -> Result<(), String> {
        let request = request_id.as_deref().map(crate::voice_ipc::parse_client_id).transpose()?;
        let parsed: Result<Vec<PeerId>, _> = members.iter().map(|s| s.parse::<PeerId>()).collect();
        let parsed = parsed.map_err(|e| format!("invalid member peer id: {}", e))?;
        round_trip(&state, |reply| NodeCommand::GroupCreateStored(name, parsed, request, reply)).await?
    }

    #[tauri::command]
    pub async fn send_group_message(
        state: tauri::State<'_, AppState>,
        group_id: String,
        content: String,
        request_id: Option<String>,
    ) -> Result<(), String> {
        let gid = parse_gid(&group_id)?;
        if let Some(request) = request_id.as_deref().map(crate::voice_ipc::parse_client_id).transpose()? {
            let chat = crate::core::voice_api::VoiceChat::Group(gid);
            return round_trip(&state, |reply| NodeCommand::SendOnce(request, chat, content, reply)).await?.map(|_| ());
        }
        round_trip(&state, |reply| NodeCommand::GroupSendStored(gid, content, reply)).await?
    }

    #[tauri::command]
    pub async fn add_group_member(
        state: tauri::State<'_, AppState>,
        group_id: String,
        peer_id: String,
    ) -> Result<(), String> {
        let gid = parse_gid(&group_id)?;
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        round_trip(&state, |reply| NodeCommand::GroupMembershipStored {
            group_id: gid,
            peer_id: peer,
            adding: true,
            reply,
        })
        .await?
    }

    #[tauri::command]
    pub async fn remove_group_member(
        state: tauri::State<'_, AppState>,
        group_id: String,
        peer_id: String,
    ) -> Result<(), String> {
        let gid = parse_gid(&group_id)?;
        let peer = peer_id.parse::<PeerId>().map_err(err)?;
        round_trip(&state, |reply| NodeCommand::GroupMembershipStored {
            group_id: gid,
            peer_id: peer,
            adding: false,
            reply,
        })
        .await?
    }

    #[tauri::command]
    pub async fn leave_group(
        state: tauri::State<'_, AppState>,
        group_id: String,
    ) -> Result<(), String> {
        let gid = parse_gid(&group_id)?;
        round_trip(&state, |reply| NodeCommand::GroupLeaveStored(gid, reply)).await?
    }

    // ───────────────────── Voice messages ─────────────────────

    /// Metadata of a raw upload, as JSON; the body is then the recording itself.
    const VOICE_HEADER: &str = "me55-voice";

    /// Two spellings of one call. Desktop: raw bytes in the body, metadata in
    /// [`VOICE_HEADER`]. Android, where Tauri cannot read a request body: one
    /// JSON object with the same metadata and `bytes_b64`. If WebView2 blocks
    /// the custom protocol, Tauri repeats a raw call with the body as an array.
    pub(super) fn voice_from_request(
        body: &InvokeBody,
        headers: &HeaderMap,
    ) -> Result<VoiceSend, String> {
        let from_header = || {
            let header = headers.get(VOICE_HEADER).map_or(&b""[..], |value| value.as_bytes());
            // Unparsable metadata is the same mistake as missing metadata.
            VoiceMeta::parse(&serde_json::from_slice(header).unwrap_or_default())
        };
        match body {
            InvokeBody::Raw(bytes) => {
                let meta = from_header()?;
                check_size(bytes.len())?;
                meta.with_bytes(bytes.clone())
            }
            InvokeBody::Json(serde_json::Value::Array(items)) => {
                let meta = from_header()?;
                check_size(items.len())?;
                let bytes = items.iter().map(|item| item.as_u64().and_then(|byte| u8::try_from(byte).ok()));
                meta.with_bytes(bytes.collect::<Option<_>>().ok_or("Неверные данные голосового сообщения.")?)
            }
            InvokeBody::Json(params) => {
                let meta = VoiceMeta::parse(params)?;
                let text = params.get("bytes_b64").and_then(serde_json::Value::as_str).unwrap_or("");
                meta.with_bytes(base64_decode(text, MAX_VOICE_BYTES)?)
            }
        }
    }

    /// Success means the recording and its queue are stored on this device.
    #[tauri::command]
    pub async fn send_voice_message(
        state: tauri::State<'_, AppState>,
        request: tauri::ipc::Request<'_>,
    ) -> Result<i64, String> {
        let voice = voice_from_request(request.body(), request.headers())?;
        round_trip(&state, |reply| NodeCommand::SendVoiceStored(voice, reply)).await?
    }

    /// The bare bytes of the recording; its type is `VoiceDto.mime`.
    #[tauri::command(rename_all = "snake_case")]
    pub async fn get_voice_blob(
        state: tauri::State<'_, AppState>,
        voice_id: String,
    ) -> Result<tauri::ipc::Response, String> {
        let id = parse_voice_id(&voice_id)?;
        let blob = round_trip(&state, |reply| NodeCommand::QueryVoiceBlob(id, reply)).await??;
        Ok(tauri::ipc::Response::new(blob.bytes))
    }

    #[tauri::command(rename_all = "snake_case")]
    pub async fn retry_voice(
        state: tauri::State<'_, AppState>,
        voice_id: String,
    ) -> Result<(), String> {
        let id = parse_voice_id(&voice_id)?;
        round_trip(&state, |reply| NodeCommand::RetryVoice(id, reply)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::cmd::voice_from_request;
    use crate::core::voice_api::{VoiceChat, VoiceSend};
    use crate::protocol::voice::{VoiceCodec, MAX_VOICE_BYTES};
    use serde_json::{json, Value};
    use tauri::http::HeaderMap;
    use tauri::ipc::InvokeBody;

    fn meta() -> Value {
        json!({"chat": {"kind": "group", "id": "02".repeat(32)}, "client_id": "0b".repeat(16),
            "mime": "audio/webm;codecs=opus", "duration_ms": 1500})
    }
    fn headers(meta: &str) -> HeaderMap {
        HeaderMap::from_iter([("me55-voice".parse().unwrap(), meta.parse().unwrap())])
    }
    fn check(voice: Result<VoiceSend, String>) {
        let voice = voice.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(voice.chat, VoiceChat::Group([2; 32]));
        assert_eq!((voice.client_id, voice.codec, voice.duration_ms), ([11; 16], VoiceCodec::OpusWebm, 1500));
        assert_eq!(voice.bytes, [0, 255, 7]);
    }

    #[test]
    fn raw_body_array_fallback_and_android_json_are_the_same_call() {
        let headers = headers(&meta().to_string());
        check(voice_from_request(&InvokeBody::Raw(vec![0, 255, 7]), &headers));
        check(voice_from_request(&InvokeBody::Json(json!([0, 255, 7])), &headers));
        let mut params = meta();
        params["bytes_b64"] = json!("AP8H");
        check(voice_from_request(&InvokeBody::Json(params), &HeaderMap::new()));
    }

    #[test]
    fn bad_requests_are_rejected_at_the_boundary() {
        let good = headers(&meta().to_string());
        let rejected = |body: InvokeBody, headers: &HeaderMap| assert!(voice_from_request(&body, headers).is_err());
        rejected(InvokeBody::Raw(vec![1]), &HeaderMap::new());
        rejected(InvokeBody::Raw(vec![1]), &headers("not json"));
        rejected(InvokeBody::Raw(vec![]), &good);
        rejected(InvokeBody::Raw(vec![0; MAX_VOICE_BYTES + 1]), &good);
        rejected(InvokeBody::Json(json!([1, 256])), &good);
        rejected(InvokeBody::Json(json!([1, -1])), &good);
        rejected(InvokeBody::Json(json!([1, "2"])), &good);
        rejected(InvokeBody::Json(json!([])), &good);
        rejected(InvokeBody::Json(meta()), &good);
        let mut params = meta();
        params["bytes_b64"] = json!("A".repeat(MAX_VOICE_BYTES * 4 / 3 + 8));
        rejected(InvokeBody::Json(params), &good);
        assert!(voice_from_request(&InvokeBody::Raw(vec![0; MAX_VOICE_BYTES]), &good).is_ok());
    }
}
