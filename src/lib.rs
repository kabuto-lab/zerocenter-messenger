pub mod core;
pub mod crypto;
pub mod network;
pub mod storage;
pub mod protocol;
pub mod cli;
pub mod entry;
pub mod update;
pub(crate) mod serde_helpers;

// Tauri webview frontend. Gated on the `gui` Cargo feature; see
// `plans/phase4-gui.md` for the integration plan. The default CLI
// build does not pull Tauri.
#[cfg(feature = "gui")]
pub mod gui;

// Checks of voice parameters, one copy for both carriers of the commands.
#[cfg(any(feature = "gui", feature = "webbridge"))]
#[path = "gui/voice_ipc.rs"]
pub(crate) mod voice_ipc;

// WebSocket command bridge. Gated on the `webbridge` feature. Mirrors the
// Tauri `invoke` command surface over a localhost WebSocket so a plain
// WebView frontend (Ubuntu Touch click package, any browser) can drive the
// node without Tauri. See `src/webbridge.rs`.
#[cfg(feature = "webbridge")]
pub mod webbridge;

// Process-owned Application context (JavaVM + GlobalRef). Android+gui only.
#[cfg(all(target_os = "android", feature = "gui"))]
pub mod android_ctx;

// Pure bookkeeping of `mobile`, compiled for its tests on every host.
#[cfg(any(all(mobile, feature = "gui"), test))]
mod android_ui_host;

// Android (Tauri 2 mobile) entry point. Gated on BOTH `cfg(mobile)`
// (set by the Tauri mobile CLI during `cargo tauri android build`) and
// the `gui` feature (so `tauri` / `crate::gui` are present). A plain
// desktop `cargo build` / `cargo test` compiles without `mobile`, so
// this module — and the `#[tauri::mobile_entry_point]` it defines —
// never affects the desktop/CLI build.
#[cfg(all(mobile, feature = "gui"))]
pub mod mobile;

pub use core::{Config, P2PNode, Identity, NodeCommand, ProfileLock};
pub use cli::CommandHandler;
