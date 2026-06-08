pub mod core;
pub mod crypto;
pub mod network;
pub mod storage;
pub mod protocol;
pub mod cli;
pub mod entry;
pub(crate) mod serde_helpers;

// Tauri webview frontend. Gated on the `gui` Cargo feature; see
// `plans/phase4-gui.md` for the integration plan. The default CLI
// build does not pull Tauri.
#[cfg(feature = "gui")]
pub mod gui;

// Android (Tauri 2 mobile) entry point. Gated on BOTH `cfg(mobile)`
// (set by the Tauri mobile CLI during `cargo tauri android build`) and
// the `gui` feature (so `tauri` / `crate::gui` are present). A plain
// desktop `cargo build` / `cargo test` compiles without `mobile`, so
// this module — and the `#[tauri::mobile_entry_point]` it defines —
// never affects the desktop/CLI build.
#[cfg(all(mobile, feature = "gui"))]
pub mod mobile;

pub use core::{Config, P2PNode, Identity, NodeCommand};
pub use cli::CommandHandler;
