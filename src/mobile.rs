//! Android (Tauri 2 mobile) entry point. (UI: M6 responsive mobile layout.)
//!
//! This module is the platform shim for the Android port (M1). It is
//! gated behind both:
//!   - `cfg(mobile)` — set automatically by the Tauri mobile CLI during
//!     `cargo tauri android build`. A plain desktop `cargo build` /
//!     `cargo test` never sees it, so none of this code touches the
//!     desktop/CLI surface.
//!   - `feature = "gui"` — so the `tauri` dependency (and `crate::gui`)
//!     are actually present. The Android build is invoked with
//!     `--features gui` (see `gen/android/.../build.gradle.kts` /
//!     `tauri.conf.json` build config).
//!
//! ## What it does
//!
//! Mobile entry points are **synchronous** functions that Tauri drives;
//! Tauri owns the platform event loop. We therefore:
//!   1. build a multi-thread Tokio runtime and register it as Tauri's
//!      async runtime (so `tokio::spawn` inside command handlers and the
//!      `GuiEvent` forwarder land on a live reactor);
//!   2. on that runtime, bring up the SAME `P2PNode` the desktop path
//!      builds (`crate::core`), wired to the SAME `mpsc<NodeCommand>` +
//!      `GuiEvent` channels;
//!   3. spawn the node loop;
//!   4. build the shared Tauri app via `crate::gui::build_app` and call
//!      its synchronous `.run(...)`.
//!
//! The core (`node.rs`, `crypto/*`, `storage/*`, `network/*`) is reused
//! verbatim — only the bootstrap "wrapper" differs from `entry.rs`:
//!   - **no CLI/REPL** (`clap` is never parsed; there is no console);
//!   - the profile/data dir comes from an **Android app-private dir**,
//!     not `dirs::data_local_dir()`.
//!
//! NOTE (M1 scope): the node still lives in the Tauri runtime process,
//! matching the plan's "foreground-only" stage. Moving it into a
//! standalone foreground Service is M5; the `mpsc` boundary established
//! here keeps that migration localized.

use crate::core::{Config, GuiEvent, Identity, NodeCommand, P2PNode};
use std::path::PathBuf;
use tokio::sync::mpsc;
use tracing::{error, info};

/// Tauri Android mobile entry point.
///
/// `#[tauri::mobile_entry_point]` exports this under the symbol the
/// generated `MainActivity` / `tauri-android` runtime looks up via JNI.
#[tauri::mobile_entry_point]
pub fn mobile_entry_point() {
    init_logging();

    // Build our own multi-thread runtime and hand it to Tauri so async
    // command handlers + the GuiEvent forwarder run on a real reactor.
    // (Tauri's default mobile runtime is single-threaded; the libp2p /
    // tokio core wants `enable_all` + worker threads.)
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build Tokio runtime for ME55 mobile");
    let handle = runtime.handle().clone();
    tauri::async_runtime::set(handle.clone());

    // `runtime` must outlive the Tauri run loop, otherwise the reactor
    // shuts down and every spawned task (node loop, forwarder) dies. We
    // intentionally leak it for the lifetime of the process — the app
    // owns it until the OS tears the process down.
    std::mem::forget(runtime);

    // Channels are created up front so the webview command surface and the
    // GuiEvent forwarder are wired immediately. The NODE itself is bootstrapped
    // LATER — inside Tauri's `setup` hook via `on_ready` — because node
    // bootstrap reaches the Android Keystore over JNI, which needs the live
    // JavaVM + Activity `Context`. tao publishes those (via
    // `main_android_context()`) only from its `onActivityCreate` JNI callback,
    // which has run by the time Tauri creates the webview window and fires
    // `setup`. (Note: the `ndk_context` crate's global is NEVER populated by
    // Tauri/wry/tao, so the Keystore code sources the VM/Context from tao, not
    // from `ndk_context` — see `crate::crypto::keyring`.)
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(32);
    let (gui_tx, gui_event_rx) = mpsc::channel::<GuiEvent>(32);

    // Move the node-side endpoints + a runtime handle into the one-shot hook.
    let boot = (cmd_rx, gui_tx, handle);
    let on_ready = move || {
        let (cmd_rx, gui_tx, handle) = boot;
        // Spawn on our multi-thread runtime — works from any thread; the
        // Keystore JNI code attaches the current worker thread to the JVM.
        handle.spawn(async move {
            if let Err(e) = setup_and_run_node(cmd_rx, gui_tx).await {
                // Surfaces in logcat. The UI shell still renders; it just has
                // no node to talk to (commands will error), which is far more
                // debuggable than a silent SIGABRT before first paint.
                error!("ME55 node startup failed: {e:#}");
            }
        });
    };

    if let Err(e) = crate::gui::build_app::<tauri::Wry, _>(cmd_tx, gui_event_rx, on_ready)
        .run(tauri::generate_context!())
    {
        error!("tauri mobile runtime error: {e}");
    }
}

/// Initialize tracing for Android. On-device logs go to logcat; without
/// a subscriber `tracing` events are dropped. We keep this best-effort
/// (`try_init`) so a double-init (e.g. re-entry after Activity restart)
/// is a warning, not a crash.
fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(false)
        .try_init();
}

/// Bootstrap the `P2PNode` and run its command loop to completion, taking
/// the node-side endpoints of the channels the caller already created: the
/// `NodeCommand` receiver the webview drives, and the `GuiEvent` sender the
/// node pushes refresh events to.
///
/// Spawned from Tauri's `setup` hook (see [`mobile_entry_point`]) so the
/// Android Keystore DEK init runs only AFTER tao has published the live
/// JavaVM + Activity Context (via `main_android_context()`) — running it
/// before `.run()` aborts the app. Owns the node for the process
/// lifetime; mirrors the node-bootstrap portion of [`crate::entry::run`] minus
/// all CLI handling, with mobile defaults (random port, mDNS on for the M2 LAN
/// proof, default bootstraps on, relay/obfs deferred to M3).
async fn setup_and_run_node(
    cmd_rx: mpsc::Receiver<NodeCommand>,
    gui_tx: mpsc::Sender<GuiEvent>,
) -> anyhow::Result<()> {
    let profile = "default".to_string();
    let profile_dir = android_profile_dir(&profile)?;

    info!("Starting ME55 (Android)");
    info!("Profile: {profile}");
    info!("Data directory: {profile_dir:?}");

    // Identity (Ed25519) — created on first run, loaded thereafter.
    let identity = Identity::load_or_create(&profile_dir)?;
    info!("Peer ID: {}", identity.peer_id());

    // Data-encryption key (M4). On Android the DEK is protected by a
    // non-exportable AES-GCM KEK in the Android Keystore (the `keyring`
    // crate has no Android backend); the wrapped DEK blob lives in the
    // app-private profile dir, and the at-rest AEAD format is unchanged.
    // This is DURABLE (DekSource::AndroidKeystore) and fail-closed. It MUST
    // run after tao's onActivityCreate has published the Android Context —
    // guaranteed by being spawned from the Tauri `setup` hook.
    let dek_handle =
        crate::crypto::keyring::load_or_create_dek(&profile, &profile_dir, /* allow_ephemeral = */ false)?;
    let dek = dek_handle.dek;

    // M3 demo: dial the maintainer's relay VPS so the phone (behind the
    // emulator / carrier NAT) is reachable from the desktop over the internet —
    // exactly the `bats/*-public.bat` desktop setup (`--relay <vps>`). mDNS
    // can't bridge the emulator's NAT, so the relay is the rendezvous.
    // Hardcoded for the demo; a production build would make this configurable.
    let config = Config {
        profile: profile.clone(),
        data_dir: profile_dir,
        relay_addrs: vec![
            "/ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9"
                .to_string(),
        ],
        ..Config::default()
    };

    let mut node = P2PNode::new(config, identity, dek, dek_handle.source).await?;
    node.set_gui_event_sender(gui_tx);
    node.start().await?;

    // Run the node's command loop to completion (it lives for the process
    // lifetime). Errors propagate to the caller, which logs them.
    P2PNode::run_with_commands(node, cmd_rx).await
}

/// Resolve the per-profile data directory inside the Android app-private
/// storage area.
///
/// We deliberately do NOT use `dirs::data_local_dir()` here — on Android
/// that resolves to an external/HOME-derived path that is wrong (and may
/// be unwritable). The correct location is the app sandbox's `files`
/// dir, which Tauri/the NDK expose to the process. We read it from the
/// environment the Android wrapper sets, falling back to the conventional
/// `/data/data/<pkg>/files` path derived from the cargo package metadata.
///
/// (M2 will tighten this to query the `Context.getFilesDir()` via the
/// Tauri Android plugin handle; for the M1 shell the env/derived path is
/// sufficient and keeps this layer JNI-free.)
fn android_profile_dir(profile: &str) -> anyhow::Result<PathBuf> {
    // Tauri/Android set TMPDIR to the app-private cache dir; its parent
    // is the sandbox root that also contains `files/`. Prefer an explicit
    // override if present.
    let base = std::env::var_os("ME55_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("TMPDIR").map(|tmp| {
                // TMPDIR is typically <sandbox>/cache; sibling `files`
                // is the durable app-private store.
                PathBuf::from(tmp)
                    .parent()
                    .map(|p| p.join("files"))
                    .unwrap_or_else(|| PathBuf::from("/data/local/tmp"))
            })
        })
        .unwrap_or_else(|| PathBuf::from("/data/local/tmp"));

    let dir = base.join("ME55").join(profile);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}
