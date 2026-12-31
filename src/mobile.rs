//! Android (Tauri 2 mobile) entry point and process node coordinator bridge.
//!
//! Gated behind `cfg(mobile)` + `feature = "gui"`. One process-owned Tokio
//! runtime and [`NodeCoordinator`] serve both the Tauri Activity and the
//! foreground Service. JNI installs the Application context so Keystore and
//! `getFilesDir()` work after Activity death / cold Service restart.

use crate::android_ui_host::UiHost;
use crate::core::transport_settings::{TransportControl, TransportSettings};
use crate::core::{
    Config, GuiEvent, Identity, NodeCommand, NodeCoordinator, P2PNode, ProfileLock, RuntimePhase,
    RuntimeStatus, WorkerFactory,
};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tauri::Manager;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};

/// Visible Activity lease token. The Service uses `SERVICE_OWNER_TOKEN` (0) and
/// the periodic background check has its own one in `NodeRuntime.kt`.
pub const ACTIVITY_OWNER_TOKEN: u64 = 1;

/// Label of the only window, the one `capabilities/default.json` names.
const WINDOW_LABEL: &str = "main";

/// Test builds only: `none`, or the multiaddr of a local node that is the only
/// bootstrap, relay and keeper. Release builds must not set the variable.
const LAB_NODE: Option<&str> = option_env!("ME55_ANDROID_LAB_NODE");

static PROCESS_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static COORDINATOR: OnceLock<NodeCoordinator> = OnceLock::new();
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();
static WINDOW_CONFIG: OnceLock<tauri::utils::config::WindowConfig> = OnceLock::new();
static UI_HOST: Mutex<Option<UiHost>> = Mutex::new(None);
static UI_HOST_CHANGED: Condvar = Condvar::new();
/// Follows onStart/onStop. Late UI calls must not take a lease back after the
/// application has left the screen: nothing would release it again.
static UI_VISIBLE: Mutex<bool> = Mutex::new(false);

/// Tauri Android mobile entry point.
#[tauri::mobile_entry_point]
pub fn mobile_entry_point() {
    init_logging();
    let coordinator = match ensure_coordinator() {
        Ok(c) => c,
        Err(e) => {
            error!("ME55 process coordinator failed: {e:#}");
            return;
        }
    };

    // Do NOT acquire here: Tauri calls this from Activity create before Kotlin
    // can install Application context. Starting the worker early fails
    // getFilesDir/Keystore and leaves the UI permanently "node unavailable".

    let cmd_tx = coordinator.commands.clone();
    let transport_control = TransportControl::new(
        || android_profile_dir("main"), coordinator.clone(), None,
    );
    let on_ready = move || {
        // Prefer Kotlin-installed Application context; fall back to tao Activity.
        if !crate::android_ctx::is_installed() {
            if let Err(e) = crate::android_ctx::install_from_tao_activity() {
                error!("application context unavailable at Tauri ready: {e:#}");
                return;
            }
        }
        if let Err(e) = acquire_if_visible(coordinator) {
            error!("ME55 Activity lease failed after context ready: {e:#}");
        }
    };

    // Tauri must not create the window by itself: it belongs to an Activity,
    // and there can be several of those, one after another, in one process.
    let mut context = tauri::generate_context!();
    if let Some(window) = std::mem::take(&mut context.config_mut().app.windows).into_iter().next() {
        let _ = WINDOW_CONFIG.set(window);
    }
    // `build_app` ends its own event forwarder together with the window. Here
    // the next window needs the events too, see `forward_events`.
    let (_, no_events) = mpsc::channel::<GuiEvent>(1);
    let app = match crate::gui::build_app::<tauri::Wry, _>(cmd_tx, no_events, on_ready, Some(transport_control))
        .build(context)
    {
        Ok(app) => app,
        Err(e) => {
            error!("tauri mobile runtime error: {e}");
            return;
        }
    };
    let _ = APP.set(app.handle().clone());
    process_runtime().handle().spawn(forward_events(app.handle().clone(), coordinator.subscribe()));

    app.run(|app, event| match event {
        tauri::RunEvent::Ready => {
            ui_host(UiHost::loop_ready);
            attach_window(app);
        }
        // HC08-L01: tao ends the process with exit() when the loop stops, taking
        // the Service, the node and a freshly opened Activity with it.
        tauri::RunEvent::ExitRequested { code: None, api, .. } => {
            api.prevent_exit();
            ui_host(UiHost::window_closed);
            attach_window(app);
        }
        _ => {}
    });
}

fn lock_ui_host() -> MutexGuard<'static, Option<UiHost>> {
    UI_HOST.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn ui_host<T>(change: impl FnOnce(&mut UiHost) -> T) -> T {
    let result = change(lock_ui_host().get_or_insert_with(UiHost::default));
    UI_HOST_CHANGED.notify_all();
    result
}

/// Event loop thread only. Gives the window to the current Activity, if it is
/// time to; otherwise does nothing and is called again on the next change.
fn attach_window(app: &tauri::AppHandle) {
    while let Some(id) = ui_host(UiHost::begin_build) {
        let result = build_window(app);
        ui_host(|host| host.built(result.is_ok()));
        match result {
            Ok(()) => info!("UI window attached to Activity {id}"),
            Err(e) => error!("UI window for Activity {id} failed: {e:#}"),
        }
    }
}

fn build_window(app: &tauri::AppHandle) -> anyhow::Result<()> {
    let config = WINDOW_CONFIG
        .get()
        .ok_or_else(|| anyhow::anyhow!("tauri.conf.json names no window"))?;
    let window = tauri::WebviewWindowBuilder::from_config(app, config)?.build()?;
    // The runtime only logs a failed creation; a missing window cannot answer.
    window.activity_name()?;
    Ok(())
}

/// Ask the event loop to look at the Activities again.
fn request_attach() {
    if let Some(app) = APP.get() {
        let handle = app.clone();
        if let Err(e) = app.run_on_main_thread(move || attach_window(&handle)) {
            error!("UI event loop unavailable: {e}");
        }
    }
}

/// Before `super.onDestroy()`, on the Android main thread. A script still sent
/// to the page after wry forgot its Activity would panic there, so the window
/// is closed first. Bounded: this thread must never hang.
fn activity_leaving(id: i32) {
    let owns_window = {
        let mut slot = lock_ui_host();
        slot.get_or_insert_with(UiHost::default).leaving(id);
        let (mut slot, timeout) = UI_HOST_CHANGED
            .wait_timeout_while(slot, Duration::from_secs(2), |slot| {
                slot.as_ref().is_some_and(UiHost::is_building)
            })
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if timeout.timed_out() {
            warn!("Activity {id} closes while its window is still being created");
        }
        slot.get_or_insert_with(UiHost::default).leaving(id)
    };
    let (Some(app), true) = (APP.get(), owns_window) else { return };
    if let Some(window) = app.get_webview_window(WINDOW_LABEL) {
        if let Err(e) = window.destroy() {
            warn!("UI window close failed: {e}");
        }
    }
    // Messages run in order: once this one did, the window is closed.
    let (done, wait) = std::sync::mpsc::channel();
    let _ = app.run_on_main_thread(move || { let _ = done.send(()); });
    if wait.recv_timeout(Duration::from_secs(1)).is_err() {
        warn!("UI event loop did not confirm the closed window in time");
    }
}

/// Node events for the page, for every window of this process in turn.
async fn forward_events(
    app: tauri::AppHandle,
    mut events: tokio::sync::broadcast::Receiver<GuiEvent>,
) {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        match events.recv().await {
            Ok(event) => crate::gui::emit_event(&app, event),
            Err(RecvError::Lagged(_)) => {
                // Bounded overflow: the page resyncs from the DB by revision.
                warn!("ME55 GUI event broadcast lagged; UI should resync");
                continue;
            }
            Err(RecvError::Closed) => break,
        }
    }
}

fn set_ui_visible(coordinator: &NodeCoordinator, visible: bool) -> anyhow::Result<()> {
    let mut slot = UI_VISIBLE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = visible;
    if visible {
        coordinator.acquire(ACTIVITY_OWNER_TOKEN)
    } else {
        coordinator.release(ACTIVITY_OWNER_TOKEN);
        Ok(())
    }
}

fn acquire_if_visible(coordinator: &NodeCoordinator) -> anyhow::Result<bool> {
    let visible = UI_VISIBLE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if *visible {
        coordinator.acquire(ACTIVITY_OWNER_TOKEN)?;
    }
    Ok(*visible)
}

fn ui_visible() -> bool {
    *UI_VISIBLE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(false)
        .try_init();
}

fn process_runtime() -> &'static tokio::runtime::Runtime {
    PROCESS_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("me55-mobile")
            .build()
            .expect("failed to build Tokio runtime for ME55 mobile")
    })
}

fn ensure_coordinator() -> anyhow::Result<&'static NodeCoordinator> {
    // Activity and Service may enter concurrently. Tauri's runtime setter may
    // run exactly once, together with construction of the process coordinator.
    Ok(COORDINATOR.get_or_init(|| {
    let runtime = process_runtime();
    tauri::async_runtime::set(runtime.handle().clone());

    let factory: WorkerFactory = Arc::new(|cmd_rx, gui_tx, ready| {
        Box::pin(async move {
            let result = setup_and_run_node(cmd_rx, gui_tx, ready).await;
            if let Err(e) = &result {
                // Only here. Everything the UI, the notification or a Java
                // exception gets is a code: this text can carry a path.
                error!("ME55 node worker failed: {e:#}");
            }
            result
        })
    });

    let observer = Arc::new(|event: &GuiEvent, _visible: bool| {
        // Process-owned notification consumer (independent of Activity count).
        // The page shows new messages itself while it is on screen.
        if ui_visible() {
            return;
        }
        match event {
            GuiEvent::DmReceived { peer } => {
                crate::gui::android_notify::post_message_notification(&format!("d:{peer}"));
            }
            GuiEvent::GroupMessageReceived { group_id, .. } => {
                crate::gui::android_notify::post_message_notification(&format!("g:{group_id}"));
            }
            // Progress of our own recording is not a notification.
            GuiEvent::VoiceProgress { .. } => {}
            GuiEvent::VoiceReceived { peer, voice_id } => {
                crate::gui::android_notify::play_voice_aloud(peer, *voice_id);
            }
        }
    });

    NodeCoordinator::new(runtime.handle(), factory, observer)
    }))
}

async fn setup_and_run_node(
    cmd_rx: mpsc::Receiver<NodeCommand>,
    gui_tx: mpsc::Sender<GuiEvent>,
    ready: oneshot::Sender<()>,
) -> anyhow::Result<()> {
    // Blocking wait belongs off the async worker until context/Keystore JNI is up.
    // Same clean profile name as Windows `start-me55-new-ui.bat`. Avoid the
    // legacy on-device "default" tree if a prior install left an unreadable DEK.
    let profile = "main".to_string();
    let profile_dir = tokio::task::spawn_blocking({
        let profile = profile.clone();
        move || wait_android_profile_dir(&profile)
    })
    .await
    .map_err(|e| anyhow::anyhow!("profile dir worker join: {e}"))??;
    let profile_lock = ProfileLock::acquire(&profile_dir)?;
    let profile_dir = profile_lock.directory().to_path_buf();

    let build = crate::update::build_info();
    info!("Starting ME55 (Android) {build:?}");
    info!("Profile: {profile}");
    info!("Data directory: {profile_dir:?}");

    // Off the async threads: the Keystore can take its time.
    let (identity, profile_lock) = tokio::task::spawn_blocking(move || {
        Identity::open_profile(&profile_lock, true).map(|identity| (identity, profile_lock))
    })
    .await
    .map_err(|e| anyhow::anyhow!("identity worker join: {e}"))??;
    info!("Peer ID: {}", identity.peer_id());

    let dek_handle = tokio::task::spawn_blocking({
        let profile = profile.clone();
        let profile_dir = profile_dir.clone();
        move || {
            crate::crypto::keyring::load_or_create_dek(
                &profile,
                &profile_dir,
                /* allow_ephemeral = */ false,
            )
        }
    })
    .await
    .map_err(|e| anyhow::anyhow!("DEK worker join: {e}"))??;
    let dek = dek_handle.dek;

    let settings = TransportSettings::load(&profile_dir)?;
    let mut config = Config {
        profile: profile.clone(),
        data_dir: profile_dir,
        ..Config::default()
    };
    settings.apply_to_config(&mut config)?;
    if let Some(node) = LAB_NODE {
        warn!("LAB BUILD: public servers are off, local node: {node}");
        config.use_default_bootstraps = false;
        if node != "none" {
            config.bootstrap_nodes = vec![node.into()];
            config.relay_addrs = vec![node.into()];
            config.mailbox_keepers = vec![node.into()];
        }
    }

    let mut node = P2PNode::new(config, identity, dek, dek_handle.source, profile_lock).await?;
    node.set_gui_event_sender(gui_tx);
    node.start().await?;

    // Node is ready for commands only after listen/bootstrap start committed.
    let _ = ready.send(());

    P2PNode::run_with_commands(node, cmd_rx).await
}

fn wait_android_profile_dir(profile: &str) -> anyhow::Result<PathBuf> {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut last = None;
    loop {
        if !crate::android_ctx::is_installed() {
            let _ = crate::android_ctx::install_from_tao_activity();
        }
        match android_profile_dir(profile) {
            Ok(dir) => return Ok(dir),
            Err(e) => {
                last = Some(e);
                if std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("Android profile dir unavailable")))
}

fn android_profile_dir(profile: &str) -> anyhow::Result<PathBuf> {
    // Fail closed: never fall back to /data/local/tmp (opens a different
    // "profile" and can orphan Keystore-bound data).
    let base = crate::android_ctx::files_dir().map_err(|e| {
        anyhow::anyhow!(
            "Android application files dir unavailable ({e:#}); cannot open profile safely"
        )
    })?;
    let dir = base.join("ME55").join(profile);
    // The caller may show this error, so it does not name the directory.
    std::fs::create_dir_all(&dir)
        .map_err(|e| anyhow::Error::new(e).context("profile directory cannot be created"))?;
    Ok(dir)
}

/// Snapshot for the UI and Kotlin. Codes only, never the text of an error.
#[derive(Clone, Debug, serde::Serialize)]
pub struct MobileRuntimeSnapshot {
    pub phase: RuntimePhase,
    pub generation: u64,
    pub error_code: Option<&'static str>,
    pub error_reason: Option<&'static str>,
}

impl From<RuntimeStatus> for MobileRuntimeSnapshot {
    fn from(s: RuntimeStatus) -> Self {
        Self {
            phase: s.phase,
            generation: s.generation,
            error_code: s.error_code,
            error_reason: s.error_reason,
        }
    }
}

impl MobileRuntimeSnapshot {
    /// The most specific code the page has a text for.
    fn failure(&self) -> &'static str {
        self.error_reason
            .filter(|reason| *reason != crate::core::start_failure::UNKNOWN)
            .or(self.error_code)
            .unwrap_or("node_failed")
    }
}

fn snapshot() -> MobileRuntimeSnapshot {
    match COORDINATOR.get() {
        Some(c) => c.status().into(),
        None => MobileRuntimeSnapshot {
            phase: RuntimePhase::Stopped,
            generation: 0,
            error_code: Some("not_started"),
            error_reason: None,
        },
    }
}

/// Wait for the outcome of an acquire made after `before` was read. A failure
/// left over from an earlier generation is not an answer.
fn wait_started(c: &NodeCoordinator, before: &RuntimeStatus, timeout: Duration) -> MobileRuntimeSnapshot {
    let mut status = c.subscribe_status();
    process_runtime().handle().block_on(async {
        let _ = tokio::time::timeout(
            timeout,
            status.wait_for(|now| match now.phase {
                RuntimePhase::Running => true,
                RuntimePhase::Failed => {
                    before.phase != RuntimePhase::Failed || now.generation != before.generation
                }
                _ => false,
            }),
        )
        .await;
    });
    c.status().into()
}

/// UI/Tauri: install context if needed and (re)acquire the Activity lease so a
/// Failed/Stopped generation can start again after Keystore becomes reachable.
pub fn ensure_activity_lease() -> anyhow::Result<MobileRuntimeSnapshot> {
    init_logging();
    if !crate::android_ctx::is_installed() {
        if let Err(e) = crate::android_ctx::install_from_tao_activity() {
            error!("Android application context unavailable: {e:#}");
            anyhow::bail!("not_started");
        }
    }
    let coordinator = ensure_coordinator()?;
    let before = coordinator.status();
    if !acquire_if_visible(coordinator)? {
        // A late call of a page that is no longer on screen.
        return Ok(snapshot());
    }
    let snap = wait_started(coordinator, &before, Duration::from_secs(45));
    if snap.phase == RuntimePhase::Failed {
        anyhow::bail!("{}", snap.failure());
    }
    Ok(snap)
}

/// UI/Tauri diagnostics that do not require a Running node command channel.
pub fn runtime_snapshot() -> MobileRuntimeSnapshot {
    snapshot()
}

// ─── JNI surface for Kotlin NodeRuntime ───────────────────────────────────

/// Java sees a code; the cause stays in the log.
fn throw(env: &mut jni::JNIEnv, what: &str, error: &anyhow::Error) {
    error!("{what} failed: {error:#}");
    let _ = env.throw_new("java/lang/IllegalStateException", "node_failed");
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeInstallContext<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    context: jni::objects::JObject<'local>,
) {
    init_logging();
    if let Err(e) = crate::android_ctx::install(&mut env, &context) {
        throw(&mut env, "nativeInstallContext", &e);
    }
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeAcquire<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    token: jni::sys::jlong,
) {
    init_logging();
    let token = token as u64;
    let result = ensure_coordinator().and_then(|c| {
        if token == ACTIVITY_OWNER_TOKEN { set_ui_visible(c, true) } else { c.acquire(token) }
    });
    if let Err(e) = result {
        throw(&mut env, "nativeAcquire", &e);
    }
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeRelease<'local>(
    _env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    token: jni::sys::jlong,
) {
    if let Some(c) = COORDINATOR.get() {
        if token as u64 == ACTIVITY_OWNER_TOKEN {
            let _ = set_ui_visible(c, false);
        } else {
            c.release(token as u64);
        }
    }
}

/// Acquire and wait for the node. Blocks, so never on the Android main thread.
#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeAcquireAndWait<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    token: jni::sys::jlong,
    timeout_ms: jni::sys::jlong,
) -> jni::sys::jboolean {
    init_logging();
    let result = ensure_coordinator().and_then(|c| {
        let before = c.status();
        c.acquire(token as u64)?;
        Ok(wait_started(c, &before, Duration::from_millis(timeout_ms.max(0) as u64)))
    });
    match result {
        Ok(snap) => (snap.phase == RuntimePhase::Running).into(),
        Err(e) => {
            throw(&mut env, "nativeAcquireAndWait", &e);
            jni::sys::JNI_FALSE
        }
    }
}

fn new_jstring<'local>(env: &jni::JNIEnv<'local>, text: &str) -> jni::objects::JString<'local> {
    env.new_string(text).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeStatusJson<'local>(
    env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
) -> jni::objects::JString<'local> {
    new_jstring(&env, &serde_json::to_string(&snapshot()).unwrap_or_default())
}

/// `<connected peers> <revision of stored data>`, empty when the node does not
/// answer. Blocks, so never on the Android main thread.
#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeNetworkStatus<'local>(
    env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
) -> jni::objects::JString<'local> {
    let status = COORDINATOR.get().and_then(|c| {
        process_runtime().handle().block_on(async {
            let (tx, rx) = oneshot::channel();
            c.send_command(NodeCommand::QueryStatus(tx)).await.ok()?;
            tokio::time::timeout(Duration::from_secs(5), rx).await.ok()?.ok()
        })
    });
    let text = status.map(|s| format!("{} {}", s.connected_peers, s.ui_revision));
    new_jstring(&env, &text.unwrap_or_default())
}

/// A received recording for `VoiceAloud.kt`, null when there is none. Blocks,
/// so never on the Android main thread.
#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeVoice<'local>(
    env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    id: jni::sys::jlong,
) -> jni::objects::JByteArray<'local> {
    let blob = COORDINATOR.get().and_then(|c| {
        process_runtime().handle().block_on(async {
            let (tx, rx) = oneshot::channel();
            c.send_command(NodeCommand::QueryVoiceBlob(id, tx)).await.ok()?;
            tokio::time::timeout(Duration::from_secs(10), rx).await.ok()?.ok()?.ok()
        })
    });
    blob.and_then(|blob| env.byte_array_from_slice(&blob.bytes).ok()).unwrap_or_default()
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeActivityCreated<'local>(
    _env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    id: jni::sys::jint,
) {
    ui_host(|host| host.created(id));
    request_attach();
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeActivityLeaving<'local>(
    _env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    id: jni::sys::jint,
) {
    activity_leaving(id);
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeActivityGone<'local>(
    _env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    id: jni::sys::jint,
) {
    // wry finds the page handlers by the window label and clears those of this
    // Activity with a message that `super.onDestroy()` has just queued. A window
    // built before that would lose its own handlers and show "Webpage not
    // available", so the all-clear comes through the same queue. `dispatch`
    // needs a registered Activity: this one still is, until that message runs.
    let wry_is_running = APP.get().is_some();
    ui_host(|host| {
        if wry_is_running {
            host.cleanup_started();
        }
        host.gone(id);
    });
    if wry_is_running {
        tauri::wry::prelude::dispatch(|_, _, _| {
            ui_host(UiHost::cleanup_finished);
            request_attach();
        });
    }
}
