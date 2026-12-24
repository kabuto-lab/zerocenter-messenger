//! Android (Tauri 2 mobile) entry point and process node coordinator bridge.
//!
//! Gated behind `cfg(mobile)` + `feature = "gui"`. One process-owned Tokio
//! runtime and [`NodeCoordinator`] serve both the Tauri Activity and the
//! foreground Service. JNI installs the Application context so Keystore and
//! `getFilesDir()` work after Activity death / cold Service restart.

use crate::core::{
    Config, GuiEvent, Identity, NodeCommand, NodeCoordinator, P2PNode, ProfileLock, RuntimePhase,
    WorkerFactory,
};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tracing::{error, info, warn};
use crate::core::transport_settings::{TransportControl, TransportSettings};

/// Visible Activity lease token. Service uses [`SERVICE_OWNER_TOKEN`] (0).
pub const ACTIVITY_OWNER_TOKEN: u64 = 1;

static PROCESS_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static COORDINATOR: OnceLock<NodeCoordinator> = OnceLock::new();
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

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

    // Bridge broadcast → mpsc for the existing Tauri GuiEvent forwarder.
    let (gui_tx, gui_event_rx) = mpsc::channel::<GuiEvent>(64);
    let mut events = coordinator.subscribe();
    let handle = process_runtime().handle().clone();
    handle.spawn(async move {
        loop {
            let event = tokio::select! {
                _ = gui_tx.closed() => break,
                event = events.recv() => event,
            };
            match event {
                Ok(ev) => {
                    if gui_tx.send(ev).await.is_err() {
                        break;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Bounded overflow: UI must resync from DB (P17). Keep listening.
                    warn!("ME55 GUI event broadcast lagged; UI should resync");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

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
        if let Err(e) = coordinator.acquire(ACTIVITY_OWNER_TOKEN) {
            error!("ME55 Activity lease failed after context ready: {e:#}");
        }
    };

    if let Err(e) = crate::gui::build_app::<tauri::Wry, _>(cmd_tx, gui_event_rx, on_ready, Some(transport_control))
        .run(tauri::generate_context!())
    {
        error!("tauri mobile runtime error: {e}");
    }

    // Activity is leaving; Service may keep the node via token 0.
    if let Some(c) = COORDINATOR.get() {
        c.release(ACTIVITY_OWNER_TOKEN);
    }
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
            match setup_and_run_node(cmd_rx, gui_tx, ready).await {
                Ok(()) => Ok(()),
                Err(e) => {
                    let msg = format!("{e:#}");
                    if let Ok(mut slot) = LAST_ERROR.lock() {
                        *slot = Some(msg.clone());
                    }
                    error!("ME55 node worker failed: {msg}");
                    Err(e)
                }
            }
        })
    });

    let observer = Arc::new(|event: &GuiEvent, _visible: bool| {
        // Process-owned notification consumer (independent of Activity count).
        match event {
            GuiEvent::DmReceived { .. } => {
                // Lock-screen / shade: generic text only (P16 privacy).
                crate::gui::android_notify::post_message_notification("ME55", "New message");
            }
            GuiEvent::GroupMessageReceived { .. } => {
                crate::gui::android_notify::post_message_notification("ME55", "New group message");
            }
            // Progress of our own recording is not a notification.
            GuiEvent::VoiceProgress { .. } => {}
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

    info!("Starting ME55 (Android)");
    info!("Profile: {profile}");
    info!("Data directory: {profile_dir:?}");

    let identity = Identity::load_or_create(&profile_lock)?;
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
    info!("Resolved Android profile dir via Application.getFilesDir: {dir:?}");
    std::fs::create_dir_all(&dir)
        .map_err(|e| anyhow::anyhow!("create_dir_all({dir:?}) failed: {e}"))?;
    Ok(dir)
}

/// Snapshot for Kotlin persistent notification / diagnostics (no secrets).
#[derive(Clone, Debug, serde::Serialize)]
pub struct MobileRuntimeSnapshot {
    pub phase: RuntimePhase,
    pub generation: u64,
    pub error_code: Option<&'static str>,
    pub error_reason: Option<&'static str>,
    pub last_error: Option<String>,
}

fn snapshot() -> MobileRuntimeSnapshot {
    let (phase, generation, error_code, error_reason) = COORDINATOR
        .get()
        .map(|c| {
            let s = c.status();
            (s.phase, s.generation, s.error_code, s.error_reason)
        })
        .unwrap_or((RuntimePhase::Stopped, 0, Some("not_started"), None));
    let last_error = LAST_ERROR.lock().ok().and_then(|g| g.clone());
    MobileRuntimeSnapshot {
        phase,
        generation,
        error_code,
        error_reason,
        last_error,
    }
}

/// UI/Tauri: install context if needed and (re)acquire the Activity lease so a
/// Failed/Stopped generation can start again after Keystore becomes reachable.
pub fn ensure_activity_lease() -> anyhow::Result<MobileRuntimeSnapshot> {
    init_logging();
    if !crate::android_ctx::is_installed() {
        crate::android_ctx::install_from_tao_activity().map_err(|e| {
            anyhow::anyhow!("Android application context unavailable: {e:#}")
        })?;
    }
    let coordinator = ensure_coordinator()?;
    coordinator.acquire(ACTIVITY_OWNER_TOKEN)?;
    // Give Starting a bounded chance to reach Running before the UI snapshots.
    let _ = process_runtime().handle().block_on(async {
        coordinator
            .wait_phase(RuntimePhase::Running, Duration::from_secs(45))
            .await
    });
    let snap = snapshot();
    if snap.phase == RuntimePhase::Failed {
        let detail = snap
            .last_error
            .clone()
            .or_else(|| snap.error_code.map(|c| c.to_string()))
            .unwrap_or_else(|| "node_failed".into());
        anyhow::bail!("node failed: {detail}");
    }
    Ok(snap)
}

/// UI/Tauri diagnostics that do not require a Running node command channel.
pub fn runtime_snapshot() -> MobileRuntimeSnapshot {
    snapshot()
}

// ─── JNI surface for Kotlin NodeRuntime / ME55Service ─────────────────────

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeInstallContext<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    context: jni::objects::JObject<'local>,
) {
    init_logging();
    if let Err(e) = crate::android_ctx::install(&mut env, &context) {
        error!("nativeInstallContext failed: {e:#}");
        let _ = env.throw_new("java/lang/IllegalStateException", format!("{e:#}"));
    }
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeAcquire<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    token: jni::sys::jlong,
) {
    init_logging();
    match ensure_coordinator() {
        Ok(c) => {
            if let Err(e) = c.acquire(token as u64) {
                error!("nativeAcquire({token}) failed: {e:#}");
                let _ = env.throw_new("java/lang/IllegalStateException", format!("{e:#}"));
            }
        }
        Err(e) => {
            error!("nativeAcquire coordinator: {e:#}");
            let _ = env.throw_new("java/lang/IllegalStateException", format!("{e:#}"));
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeRelease<'local>(
    _env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    token: jni::sys::jlong,
) {
    if let Some(c) = COORDINATOR.get() {
        c.release(token as u64);
    }
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeStatusJson<'local>(
    env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
) -> jni::objects::JString<'local> {
    let json = serde_json::to_string(&snapshot()).unwrap_or_else(|_| {
        "{\"phase\":\"failed\",\"generation\":0,\"error_code\":\"status_encode\"}".into()
    });
    env.new_string(json)
        .unwrap_or_else(|_| env.new_string("{}").expect("empty jstring"))
}

#[no_mangle]
pub extern "system" fn Java_network_me55_app_NodeRuntime_nativeWaitRunning<'local>(
    mut env: jni::JNIEnv<'local>,
    _class: jni::objects::JClass<'local>,
    timeout_ms: jni::sys::jlong,
) -> jni::sys::jboolean {
    let Ok(c) = ensure_coordinator() else {
        return jni::sys::JNI_FALSE;
    };
    let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
    let ok = process_runtime()
        .handle()
        .block_on(async { c.wait_phase(RuntimePhase::Running, timeout).await.is_ok() });
    if ok {
        jni::sys::JNI_TRUE
    } else {
        let s = snapshot();
        if s.phase == RuntimePhase::Failed {
            let msg = s
                .last_error
                .or_else(|| s.error_code.map(|c| c.to_string()))
                .unwrap_or_else(|| "node_failed".into());
            let _ = env.throw_new("java/lang/IllegalStateException", msg);
        }
        jni::sys::JNI_FALSE
    }
}
