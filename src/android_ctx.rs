//! Process-owned Android application context for Keystore, files dir, and Service.
//!
//! Holds a [`jni::JavaVM`] pointer and a **GlobalRef to the Application
//! context** (`Context.getApplicationContext()`), never a long-lived Activity
//! GlobalRef. Activity may die; the Application context does not.
//!
//! Populated either by Kotlin [`NodeRuntime.nativeInstallContext`] before the
//! node starts, or opportunistically from tao's Activity handle by calling
//! [`install_from_tao_activity`] once the webview Activity is live.

use anyhow::{anyhow, Context as _, Result};
use jni::objects::{GlobalRef, JObject, JString};
use jni::{JNIEnv, JavaVM};
use std::path::PathBuf;
use std::sync::Mutex;

struct Installed {
    vm: JavaVM,
    /// Application context GlobalRef (not Activity).
    app: GlobalRef,
}

static INSTALLED: Mutex<Option<Installed>> = Mutex::new(None);

/// True when an application context has been installed for this process.
pub fn is_installed() -> bool {
    INSTALLED.lock().map(|g| g.is_some()).unwrap_or(false)
}

/// Install from a JNI local `Context` reference. Always stores
/// `context.getApplicationContext()` so a later Activity death is safe.
pub fn install(env: &mut JNIEnv, context: &JObject) -> Result<()> {
    if context.is_null() {
        return Err(anyhow!("Android Context is null"));
    }
    clear_pending(env)?;

    let app_local = env
        .call_method(
            context,
            "getApplicationContext",
            "()Landroid/content/Context;",
            &[],
        )
        .and_then(|v| v.l())
        .context("Context.getApplicationContext()")?;
    if app_local.is_null() {
        return Err(anyhow!("getApplicationContext() returned null"));
    }
    clear_pending(env)?;

    let app = env
        .new_global_ref(&app_local)
        .context("GlobalRef(application context)")?;
    // SAFETY: JNIEnv::get_java_vm returns the process JavaVM.
    let vm = env.get_java_vm().context("JNIEnv::get_java_vm")?;

    let mut slot = INSTALLED
        .lock()
        .map_err(|_| anyhow!("android context mutex poisoned"))?;
    *slot = Some(Installed { vm, app });
    Ok(())
}

/// If our process store is empty, adopt tao's Activity context **once** and
/// immediately promote it to Application context. Never keeps the Activity
/// ref in [`INSTALLED`].
pub fn install_from_tao_activity() -> Result<()> {
    if is_installed() {
        return Ok(());
    }
    use tauri::tao::platform::android::prelude::main_android_context;
    let ctx = main_android_context()
        .ok_or_else(|| anyhow!("tao has not published the Android context yet"))?;
    // SAFETY: tao's JavaVM pointer is valid for the process lifetime.
    let vm = unsafe { JavaVM::from_raw(ctx.java_vm.cast()) }.context("adopt JavaVM from tao")?;
    let mut env = vm
        .attach_current_thread()
        .context("attach JNIEnv for application-context install")?;
    // SAFETY: tao's jobject is an Activity GlobalRef for now; we only use it
    // to call getApplicationContext() and do not store it.
    let activity = unsafe { JObject::from_raw(ctx.context_jobject.cast()) };
    install(&mut env, &activity)
}

/// Run `f` with an attached JNIEnv and the Application context.
pub fn with_application<R, F>(f: F) -> Result<R>
where
    F: FnOnce(&mut JNIEnv, &JObject) -> Result<R>,
{
    let guard = INSTALLED
        .lock()
        .map_err(|_| anyhow!("android context mutex poisoned"))?;
    let installed = guard
        .as_ref()
        .ok_or_else(|| anyhow!("Android application context is not installed"))?;
    let mut env = installed
        .vm
        .attach_current_thread()
        .context("attach JNIEnv to current thread")?;
    let app = installed.app.as_obj();
    if app.is_null() {
        return Err(anyhow!("stored application context is null"));
    }
    let out = f(&mut env, app);
    clear_pending(&mut env)?;
    out
}

/// `Context.getFilesDir().getAbsolutePath()` from the Application context.
pub fn files_dir() -> Result<PathBuf> {
    with_application(|env, app| {
        let file = env
            .call_method(app, "getFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        if file.is_null() {
            return Err(anyhow!("Context.getFilesDir() returned null"));
        }
        let path_obj = env
            .call_method(&file, "getAbsolutePath", "()Ljava/lang/String;", &[])?
            .l()?;
        let path: String = env.get_string(&JString::from(path_obj))?.into();
        clear_pending(env)?;
        Ok(PathBuf::from(path))
    })
}

fn clear_pending(env: &mut JNIEnv) -> Result<()> {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
        return Err(anyhow!("pending Java exception in android_ctx"));
    }
    Ok(())
}
