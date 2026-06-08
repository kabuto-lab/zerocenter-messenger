//! Android inbound-message system notifications (M5).
//!
//! When a DM (or group message) is decrypted while the UI is backgrounded,
//! the node still runs (the foreground `ME55Service` pins the process), but
//! the webview is not visible — so we surface the event as a real Android
//! system notification via `NotificationManager`.
//!
//! ## Why JNI here (not Kotlin)
//! The node + `GuiEvent` forwarder live in the Activity process on a leaked
//! tokio runtime (see `src/mobile.rs`). The forwarder is the single point
//! that already sees every `GuiEvent::DmReceived`, so posting the
//! notification straight from Rust keeps the wiring local and avoids a
//! second IPC hop into the Service. We reach the JavaVM + Activity `Context`
//! exactly the way the Keystore backend does: tao's
//! `main_android_context()` (NOT `ndk_context`, which Tauri never
//! initializes). See `crate::crypto::keyring` for the proven pattern.
//!
//! ## Gating
//! Everything here is `cfg(all(target_os = "android", feature = "gui"))`;
//! a desktop build never compiles any of it. The public entry point
//! [`post_message_notification`] is a no-op stub off-Android so the
//! forwarder call site needs no `cfg`.
//!
//! The notification *channel* (`ME55_MSG_CHANNEL_ID`) is created on the
//! Kotlin side in `ME55Service`; this code only posts into it. Posting to a
//! not-yet-created channel is a silent no-op on API 26+, so creating the
//! channel in the Service (which starts in `MainActivity.onCreate`, before
//! any DM can arrive) is sufficient.

/// Notification channel id for inbound-message alerts. MUST match the id
/// `ME55Service` creates on the Kotlin side.
#[cfg(all(target_os = "android", feature = "gui"))]
pub const MSG_CHANNEL_ID: &str = "me55_messages";

/// Post a system notification for an inbound message.
///
/// `title` is the headline (e.g. "New message"); `body` the preview line
/// (e.g. the sender's PeerId). Best-effort: any JNI error is logged and
/// swallowed — a failed notification must never take down the node.
///
/// Off-Android this is a no-op so the call site stays `cfg`-free.
#[cfg(all(target_os = "android", feature = "gui"))]
pub fn post_message_notification(title: &str, body: &str) {
    if let Err(e) = android::post(title, body) {
        tracing::warn!("failed to post Android message notification: {e:#}");
    }
}

/// No-op on non-Android targets (and Android-without-`gui`).
#[cfg(not(all(target_os = "android", feature = "gui")))]
pub fn post_message_notification(_title: &str, _body: &str) {}

#[cfg(all(target_os = "android", feature = "gui"))]
mod android {
    use super::MSG_CHANNEL_ID;
    use anyhow::{anyhow, Context, Result};
    use jni::objects::{JObject, JValue};
    use jni::JNIEnv;
    use std::sync::atomic::{AtomicI32, Ordering};

    /// Each notification needs a distinct id or a later post replaces an
    /// earlier one. A monotonically increasing counter keeps separate
    /// inbound messages as separate shade entries.
    static NEXT_NOTIFICATION_ID: AtomicI32 = AtomicI32::new(1000);

    /// Adopt tao's process JavaVM + Activity Context and post a notification
    /// into the `MSG_CHANNEL_ID` channel using `NotificationCompat`-equivalent
    /// raw `Notification.Builder` JNI calls.
    pub fn post(title: &str, body: &str) -> Result<()> {
        use tauri::tao::platform::android::prelude::main_android_context;
        let ctx = main_android_context()
            .ok_or_else(|| anyhow!("tao has not published the Android context yet"))?;

        // SAFETY: the JavaVM pointer tao captured in onActivityCreate is valid
        // for the process lifetime (mirrors `crate::crypto::keyring`).
        let vm = unsafe { jni::JavaVM::from_raw(ctx.java_vm.cast()) }
            .context("failed to adopt the process JavaVM from tao")?;
        let mut env = vm
            .attach_current_thread()
            .context("failed to attach JNIEnv to current thread")?;

        // SAFETY: `context_jobject` is the Activity GlobalRef tao holds for the
        // process lifetime; the Activity is a Context.
        let context = unsafe { JObject::from_raw(ctx.context_jobject.cast()) };
        if context.is_null() {
            return Err(anyhow!("Android Context is null"));
        }

        post_with_context(&mut env, &context, title, body)?;
        Ok(())
    }

    /// Build + post the notification. Uses the channel-aware
    /// `Notification.Builder(Context, String channelId)` ctor (API 26+);
    /// minSdk is 24, so we fall back to the deprecated single-arg ctor on
    /// API < 26 where channels do not exist.
    fn post_with_context(
        env: &mut JNIEnv,
        context: &JObject,
        title: &str,
        body: &str,
    ) -> Result<()> {
        // NotificationManager nm =
        //   (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        let svc_name = env.new_string("notification")?;
        let nm = env
            .call_method(
                context,
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&JObject::from(svc_name))],
            )?
            .l()?;
        if nm.is_null() {
            return Err(anyhow!("getSystemService(notification) returned null"));
        }

        let sdk_int = build_version_sdk_int(env).unwrap_or(24);

        // android.R.drawable.ic_dialog_email (a guaranteed-present system icon)
        // avoids depending on an app drawable that minify/resource-shrink might
        // strip. value 0x010800a6.
        const ICON: i32 = 0x010800a6;

        let j_title = env.new_string(title)?;
        let j_body = env.new_string(body)?;

        // Build the Notification.Builder. API 26+ takes a channel id.
        let builder = if sdk_int >= 26 {
            let j_channel = env.new_string(MSG_CHANNEL_ID)?;
            env.new_object(
                "android/app/Notification$Builder",
                "(Landroid/content/Context;Ljava/lang/String;)V",
                &[
                    JValue::Object(context),
                    JValue::Object(&JObject::from(j_channel)),
                ],
            )?
        } else {
            #[allow(deprecated)]
            env.new_object(
                "android/app/Notification$Builder",
                "(Landroid/content/Context;)V",
                &[JValue::Object(context)],
            )?
        };

        // .setSmallIcon(ICON)
        env.call_method(
            &builder,
            "setSmallIcon",
            "(I)Landroid/app/Notification$Builder;",
            &[JValue::Int(ICON)],
        )?;
        // .setContentTitle(title)
        env.call_method(
            &builder,
            "setContentTitle",
            "(Ljava/lang/CharSequence;)Landroid/app/Notification$Builder;",
            &[JValue::Object(&JObject::from(j_title))],
        )?;
        // .setContentText(body)
        env.call_method(
            &builder,
            "setContentText",
            "(Ljava/lang/CharSequence;)Landroid/app/Notification$Builder;",
            &[JValue::Object(&JObject::from(j_body))],
        )?;
        // .setAutoCancel(true)
        env.call_method(
            &builder,
            "setAutoCancel",
            "(Z)Landroid/app/Notification$Builder;",
            &[JValue::Bool(true as u8)],
        )?;

        // Notification n = builder.build();
        let notification = env
            .call_method(&builder, "build", "()Landroid/app/Notification;", &[])?
            .l()?;

        let id = NEXT_NOTIFICATION_ID.fetch_add(1, Ordering::Relaxed);
        // nm.notify(id, n);
        env.call_method(
            &nm,
            "notify",
            "(ILandroid/app/Notification;)V",
            &[JValue::Int(id), JValue::Object(&notification)],
        )?;

        if env.exception_check()? {
            env.exception_describe().ok();
            env.exception_clear().ok();
            return Err(anyhow!("Java exception while posting notification"));
        }
        Ok(())
    }

    /// Read `android.os.Build.VERSION.SDK_INT` (static int field).
    fn build_version_sdk_int(env: &mut JNIEnv) -> Result<i32> {
        let v = env
            .get_static_field("android/os/Build$VERSION", "SDK_INT", "I")?
            .i()?;
        Ok(v)
    }
}
