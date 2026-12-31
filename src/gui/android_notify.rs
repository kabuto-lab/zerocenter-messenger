//! Android inbound-message system notifications.
//!
//! The node runs without a visible Activity (foreground `ME55Service` or the
//! periodic `CatchUpWorker`), so a decrypted message is announced by the
//! system. Text, channel, privacy and the way back into the right chat live in
//! `MessageNotifications.kt`; this is only the call into it.
//!
//! `chat` is the key the page uses: `d:<PeerId>` or `g:<group id>`. It never
//! reaches the visible text.

/// Best effort: a failed notification must never take down the node.
#[cfg(all(target_os = "android", feature = "gui"))]
pub fn post_message_notification(chat: &str) {
    if let Err(e) = call("MessageNotifications", "post", chat, None) {
        tracing::warn!("failed to post Android message notification: {e:#}");
    }
}

/// A voice message came while the page is not on screen. `VoiceAloud.kt` decides
/// whether to play it: only for contacts the user has turned it on for.
#[cfg(all(target_os = "android", feature = "gui"))]
pub fn play_voice_aloud(peer: &str, voice_id: i64) {
    if let Err(e) = call("VoiceAloud", "receive", peer, Some(voice_id)) {
        tracing::warn!("failed to hand a voice message to Android: {e:#}");
    }
}

/// No-op elsewhere, so that the desktop build needs no `cfg` at call sites.
#[cfg(not(all(target_os = "android", feature = "gui")))]
#[allow(dead_code)]
pub fn post_message_notification(_chat: &str) {}

#[cfg(all(target_os = "android", feature = "gui"))]
fn call(class: &str, method: &str, text: &str, id: Option<i64>) -> anyhow::Result<()> {
    use jni::objects::{JClass, JObject, JValue};

    crate::android_ctx::with_application(|env, context| {
        let result = (|| -> jni::errors::Result<()> {
            // FindClass on a native thread sees only the system class loader.
            let loader = env
                .call_method(context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
                .l()?;
            let name = env.new_string(format!("network.me55.app.{class}"))?;
            let class: JClass = env
                .call_method(
                    &loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&name)],
                )?
                .l()?
                .into();
            let text: JObject = env.new_string(text)?.into();
            let mut args = vec![JValue::Object(context), JValue::Object(&text)];
            let signature = if let Some(id) = id {
                args.push(JValue::Long(id));
                "(Landroid/content/Context;Ljava/lang/String;J)V"
            } else {
                "(Landroid/content/Context;Ljava/lang/String;)V"
            };
            env.call_static_method(class, method, signature, &args)?;
            Ok(())
        })();
        if env.exception_check().unwrap_or(false) {
            // Prints to logcat; our Kotlin puts no contact into exceptions.
            let _ = env.exception_describe();
            let _ = env.exception_clear();
        }
        Ok(result?)
    })
}
