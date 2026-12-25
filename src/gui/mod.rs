mod app;
// Android inbound-message system notifications (M5). The module compiles on
// every target (it exposes a no-op stub off-Android) so the forwarder call
// site in `app.rs` needs no `cfg`; the JNI body inside is Android+gui gated.
pub(crate) mod android_notify;
mod backup_ipc;
#[cfg(windows)]
pub(crate) mod old_profile;
pub(crate) mod windows_notify;

#[cfg(all(mobile, feature = "gui"))]
pub(crate) use app::emit_event;
pub use app::{build_app, run, run_with_transport};
