//! What the "О программе" screen may state about this build.

#[derive(Debug, Clone, serde::Serialize)]
pub struct AppInfo {
    pub version: &'static str,
    /// Set by the release build through these variables; a developer build
    /// leaves them out and the screen says so instead of guessing.
    pub source_id: Option<&'static str>,
    pub build_date: Option<&'static str>,
    pub platform: &'static str,
    /// The application itself can post system notifications.
    pub notifications: bool,
}

impl AppInfo {
    pub fn current(notifications: bool) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            source_id: option_env!("ME55_SOURCE_ID"),
            build_date: option_env!("ME55_BUILD_DATE"),
            platform: std::env::consts::OS,
            notifications,
        }
    }
}
