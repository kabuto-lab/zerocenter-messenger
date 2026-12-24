//! Small non-secret policy file, independent of identity, DEK and MessageStore.
use super::{Config, NodeCoordinator, RuntimeStatus};
use crate::network::TransportPolicy;
use anyhow::{Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const FILE_NAME: &str = "transport-settings.json";
const MAX_BYTES: usize = 64 * 1024;
fn version_one() -> u32 {
    1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportSettings {
    #[serde(default = "version_one")]
    version: u32,
    /// Missing field/file migrates deterministically to Legacy. Unknown values
    /// fail closed; they must never silently turn a strict profile into Legacy.
    #[serde(default)]
    pub policy: TransportPolicy,
    /// Explicit WSS authorities by role. Empty lists use signed discovery.
    #[serde(default)]
    pub bootstraps: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub mailbox_keepers: Vec<String>,
}

impl Default for TransportSettings {
    fn default() -> Self {
        Self {
            version: 1,
            policy: TransportPolicy::Legacy,
            bootstraps: Vec::new(),
            relays: Vec::new(),
            mailbox_keepers: Vec::new(),
        }
    }
}

impl TransportSettings {
    pub fn load(directory: &Path) -> Result<Self> {
        let file = match File::open(directory.join(FILE_NAME)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => return Err(error).context("open transport settings"),
        };
        let mut bytes = Vec::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .context("read transport settings")?;
        anyhow::ensure!(bytes.len() <= MAX_BYTES, "transport settings exceed 64 KiB");
        let settings: Self =
            serde_json::from_slice(&bytes).context("invalid transport settings")?;
        settings.validate()?;
        Ok(settings)
    }

    /// Pure admission, including in feature-off builds. A settings file cannot
    /// grant a raw, circuit, IP-literal or unauthenticated endpoint authority.
    pub fn validate(&self) -> Result<()> {
        use crate::network::admission::{admit_dial, classify, AddrClass, AdmitOpts};
        use std::collections::HashSet;
        anyhow::ensure!(self.version == 1, "unsupported transport settings version");
        let mut origins = HashSet::new();
        let mut peers = HashSet::new();
        for (role, values) in [
            ("bootstrap", &self.bootstraps),
            ("relay", &self.relays),
            ("mailbox", &self.mailbox_keepers),
        ] {
            anyhow::ensure!(values.len() <= 16, "too many {role} endpoints");
            let mut unique = HashSet::new();
            for value in values {
                anyhow::ensure!(value.len() <= 1024, "{role} endpoint too long");
                let address: libp2p::Multiaddr =
                    value.parse().context("invalid endpoint multiaddr")?;
                admit_dial(TransportPolicy::HttpsOnly, &address, AdmitOpts::default())?;
                let AddrClass::Wss {
                    host,
                    port,
                    path,
                    peer: Some(peer),
                } = classify(&address)
                else {
                    anyhow::bail!("{role} endpoint must be direct WSS with an expected PeerId");
                };
                let host = host.to_ascii_lowercase();
                anyhow::ensure!(
                    host != "localhost" && !host.ends_with(".localhost"),
                    "localhost endpoints are lab-only"
                );
                let origin = (host, port, path, peer);
                anyhow::ensure!(unique.insert(origin.clone()), "duplicate {role} endpoint");
                origins.insert(origin);
                peers.insert(peer);
            }
        }
        anyhow::ensure!(origins.len() <= 16, "too many distinct WSS endpoints");
        anyhow::ensure!(peers.len() <= 8, "too many distinct endpoint peers");
        Ok(())
    }

    /// Explicit CLI policy is a complete transport override. It neither edits
    /// the saved file nor imports its endpoint grants (including corrupt files).
    pub fn for_start(directory: &Path, explicit: Option<TransportPolicy>) -> Result<Self> {
        match explicit {
            Some(policy) => Ok(Self {
                policy,
                ..Self::default()
            }),
            None => Self::load(directory),
        }
    }

    /// Apply to a fresh base Config. Explicit CLI role lists take precedence;
    /// saved WSS authorities remain dormant when Legacy is selected.
    pub fn apply_to_config(&self, config: &mut Config) -> Result<()> {
        self.validate()?;
        anyhow::ensure!(
            self.policy != TransportPolicy::HttpsOnly || cfg!(feature = "https-transport"),
            "HTTPS requires a binary built with the https-transport feature"
        );
        crate::network::admission::admit_obfs(self.policy, config.obfs_key.is_some())?;
        config.transport_policy = self.policy;
        if self.policy == TransportPolicy::HttpsOnly {
            if config.bootstrap_nodes.is_empty() {
                config.bootstrap_nodes = self.bootstraps.clone();
            }
            if config.relay_addrs.is_empty() {
                config.relay_addrs = self.relays.clone();
            }
            if config.mailbox_keepers.is_empty() {
                config.mailbox_keepers = self.mailbox_keepers.clone();
            }
        }
        config.validated_https_ingress()?;
        Ok(())
    }

    /// An explicit CLI policy takes precedence. Without it, a corrupt settings
    /// file is an error, not permission to start the default raw transport.
    pub fn resolve(directory: &Path, explicit: Option<TransportPolicy>) -> Result<TransportPolicy> {
        match explicit {
            Some(policy) => Ok(policy),
            None => Ok(Self::load(directory)?.policy),
        }
    }

    /// Store desired policy. The running generation's effective policy does not
    /// change until its owner stops it, awaits destruction and starts a new node.
    pub fn save(directory: &Path, policy: TransportPolicy) -> Result<()> {
        let mut settings = Self::load(directory)?;
        settings.policy = policy;
        settings.store(directory)
    }

    pub fn store(&self, directory: &Path) -> Result<()> {
        save_with(directory, self, || Ok(()))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TransportSettingsView {
    pub settings: TransportSettings,
    pub can_change: bool,
    pub locked_reason: Option<String>,
    pub https_supported: bool,
    pub runtime: RuntimeStatus,
}

/// Control plane stays available when the node is Starting, Failed or stopped.
/// The deferred path resolver lets Android install its Application context first.
#[derive(Clone)]
pub struct TransportControl {
    inner: Arc<ControlInner>,
}
struct ControlInner {
    directory: Box<dyn Fn() -> Result<PathBuf> + Send + Sync>,
    coordinator: NodeCoordinator,
    locked_reason: Option<String>,
    settings_lock: Mutex<()>,
}
impl TransportControl {
    pub fn new(
        directory: impl Fn() -> Result<PathBuf> + Send + Sync + 'static,
        coordinator: NodeCoordinator,
        locked_reason: Option<String>,
    ) -> Self {
        Self {
            inner: Arc::new(ControlInner {
                directory: Box::new(directory),
                coordinator,
                locked_reason,
                settings_lock: Mutex::new(()),
            }),
        }
    }
    fn view(&self, settings: TransportSettings) -> TransportSettingsView {
        TransportSettingsView {
            settings,
            can_change: self.inner.locked_reason.is_none(),
            locked_reason: self.inner.locked_reason.clone(),
            https_supported: cfg!(feature = "https-transport"),
            runtime: self.inner.coordinator.status(),
        }
    }
    pub fn get(&self) -> Result<TransportSettingsView> {
        let _lock = self
            .inner
            .settings_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("settings lock poisoned"))?;
        let directory = (self.inner.directory)()?;
        Ok(self.view(TransportSettings::load(&directory)?))
    }
    pub fn apply(&self, settings: TransportSettings) -> Result<TransportSettingsView> {
        let _lock = self
            .inner
            .settings_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("settings lock poisoned"))?;
        anyhow::ensure!(
            self.inner.locked_reason.is_none(),
            "transport is controlled by command-line options"
        );
        settings.validate()?;
        anyhow::ensure!(
            settings.policy != TransportPolicy::HttpsOnly || cfg!(feature = "https-transport"),
            "HTTPS is unavailable in this build"
        );
        settings.store(&(self.inner.directory)()?)?;
        self.inner.coordinator.restart()?;
        Ok(self.view(settings))
    }
    pub fn directory(&self) -> Result<PathBuf> {
        (self.inner.directory)()
    }
    /// The profile is free afterwards, for the next process.
    pub async fn stop_node(&self, owner: u64) -> Result<()> {
        use super::RuntimePhase::{Failed, Stopped};
        self.inner.coordinator.release(owner);
        let mut status = self.inner.coordinator.subscribe_status();
        // A worker that failed is gone as well, and its status stays "failed".
        let stopped = status.wait_for(|now| matches!(now.phase, Stopped | Failed));
        tokio::time::timeout(std::time::Duration::from_secs(10), stopped).await??;
        Ok(())
    }
    pub fn retry(&self) -> Result<()> {
        let _lock = self
            .inner
            .settings_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("settings lock poisoned"))?;
        self.inner.coordinator.restart()
    }
    pub fn runtime_status(&self) -> RuntimeStatus {
        self.inner.coordinator.status()
    }
    /// Metadata for an explicit repair form after a failed read. These defaults
    /// are an unsaved draft, never an effective policy or startup fallback.
    pub fn recovery_view(&self) -> TransportSettingsView {
        self.view(TransportSettings::default())
    }
}

struct TemporarySettings {
    path: PathBuf,
    file: Option<File>,
}
impl Drop for TemporarySettings {
    fn drop(&mut self) {
        self.file.take();
        // This path belongs only to the temporary file created by this call.
        let _ = std::fs::remove_file(&self.path);
    }
}

fn save_with(
    directory: &Path,
    settings: &TransportSettings,
    before_replace: impl FnOnce() -> Result<()>,
) -> Result<()> {
    settings.validate()?;
    let bytes = serde_json::to_vec_pretty(settings)?;
    anyhow::ensure!(bytes.len() <= MAX_BYTES, "transport settings exceed 64 KiB");
    let directory = directory
        .canonicalize()
        .context("resolve settings directory")?;
    let mut nonce = [0_u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let path = directory.join(format!(".transport-settings-{}.tmp", hex::encode(nonce)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&path)
        .context("create temporary transport settings")?;
    let mut temporary = TemporarySettings {
        path,
        file: Some(file),
    };
    let file = temporary
        .file
        .as_mut()
        .expect("temporary settings file is open");
    file.write_all(&bytes).context("write transport settings")?;
    file.sync_all().context("sync transport settings")?;
    temporary.file.take();
    before_replace()?;
    // Same-directory rename replaces the old file atomically; never unlink it
    // first. A failed write/rename leaves the previously selected policy intact.
    std::fs::rename(&temporary.path, directory.join(FILE_NAME))
        .context("replace transport settings")?;
    #[cfg(unix)]
    File::open(&directory)?
        .sync_all()
        .context("sync settings directory")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, peer: libp2p::PeerId) -> String {
        use libp2p::multiaddr::Protocol;
        let mut address = libp2p::Multiaddr::empty();
        address.push(Protocol::Dns4(host.to_owned().into()));
        address.push(Protocol::Tcp(443));
        address.push(Protocol::Wss("/me55/transport/v1".into()));
        address.push(Protocol::P2p(peer));
        address.to_string()
    }

    #[test]
    fn endpoint_roles_persist_and_cli_override_never_rewrites_saved_authority() {
        let dir = tempfile::tempdir().unwrap();
        let address = endpoint("relay.example.test", libp2p::PeerId::random());
        let mut settings = TransportSettings::default();
        settings.policy = TransportPolicy::HttpsOnly;
        settings.bootstraps.push(address.clone());
        settings.relays.push(address.clone());
        settings.mailbox_keepers.push(address.clone());
        settings.store(dir.path()).unwrap();
        let before = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        let explicit =
            TransportSettings::for_start(dir.path(), Some(TransportPolicy::Legacy)).unwrap();
        assert_eq!(explicit.policy, TransportPolicy::Legacy);
        assert!(explicit.relays.is_empty());
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME)).unwrap(), before);
        TransportSettings::save(dir.path(), TransportPolicy::Legacy).unwrap();
        let legacy = TransportSettings::load(dir.path()).unwrap();
        assert_eq!(legacy.mailbox_keepers, settings.mailbox_keepers);
        let mut config = Config::default();
        legacy.apply_to_config(&mut config).unwrap();
        assert!(config.bootstrap_nodes.is_empty());
        assert!(config.relay_addrs.is_empty());
        assert!(config.mailbox_keepers.is_empty());
        #[cfg(feature = "https-transport")]
        {
            let explicit_bootstrap = endpoint("operator.example.test", libp2p::PeerId::random());
            config.bootstrap_nodes.push(explicit_bootstrap.clone());
            settings.apply_to_config(&mut config).unwrap();
            assert_eq!(config.bootstrap_nodes, vec![explicit_bootstrap]);
            assert_eq!(config.relay_addrs, vec![address.clone()]);
            assert_eq!(config.mailbox_keepers, vec![address]);
            assert_eq!(config.transport_policy, TransportPolicy::HttpsOnly);
        }
    }

    #[test]
    fn invalid_or_excess_endpoint_authority_cannot_replace_good_settings() {
        let dir = tempfile::tempdir().unwrap();
        TransportSettings::save(dir.path(), TransportPolicy::HttpsOnly).unwrap();
        let before = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        let peer = libp2p::PeerId::random();
        for bad in [
            format!("/ip4/127.0.0.1/tcp/443/p2p/{peer}"),
            format!("/ip4/127.0.0.1/tcp/443/wss/p2p/{peer}"),
            format!("/dns4/x.test/tcp/443/ws/p2p/{peer}"),
            "/dns4/x.test/tcp/443/wss".to_owned(),
            endpoint("localhost", peer),
            endpoint("x.test", peer).replace("tcp/443", "tcp/8443"),
            format!("{}/p2p-circuit/p2p/{peer}", endpoint("x.test", peer)),
        ] {
            let mut settings = TransportSettings::default();
            settings.relays.push(bad);
            assert!(settings.store(dir.path()).is_err());
            assert_eq!(std::fs::read(dir.path().join(FILE_NAME)).unwrap(), before);
        }
        let mut settings = TransportSettings::default();
        settings.bootstraps = (0..9)
            .map(|i| endpoint(&format!("r{i}.test"), libp2p::PeerId::random()))
            .collect();
        assert!(settings.validate().is_err(), "more than8 expected peers");
        settings.bootstraps = (0..16)
            .map(|i| endpoint(&format!("r{i}.test"), peer))
            .collect();
        settings.validate().unwrap();
        settings.relays.push(endpoint("extra.test", peer));
        assert!(settings.validate().is_err(), "union exceeds16 origins");
        settings.bootstraps = vec![endpoint("x.test", peer), endpoint("X.TEST", peer)];
        settings.relays.clear();
        assert!(
            settings.validate().is_err(),
            "case variants are one authority"
        );
    }

    #[cfg(feature = "https-transport")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_retries_failed_saved_policy_without_new_lease_or_node_commands() {
        use super::super::{RuntimePhase, WorkerFactory};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let fail = Arc::new(AtomicBool::new(true));
        let worker_fail = fail.clone();
        let path = dir.path().to_path_buf();
        let worker_path = path.clone();
        let factory: WorkerFactory = Arc::new(move |_commands, _events, ready| {
            let fail = worker_fail.clone();
            let path = worker_path.clone();
            Box::pin(async move {
                let settings = TransportSettings::load(&path)?;
                anyhow::ensure!(
                    settings.policy != TransportPolicy::HttpsOnly || !fail.load(Ordering::SeqCst),
                    "injected strict startup failure"
                );
                let _ = ready.send(());
                std::future::pending().await
            })
        });
        let owner = NodeCoordinator::new(
            &tokio::runtime::Handle::current(),
            factory,
            Arc::new(|_, _| {}),
        );
        let control = TransportControl::new(move || Ok(path.clone()), owner.clone(), None);
        owner.acquire(1).unwrap();
        owner
            .wait_phase(RuntimePhase::Running, Duration::from_secs(3))
            .await
            .unwrap();
        let mut settings = control.get().unwrap().settings;
        settings.policy = TransportPolicy::HttpsOnly;
        control.apply(settings).unwrap();
        let failed = owner
            .wait_phase(RuntimePhase::Failed, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(failed.generation, 2);
        assert_eq!(
            control.get().unwrap().settings.policy,
            TransportPolicy::HttpsOnly
        );
        fail.store(false, Ordering::SeqCst);
        control.retry().unwrap();
        let running = owner
            .wait_phase(RuntimePhase::Running, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(running.generation, 3);
        owner.release(1);
        owner
            .wait_phase(RuntimePhase::Stopped, Duration::from_secs(3))
            .await
            .unwrap();
        control.retry().unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(owner.status().phase, RuntimePhase::Stopped);
        assert_eq!(
            owner.status().generation,
            3,
            "retry must not acquire a lease"
        );
        // A corrupt file does not hide the separate runtime snapshot.
        std::fs::write(dir.path().join(FILE_NAME), b"corrupt").unwrap();
        assert!(control.get().is_err());
        assert_eq!(control.runtime_status().phase, RuntimePhase::Stopped);
    }

    #[tokio::test]
    async fn the_node_is_stopped_for_a_restart_whether_it_runs_or_has_failed() {
        use super::super::{RuntimePhase, WorkerFactory};
        let limit = std::time::Duration::from_secs(3);
        for (fails, phase) in [(true, RuntimePhase::Failed), (false, RuntimePhase::Running)] {
            let factory: WorkerFactory = Arc::new(move |_commands, _events, ready| {
                Box::pin(async move {
                    anyhow::ensure!(!fails, "identity key is missing");
                    let _ = ready.send(());
                    std::future::pending().await
                })
            });
            let runtime = tokio::runtime::Handle::current();
            let owner = NodeCoordinator::new(&runtime, factory, Arc::new(|_, _| {}));
            let control = TransportControl::new(|| anyhow::bail!("unused"), owner.clone(), None);
            owner.acquire(1).unwrap();
            owner.wait_phase(phase, limit).await.unwrap();
            let stopped = tokio::time::timeout(limit, control.stop_node(1)).await;
            stopped.expect("no long wait").unwrap();
            assert_ne!(owner.status().phase, RuntimePhase::Running);
        }
    }

    #[tokio::test]
    async fn command_line_lock_rejects_ui_write_without_touching_file_or_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let factory: super::super::WorkerFactory =
            Arc::new(|_, _, _| Box::pin(std::future::pending()));
        let owner = NodeCoordinator::new(
            &tokio::runtime::Handle::current(),
            factory,
            Arc::new(|_, _| {}),
        );
        let control =
            TransportControl::new(move || Ok(path.clone()), owner.clone(), Some("CLI".into()));
        assert!(!control.get().unwrap().can_change);
        assert!(control.apply(TransportSettings::default()).is_err());
        assert!(!dir.path().join(FILE_NAME).exists());
        assert_eq!(owner.status().generation, 0);
    }

    #[test]
    fn missing_policy_migrates_but_corrupt_unknown_or_oversized_policy_never_downgrades() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            TransportSettings::load(dir.path()).unwrap().policy,
            TransportPolicy::Legacy
        );
        std::fs::write(dir.path().join(FILE_NAME), b"{}").unwrap();
        assert_eq!(
            TransportSettings::load(dir.path()).unwrap().policy,
            TransportPolicy::Legacy
        );
        for bad in [
            b"{\"version\":2,\"policy\":\"https_only\"}".as_slice(),
            b"{\"policy\":\"https_onyl\"}",
            b"{\"policy\":null}",
            b"{\"policy\":\"https_only\",\"typo\":true}",
            b"{\"policy\":",
        ] {
            std::fs::write(dir.path().join(FILE_NAME), bad).unwrap();
            assert!(TransportSettings::resolve(dir.path(), None).is_err());
            assert_eq!(
                TransportSettings::resolve(dir.path(), Some(TransportPolicy::HttpsOnly)).unwrap(),
                TransportPolicy::HttpsOnly
            );
        }
        std::fs::write(dir.path().join(FILE_NAME), vec![b' '; MAX_BYTES + 1]).unwrap();
        assert!(TransportSettings::load(dir.path()).is_err());
    }

    #[test]
    fn failed_policy_replacement_preserves_old_strict_policy_and_unrelated_profile_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["identity.json", "messages.db", "dek.key"] {
            std::fs::write(dir.path().join(name), b"synthetic untouched marker").unwrap();
        }
        TransportSettings::save(dir.path(), TransportPolicy::HttpsOnly).unwrap();
        let before = std::fs::read(dir.path().join(FILE_NAME)).unwrap();
        assert!(
            save_with(dir.path(), &TransportSettings::default(), || anyhow::bail!(
                "injected pre-replace failure"
            ))
            .is_err()
        );
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME)).unwrap(), before);
        assert_eq!(
            TransportSettings::load(dir.path()).unwrap().policy,
            TransportPolicy::HttpsOnly
        );
        TransportSettings::save(dir.path(), TransportPolicy::Legacy).unwrap();
        assert_eq!(
            TransportSettings::load(dir.path()).unwrap().policy,
            TransportPolicy::Legacy
        );
        for name in ["identity.json", "messages.db", "dek.key"] {
            assert_eq!(
                std::fs::read(dir.path().join(name)).unwrap(),
                b"synthetic untouched marker"
            );
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            4,
            "temporary settings are cleaned up"
        );
    }
}
