//! Real process ownership: no production profile, keyring or network access.
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use ME55_messenger::crypto::keyring::DekSource;
use ME55_messenger::{Config, Identity, P2PNode, ProfileLock};

struct ChildOwner(Child);

impl Drop for ChildOwner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn profile_owner_child() {
    let Some(directory) = std::env::var_os("ME55_TEST_PROFILE_OWNER") else {
        return;
    };
    let profile = ProfileLock::acquire(&directory).unwrap();
    let identity = Identity::load_or_create(&profile).unwrap();
    let peer_id = identity.peer_id();
    let config = Config::default().with_data_dir(profile.directory().to_path_buf());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _node = runtime
        .block_on(P2PNode::new(
            config,
            identity,
            [0; 32],
            DekSource::Ephemeral,
            profile,
        ))
        .unwrap();
    std::fs::write(
        std::path::Path::new(&directory).join("ready"),
        peer_id.to_string(),
    )
    .unwrap();
    loop {
        std::thread::park();
    }
}

#[test]
fn node_excludes_other_process_and_aliases_until_process_death() {
    let dir = tempfile::tempdir().unwrap();
    let other_dir = tempfile::tempdir().unwrap();
    let mut child = ChildOwner(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "profile_owner_child", "--nocapture"])
            .env("ME55_TEST_PROFILE_OWNER", dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let expected_peer = loop {
        if let Ok(value) = std::fs::read_to_string(dir.path().join("ready")) {
            if value.parse::<libp2p::PeerId>().is_ok() {
                break value;
            }
        }
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "owner process exited before ready"
        );
        assert!(Instant::now() < deadline, "owner did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    };
    for path in [
        dir.path().to_path_buf(),
        dir.path().join("."),
        dir.path().canonicalize().unwrap(),
    ] {
        let error = ProfileLock::acquire(path).unwrap_err().to_string();
        assert!(error.contains("already in use"), "{error}");
    }
    // .. spelling and Windows case changes must resolve to the same lock.
    std::fs::create_dir(dir.path().join("subdir")).unwrap();
    assert!(ProfileLock::acquire(dir.path().join("subdir/..")).is_err());
    #[cfg(windows)]
    assert!(ProfileLock::acquire(dir.path().to_string_lossy().to_uppercase()).is_err());
    let independent = ProfileLock::acquire(other_dir.path()).unwrap();
    assert!(ProfileLock::acquire(other_dir.path()).is_err());
    drop(independent);

    // No graceful unlock or stale PID cleanup: force termination releases it.
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    assert!(
        dir.path().join(".me55.lock").exists(),
        "lock file must stay in place"
    );
    let profile = ProfileLock::acquire(dir.path()).unwrap();
    assert_eq!(
        Identity::load_or_create(&profile)
            .unwrap()
            .peer_id()
            .to_string(),
        expected_peer
    );
    drop(profile);
    ProfileLock::acquire(dir.path()).unwrap();
}

#[tokio::test]
async fn cancelling_node_task_releases_profile_after_drop() {
    let dir = tempfile::tempdir().unwrap();
    let profile = ProfileLock::acquire(dir.path()).unwrap();
    let config = Config::default().with_data_dir(profile.directory().to_path_buf());
    let node = P2PNode::new(
        config,
        Identity::generate(),
        [0; 32],
        DekSource::Ephemeral,
        profile,
    )
    .await
    .unwrap();
    let task = tokio::spawn(async move {
        let _node = node;
        std::future::pending::<()>().await;
    });
    assert!(ProfileLock::acquire(dir.path()).is_err());
    task.abort();
    let _ = task.await;
    ProfileLock::acquire(dir.path()).unwrap();
}

#[tokio::test]
async fn node_rejects_wrong_guard_and_releases_guard_after_storage_error() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let config = Config::default().with_data_dir(first.path().to_path_buf());
    let wrong = ProfileLock::acquire(second.path()).unwrap();
    assert!(P2PNode::new(
        config.clone(),
        Identity::generate(),
        [0; 32],
        DekSource::Ephemeral,
        wrong
    )
    .await
    .is_err());
    assert!(!first.path().join("messages.db").exists());
    ProfileLock::acquire(second.path()).unwrap();

    std::fs::create_dir(first.path().join("messages.db")).unwrap();
    let profile = ProfileLock::acquire(first.path()).unwrap();
    assert!(P2PNode::new(
        config,
        Identity::generate(),
        [0; 32],
        DekSource::Ephemeral,
        profile
    )
    .await
    .is_err());
    ProfileLock::acquire(first.path()).unwrap();
}
