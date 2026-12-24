use super::*;
use crate::core::ProfileLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tokio::sync::Notify;

fn noop_observer() -> EventObserver {
    Arc::new(|_event, _visible| {})
}

struct LiveGuard(Arc<AtomicUsize>);
impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn factory_ready_then_idle() -> WorkerFactory {
    Arc::new(|mut commands, _events, ready| {
        Box::pin(async move {
            let _ = ready.send(());
            while commands.recv().await.is_some() {}
            Ok(())
        })
    })
}

fn factory_counting(starts: Arc<AtomicUsize>, live: Arc<AtomicUsize>) -> WorkerFactory {
    Arc::new(move |mut commands, _events, ready| {
        let starts = starts.clone();
        let live = live.clone();
        Box::pin(async move {
            starts.fetch_add(1, Ordering::SeqCst);
            live.fetch_add(1, Ordering::SeqCst);
            let _guard = LiveGuard(live);
            let _ = ready.send(());
            while commands.recv().await.is_some() {}
            Ok(())
        })
    })
}

fn factory_failing(message: &'static str) -> WorkerFactory {
    Arc::new(move |_commands, _events, ready| {
        Box::pin(async move {
            let _ = ready.send(());
            Err(anyhow::anyhow!(message))
        })
    })
}

fn factory_with_profile_lock(
    dir: std::path::PathBuf,
    held: Arc<Notify>,
    release: Arc<Notify>,
) -> WorkerFactory {
    Arc::new(move |_commands, _events, ready| {
        let dir = dir.clone();
        let held = held.clone();
        let release = release.clone();
        Box::pin(async move {
            let lock = ProfileLock::acquire(&dir)?;
            let _ = ready.send(());
            held.notify_one();
            release.notified().await;
            drop(lock);
            Ok(())
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_acquires_start_a_single_worker() {
    let starts = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(
        &runtime,
        factory_counting(starts.clone(), live.clone()),
        noop_observer(),
    );

    let a = coord.clone();
    let b = coord.clone();
    let c = coord.clone();
    let (ra, rb, rc) = tokio::join!(
        async move { a.acquire(1) },
        async move { b.acquire(2) },
        async move { c.acquire(SERVICE_OWNER_TOKEN) },
    );
    ra.unwrap();
    rb.unwrap();
    rc.unwrap();

    let running = coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(running.generation, 1);
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert_eq!(live.load(Ordering::SeqCst), 1);

    coord.release(1);
    coord.release(2);
    // Service still holds the lease — node must keep running.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(coord.status().phase, RuntimePhase::Running);
    assert_eq!(live.load(Ordering::SeqCst), 1);

    coord.release(SERVICE_OWNER_TOKEN);
    let stopped = coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(stopped.phase, RuntimePhase::Stopped);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(starts.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn release_during_start_then_reacquire_uses_new_generation() {
    let permit = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(AtomicUsize::new(0));
    let starts = Arc::new(AtomicUsize::new(0));
    let factory: WorkerFactory = {
        let permit = permit.clone();
        let entered = entered.clone();
        let starts = starts.clone();
        Arc::new(move |mut commands, _events, ready| {
            let permit = permit.clone();
            let entered = entered.clone();
            let starts = starts.clone();
            Box::pin(async move {
                starts.fetch_add(1, Ordering::SeqCst);
                entered.fetch_add(1, Ordering::SeqCst);
                loop {
                    if permit.load(Ordering::SeqCst) > 0 {
                        permit.fetch_sub(1, Ordering::SeqCst);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let _ = ready.send(());
                while commands.recv().await.is_some() {}
                Ok(())
            })
        })
    };

    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, factory, noop_observer());
    coord.acquire(1).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while entered.load(Ordering::SeqCst) < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "worker did not enter"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(coord.status().phase, RuntimePhase::Starting);

    coord.release(1);
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();

    coord.acquire(1).unwrap();
    while entered.load(Ordering::SeqCst) < 2 {
        assert!(tokio::time::Instant::now() < deadline + Duration::from_secs(2));
        tokio::task::yield_now().await;
    }
    permit.store(1, Ordering::SeqCst);
    let running = coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(running.generation, 2);
    assert_eq!(starts.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failure_requires_explicit_reacquire_and_preserves_generation_boundary() {
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, factory_failing("boom"), noop_observer());
    coord.acquire(1).unwrap();
    let failed = coord
        .wait_phase(RuntimePhase::Failed, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(failed.error_code, Some("node_failed"));
    assert_eq!(failed.error_reason, Some("unknown"), "raw text must not leave the owner");
    let gen = failed.generation;

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(coord.status().phase, RuntimePhase::Failed);
    assert_eq!(coord.status().generation, gen);

    // Dropped command closes the oneshot without a peer-id reply.
    let (tx, rx) = oneshot::channel();
    coord
        .send_command(NodeCommand::QueryPeerId(tx))
        .await
        .unwrap();
    assert!(rx.await.is_err(), "unavailable command must drop its reply");

    let starts = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let healthy = NodeCoordinator::new(
        &runtime,
        factory_counting(starts.clone(), live.clone()),
        noop_observer(),
    );
    healthy.acquire(7).unwrap();
    let running = healthy
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(running.generation, 1);
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    assert_eq!(coord.status().generation, gen);
    assert_eq!(coord.status().phase, RuntimePhase::Failed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reacquire_after_failure_restarts_same_coordinator() {
    let mode = Arc::new(AtomicUsize::new(0));
    let factory: WorkerFactory = {
        let mode = mode.clone();
        Arc::new(move |mut commands, _events, ready| {
            let mode = mode.clone();
            Box::pin(async move {
                let _ = ready.send(());
                if mode.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(anyhow::anyhow!("first boot failed"));
                }
                while commands.recv().await.is_some() {}
                Ok(())
            })
        })
    };
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, factory, noop_observer());
    coord.acquire(1).unwrap();
    let failed = coord
        .wait_phase(RuntimePhase::Failed, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(failed.generation, 1);

    coord.acquire(1).unwrap();
    let running = coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(running.generation, 2);
    assert_eq!(running.error_code, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_queue_during_starting_then_flush_when_running() {
    let permit = Arc::new(AtomicUsize::new(0));
    let factory: WorkerFactory = {
        let permit = permit.clone();
        Arc::new(move |mut commands, _events, ready| {
            let permit = permit.clone();
            Box::pin(async move {
                while permit.load(Ordering::SeqCst) == 0 {
                    tokio::task::yield_now().await;
                }
                let _ = ready.send(());
                while let Some(command) = commands.recv().await {
                    if let NodeCommand::QueryPeerId(reply) = command {
                        let _ = reply.send("queued-ok".into());
                    }
                }
                Ok(())
            })
        })
    };
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, factory, noop_observer());
    coord.acquire(1).unwrap();
    coord
        .wait_phase(RuntimePhase::Starting, Duration::from_secs(2))
        .await
        .unwrap();

    let (tx, mut rx) = oneshot::channel::<String>();
    coord
        .send_command(NodeCommand::QueryPeerId(tx))
        .await
        .unwrap();
    // Still Starting — command must be held, not dropped.
    assert!(tokio::time::timeout(Duration::from_millis(80), &mut rx)
        .await
        .is_err());

    permit.store(1, Ordering::SeqCst);
    let peer = tokio::time::timeout(Duration::from_secs(2), rx)
        .await
        .expect("queued command should flush after Running")
        .expect("oneshot");
    assert_eq!(peer, "queued-ok");
    assert_eq!(coord.status().phase, RuntimePhase::Running);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commands_forward_only_while_running_and_closed_proxy_errors() {
    // Hold received commands (and their oneshots) so a UI reply wait can time out.
    let holding: WorkerFactory = Arc::new(|mut commands, _events, ready| {
        Box::pin(async move {
            let _ = ready.send(());
            let mut held = Vec::new();
            while let Some(command) = commands.recv().await {
                held.push(command);
            }
            Ok(())
        })
    });
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, holding, noop_observer());

    let (tx, rx) = oneshot::channel();
    coord
        .send_command(NodeCommand::QueryPeerId(tx))
        .await
        .unwrap();
    assert!(
        rx.await.is_err(),
        "Stopped generation must drop replies instead of answering"
    );

    coord.acquire(3).unwrap();
    coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();

    let (tx, rx) = oneshot::channel::<String>();
    coord
        .send_command(NodeCommand::QueryPeerId(tx))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(150), rx)
            .await
            .is_err(),
        "UI reply wait must time out while the worker holds the oneshot"
    );

    // Answering worker proves forward path while Running.
    let answering = NodeCoordinator::new(&runtime, factory_ready_then_idle(), noop_observer());
    answering.acquire(9).unwrap();
    answering
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    let (tx, rx) = oneshot::channel::<String>();
    answering
        .send_command(NodeCommand::QueryPeerId(tx))
        .await
        .unwrap();
    // Idle drop closes oneshot — proves the command reached the worker.
    assert!(tokio::time::timeout(Duration::from_secs(1), rx)
        .await
        .expect("worker should observe the command")
        .is_err());

    let commands = coord.commands.clone();
    drop(coord);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (tx, _rx) = oneshot::channel();
    let err = tokio::time::timeout(
        Duration::from_secs(1),
        commands.send(NodeCommand::QueryPeerId(tx)),
    )
    .await
    .expect("send should complete");
    assert!(
        err.is_err(),
        "proxy receiver must close when coordinator is dropped"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_lock_is_released_before_restart() {
    let dir = tempfile::tempdir().unwrap();
    let held = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(
        &runtime,
        factory_with_profile_lock(dir.path().to_path_buf(), held.clone(), release.clone()),
        noop_observer(),
    );

    let wait_held = held.notified();
    tokio::pin!(wait_held);
    coord.acquire(1).unwrap();
    tokio::select! {
        _ = &mut wait_held => {}
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("worker did not take ProfileLock"),
    }
    coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        ProfileLock::acquire(dir.path()).is_err(),
        "ProfileLock must be exclusive while Running"
    );

    coord.release(1);
    release.notify_one();
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();

    {
        let lock = ProfileLock::acquire(dir.path()).expect("lock free after stop");
        drop(lock);
    }

    let held2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let coord2 = NodeCoordinator::new(
        &runtime,
        factory_with_profile_lock(dir.path().to_path_buf(), held2.clone(), release2.clone()),
        noop_observer(),
    );
    let wait_held2 = held2.notified();
    tokio::pin!(wait_held2);
    coord2.acquire(1).unwrap();
    tokio::select! {
        _ = &mut wait_held2 => {}
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("second worker did not take ProfileLock"),
    }
    coord2
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    release2.notify_one();
    coord2.release(1);
    coord2
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn owner_cap_is_enforced_and_events_reach_subscribers() {
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_cb = observed.clone();
    let observer: EventObserver = Arc::new(move |event, visible| {
        observed_cb
            .lock()
            .unwrap()
            .push((format!("{event:?}"), visible));
    });

    let factory: WorkerFactory = Arc::new(|_commands, events, ready| {
        Box::pin(async move {
            let _ = ready.send(());
            let _ = events
                .send(GuiEvent::DmReceived {
                    peer: "peer-a".into(),
                })
                .await;
            std::future::pending::<()>().await;
            Ok(())
        })
    });

    let runtime = tokio::runtime::Handle::current();
    let coord = NodeCoordinator::new(&runtime, factory, observer);
    for token in 1..=64u64 {
        coord.acquire(token).unwrap();
    }
    assert!(coord.acquire(65).is_err());

    coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if observed.lock().unwrap().iter().any(|(_, visible)| *visible) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "observer did not see a visible-Activity event"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    for token in 1..=64u64 {
        coord.release(token);
    }
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
}

async fn next_running(coord: &NodeCoordinator, previous: u64) -> RuntimeStatus {
    let mut changes = coord.subscribe_status();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = changes.borrow_and_update().clone();
            if status.phase == RuntimePhase::Running && status.generation > previous {
                return status;
            }
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("replacement generation did not become ready")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn explicit_restart_waits_for_profile_release_and_preserves_owner_leases() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().to_path_buf();
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let starts = Arc::new(AtomicUsize::new(0));
    let factory: WorkerFactory = {
        let live = live.clone();
        let peak = peak.clone();
        let starts = starts.clone();
        Arc::new(move |mut commands, _, ready| {
            let path = path.clone();
            let live = live.clone();
            let peak = peak.clone();
            let starts = starts.clone();
            Box::pin(async move {
                let _lock = ProfileLock::acquire(&path)?;
                starts.fetch_add(1, Ordering::SeqCst);
                peak.fetch_max(live.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                let _guard = LiveGuard(live);
                let _ = ready.send(());
                while commands.recv().await.is_some() {}
                Ok(())
            })
        })
    };
    let coord = NodeCoordinator::new(&tokio::runtime::Handle::current(), factory, noop_observer());
    coord.acquire(1).unwrap();
    coord.acquire(SERVICE_OWNER_TOKEN).unwrap();
    let old = coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(3))
        .await
        .unwrap();
    coord.restart().unwrap();
    let new = next_running(&coord, old.generation).await;
    assert_eq!(new.generation, old.generation + 1);
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(peak.load(Ordering::SeqCst), 1);
    assert!(ProfileLock::acquire(directory.path()).is_err());
    coord.release(1);
    assert_eq!(
        coord.owners.borrow().tokens,
        HashSet::from([SERVICE_OWNER_TOKEN])
    );
    coord.release(SERVICE_OWNER_TOKEN);
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert!(ProfileLock::acquire(directory.path()).is_ok());
}

#[tokio::test]
async fn restart_burst_coalesces_and_release_cannot_gain_a_new_lease() {
    let starts = Arc::new(AtomicUsize::new(0));
    let live = Arc::new(AtomicUsize::new(0));
    let coord = NodeCoordinator::new(
        &tokio::runtime::Handle::current(),
        factory_counting(starts.clone(), live.clone()),
        noop_observer(),
    );
    coord.acquire(1).unwrap();
    let old = coord
        .wait_phase(RuntimePhase::Running, Duration::from_secs(2))
        .await
        .unwrap();
    for _ in 0..32 {
        coord.restart().unwrap();
    }
    let next = next_running(&coord, old.generation).await;
    assert_eq!(next.generation, old.generation + 1);
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    // No await: these updates are one concurrent watch snapshot to the owner.
    coord.restart().unwrap();
    coord.release(1);
    coord.restart().unwrap();
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert!(coord.owners.borrow().tokens.is_empty());
    coord.acquire(2).unwrap();
    next_running(&coord, next.generation).await;
    assert_eq!(starts.load(Ordering::SeqCst), 3);
    coord.release(2);
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
}

#[tokio::test]
async fn restart_drops_starting_generation_commands_and_failed_replacement_stays_failed() {
    let starts = Arc::new(AtomicUsize::new(0));
    let second_ready = Arc::new(Notify::new());
    let factory: WorkerFactory = {
        let starts = starts.clone();
        let second_ready = second_ready.clone();
        Arc::new(move |mut commands, _, ready| {
            let attempt = starts.fetch_add(1, Ordering::SeqCst);
            let second_ready = second_ready.clone();
            Box::pin(async move {
                if attempt == 0 {
                    std::future::pending::<()>().await;
                } else if attempt >= 2 {
                    anyhow::bail!("synthetic replacement startup failure");
                }
                second_ready.notified().await;
                let _ = ready.send(());
                while let Some(command) = commands.recv().await {
                    if let NodeCommand::QueryPeerId(reply) = command {
                        let _ = reply.send("new-generation".into());
                    }
                }
                Ok(())
            })
        })
    };
    let coord = NodeCoordinator::new(&tokio::runtime::Handle::current(), factory, noop_observer());
    coord.acquire(1).unwrap();
    let old = coord
        .wait_phase(RuntimePhase::Starting, Duration::from_secs(2))
        .await
        .unwrap();
    let (reply, mut response) = oneshot::channel();
    coord
        .send_command(NodeCommand::QueryPeerId(reply))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut response)
            .await
            .is_err()
    );
    coord.restart().unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), response)
        .await
        .unwrap()
        .is_err());
    second_ready.notify_one();
    let running = next_running(&coord, old.generation).await;
    let (reply, response) = oneshot::channel();
    coord
        .send_command(NodeCommand::QueryPeerId(reply))
        .await
        .unwrap();
    assert_eq!(response.await.unwrap(), "new-generation");
    coord.restart().unwrap();
    let failed = coord
        .wait_phase(RuntimePhase::Failed, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(failed.generation, running.generation + 1);
    assert_eq!(failed.error_code, Some("node_failed"));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(coord.status(), failed);
    assert_eq!(starts.load(Ordering::SeqCst), 3);
    coord.release(1);
    coord
        .wait_phase(RuntimePhase::Stopped, Duration::from_secs(2))
        .await
        .unwrap();
}
