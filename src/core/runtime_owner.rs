//! One process owner for a node; UI and Service hold independent bounded leases.
//!
//! Competing starts merge into a single worker. Stop waits for the JoinHandle
//! (and therefore ProfileLock drop) before any new generation can start. Failed
//! workers do not auto-restart: a fresh acquire or explicit restart is required.
use super::{GuiEvent, NodeCommand};
use anyhow::Result;
use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    panic::{catch_unwind, AssertUnwindSafe},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

pub type WorkerFuture = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
pub type WorkerFactory = Arc<
    dyn Fn(mpsc::Receiver<NodeCommand>, mpsc::Sender<GuiEvent>, oneshot::Sender<()>) -> WorkerFuture
        + Send
        + Sync,
>;
pub type EventObserver = Arc<dyn Fn(&GuiEvent, bool) + Send + Sync>;

const PROXY_COMMANDS: usize = 32;
const NODE_COMMANDS: usize = 32;
const NODE_EVENTS: usize = 64;
const BROADCAST_EVENTS: usize = 256;
const MAX_OWNERS: usize = 64;
const COMMAND_FORWARD_TIMEOUT: Duration = Duration::from_secs(2);

/// Token zero belongs to the Service; positive tokens are visible Activity leases.
pub const SERVICE_OWNER_TOKEN: u64 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimePhase {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RuntimeStatus {
    pub phase: RuntimePhase,
    pub generation: u64,
    pub error_code: Option<&'static str>,
    /// Displayable cause of `node_failed`, one of `start_failure`'s constants.
    pub error_reason: Option<&'static str>,
}

#[derive(Clone, Default)]
struct Owners {
    tokens: HashSet<u64>,
    /// Monotonic counter bumped on every successful acquire. Compared against
    /// `attempted_start` so a post-failure re-acquire can start again without
    /// inventing a second node while one is already live.
    starts: u64,
    /// Explicit settings changes replace the worker without changing leases.
    restarts: u64,
}

/// Process-scoped coordinator. Owner changes use a watch snapshot so a rapid
/// release/start cannot fill a queue and lose a stop.
#[derive(Clone)]
pub struct NodeCoordinator {
    owners: watch::Sender<Owners>,
    pub commands: mpsc::Sender<NodeCommand>,
    status: watch::Receiver<RuntimeStatus>,
    events: broadcast::Sender<GuiEvent>,
}

impl NodeCoordinator {
    pub fn new(
        runtime: &tokio::runtime::Handle,
        factory: WorkerFactory,
        observer: EventObserver,
    ) -> Self {
        let (owners, owner_rx) = watch::channel(Owners::default());
        let (commands, command_rx) = mpsc::channel(PROXY_COMMANDS);
        let (status_tx, status) = watch::channel(RuntimeStatus {
            phase: RuntimePhase::Stopped,
            generation: 0,
            error_code: None,
            error_reason: None,
        });
        let (events, _) = broadcast::channel(BROADCAST_EVENTS);
        runtime.spawn(run(
            owner_rx,
            command_rx,
            status_tx,
            events.clone(),
            factory,
            observer,
        ));
        Self {
            owners,
            commands,
            status,
            events,
        }
    }

    /// Acquire or refresh a lease. Re-acquiring an existing token is allowed and
    /// bumps the start counter so a Failed generation can be restarted.
    pub fn acquire(&self, token: u64) -> Result<()> {
        let mut accepted = false;
        self.owners.send_modify(|owners| {
            if owners.tokens.contains(&token) || owners.tokens.len() < MAX_OWNERS {
                owners.tokens.insert(token);
                owners.starts = owners.starts.wrapping_add(1);
                accepted = true;
            }
        });
        anyhow::ensure!(accepted, "too many node owners");
        Ok(())
    }

    pub fn release(&self, token: u64) {
        self.owners.send_modify(|owners| {
            owners.tokens.remove(&token);
        });
    }

    /// Reload validated persisted settings in a fresh worker generation. The
    /// caller must save settings first; this does not acquire or extend a lease.
    /// A failed replacement remains Failed and never rolls back to old settings.
    pub fn restart(&self) -> Result<()> {
        anyhow::ensure!(!self.owners.is_closed(), "node coordinator closed");
        self.owners.send_modify(|owners| {
            owners.restarts = owners.restarts.wrapping_add(1);
            owners.starts = owners.starts.wrapping_add(1);
        });
        Ok(())
    }

    pub fn status(&self) -> RuntimeStatus {
        self.status.borrow().clone()
    }

    pub fn subscribe_status(&self) -> watch::Receiver<RuntimeStatus> {
        self.status.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<GuiEvent> {
        self.events.subscribe()
    }

    /// Forward a command into the live node with a bounded wait on the proxy
    /// channel. Unavailable / non-Running generations drop the command (and any
    /// embedded oneshot reply) instead of queuing it for a later generation.
    pub async fn send_command(&self, command: NodeCommand) -> Result<()> {
        tokio::time::timeout(COMMAND_FORWARD_TIMEOUT, self.commands.send(command))
            .await
            .map_err(|_| anyhow::anyhow!("node command send timed out"))?
            .map_err(|_| anyhow::anyhow!("node command channel closed"))
    }

    /// Wait until `status.phase` equals `phase` or the timeout elapses.
    pub async fn wait_phase(
        &self,
        phase: RuntimePhase,
        timeout: Duration,
    ) -> Result<RuntimeStatus> {
        let mut rx = self.subscribe_status();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let current = rx.borrow_and_update().clone();
            if current.phase == phase {
                return Ok(current);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                anyhow::bail!(
                    "timed out waiting for {:?}; last status={:?}",
                    phase,
                    current
                );
            }
            tokio::select! {
                changed = rx.changed() => {
                    changed.map_err(|_| anyhow::anyhow!("status watch closed"))?;
                }
                _ = tokio::time::sleep(remaining) => {
                    let current = self.status();
                    anyhow::bail!(
                        "timed out waiting for {:?}; last status={:?}",
                        phase,
                        current
                    );
                }
            }
        }
    }
}

async fn run(
    mut owners: watch::Receiver<Owners>,
    mut commands: mpsc::Receiver<NodeCommand>,
    status: watch::Sender<RuntimeStatus>,
    events: broadcast::Sender<GuiEvent>,
    factory: WorkerFactory,
    observer: EventObserver,
) {
    let mut worker: Option<tokio::task::JoinHandle<Result<()>>> = None;
    let mut node_tx: Option<mpsc::Sender<NodeCommand>> = None;
    let mut event_rx: Option<mpsc::Receiver<GuiEvent>> = None;
    let mut ready: Option<oneshot::Receiver<()>> = None;
    let mut generation: u64 = 0;
    let mut attempted_start: u64 = 0;
    let mut applied_restart: u64 = 0;
    // Bounded hold while Starting so the first UI snapshot is not dropped
    // before Keystore/node ready. Cleared on Failed/Stopped/Stopping.
    let mut starting_queue: VecDeque<NodeCommand> = VecDeque::with_capacity(PROXY_COMMANDS);

    loop {
        tokio::select! {
            biased;
            changed = owners.changed() => {
                if changed.is_err() {
                    break;
                }
                let snapshot = owners.borrow_and_update().clone();
                reconcile_owners(
                    &snapshot,
                    &mut worker,
                    &mut node_tx,
                    &mut event_rx,
                    &mut ready,
                    &mut generation,
                    &mut attempted_start,
                    &mut applied_restart,
                    &mut starting_queue,
                    &mut commands,
                    &status,
                    &factory,
                    &mut owners,
                ).await;
                if !matches!(status.borrow().phase, RuntimePhase::Starting | RuntimePhase::Running)
                {
                    starting_queue.clear();
                }
            }
            result = async {
                match &mut ready {
                    Some(rx) => rx.await,
                    None => std::future::pending().await,
                }
            } => {
                ready = None;
                if result.is_ok() {
                    status.send_replace(RuntimeStatus {
                        phase: RuntimePhase::Running,
                        generation,
                        error_code: None,
                        error_reason: None,
                    });
                    flush_starting_queue(&mut starting_queue, &node_tx).await;
                } else {
                    starting_queue.clear();
                }
            }
            result = async {
                match &mut worker {
                    Some(task) => task.await,
                    None => std::future::pending().await,
                }
            } => {
                worker = None;
                node_tx = None;
                event_rx = None;
                ready = None;
                starting_queue.clear();
                let (code, reason) = match &result {
                    Ok(Ok(())) => ("node_stopped", None),
                    Ok(Err(error)) => {
                        ("node_failed", Some(super::start_failure::classify(error)))
                    }
                    Err(_) => ("node_panicked", None),
                };
                // No automatic restart on corrupt identity/DEK. A new acquire
                // or explicit restart always reuses the same profile fail-closed.
                status.send_replace(RuntimeStatus {
                    phase: RuntimePhase::Failed,
                    generation,
                    error_code: Some(code),
                    error_reason: reason,
                });
            }
            command = commands.recv() => {
                let Some(command) = command else {
                    break;
                };
                let phase = *(&status.borrow().phase);
                match phase {
                    RuntimePhase::Running => {
                        if let Some(tx) = &node_tx {
                            let _ = tokio::time::timeout(COMMAND_FORWARD_TIMEOUT, tx.send(command))
                                .await;
                        }
                    }
                    RuntimePhase::Starting if starting_queue.len() < PROXY_COMMANDS => {
                        starting_queue.push_back(command);
                    }
                    _ => {
                        // Drop unavailable requests (and their reply channels)
                        // so they never land on another generation.
                    }
                }
            }
            event = async {
                match &mut event_rx {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(event) = event {
                    let visible = owners.borrow().tokens.iter().any(|t| *t != SERVICE_OWNER_TOKEN);
                    let _ = catch_unwind(AssertUnwindSafe(|| observer(&event, visible)));
                    let _ = events.send(event);
                } else {
                    event_rx = None;
                }
            }
        }
    }

    starting_queue.clear();
    if let Some(task) = worker.take() {
        task.abort();
        let _ = task.await;
    }
}

async fn flush_starting_queue(
    queue: &mut VecDeque<NodeCommand>,
    node_tx: &Option<mpsc::Sender<NodeCommand>>,
) {
    let Some(tx) = node_tx else {
        queue.clear();
        return;
    };
    while let Some(command) = queue.pop_front() {
        if tokio::time::timeout(COMMAND_FORWARD_TIMEOUT, tx.send(command))
            .await
            .is_err()
        {
            queue.clear();
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_owners(
    snapshot: &Owners,
    worker: &mut Option<tokio::task::JoinHandle<Result<()>>>,
    node_tx: &mut Option<mpsc::Sender<NodeCommand>>,
    event_rx: &mut Option<mpsc::Receiver<GuiEvent>>,
    ready: &mut Option<oneshot::Receiver<()>>,
    generation: &mut u64,
    attempted_start: &mut u64,
    applied_restart: &mut u64,
    starting_queue: &mut VecDeque<NodeCommand>,
    commands: &mut mpsc::Receiver<NodeCommand>,
    status: &watch::Sender<RuntimeStatus>,
    factory: &WorkerFactory,
    owners: &mut watch::Receiver<Owners>,
) {
    if snapshot.tokens.is_empty() || snapshot.restarts != *applied_restart {
        if let Some(task) = worker.take() {
            status.send_replace(RuntimeStatus {
                phase: RuntimePhase::Stopping,
                generation: *generation,
                error_code: None,
                error_reason: None,
            });
            task.abort();
            // Drop node, SQLite and ProfileLock before any restart.
            let _ = task.await;
        }
        *node_tx = None;
        *event_rx = None;
        *ready = None;
        starting_queue.clear();
        // Requests queued for a stopped generation must never land on its
        // replacement, including requests arriving while abort was awaited.
        for _ in 0..PROXY_COMMANDS {
            if commands.try_recv().is_err() {
                break;
            }
        }

        // Acquires, releases and repeated restart requests during stop are
        // coalesced only after the old ProfileLock and sockets have dropped.
        let current = owners.borrow_and_update().clone();
        *applied_restart = current.restarts;
        if current.tokens.is_empty() {
            status.send_replace(RuntimeStatus {
                phase: RuntimePhase::Stopped,
                generation: *generation,
                error_code: None,
                error_reason: None,
            });
            return;
        }
        maybe_start(
            &current,
            worker,
            node_tx,
            event_rx,
            ready,
            generation,
            attempted_start,
            status,
            factory,
        );
        return;
    }

    maybe_start(
        snapshot,
        worker,
        node_tx,
        event_rx,
        ready,
        generation,
        attempted_start,
        status,
        factory,
    );
}

#[allow(clippy::too_many_arguments)]
fn maybe_start(
    snapshot: &Owners,
    worker: &mut Option<tokio::task::JoinHandle<Result<()>>>,
    node_tx: &mut Option<mpsc::Sender<NodeCommand>>,
    event_rx: &mut Option<mpsc::Receiver<GuiEvent>>,
    ready: &mut Option<oneshot::Receiver<()>>,
    generation: &mut u64,
    attempted_start: &mut u64,
    status: &watch::Sender<RuntimeStatus>,
    factory: &WorkerFactory,
) {
    if worker.is_some() || snapshot.starts == *attempted_start {
        return;
    }
    *attempted_start = snapshot.starts;
    *generation = generation.wrapping_add(1);
    let (tx, rx) = mpsc::channel(NODE_COMMANDS);
    let (gui_tx, gui_rx) = mpsc::channel(NODE_EVENTS);
    let (ready_tx, ready_rx) = oneshot::channel();
    *node_tx = Some(tx);
    *event_rx = Some(gui_rx);
    *ready = Some(ready_rx);
    status.send_replace(RuntimeStatus {
        phase: RuntimePhase::Starting,
        generation: *generation,
        error_code: None,
        error_reason: None,
    });
    *worker = Some(tokio::spawn(factory(rx, gui_tx, ready_tx)));
}

#[cfg(test)]
#[path = "runtime_owner_tests.rs"]
mod tests;
