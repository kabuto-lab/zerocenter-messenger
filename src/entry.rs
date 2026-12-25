//! Shared startup body for the `ME55` and `ME55AGUI` binaries.
//!
//! Both binaries share this code path so the GUI-default exe and the
//! CLI-default exe behave identically apart from their Windows
//! subsystem (CONSOLE for ME55.exe, WINDOWS for ME55AGUI.exe so it
//! doesn't spawn an extra console window on launch).
//!
//! The split exists because `#![windows_subsystem]` is a crate-level
//! attribute and can't be conditionally applied per `[[bin]]` target
//! when both bins point at the same source file.

use anyhow::Result;
use std::path::PathBuf;
use tokio::sync::mpsc;
use tracing::{info, error};
use crate::core::{Config, GuiEvent, Identity, P2PNode, NodeCommand, ProfileLock};
use crate::cli::Cli;
use crate::crypto::keyring as me55_keyring;
use libp2p::{PeerId, Multiaddr};
use crate::core::transport_settings::TransportSettings;

/// Full body of the `main()` for both ME55 and ME55AGUI binaries.
///
/// The caller is responsible for running this inside a Tokio runtime
/// (typically via `#[tokio::main]` on the binary's `main` fn).
pub async fn run() -> Result<()> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    // Parse CLI arguments. A double-click on ME55AGUI.exe supplies no
    // `--profile`, and clap would then open "default" — a legacy folder
    // whose at-rest DEK often does not match the working "main" profile.
    let mut cli = match <Cli as clap::Parser>::try_parse() {
        Ok(cli) => cli,
        // ME55AGUI has no console: a mistyped shortcut would just vanish. The
        // message goes to the log; the caller shows a dialog.
        Err(error) if is_agui() && error.use_stderr() => {
            eprintln!("{error}");
            anyhow::bail!("invalid launch options");
        }
        Err(error) => error.exit(),
    };
    if agui_launched_without_profile() {
        cli.profile = "main".to_string();
    }

    // GUI is the default surface; `--cli` forces the headless REPL,
    // `--daemon` skips both REPL and GUI (the swarm runs in a spawned
    // task and main blocks forever). On a binary built without the
    // `gui` feature there is no webview to launch, so fall back to
    // the REPL unless `--gui` was explicitly passed.
    let use_gui = !cli.cli && !cli.daemon && (cfg!(feature = "gui") || cli.gui);

    // Get profile directory
    let profile_dir = get_profile_dir(&cli.profile)?;
    let profile_lock = ProfileLock::acquire(&profile_dir)?;
    let profile_dir = profile_lock.directory().to_path_buf();

    // A one-shot command: no identity, key store or network is touched.
    if let Some(path) = &cli.import_manifest {
        let list = crate::network::bootstrap::import_manifest_file(&profile_dir, path)?;
        println!(
            "{} {} HTTPS server(s), {} direct server(s), valid until {} (unix time).",
            if list.already_current { "Server list is already installed:" } else { "Server list installed:" },
            list.https_endpoints, list.bootstraps, list.expires_at,
        );
        return Ok(());
    }

    info!(
        "Starting ME55 Messenger {}, {}",
        env!("CARGO_PKG_VERSION"),
        String::from_utf8_lossy(&crate::update::ME55_SOURCE_MARKER),
    );
    info!("Profile: {}", cli.profile);
    info!("Data directory: {:?}", profile_dir);

    // Parse the optional obfuscation key. Stored on Config for the
    // future transport wrapper; for now it's a no-op on the wire and
    // we warn loudly so nobody assumes traffic is obfuscated yet.
    let obfs_key = match cli.obfs_key.as_deref() {
        Some(s) => match crate::network::scramble::parse_obfs_key(s) {
            Ok(k) => {
                info!(
                    "--obfs-key supplied (32 bytes); both peers must share this key for the wire format to negotiate."
                );
                Some(k)
            }
            Err(e) => {
                anyhow::bail!("--obfs-key invalid: {}", e);
            }
        },
        None => None,
    };

    // Surface jitter intent to the operator. The flag has no effect
    // without `--obfs-key`; we warn rather than error so users testing
    // baseline-vs-obfs behaviour can keep the flag in their command
    // history.
    if let Some(j) = cli.obfs_jitter_ms {
        if obfs_key.is_some() {
            info!(
                "--obfs-jitter-ms = {} ms: per-frame uniform jitter active",
                j
            );
        } else {
            tracing::warn!(
                "--obfs-jitter-ms = {} given without --obfs-key; jitter is ignored (no scramble layer to gate).",
                j
            );
        }
    }

    let explicit_transport = cli.transport.as_deref().map(|value| {
        crate::network::TransportPolicy::parse(value)
            .ok_or_else(|| anyhow::anyhow!("invalid --transport; use legacy|https-only"))
    }).transpose()?;
    let transport_policy = explicit_transport.unwrap_or_default();

    // Create configuration
    let mut config = Config {
        profile: cli.profile.clone(),
        data_dir: profile_dir,
        listen_port: cli.port,
        bootstrap_nodes: cli.bootstrap.clone(),
        obfs_key,
        obfs_jitter_ms: cli.obfs_jitter_ms,
        relay_addrs: cli.relay.clone(),
        relay_only: false,
        enable_relay_server: cli.relay_server,
        enable_mailbox_keeper: cli.mailbox_keeper,
        mailbox_keepers: cli.mailbox_peer.clone(),
        use_default_bootstraps: !cli.no_default_bootstrap,
        deniable_dm: cli.deniable_dm,
        metadata: cli.metadata_privacy.unwrap_or_default(),
        disable_mdns: cli.no_mdns,
        pq_mandatory: !cli.allow_classical,
        enforce_min_version: cli.enforce_min_version,
        transport_policy,
        https_lab_ports: {
            if cli.https_lab_ports && !cfg!(feature = "https-lab") {
                anyhow::bail!(
                    "--https-lab-ports requires a build with --features https-lab (HC12-01)"
                );
            }
            cli.https_lab_ports && cfg!(feature = "https-lab")
        },
        voice_lab_disabled: false,
        https_lab_trust_ders: Vec::new(),
        https_lab_server_cert_key: None,
        https_ingress_listen: cli.https_ingress_listen.clone(),
        https_external_addrs: cli.https_external_addrs.clone(),
    };

    #[cfg(feature = "gui")]
    let base_config = config.clone();
    // The owned GUI must remain available to report/fix a failed settings load.
    // Its worker validates before starting any node. Headless paths validate here.
    if !(cfg!(feature = "gui") && use_gui && cli.webbridge.is_none()) {
        TransportSettings::for_start(&config.data_dir, explicit_transport)?
            .apply_to_config(&mut config)?;
    }

    #[cfg(feature = "gui")]
    if use_gui && cli.webbridge.is_none() {
        // Every GUI generation uses the same coordinator/profile/DEK. The
        // initial ownership check precedes opening a window; release it before
        // the coordinator acquires the profile for its first worker. Identity
        // and keys are opened by the worker: when that fails, the window is
        // there to say why and to restore a backup.
        #[cfg(windows)]
        {
            crate::gui::windows_notify::name_process();
            // A server node is never sealed, see `may_seal` below.
            let server = cli.relay_server || cli.mailbox_keeper;
            if !server && !crate::gui::old_profile::allow_upgrade(&profile_lock) {
                return Ok(());
            }
        }
        drop(profile_lock);
        let locked_reason = transport_cli_lock_reason(&cli);
        return run_owned_gui(base_config, explicit_transport, cli.allow_ephemeral_dek, locked_reason).await;
    }

    // Load or create identity
    let may_seal = !(cli.relay_server || cli.mailbox_keeper);
    // Without a window nobody can be asked, so the consent is an option.
    if may_seal && !cli.seal_old_profile && crate::core::identity::would_be_sealed(profile_lock.directory()) {
        anyhow::bail!(
            "this profile was made by a version before 1.0.0 and has not been changed. This version \
             encrypts its identity with a key of this system, after that the old version cannot open it. \
             To agree, start once with --seal-old-profile. On Windows a start with the window offers to keep a copy first."
        );
    }
    let identity = Identity::open_profile(&profile_lock, may_seal)?;
    let peer_id = identity.peer_id();

    // Look up (or generate) the at-rest data-encryption key in the OS keyring.
    // F14 (WP-K): fail-closed — if the keyring is unreachable this returns Err
    // and startup aborts (no silent ephemeral DEK), unless --allow-ephemeral-dek.
    let dek_handle =
        me55_keyring::load_or_create_dek(&cli.profile, &config.data_dir, cli.allow_ephemeral_dek)?;
    let dek = dek_handle.dek;

    info!("Peer ID: {}", peer_id);
    // Console banner — meaningful only for the CLI surface (the GUI
    // build has no console window to print into). Gate it on
    // `!use_gui` so we don't waste cycles formatting strings nobody
    // will ever see.
    if !use_gui {
        println!("\n📡 ME55 Messenger");
        println!("══════════════════════════════════════");
        println!("Profile: {}", cli.profile);
        println!("Peer ID: {}", peer_id);
        println!("\nType 'help' for commands, 'quit' to exit.\n");
    }

    // Initialize P2P node
    let mut node = P2PNode::new(config, identity, dek, dek_handle.source, profile_lock).await?;

    // GUI push-refresh channel — wired when a GUI surface runs: the Tauri
    // webview OR the WebSocket bridge (both consume node-side GuiEvents to
    // refresh the UI in real time). CLI path leaves the sender None so
    // `emit_gui` becomes a no-op.
    let wants_events = use_gui || cli.webbridge.is_some();
    let gui_event_rx = if wants_events {
        let (tx, rx) = mpsc::channel::<GuiEvent>(32);
        node.set_gui_event_sender(tx);
        Some(rx)
    } else {
        None
    };

    // Start listening
    node.start().await?;

    // Create channel for CLI commands
    let (cmd_tx, cmd_rx) = mpsc::channel::<NodeCommand>(32);

    // Clone for CLI handlers — each handler closure moves its own Sender.
    let cmd_tx_for_connect = cmd_tx.clone();
    let cmd_tx_for_send = cmd_tx.clone();
    let cmd_tx_for_peers = cmd_tx.clone();
    let cmd_tx_for_contacts = cmd_tx.clone();
    let cmd_tx_for_history = cmd_tx.clone();
    let cmd_tx_for_addr = cmd_tx.clone();
    let cmd_tx_for_group = cmd_tx.clone();

    // Build command handlers
    let mut handlers: std::collections::HashMap<String, crate::cli::CommandHandler> =
        std::collections::HashMap::new();

    handlers.insert("connect".to_string(), Box::new(move |addr_str: &str| -> Result<()> {
        let addr: Multiaddr = addr_str.parse()
            .map_err(|e| anyhow::anyhow!("Invalid multiaddr '{}': {}", addr_str, e))?;
        futures::executor::block_on(cmd_tx_for_connect.send(NodeCommand::Connect(addr)))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("send".to_string(), Box::new(move |args: &str| -> Result<()> {
        let parts: Vec<&str> = args.splitn(2, ' ').collect();
        if parts.len() < 2 {
            anyhow::bail!("Usage: send <peer_id> <message>");
        }
        let peer_id_str = parts[0];
        let message = parts[1].to_string();
        let target_peer: PeerId = peer_id_str.parse()
            .map_err(|e| anyhow::anyhow!("Invalid peer ID '{}': {}", peer_id_str, e))?;
        futures::executor::block_on(cmd_tx_for_send.send(NodeCommand::Send(target_peer, message)))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("peers".to_string(), Box::new(move |_: &str| -> Result<()> {
        futures::executor::block_on(cmd_tx_for_peers.send(NodeCommand::ListPeers))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("contacts".to_string(), Box::new(move |_: &str| -> Result<()> {
        futures::executor::block_on(cmd_tx_for_contacts.send(NodeCommand::ListContacts))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("history".to_string(), Box::new(move |args: &str| -> Result<()> {
        let limit: usize = args.trim().parse().unwrap_or(20);
        futures::executor::block_on(cmd_tx_for_history.send(NodeCommand::History(limit)))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("whoami".to_string(), Box::new(move |_: &str| -> Result<()> {
        println!("\nYour Peer ID:");
        println!("  {}\n", peer_id);
        Ok(())
    }));

    handlers.insert("addr".to_string(), Box::new(move |_: &str| -> Result<()> {
        futures::executor::block_on(cmd_tx_for_addr.send(NodeCommand::ListAddrs))
            .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))?;
        Ok(())
    }));

    handlers.insert("safety".to_string(), Box::new(move |peer_str: &str| -> Result<()> {
        let their_pid: PeerId = peer_str.trim().parse()
            .map_err(|e| anyhow::anyhow!("Invalid peer ID '{}': {}", peer_str, e))?;

        println!("\n🔐 Safety number for {}", their_pid);
        println!("    {}", crate::core::safety::safety_number(&peer_id, &their_pid));
        println!(
            "\nCompare with the output of `safety {}` on the peer's device —",
            peer_id
        );
        println!("out of band (voice, video, in person). If they match, the X25519");
        println!("prekey exchange was not intercepted by a MITM.\n");
        Ok(())
    }));

    handlers.insert("group".to_string(), Box::new(move |args: &str| -> Result<()> {
        let mut head = args.trim().splitn(2, char::is_whitespace);
        let sub = head.next().unwrap_or("").to_lowercase();
        let rest = head.next().unwrap_or("").trim();

        let send_cmd = |cmd: NodeCommand| -> Result<()> {
            futures::executor::block_on(cmd_tx_for_group.send(cmd))
                .map_err(|e| anyhow::anyhow!("Failed to send command: {}", e))
        };

        match sub.as_str() {
            "create" => {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() < 1 {
                    anyhow::bail!("Usage: group create <name> [<pid1> <pid2> ...]");
                }
                let name = toks[0].to_string();
                let members: Result<Vec<PeerId>, _> =
                    toks[1..].iter().map(|s| s.parse::<PeerId>()).collect();
                let members = members
                    .map_err(|e| anyhow::anyhow!("Invalid peer id in member list: {}", e))?;
                send_cmd(NodeCommand::GroupCreate(name, members))
            }
            "list" | "ls" => send_cmd(NodeCommand::GroupList),
            "send" => {
                let mut parts = rest.splitn(2, char::is_whitespace);
                let gid_str = parts.next().unwrap_or("");
                let message = parts.next().unwrap_or("").trim();
                if gid_str.is_empty() || message.is_empty() {
                    anyhow::bail!("Usage: group send <group_id_hex> <message>");
                }
                let gid = parse_group_id_hex(gid_str)?;
                send_cmd(NodeCommand::GroupSend(gid, message.to_string()))
            }
            "add" => {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() != 2 {
                    anyhow::bail!("Usage: group add <group_id_hex> <peer_id>");
                }
                let gid = parse_group_id_hex(toks[0])?;
                let peer: PeerId = toks[1]
                    .parse()
                    .map_err(|e| anyhow::anyhow!("Invalid peer id: {}", e))?;
                send_cmd(NodeCommand::GroupAdd(gid, peer))
            }
            "remove" | "rm" => {
                let toks: Vec<&str> = rest.split_whitespace().collect();
                if toks.len() != 2 {
                    anyhow::bail!("Usage: group remove <group_id_hex> <peer_id>");
                }
                let gid = parse_group_id_hex(toks[0])?;
                let peer: PeerId = toks[1]
                    .parse()
                    .map_err(|e| anyhow::anyhow!("Invalid peer id: {}", e))?;
                send_cmd(NodeCommand::GroupRemove(gid, peer))
            }
            "leave" => {
                let gid_str = rest.trim();
                if gid_str.is_empty() {
                    anyhow::bail!("Usage: group leave <group_id_hex>");
                }
                let gid = parse_group_id_hex(gid_str)?;
                send_cmd(NodeCommand::GroupLeave(gid))
            }
            other => anyhow::bail!(
                "Unknown group subcommand '{}'. Try: create, list, send, add, remove, leave.",
                other
            ),
        }
    }));

    // Start the node in background with command receiver
    let node_handle = tokio::spawn(async move {
        let result = P2PNode::run_with_commands(node, cmd_rx).await;
        if let Err(e) = &result {
            error!("Node error: {}", e);
        }
        result
    });

    if cli.daemon {
        info!("Daemon mode — node running headless. Send SIGINT (Ctrl+C) or SIGTERM to stop.");
        // Propagate swarm failure so systemd Restart=on-failure can recover.
        // An unexpectedly successful task exit is also a dead daemon.
        return supervise_daemon(node_handle).await;
    } else if let Some(port) = cli.webbridge {
        // Explicit --webbridge takes precedence over the default GUI: run the
        // WebSocket bridge headless (the click-package WebView is the client).
        let rx = gui_event_rx.expect("gui_event_rx initialized when webbridge is set");
        run_webbridge(port, cmd_tx, rx).await?;
    } else if use_gui {
        let rx = gui_event_rx.expect("gui_event_rx initialized when use_gui is set");
        run_gui(cmd_tx, rx).await?;
    } else {
        if let Err(e) = crate::cli::run_cli_with_handlers(handlers).await {
            error!("CLI error: {}", e);
        }
    }

    node_handle.abort();
    let _ = node_handle.await;

    info!("Shutdown complete");

    Ok(())
}

async fn supervise_daemon(task: tokio::task::JoinHandle<Result<()>>) -> Result<()> {
    task.await
        .map_err(|e| anyhow::anyhow!("daemon node task failed: {e}"))??;
    anyhow::bail!("daemon node exited unexpectedly")
}

#[cfg(feature = "gui")]
fn transport_cli_lock_reason(cli: &Cli) -> Option<String> {
    (cli.transport.is_some() || !cli.bootstrap.is_empty() || !cli.relay.is_empty()
        || !cli.mailbox_peer.is_empty() || cli.obfs_key.is_some()
        || cli.https_lab_ports || cli.https_ingress_listen.is_some()
        || !cli.https_external_addrs.is_empty() || cli.relay_server
        || cli.mailbox_keeper || cli.no_default_bootstrap)
        .then(|| "Настройки соединения заданы параметрами запуска. Перезапустите приложение без этих параметров, чтобы изменить их здесь.".to_owned())
}

/// Lease of the desktop window on the node.
#[cfg(feature = "gui")]
pub(crate) const GUI_OWNER: u64 = 1;

#[cfg(feature = "gui")]
async fn run_owned_gui(
    base_config: Config,
    explicit_transport: Option<crate::network::TransportPolicy>,
    allow_ephemeral_dek: bool,
    locked_reason: Option<String>,
) -> Result<()> {
    use crate::core::{NodeCoordinator, RuntimePhase, WorkerFactory};
    use crate::core::transport_settings::TransportControl;
    use std::sync::Arc;
    use std::time::Duration;
    let directory = base_config.data_dir.clone();
    // The first key obtained is retained for this process, including an explicitly
    // ephemeral run. Policy replacement must never generate a different DEK.
    let retained = Arc::new(std::sync::Mutex::new(None));
    let factory: WorkerFactory = Arc::new(move |commands, events, ready| {
        let mut config = base_config.clone();
        let retained = retained.clone();
        let worker = async move {
            let lock = ProfileLock::acquire(&config.data_dir)?;
            config.data_dir = lock.directory().to_path_buf();
            let settings = TransportSettings::for_start(&config.data_dir, explicit_transport)?;
            settings.apply_to_config(&mut config)?;
            let may_seal = !(config.enable_relay_server || config.enable_mailbox_keeper);
            // After the identity: a profile that has lost it gets no new key.
            let identity = Identity::open_profile(&lock, may_seal)?;
            let (dek, dek_source) = {
                let mut retained = retained.lock().unwrap_or_else(|e| e.into_inner());
                if retained.is_none() {
                    let found = me55_keyring::load_or_create_dek(
                        &config.profile, &config.data_dir, allow_ephemeral_dek,
                    )?;
                    *retained = Some((zeroize::Zeroizing::new(found.dek), found.source));
                }
                retained.clone().expect("just set")
            };
            let mut node = P2PNode::new(config, identity, *dek, dek_source, lock).await?;
            node.set_gui_event_sender(events);
            node.start().await?;
            let _ = ready.send(());
            P2PNode::run_with_commands(node, commands).await
        };
        // Start-up errors as well: the window shows only a code from a fixed list.
        Box::pin(async move {
            let result = worker.await;
            if let Err(error) = &result { error!("GUI node failed: {error:#}"); }
            result
        })
    });
    let coordinator = NodeCoordinator::new(
        &tokio::runtime::Handle::current(), factory, Arc::new(|_, _| {}),
    );
    let control = TransportControl::new(move || Ok(directory.clone()), coordinator.clone(), locked_reason);
    let (event_tx, event_rx) = mpsc::channel(64);
    let mut events = coordinator.subscribe();
    let forwarder = tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => if event_tx.send(event).await.is_err() { break; },
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    tracing::warn!("GUI event bridge lagged; revision polling will resync");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    coordinator.acquire(GUI_OWNER)?;
    let result = crate::gui::run_with_transport(coordinator.commands.clone(), event_rx, control).await;
    coordinator.release(GUI_OWNER);
    let stopped = coordinator.wait_phase(RuntimePhase::Stopped, Duration::from_secs(10)).await;
    forwarder.abort();
    let _ = forwarder.await;
    result?;
    stopped?;
    info!("Shutdown complete");
    Ok(())
}

#[cfg(feature = "gui")]
async fn run_gui(
    cmd_tx: tokio::sync::mpsc::Sender<NodeCommand>,
    gui_event_rx: tokio::sync::mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    crate::gui::run(cmd_tx, gui_event_rx).await
}

#[cfg(not(feature = "gui"))]
async fn run_gui(
    _cmd_tx: tokio::sync::mpsc::Sender<NodeCommand>,
    _gui_event_rx: tokio::sync::mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    anyhow::bail!(
        "--gui was passed but this binary was built without the `gui` feature. \
         Rebuild with: cargo build --release --features gui \
         (and see plans/phase4-gui.md for the Tauri integration checklist)."
    )
}

#[cfg(feature = "webbridge")]
async fn run_webbridge(
    port: u16,
    cmd_tx: tokio::sync::mpsc::Sender<NodeCommand>,
    gui_event_rx: tokio::sync::mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    crate::webbridge::serve(port, cmd_tx, gui_event_rx).await
}

#[cfg(not(feature = "webbridge"))]
async fn run_webbridge(
    _port: u16,
    _cmd_tx: tokio::sync::mpsc::Sender<NodeCommand>,
    _gui_event_rx: tokio::sync::mpsc::Receiver<GuiEvent>,
) -> Result<()> {
    anyhow::bail!(
        "--webbridge was passed but this binary was built without the `webbridge` \
         feature. Rebuild with: cargo build --release --features webbridge"
    )
}

fn parse_group_id_hex(s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim())
        .map_err(|e| anyhow::anyhow!("group id must be 64 hex chars: {}", e))?;
    if bytes.len() != 32 {
        anyhow::bail!(
            "group id must be exactly 32 bytes (64 hex chars); got {} bytes",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// True when this process is `ME55AGUI` and the user did not pass
/// `--profile` / `-p`. The console binary keeps clap's "default".
fn agui_launched_without_profile() -> bool {
    is_agui() && !args_set_profile(std::env::args().skip(1))
}

fn is_agui() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_stem()
                .map(|s| s.to_string_lossy().eq_ignore_ascii_case("ME55AGUI"))
        })
        .unwrap_or(false)
}

fn args_set_profile<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args {
        let arg = arg.as_ref();
        if arg == "--" {
            return false;
        }
        if arg == "--profile" || arg == "-p" || arg.starts_with("--profile=") {
            return true;
        }
        // Attached short form (`-pmain`). `-P` is the listen port.
        if arg.len() > 2 && arg.starts_with("-p") && !arg.starts_with("-P") {
            return true;
        }
    }
    false
}

fn get_profile_dir(profile: &str) -> Result<PathBuf> {
    let base_dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ME55");
    let profile_dir = base_dir.join(profile);
    std::fs::create_dir_all(&profile_dir)?;
    Ok(profile_dir)
}

#[cfg(test)]
mod daemon_tests {
    use super::{args_set_profile, supervise_daemon};

    #[test]
    fn missing_profile_flag_is_not_explicit() {
        assert!(!args_set_profile(["--relay", "/ip4/127.0.0.1/tcp/4001"]));
        assert!(!args_set_profile(std::iter::empty::<&str>()));
        assert!(args_set_profile(["--profile", "alice"]));
        assert!(args_set_profile(["--profile=main"]));
        assert!(args_set_profile(["-p", "main"]));
        assert!(args_set_profile(["-pmain"]));
        assert!(!args_set_profile(["-P", "4001"]));
    }

    #[tokio::test]
    async fn daemon_never_reports_success_after_swarm_stops() {
        for cause in 0..3 {
            let task = tokio::spawn(async move {
                match cause {
                    0 => Ok(()),
                    1 => Err(anyhow::anyhow!("injected node failure")),
                    _ => panic!("injected node panic"),
                }
            });
            assert!(supervise_daemon(task).await.is_err());
        }
    }
}
