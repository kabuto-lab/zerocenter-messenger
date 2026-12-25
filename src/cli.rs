use anyhow::Result;
use clap::Parser;
use std::io::{self, BufRead};
use tracing::info;

/// ME55 Messenger - Censorship-Resistant P2P Communication
#[derive(Parser, Debug)]
#[command(name = "ME55")]
#[command(author, version, about = "Censorship-Resistant, Zero-Trust, Leaderless P2P Messenger", long_about = None)]
pub struct Cli {
    /// Profile name (allows running multiple instances)
    #[arg(short, long, default_value = "default")]
    pub profile: String,

    /// Port to listen on (0 = random)
    #[arg(short = 'P', long, default_value_t = 0)]
    pub port: u16,

    /// Bootstrap node multiaddr (repeatable). Each address must include
    /// the peer's `/p2p/<PeerId>` suffix so we can seed the Kademlia
    /// routing table. Without a bootstrap node the DHT is reachable
    /// only via mDNS on the local network.
    ///
    /// Example: --bootstrap /ip4/198.51.100.1/tcp/4001/p2p/12D3KooW...
    #[arg(short = 'B', long = "bootstrap", value_name = "MULTIADDR")]
    pub bootstrap: Vec<String>,

    /// 32-byte shared obfuscation key (64 hex chars). When set, the TCP
    /// transport is wrapped with a ChaCha20-keystream XOR layer so the
    /// libp2p Noise handshake no longer matches DPI signatures. Both
    /// peers must use the **same** key. Without this flag, traffic is
    /// vanilla libp2p.
    #[arg(long = "obfs-key", value_name = "HEX64")]
    pub obfs_key: Option<String>,

    /// Inter-arrival-time jitter cap (milliseconds). When set together
    /// with `--obfs-key`, ScrambleStream waits a uniform-random delay in
    /// `[0, max]` before emitting each new frame, hiding the natural
    /// burst-pattern of libp2p traffic from statistical-timing analysis.
    /// Cost: up to `max` ms of added per-frame latency. Has no effect
    /// without `--obfs-key` (no scramble layer to gate). Off by default.
    #[arg(long = "obfs-jitter-ms", value_name = "MAX_MS")]
    pub obfs_jitter_ms: Option<u32>,

    /// Launch the Tauri webview UI. The GUI is the **default** surface
    /// on a binary built with the `gui` feature, so this flag is now
    /// only useful to force the explicit "rebuild with --features gui"
    /// error out of a headless build. See also `--cli`.
    #[arg(long = "gui")]
    pub gui: bool,

    /// Force the headless line-based REPL even on a GUI-capable build.
    /// Used by the `bats/` test scripts.
    #[arg(long = "cli")]
    pub cli: bool,

    /// Circuit-relay multiaddr (repeatable). Each address must end in
    /// `/p2p/<RelayPeerId>`. On startup the node dials each one and
    /// listens on `addr/p2p-circuit`, so other peers can reach this
    /// node through the relay even when this node is behind NAT.
    /// Typically the same address you use for `--bootstrap`.
    ///
    /// Example: --relay /ip4/198.51.100.1/tcp/4001/p2p/12D3KooW...
    #[arg(long = "relay", value_name = "MULTIADDR")]
    pub relay: Vec<String>,

    /// Run this node as a circuit-relay server, allowing other peers
    /// behind NAT to reach each other through it. Only enable on nodes
    /// with a publicly reachable IP / port — NAT'd nodes would just
    /// advertise a relay they can't actually serve.
    #[arg(long = "relay-server")]
    pub relay_server: bool,
    /// Enable durable mailbox storage in this profile (public service opt-in).
    #[arg(long = "mailbox-keeper")]
    pub mailbox_keeper: bool,
    /// Trusted mailbox keeper multiaddr including /p2p/<PeerId> (repeatable).
    #[arg(long = "mailbox-peer", value_name = "MULTIADDR")]
    pub mailbox_peer: Vec<String>,

    /// Run headless without REPL or GUI: the swarm runs in the
    /// background and main blocks forever (Ctrl+C / SIGTERM to stop).
    /// Required for relay-server / bootstrap-node deployments where
    /// stdin is not a TTY (systemd unit, background launcher, etc.) —
    /// the REPL would hit EOF immediately and exit. Implies `--cli`
    /// semantics in that the GUI is not launched even on a `gui`-feature
    /// build.
    #[arg(long = "daemon")]
    pub daemon: bool,

    /// Skip the hardcoded fallback bootstrap list shipped with the
    /// binary. Use when running on a private / isolated deployment, or
    /// when you don't trust the upstream defaults and want to dial only
    /// your own `--bootstrap` addresses.
    #[arg(long = "no-default-bootstrap")]
    pub no_default_bootstrap: bool,

    /// Phase 3 deniable DMs (opt-in). When set, outgoing 1:1 DMs are
    /// sent WITHOUT a per-message Ed25519 signature: the envelope's
    /// authenticity rests on the downstream ratchet AEAD whose key is
    /// shared by both session participants. Property gained: neither
    /// participant can later prove to a third party which of them
    /// authored a given message — both have the same forgery
    /// capability. Cost: wire incompatibility with peers expecting
    /// the legacy signed path; they will drop deniable envelopes.
    /// Group chats are unaffected (Megolm signatures are load-bearing
    /// for cross-member anti-impersonation, INVARIANTS §24).
    #[arg(long = "deniable-dm")]
    pub deniable_dm: bool,

    /// Metadata protection (R4), for tests. Exactly the listed ones instead of
    /// the default accept,jitter; also padding, sealed-mailbox, all, off.
    #[arg(long = "metadata-privacy", hide = true)]
    pub metadata_privacy: Option<crate::core::MetadataPrivacy>,

    /// Require hybrid establishment (the default). Conflicts with --allow-classical.
    #[arg(long = "pq-mandatory", conflicts_with = "allow_classical")]
    pub pq_mandatory: bool,

    /// Explicitly allow classical establishment with peers without a PQ pin.
    #[arg(long = "allow-classical", conflicts_with = "pq_mandatory")]
    pub allow_classical: bool,

    /// Agree that the identity of a profile made by a version before 1.0.0 is
    /// encrypted with a key of this system; that version cannot open it afterwards.
    /// Only for starts without a window: the window asks by itself.
    #[arg(long = "seal-old-profile")]
    pub seal_old_profile: bool,

    /// WP-K (F14): permit starting with an EPHEMERAL DEK when the OS keyring is
    /// unreachable. Off by default = fail-closed (refuse to start rather than
    /// silently corrupt at-rest data after restart). Headless/test use only —
    /// at-rest blobs written under an ephemeral DEK do NOT survive restart.
    #[arg(long = "allow-ephemeral-dek")]
    pub allow_ephemeral_dek: bool,

    /// WP-N (F35): enforce the signed bootstrap manifest's min_client_version —
    /// refuse to use a manifest from a network that deems this client too old
    /// (warn-only when unset).
    #[arg(long = "enforce-min-version")]
    pub enforce_min_version: bool,

    /// Disable mDNS local-network discovery. Skip the 224.0.0.251
    /// multicast leg entirely — peer discovery then comes only from
    /// Kademlia (bootstrap + DHT). Use when testing two instances on
    /// the same host and you want them to find each other through the
    /// public bootstrap node instead of via instant loopback mDNS.
    #[arg(long = "no-mdns")]
    pub no_mdns: bool,

    /// Override the profile's saved policy: `legacy` («Прямое») or `https-only` («Через веб»).
    /// Missing settings migrate to Legacy; an explicit flag does not edit them.
    /// `https-only` rejects raw TCP/Scramble/QUIC dials and listens before I/O.
    /// GUI builds include the carrier via `gui`→`https-transport`. Headless
    /// needs an explicit `--features https-transport` (or `https-lab`) build.
    #[arg(long = "transport", value_name = "POLICY", value_parser = ["legacy", "https-only"])]
    pub transport: Option<String>,

    /// Lab only (requires `--features https-lab`): under `--transport https-only`,
    /// allow WSS on non-443 ports. Refused in ordinary production builds (HC12-01).
    #[arg(long = "https-lab-ports")]
    pub https_lab_ports: bool,

    /// Install an owner-signed server list into this profile and exit. Use it
    /// when every download address is blocked. FILE is either one signed-list
    /// file, or `manifest.json` with `manifest.json.sig` next to it. The owner's
    /// signature and expiry are checked; a list older than the stored one is refused.
    #[arg(long = "import-manifest", value_name = "FILE")]
    pub import_manifest: Option<std::path::PathBuf>,

    /// Relay only: explicit loopback WS multiaddr behind the local HTTPS proxy.
    #[arg(long = "https-ingress-listen", value_name = "MULTIADDR")]
    pub https_ingress_listen: Option<String>,

    /// Public WSS multiaddr of this relay, including its existing PeerId (repeatable).
    #[arg(long = "https-external", value_name = "MULTIADDR")]
    pub https_external_addrs: Vec<String>,

    /// Serve the WebSocket command bridge on `127.0.0.1:<PORT>` and run
    /// headless (no REPL, no Tauri window). This is the transport a plain
    /// WebView frontend (e.g. the Ubuntu Touch click package) uses to drive
    /// the node: it exposes the same command surface as the Tauri `invoke`
    /// handler over a localhost WebSocket. Requires the `webbridge` build
    /// feature. Localhost-only by design — never a network service.
    #[arg(long = "webbridge", value_name = "PORT")]
    pub webbridge: Option<u16>,
}

impl Cli {
    /// Parse command-line arguments
    pub fn parse() -> Self {
        Parser::parse()
    }
}

/// Callback type for CLI commands
pub type CommandHandler = Box<dyn Fn(&str) -> Result<()> + Send + Sync>;

/// Run the CLI interface with command handlers
pub async fn run_cli_with_handlers(
    handlers: std::collections::HashMap<String, CommandHandler>,
) -> Result<()> {
    info!("Running in CLI mode");
    info!("");
    info!("Commands:");
    info!("  quit - Exit the application");
    info!("  help - Show available commands");
    info!("  connect <address> - Connect to a peer");
    info!("  send <peer_id> <message> - Send a message");
    info!("  peers - List connected peers");
    info!("  contacts - List contacts");
    info!("  history [n] - Show last n messages (default: 20)");
    info!("");

    let stdin = io::stdin();

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };

        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
        let cmd = parts[0].to_lowercase();

        match cmd.as_str() {
            "quit" | "exit" | "q" => {
                info!("Shutting down...");
                break;
            }
            "help" | "h" => {
                print_help();
            }
            "connect" | "c" => {
                if parts.len() < 2 {
                    println!("Usage: connect <multiaddr>");
                    println!("Example: connect /ip4/192.168.1.100/tcp/4001/p2p/12D3KooW...");
                    continue;
                }

                if let Some(handler) = handlers.get("connect") {
                    match handler(parts[1]) {
                        Ok(_) => println!("Connecting..."),
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("Connect handler not available");
                }
            }
            "send" | "s" => {
                if parts.len() < 2 {
                    println!("Usage: send <peer_id> <message>");
                    println!("Example: send 12D3KooW... Hello!");
                    continue;
                }

                if let Some(handler) = handlers.get("send") {
                    match handler(parts[1]) {
                        Ok(_) => {}
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("Send handler not available");
                }
            }
            "peers" | "p" => {
                if let Some(handler) = handlers.get("peers") {
                    match handler("") {
                        Ok(_) => {}
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("Peers handler not available");
                }
            }
            "contacts" | "co" => {
                if let Some(handler) = handlers.get("contacts") {
                    match handler("") {
                        Ok(_) => {}
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("Contacts handler not available");
                }
            }
            "history" | "hist" | "hi" => {
                let arg = if parts.len() > 1 { parts[1] } else { "20" };
                if let Some(handler) = handlers.get("history") {
                    match handler(arg) {
                        Ok(_) => {}
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("History handler not available");
                }
            }
            "safety" | "verify" | "sn" => {
                if parts.len() < 2 {
                    println!("Usage: safety <peer_id>");
                    println!("Prints a short fingerprint you can compare with the peer");
                    println!("out of band (voice/video) to detect a MITM on first contact.");
                    continue;
                }
                if let Some(handler) = handlers.get("safety") {
                    match handler(parts[1]) {
                        Ok(_) => {}
                        Err(e) => println!("Error: {}", e),
                    }
                } else {
                    println!("Safety handler not available");
                }
            }
            "whoami" | "me" => {
                if let Some(handler) = handlers.get("whoami") {
                    let _ = handler("");
                } else {
                    println!("whoami handler not available");
                }
            }
            "addr" | "addrs" | "a" => {
                if let Some(handler) = handlers.get("addr") {
                    let _ = handler("");
                } else {
                    println!("addr handler not available");
                }
            }
            "group" | "g" => {
                let args = if parts.len() > 1 { parts[1] } else { "" };
                if args.trim().is_empty() {
                    print_group_help();
                    continue;
                }
                if let Some(handler) = handlers.get("group") {
                    if let Err(e) = handler(args) {
                        println!("Error: {}", e);
                    }
                } else {
                    println!("Group handler not available");
                }
            }
            _ => {
                println!("Unknown command: {}. Type 'help' for commands.", cmd);
            }
        }
    }

    Ok(())
}

fn print_group_help() {
    println!();
    println!("Group subcommands:");
    println!("  group create <name> <pid1> [<pid2> ...]");
    println!("                        Create a new group with you as founder + the listed peers.");
    println!("  group list            List local groups (with id, epoch, member count, founder).");
    println!("  group send <gid> <message>");
    println!("                        Send a text message to all members of the group.");
    println!("  group add <gid> <pid> Add a peer to the group (founder only).");
    println!("  group remove <gid> <pid>");
    println!("                        Remove a peer from the group (founder only).");
    println!("  group leave <gid>     Leave the group (broadcasts a signed Leave).");
    println!();
    println!("  <gid> is the 64-character hex group id printed by `group create` / `group list`.");
    println!();
}

fn print_help() {
    println!();
    println!("Available Commands:");
    println!("  quit, exit, q          - Exit the application");
    println!("  help, h                - Show this help");
    println!("  connect, c <addr>      - Connect to a peer by multiaddr");
    println!("  send, s <peer> <msg>   - Send a direct message");
    println!("  peers, p               - List connected peers");
    println!("  contacts, co           - List contacts");
    println!("  history, hi [n]        - Show last n messages (default: 20)");
    println!("  safety, sn <peer>      - Print fingerprint to compare with peer (anti-MITM)");
    println!("  whoami, me             - Print your own PeerId");
    println!("  addr, addrs, a         - Print your shareable multiaddrs");
    println!("  group, g <subcmd>      - Group chats (create/list/send/add/remove/leave). `group` alone for help.");
    println!();
}

#[cfg(test)]
mod transport_cli_tests {
    use super::*;

    #[test]
    fn missing_transport_is_persisted_selection_and_only_explicit_values_override() {
        let cli = Cli::try_parse_from(["ME55", "--cli"]).unwrap();
        assert!(cli.transport.is_none());
        for policy in ["legacy", "https-only"] {
            let cli = Cli::try_parse_from(["ME55", "--transport", policy]).unwrap();
            assert_eq!(cli.transport.as_deref(), Some(policy));
        }
        assert!(Cli::try_parse_from(["ME55", "--transport", "https-preferred"]).is_err());
        assert!(Cli::try_parse_from(["ME55", "--transport", "typo"]).is_err());
    }

    #[test]
    fn manifest_import_takes_one_file() {
        let cli = Cli::try_parse_from(["ME55", "--import-manifest", "list.me55"]).unwrap();
        assert_eq!(cli.import_manifest, Some("list.me55".into()));
        assert!(Cli::try_parse_from(["ME55", "--import-manifest"]).is_err());
    }
}
