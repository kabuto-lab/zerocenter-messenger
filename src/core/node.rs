use anyhow::Result;
use libp2p::{
    kad,
    noise,
    swarm::Swarm,
    tcp, yamux, PeerId, SwarmBuilder, Multiaddr,
    request_response,
};
use libp2p::futures::StreamExt;
use std::time::Duration;
use std::collections::{HashMap, HashSet};
use tokio::sync::mpsc;
use tracing::{debug, info, warn, error};

use crate::core::{Config, Identity};
use crate::core::identity::prekey_signing_bytes;
use crate::crypto::{ratchet::RatchetState, x3dh};
use crate::network::{
    mailbox, Behaviour, DirectMessageRequest, OneTimePrekey, PrekeyRequest, PrekeyResponse,
};
use crate::protocol::{EncryptedPayload, ProtocolMessage};
use crate::storage::MessageStore;
use ed25519_dalek::{Signature as Ed25519Sig, Signer, VerifyingKey};
use x25519_dalek::PublicKey as X25519Pub;

/// P2P Node - the core networking engine
pub struct P2PNode {
    config: Config,
    identity: Identity,
    swarm: Option<Swarm<Behaviour>>,
    message_store: Option<MessageStore>,
    /// Connected peers cache: PeerId -> Multiaddr
    connected_peers: HashMap<PeerId, Multiaddr>,
    /// In-memory ratchet sessions, one per remote peer. Loaded lazily
    /// from `MessageStore::load_session` on first use; saved back on
    /// every successful encrypt or decrypt.
    sessions: HashMap<PeerId, RatchetState>,
    /// Outbound prekey-fetch requests we already sent, to avoid storming
    /// the network when the user fires `send` repeatedly before the
    /// response arrives.
    inflight_prekey_fetches: HashSet<PeerId>,
    /// Plaintext messages waiting on a prekey fetch / X3DH bootstrap.
    /// Drained when the corresponding `PrekeyResponse` arrives.
    pending_sends: HashMap<PeerId, Vec<String>>,
    /// Inbound encrypted payloads whose sender we don't yet have an
    /// X3DH-able prekey for (responder bootstrap requires the initiator's
    /// long-term X25519 prekey to verify the X3DH derivation).
    pending_recvs: HashMap<PeerId, Vec<EncryptedPayload>>,
    /// In-memory cache of one-time prekey bundles received from peers.
    /// Each OTPK is consumed (removed) on the next outbound session
    /// bootstrap to that peer. A miss falls back to the 2-DH variant.
    cached_otpks: HashMap<PeerId, OneTimePrekey>,
    /// Our own listen addresses, tracked from `NewListenAddr` events
    /// so the `addr` CLI command can print shareable multiaddrs.
    listen_addrs: Vec<Multiaddr>,
    /// Phase-4-mailbox: Kad `get_providers` queries we issued, keyed by
    /// the Kademlia QueryId so we can correlate the result back to the
    /// slot we polled. On result we kick off `get_record` for each
    /// provider, tracked in `pending_record_queries`.
    pending_provider_queries: HashMap<kad::QueryId, i64>,
    /// Phase-4-mailbox: Kad `get_record` queries we issued, keyed by
    /// the Kademlia QueryId. The value is `(slot_id, sender_pid)` so
    /// we can verify decryption attribution.
    pending_record_queries: HashMap<kad::QueryId, (i64, PeerId)>,
    /// Phase-5-mailbox-ACK: Kad `get_record` queries against the ACK
    /// namespace (`ack_kad_key`). Value is the local `mailbox_drops.id`
    /// so we can call `mailbox_drop_ack` on FoundRecord and skip
    /// future republishes of that drop. Distinct map from
    /// `pending_record_queries` because the GetRecord result handler
    /// branches on which side fired the query.
    pending_ack_queries: HashMap<kad::QueryId, i64>,
    /// Phase 5 OTPK-pool-drain defence. Tracks the last time we
    /// honored a PrekeyRequest from each peer with a one-time prekey
    /// attached. Within `OTPK_FETCH_COOLDOWN_SECS` of a previous
    /// honored fetch, we still respond to the same peer's request but
    /// without attaching an OTPK — forcing rapid-fire requesters into
    /// the 2-DH fallback path. Pruned periodically on the cleanup
    /// tick to bound memory.
    recent_otpk_fetches: HashMap<PeerId, i64>,
    /// Phase 2 PQ-X3DH. In-memory cache of verified ML-KEM-768
    /// encapsulation keys, keyed by peer PeerId. Populated by
    /// `handle_prekey_event` after Ed25519-signature verification on
    /// the `pq_prekey` field. Initiator side reads this before the
    /// first message of a fresh session — present ⇒ hybrid X3DH,
    /// absent ⇒ classical X25519 X3DH (clean downgrade).
    /// Not yet SQLite-persisted: a node restart loses the cache and
    /// the next fresh session starts classical (still cryptographically
    /// safe, just no PQ for that bootstrap). SQLite persistence is
    /// Phase 2.B.
    cached_pq_prekeys: HashMap<PeerId, Vec<u8>>,
    /// Push-refresh channel for the GUI. `None` on the headless CLI path
    /// (no listener); `Some` when `--gui` wired a receiver via
    /// [`Self::set_gui_event_sender`]. Sends use `try_send` so a slow
    /// or stalled webview never blocks the node event loop — dropped
    /// events just mean the user sees the new message on their next
    /// manual action (still better than the old "must reopen chat" gap).
    gui_tx: Option<mpsc::Sender<GuiEvent>>,
}

/// Events the node pushes to a connected GUI frontend. Currently only
/// inbound-DM notifications; structured as an enum so adding future
/// event kinds (connection state, prekey-fetch outcomes, ...) stays
/// non-breaking on the wire.
#[derive(Debug, Clone)]
pub enum GuiEvent {
    /// A DM from `peer` (base58 PeerId) was just decrypted and stored.
    /// Tauri side translates this into a `"dm-received"` event with
    /// `peer` as the payload.
    DmReceived { peer: String },
    /// A group message from `sender` (base58 PeerId) in `group_id`
    /// (lowercase hex) was just decrypted and stored. Tauri side
    /// translates this into a `"group-msg-received"` event — see the
    /// task #7 GUI commit for the forwarder wiring.
    GroupMessageReceived { group_id: String, sender: String },
}

/// Inputs that travel only on the first message of a fresh session:
/// the X3DH ephemeral pubkey, plus (optionally) the OTPK id consumed
/// and (optionally) the ML-KEM-768 ciphertext from Phase 2 PQ-X3DH.
struct FirstMessageHello {
    x3dh_eph: X25519Pub,
    /// `None` when 2-DH X3DH was used (peer published no OTPK); `Some`
    /// when 3-DH was used.
    otpk_id: Option<i64>,
    /// `Some(ct_bytes)` when the responder published a verified
    /// `MlKemPrekey` and the initiator's X3DH derived the hybrid SK
    /// via [`crate::crypto::x3dh::initiator_derive_hybrid`] (or the
    /// `_with_otpk_hybrid` variant). The ct goes into
    /// `EncryptedPayload::ml_kem_ct` so the responder can recover the
    /// same PQ shared secret via [`crate::crypto::x3dh::pq_decapsulate`].
    /// `None` ⇒ classical X25519 X3DH only.
    ml_kem_ct: Option<Vec<u8>>,
}

/// Command for P2P node operations.
///
/// CLI-shaped variants (Connect, Send, ListPeers, ListContacts,
/// History, ListAddrs) print results to stdout — the legacy pattern
/// from before the GUI existed. GUI-shaped variants (Query*) carry a
/// `tokio::sync::oneshot::Sender` so the node can return structured
/// data to the Tauri command handler.
pub enum NodeCommand {
    Connect(Multiaddr),
    Send(PeerId, String),
    ListPeers,
    ListContacts,
    History(usize),
    /// Request the named peer's signed X25519 prekey. Response is stored in
    /// the local prekey cache once verified; no direct reply to the caller
    /// (the ratchet layer, once wired up in commit 4, will poll the cache).
    FetchPrekey(PeerId),
    /// Ask the node to print its own multiaddrs (with `/p2p/<PeerId>`
    /// suffix appended). Used by the `addr` CLI command.
    ListAddrs,
    /// Return this node's currently-bound listen multiaddrs (without the
    /// `/p2p/<PeerId>` suffix). Unlike [`Self::ListAddrs`] this is a
    /// structured oneshot reply rather than a stdout print, so callers
    /// (e.g. integration tests dialing an ephemeral `tcp/0` port) can
    /// read the bound address back programmatically.
    QueryListenAddrs(tokio::sync::oneshot::Sender<Vec<Multiaddr>>),
    /// Return the PeerIds this node currently holds a live connection to.
    /// Structured counterpart to [`Self::ListPeers`] — lets a caller (e.g.
    /// an integration test) block until a dial has actually established
    /// before driving traffic, rather than racing a fixed sleep.
    QueryConnectedPeers(tokio::sync::oneshot::Sender<Vec<PeerId>>),

    // ---- Phase 5 group chats, CLI-shaped fire-and-forget ----
    /// Create a new group with `name` and the given members. Founder
    /// (self) is implicitly included if not already in the list.
    /// Prints the new group_id on success.
    GroupCreate(String, Vec<PeerId>),
    /// Print all local groups.
    GroupList,
    /// Send a text message into the named group.
    GroupSend(crate::protocol::GroupId, String),
    /// Founder-issued: add `peer_id` to the group.
    GroupAdd(crate::protocol::GroupId, PeerId),
    /// Founder-issued: remove `peer_id` from the group.
    GroupRemove(crate::protocol::GroupId, PeerId),
    /// Self-issued: leave the group.
    GroupLeave(crate::protocol::GroupId),

    // ---- GUI-shaped, structured reply ----
    /// Return the local PeerId as a base58 string.
    QueryPeerId(tokio::sync::oneshot::Sender<String>),
    /// Return all stored contacts.
    QueryContacts(tokio::sync::oneshot::Sender<Vec<ContactDto>>),
    /// Return conversation history with a specific peer (newest last).
    QueryMessages(PeerId, tokio::sync::oneshot::Sender<Vec<MessageDto>>),
    /// Manually add a contact with an optional alias. Reply is
    /// `Ok(())` on success or `Err(string)` on failure.
    AddContact {
        peer_id: PeerId,
        alias: Option<String>,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// Delete a contact and its conversation history. Reply is `Ok(())`
    /// on success or `Err(string)` on failure.
    DeleteContact {
        peer_id: PeerId,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// Phase 5 GUI: return all local groups as GroupDto rows.
    QueryGroups(tokio::sync::oneshot::Sender<Vec<GroupDto>>),
    /// Phase 5 GUI: return the message history for `group_id` (newest last).
    QueryGroupMessages(crate::protocol::GroupId, tokio::sync::oneshot::Sender<Vec<GroupMessageDto>>),
}

/// DTO returned to the GUI by `QueryContacts`. PeerId becomes a base58
/// string so the webview can render it without further conversion.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContactDto {
    pub peer_id: String,
    pub alias: Option<String>,
}

/// DTO returned to the GUI by `QueryMessages`. `is_own` lets the
/// webview pick the "sent" bubble style vs the "received" one.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MessageDto {
    pub sender: String,
    pub content: String,
    pub timestamp: i64,
    pub is_own: bool,
}

/// DTO returned to the GUI by `QueryGroups`. `group_id` is lowercase
/// hex (64 chars), `founder` is the base58 PeerId of the founder, and
/// `is_founder` lets the webview show / hide founder-only controls
/// (add / remove member) without a separate round-trip.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupDto {
    pub group_id: String,
    pub name: String,
    pub founder: String,
    pub epoch: u64,
    pub member_count: usize,
    pub is_founder: bool,
}

/// DTO returned to the GUI by `QueryGroupMessages`. Mirrors `MessageDto`
/// (sender base58, content as a UTF-8-lossy string, timestamp seconds,
/// `is_own` for bubble styling).
#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupMessageDto {
    pub sender: String,
    pub content: String,
    pub timestamp: i64,
    pub is_own: bool,
}

impl P2PNode {
    /// Create a new P2P node.
    ///
    /// `dek` is the 32-byte data-encryption key used to AEAD-encrypt
    /// at-rest blobs (currently ratchet session state). Obtain it from
    /// [`crate::crypto::keyring::load_or_create_dek`] using the same
    /// profile name as `config.profile`.
    pub async fn new(
        config: Config,
        identity: Identity,
        dek: [u8; 32],
        dek_source: crate::crypto::keyring::DekSource,
    ) -> Result<Self> {
        let message_store = MessageStore::open_with_source(&config.data_dir, dek, dek_source)?;

        Ok(Self {
            config,
            identity,
            swarm: None,
            message_store: Some(message_store),
            connected_peers: HashMap::new(),
            sessions: HashMap::new(),
            inflight_prekey_fetches: HashSet::new(),
            pending_sends: HashMap::new(),
            pending_recvs: HashMap::new(),
            cached_otpks: HashMap::new(),
            listen_addrs: Vec::new(),
            pending_provider_queries: HashMap::new(),
            pending_record_queries: HashMap::new(),
            pending_ack_queries: HashMap::new(),
            recent_otpk_fetches: HashMap::new(),
            cached_pq_prekeys: HashMap::new(),
            gui_tx: None,
        })
    }

    /// Install a push-refresh channel. Call before [`Self::run_with_commands`]
    /// if a Tauri frontend wants `GuiEvent::DmReceived` notifications;
    /// the CLI path leaves this `None`.
    pub fn set_gui_event_sender(&mut self, tx: mpsc::Sender<GuiEvent>) {
        self.gui_tx = Some(tx);
    }

    /// Fire-and-forget event push. `try_send` drops on full/closed —
    /// see the `gui_tx` field comment for why that's intentional.
    fn emit_gui(&self, ev: GuiEvent) {
        if let Some(tx) = &self.gui_tx {
            let _ = tx.try_send(ev);
        }
    }

    /// Start the P2P node (begin listening)
    pub async fn start(&mut self) -> Result<()> {
        info!("Starting P2P node...");

        // Build the swarm. We build the Behaviour inside the
        // SwarmBuilder closure because libp2p's `with_relay_client`
        // hands us the `relay::client::Behaviour` at the same time
        // as it splices the relay-client transport into the stack —
        // we can't construct Behaviour up-front without it.
        let keypair = self.identity.keypair().clone();
        let obfs_key = self.config.obfs_key;
        let obfs_jitter_ms = self.config.obfs_jitter_ms;
        let identity_for_behaviour = self.identity.clone();
        let enable_relay_server = self.config.enable_relay_server;
        let disable_mdns = self.config.disable_mdns;

        if obfs_key.is_some() {
            info!(
                "ScrambleStream active: TCP traffic XOR'd with ChaCha20 keystream before Noise"
            );
            if let Some(j) = obfs_jitter_ms {
                if j > 0 {
                    info!(
                        "ScrambleStream jitter active: per-frame uniform delay in [0, {}] ms",
                        j
                    );
                }
            }
        }

        // NOTE: .with_quic() is disabled while the "quic" libp2p feature is off
        // (see Cargo.toml). TCP+Noise+Yamux is enough for LAN testing. Restore
        // both when the local toolchain can build `ring` again.
        //
        // We bypass `.with_tcp(...)` and assemble the transport manually via
        // `.with_other_transport(...)` so we can splice the optional
        // `ScrambleStream` obfuscation layer in BETWEEN raw TCP and the Noise
        // XX upgrade. Without that injection point, DPI boxes can still
        // recognise the Noise handshake signature. See `audit/INVARIANTS.md`
        // §17 (Phase 4b).
        let swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_other_transport(|kp| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                use libp2p::core::muxing::StreamMuxerBox;
                use libp2p::core::transport::Transport as _;
                use libp2p::core::upgrade::Version;
                use libp2p::core::ConnectedPoint;
                use crate::network::{scramble_handshake, MaybeScrambled};

                let tcp_cfg = tcp::Config::default().port_reuse(true).nodelay(true);
                let base = libp2p::tcp::tokio::Transport::new(tcp_cfg);

                // Always go through the same `.and_then` so the Output
                // type is uniformly `MaybeScrambled<TcpStream>` — without
                // the enum the if/else branches produce different
                // concrete types and the upgrade chain can't be applied.
                let inner = base.and_then(move |stream, endpoint| {
                    // Listener vs Dialer determines who picks the nonce
                    // (dialer) and who reads it (listener).
                    let is_dialer = matches!(endpoint, ConnectedPoint::Dialer { .. });
                    let key = obfs_key;
                    let jitter = obfs_jitter_ms;
                    async move {
                        match key {
                            Some(k) => scramble_handshake(stream, &k, is_dialer, jitter)
                                .await
                                .map(MaybeScrambled::Scrambled),
                            None => Ok(MaybeScrambled::Plain(stream)),
                        }
                    }
                });

                // Standard Noise XX → Yamux upgrade chain, identical to what
                // `with_tcp` would have produced — just sitting on top of an
                // optionally-scrambled TCP stream rather than raw TCP.
                let noise_cfg = noise::Config::new(kp)?;
                Ok(inner
                    .upgrade(Version::V1Lazy)
                    .authenticate(noise_cfg)
                    .multiplex(yamux::Config::default())
                    .map(|(p, c), _| (p, StreamMuxerBox::new(c))))
            })?;

        // DNS resolver layer. `with_dns()` reads the system resolver config
        // (`/etc/resolv.conf`). On Android that file does NOT exist, so the
        // upstream `system_conf::read_system_conf()` returns
        // `No such file or directory (os error 2)` (libp2p-dns even documents
        // this can panic) and the whole node fails to start. Android has no
        // `/etc/resolv.conf`; the system DNS servers live behind the
        // ConnectivityManager. Rather than reach through JNI for them, we hand
        // libp2p an explicit public-resolver config (Cloudflare 1.1.1.1) via
        // `with_dns_config`, which never touches the filesystem. Desktop keeps
        // the system resolver so it honours the user's DNS settings/VPN.
        #[cfg(target_os = "android")]
        let swarm = swarm.with_dns_config(
            libp2p::dns::ResolverConfig::cloudflare(),
            libp2p::dns::ResolverOpts::default(),
        );
        #[cfg(not(target_os = "android"))]
        let swarm = swarm.with_dns()?;

        let mut swarm = swarm
            // Splice in the relay-client transport (used when dialing
            // `/p2p/<relay>/p2p-circuit/p2p/<target>` multiaddrs).
            // The companion `relay::client::Behaviour` lands in the
            // next `with_behaviour` closure as a second argument.
            .with_relay_client(noise::Config::new, yamux::Config::default)?
            .with_behaviour(move |_kp, relay_client| {
                Behaviour::new(
                    &identity_for_behaviour,
                    relay_client,
                    enable_relay_server,
                    disable_mdns,
                )
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();

        // Listen on all interfaces with random port
        let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", self.config.listen_port)
            .parse()
            .expect("Valid listen address");

        swarm.listen_on(listen_addr.clone())?;

        info!("Listening on: {:?}", listen_addr);

        // Build the effective seed-address list in priority order:
        //   1. CLI --bootstrap flags (highest priority, user override)
        //   2. PEX cache — peers we previously had successful
        //      exchanges with, newest first, cap 50. Lets a returning
        //      user reconnect without ever touching the public
        //      bootstrap network.
        //   3. Signed HTTPS manifest from
        //      https://bootstrap.me55.network/manifest.json (Phase
        //      1.A.2). Soft failure: skipped on network errors or
        //      while MAINTAINER_PUBKEY is the placeholder zero.
        //   4. Hardcoded default bootstraps shipped with the binary
        //      (skipped when --no-default-bootstrap is set).
        //   5. DNSADDR TXT lookup at _dnsaddr.bootstrap.me55.network
        //      (Phase 1.A.2). Unsigned — used only as a fallback when
        //      earlier sources are empty.
        // Duplicates across sources are de-duped by multiaddr-string
        // so the libp2p dial loop doesn't fire twice for the same peer.
        let mut seeds: Vec<String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for s in &self.config.bootstrap_nodes {
            if seen.insert(s.clone()) {
                seeds.push(s.clone());
            }
        }
        if let Some(ref store) = self.message_store {
            match store.peer_cache_recent_good(50) {
                Ok(rows) => {
                    for (_pid_bytes, addr_str) in rows {
                        if seen.insert(addr_str.clone()) {
                            seeds.push(addr_str);
                        }
                    }
                }
                Err(e) => warn!("PEX cache read failed: {}", e),
            }
        }
        if self.config.use_default_bootstraps {
            // Phase 1.A.2: try the signed manifest first (fresher than
            // the hardcoded list). 10s timeout via the reqwest client
            // built inside fetch_signed_manifest. Errors are expected
            // pre-release (MAINTAINER_PUBKEY is still the placeholder)
            // and on hostile networks (DNS blocked, HTTPS blocked) —
            // we log at info! and fall through.
            match crate::network::bootstrap::fetch_signed_manifest(
                crate::network::bootstrap::DEFAULT_MANIFEST_URL,
                &crate::network::bootstrap::MAINTAINER_PUBKEY,
            )
            .await
            {
                Ok(manifest) => {
                    info!(
                        "Bootstrap manifest v{} fetched + verified ({} entries, expires {})",
                        manifest.version,
                        manifest.bootstraps.len(),
                        manifest.expires_at
                    );
                    // F35 (WP-N): the manifest's min_client_version was inert.
                    // Read it and warn when we're below the floor; if
                    // enforce_min_version is set, refuse to use this manifest.
                    let below = crate::network::bootstrap::client_below_floor(
                        env!("CARGO_PKG_VERSION"),
                        &manifest.min_client_version,
                    );
                    if below {
                        warn!(
                            "Client v{} is below the network's minimum v{} — upgrade recommended (F35).",
                            env!("CARGO_PKG_VERSION"),
                            manifest.min_client_version
                        );
                    }
                    if below && self.config.enforce_min_version {
                        warn!("--enforce-min-version set: refusing this manifest's bootstraps.");
                    } else {
                        for entry in manifest.bootstraps {
                            if seen.insert(entry.multiaddr.clone()) {
                                seeds.push(entry.multiaddr);
                            }
                        }
                    }
                }
                Err(e) => {
                    info!("Signed manifest skipped: {} (falling back to hardcoded list)", e);
                }
            }

            for addr in crate::network::bootstrap::hardcoded_defaults() {
                let s = addr.to_string();
                if seen.insert(s.clone()) {
                    seeds.push(s);
                }
            }

            // DNSADDR: lowest priority because unsigned. Only attempt
            // when no peers from any higher-priority source landed,
            // OR keep them as a true last-resort fallback.
            if seeds.is_empty() {
                let dns_addrs = crate::network::bootstrap::dnsaddr_lookup(
                    crate::network::bootstrap::DEFAULT_DNSADDR_DOMAIN,
                )
                .await;
                if !dns_addrs.is_empty() {
                    info!(
                        "DNSADDR fallback yielded {} bootstrap addr(s) from {}",
                        dns_addrs.len(),
                        crate::network::bootstrap::DEFAULT_DNSADDR_DOMAIN
                    );
                }
                for addr in dns_addrs {
                    let s = addr.to_string();
                    if seen.insert(s.clone()) {
                        seeds.push(s);
                    }
                }
            }
        }
        if seeds.is_empty() {
            info!(
                "No bootstrap seeds configured (no --bootstrap, no PEX cache, no defaults). \
                 Node will only find peers via mDNS on the local network."
            );
        } else {
            info!("Seeding {} bootstrap candidate(s)", seeds.len());
        }

        // Seed Kademlia from the merged list. Each entry must be a
        // full multiaddr including the `/p2p/<PeerId>` suffix — the
        // PeerId is what Kademlia needs to slot the address into its
        // routing table. Bad addresses are warned about and skipped
        // so one typo can't block startup.
        for addr_str in &seeds {
            match Self::parse_bootstrap_addr(addr_str) {
                Ok((peer, addr)) => {
                    swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer, addr.clone());
                    if let Err(e) = swarm.dial(addr.clone()) {
                        warn!("Bootstrap dial failed for {}: {}", addr_str, e);
                    } else {
                        info!("Seeded Kademlia with bootstrap peer {} at {}", peer, addr);
                    }
                }
                Err(e) => warn!("Skipping bad bootstrap addr {:?}: {}", addr_str, e),
            }
        }

        // Relay setup. For each `--relay` multiaddr: dial the relay,
        // then listen on `addr/p2p-circuit` so other peers (also
        // configured with the same relay) can reach this node through
        // it. `listen_on` succeeds immediately — the listener only
        // becomes active once the relay reservation is accepted.
        for addr_str in &self.config.relay_addrs {
            match Self::parse_bootstrap_addr(addr_str) {
                Ok((peer, addr)) => {
                    if let Err(e) = swarm.dial(addr.clone()) {
                        warn!("Relay dial failed for {}: {}", addr_str, e);
                        continue;
                    }
                    info!("Dialing relay {} at {}", peer, addr);

                    let circuit_addr: Multiaddr = match format!("{}/p2p-circuit", addr).parse() {
                        Ok(a) => a,
                        Err(e) => {
                            warn!("Failed to build circuit multiaddr from {}: {}", addr, e);
                            continue;
                        }
                    };
                    match swarm.listen_on(circuit_addr.clone()) {
                        Ok(_) => info!("Listening on circuit-relay: {}", circuit_addr),
                        Err(e) => warn!("listen_on({}) failed: {}", circuit_addr, e),
                    }
                }
                Err(e) => warn!("Skipping bad relay addr {:?}: {}", addr_str, e),
            }
        }

        if self.config.enable_relay_server {
            info!("Relay-server mode: this node will accept circuit reservations from NAT'd peers");
        }

        self.swarm = Some(swarm);

        // Ensure we have a healthy pool of one-time prekeys ready to
        // hand out on prekey-fetch requests. Failure is logged but
        // non-fatal — peers will just fall back to the 2-DH X3DH variant.
        if let Err(e) = self.replenish_otpk_pool() {
            warn!("OTPK pool init failed: {}", e);
        }

        Ok(())
    }

    /// Split a `/.../p2p/<PeerId>` multiaddr into its PeerId and the
    /// transport-only prefix. Returns Err if the trailing `/p2p/...`
    /// component is missing — without it Kademlia can't index the
    /// address.
    fn parse_bootstrap_addr(s: &str) -> Result<(PeerId, Multiaddr)> {
        use libp2p::multiaddr::Protocol;
        let full: Multiaddr = s
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid multiaddr: {}", e))?;
        let peer = full
            .iter()
            .find_map(|p| match p {
                Protocol::P2p(pid) => Some(pid),
                _ => None,
            })
            .ok_or_else(|| {
                anyhow::anyhow!("multiaddr is missing a /p2p/<PeerId> suffix")
            })?;
        Ok((peer, full))
    }

    /// Connect to a specific peer by Multiaddr
    pub fn connect_to_peer(&mut self, address: Multiaddr) -> Result<()> {
        let swarm = self.swarm.as_mut().ok_or_else(|| anyhow::anyhow!("Swarm not initialized"))?;

        info!("Dialing peer: {}", address);
        swarm.dial(address)?;

        Ok(())
    }

    /// Get list of connected peers
    pub fn get_connected_peers(&self) -> Vec<(PeerId, Multiaddr)> {
        self.connected_peers
            .iter()
            .map(|(pid, addr)| (*pid, addr.clone()))
            .collect()
    }

    /// Get the local peer ID
    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    /// Run the event loop with command channel
    pub async fn run_with_commands(
        mut self,
        mut cmd_rx: mpsc::Receiver<NodeCommand>,
    ) -> Result<()> {
        use libp2p::swarm::SwarmEvent;

        let mut swarm = self.swarm.take().expect("Swarm not initialized");

        info!("P2P node running. Peer ID: {}", self.peer_id());

        // Periodic TTL sweep. One hour is a safe default — messages have a
        // 7-day TTL so we don't need sub-minute precision, and an hourly
        // cadence keeps the DB bounded without spamming I/O.
        let mut cleanup_tick = tokio::time::interval(Duration::from_secs(3600));
        // Skip the immediate first tick — there's nothing worth sweeping at
        // startup and it would race with the rest of the init log lines.
        cleanup_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        cleanup_tick.tick().await;

        // Phase-4-mailbox: republish drops to the DHT periodically so
        // they outlive Kad's per-record TTL.
        let mut republish_tick =
            tokio::time::interval(Duration::from_secs(mailbox::REPUBLISH_TICK_SECS));
        republish_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        republish_tick.tick().await;

        // Phase-4-mailbox: walk the DHT for drops addressed to us.
        let mut poll_tick =
            tokio::time::interval(Duration::from_secs(mailbox::POLL_TICK_SECS));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Fire the first poll soon after startup (1 second) so users
        // running `ME55` after being offline don't wait 10 min
        // for a stale-mailbox sweep.
        tokio::time::sleep(Duration::from_secs(1)).await;

        loop {
            tokio::select! {
                // Handle CLI commands
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(NodeCommand::Connect(addr)) => {
                            info!("Dialing peer: {}", addr);
                            if let Err(e) = swarm.dial(addr) {
                                error!("Failed to dial: {}", e);
                            }
                        }
                        Some(NodeCommand::Send(peer_id, message)) => {
                            // `message` is plaintext — keep at debug so it
                            // doesn't end up in a remote log aggregator's
                            // info stream. INVARIANTS §19.
                            debug!("Send requested to {}: {}", peer_id, message);
                            self.try_send_or_queue(&mut swarm, peer_id, message);
                        }
                        Some(NodeCommand::ListPeers) => {
                            if self.connected_peers.is_empty() {
                                println!("No connected peers");
                            } else {
                                println!("\nConnected Peers:");
                                println!("─────────────────────────────────────");
                                for (pid, addr) in &self.connected_peers {
                                    println!("  {} ", pid);
                                    println!("    at {}", addr);
                                }
                                println!("─────────────────────────────────────");
                                println!("Total: {} peer(s)", self.connected_peers.len());
                            }
                        }
                        Some(NodeCommand::ListContacts) => {
                            if let Some(ref store) = self.message_store {
                                match store.get_contacts() {
                                    Ok(contacts) if contacts.is_empty() => {
                                        println!("\nContacts:");
                                        println!("─────────────────────────────────────");
                                        println!("  (no contacts yet — they'll be added when you receive a DM)");
                                        println!("─────────────────────────────────────");
                                    }
                                    Ok(contacts) => {
                                        println!("\nContacts:");
                                        println!("─────────────────────────────────────");
                                        for (peer_id_bytes, _pk, alias) in contacts {
                                            match PeerId::from_bytes(&peer_id_bytes) {
                                                Ok(pid) => match alias {
                                                    Some(a) => println!("  {} ({})", pid, a),
                                                    None => println!("  {}", pid),
                                                },
                                                Err(_) => println!("  <unparseable peer id>"),
                                            }
                                        }
                                        println!("─────────────────────────────────────");
                                    }
                                    Err(e) => println!("Error loading contacts: {}", e),
                                }
                            } else {
                                println!("Contact store not available");
                            }
                        }
                        Some(NodeCommand::FetchPrekey(peer_id)) => {
                            info!("Fetching prekey from {}", peer_id);
                            swarm
                                .behaviour_mut()
                                .prekey
                                .send_request(&peer_id, PrekeyRequest);
                        }
                        Some(NodeCommand::QueryPeerId(reply)) => {
                            let _ = reply.send(self.identity.peer_id().to_string());
                        }
                        Some(NodeCommand::QueryContacts(reply)) => {
                            let dtos = match self.message_store.as_ref() {
                                Some(s) => s
                                    .get_contacts()
                                    .ok()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .filter_map(|(pid_bytes, _pk, alias)| {
                                        PeerId::from_bytes(&pid_bytes).ok().map(|pid| ContactDto {
                                            peer_id: pid.to_string(),
                                            alias,
                                        })
                                    })
                                    .collect(),
                                None => Vec::new(),
                            };
                            let _ = reply.send(dtos);
                        }
                        Some(NodeCommand::QueryMessages(peer_id, reply)) => {
                            let me_bytes = self.identity.peer_id().to_bytes();
                            let them_bytes = peer_id.to_bytes();
                            let dtos = match self.message_store.as_ref() {
                                Some(s) => s
                                    .get_conversation(&me_bytes, &them_bytes, 500)
                                    .ok()
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|m| {
                                        let is_own = m.sender == me_bytes;
                                        let sender = PeerId::from_bytes(&m.sender)
                                            .map(|p| p.to_string())
                                            .unwrap_or_else(|_| "?".to_string());
                                        MessageDto {
                                            sender,
                                            content: String::from_utf8_lossy(&m.ciphertext)
                                                .into_owned(),
                                            timestamp: m.timestamp,
                                            is_own,
                                        }
                                    })
                                    .collect(),
                                None => Vec::new(),
                            };
                            let _ = reply.send(dtos);
                        }
                        Some(NodeCommand::AddContact { peer_id, alias, reply }) => {
                            let result = if let Some(ref store) = self.message_store {
                                store
                                    .add_contact(
                                        &peer_id.to_bytes(),
                                        &peer_id.to_bytes(),
                                        alias.as_deref(),
                                    )
                                    .map_err(|e| e.to_string())
                            } else {
                                Err("no message store".to_string())
                            };
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::DeleteContact { peer_id, reply }) => {
                            // Removes the contact row + the conversation
                            // history. Crypto state (persisted ratchet
                            // session, cached prekey) is intentionally left
                            // untouched, so re-adding the same peer resumes
                            // the existing ratchet rather than forcing a
                            // fresh X3DH bootstrap.
                            let result = if let Some(ref store) = self.message_store {
                                store
                                    .delete_contact(&peer_id.to_bytes())
                                    .map_err(|e| e.to_string())
                            } else {
                                Err("no message store".to_string())
                            };
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::ListAddrs) => {
                            let me = self.identity.peer_id();
                            if self.listen_addrs.is_empty() {
                                println!("\nNo listen addresses bound yet.");
                            } else {
                                println!("\nYour shareable multiaddrs:");
                                println!("─────────────────────────────────────");
                                for addr in &self.listen_addrs {
                                    // Append /p2p/<our peer id> so the result is
                                    // a complete dial-able address.
                                    println!("  {}/p2p/{}", addr, me);
                                }
                                println!("─────────────────────────────────────");
                                println!("Send any of these to a peer; they `connect` to it.");
                            }
                        }
                        Some(NodeCommand::QueryListenAddrs(reply)) => {
                            let _ = reply.send(self.listen_addrs.clone());
                        }
                        Some(NodeCommand::QueryConnectedPeers(reply)) => {
                            let _ = reply.send(self.connected_peers.keys().copied().collect());
                        }
                        Some(NodeCommand::History(limit)) => {
                            if let Some(ref store) = self.message_store {
                                match store.get_recent_messages(limit) {
                                    Ok(messages) => {
                                        if messages.is_empty() {
                                            println!("\n📭 No messages in history");
                                        } else {
                                            println!("\n📜 Message History (last {}):", messages.len());
                                            println!("─────────────────────────────────────");
                                            for msg in messages {
                                                let sender_str = String::from_utf8_lossy(&msg.sender);
                                                let content = String::from_utf8_lossy(&msg.ciphertext);
                                                println!("  [{}] {}: {}", 
                                                    chrono_format(msg.timestamp),
                                                    truncate_peer(&sender_str, 16),
                                                    content);
                                            }
                                            println!("─────────────────────────────────────");
                                        }
                                    }
                                    Err(e) => {
                                        println!("Error loading history: {}", e);
                                    }
                                }
                            } else {
                                println!("Message store not available");
                            }
                        }
                        // ─────── Phase 5 group-chat handlers ───────
                        Some(NodeCommand::GroupCreate(name, members)) => {
                            self.handle_group_create(&mut swarm, name, members);
                        }
                        Some(NodeCommand::GroupList) => {
                            self.handle_group_list();
                        }
                        Some(NodeCommand::GroupSend(group_id, content)) => {
                            self.group_send(&mut swarm, group_id, &content);
                        }
                        Some(NodeCommand::GroupAdd(group_id, peer_id)) => {
                            self.handle_group_add(&mut swarm, group_id, peer_id);
                        }
                        Some(NodeCommand::GroupRemove(group_id, peer_id)) => {
                            self.handle_group_remove(&mut swarm, group_id, peer_id);
                        }
                        Some(NodeCommand::GroupLeave(group_id)) => {
                            self.handle_group_leave(&mut swarm, group_id);
                        }
                        Some(NodeCommand::QueryGroups(reply)) => {
                            let dtos = self.query_groups();
                            let _ = reply.send(dtos);
                        }
                        Some(NodeCommand::QueryGroupMessages(group_id, reply)) => {
                            let dtos = self.query_group_messages(&group_id);
                            let _ = reply.send(dtos);
                        }
                        None => break, // Channel closed
                    }
                }

                // Periodic TTL sweep on the local message store
                // and the offline outbox.
                _ = cleanup_tick.tick() => {
                    if let Some(ref store) = self.message_store {
                        match store.cleanup_expired() {
                            Ok(0) => {}
                            Ok(n) => info!("TTL sweep: deleted {} expired messages", n),
                            Err(e) => warn!("TTL sweep failed: {}", e),
                        }
                        match store.outbox_cleanup_expired() {
                            Ok(0) => {}
                            Ok(n) => info!("Outbox sweep: deleted {} stale entries", n),
                            Err(e) => warn!("Outbox sweep failed: {}", e),
                        }
                        match store.mailbox_drops_cleanup() {
                            Ok(0) => {}
                            Ok(n) => info!("Mailbox sweep: deleted {} expired/ACK'd drops", n),
                            Err(e) => warn!("Mailbox sweep failed: {}", e),
                        }
                        // Cap the PEX cache at 50 rows (LRU by
                        // last_good_at). Older entries are dialed
                        // last anyway, so dropping them costs little.
                        match store.peer_cache_trim(50) {
                            Ok(0) => {}
                            Ok(n) => info!("PEX cache: trimmed {} old peer(s)", n),
                            Err(e) => warn!("PEX trim failed: {}", e),
                        }
                    }
                    // Phase 5: bound the OTPK-fetch rate-limit map.
                    self.prune_recent_otpk_fetches();
                    // F36 (WP-S): bound in-memory session growth — evict
                    // sessions idle on disk past SESSION_IDLE_EVICT_SECS.
                    self.evict_idle_sessions();
                }

                // Phase-4-mailbox republish.
                _ = republish_tick.tick() => {
                    self.republish_mailbox_drops(&mut swarm);
                }

                // Phase-4-mailbox poll.
                _ = poll_tick.tick() => {
                    self.poll_mailbox_slots(&mut swarm);
                }

                // Handle swarm events
                event = swarm.select_next_some() => {
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            info!("Listening on: {}", address);
                            if !self.listen_addrs.contains(&address) {
                                self.listen_addrs.push(address.clone());
                            }
                            // Relay-server only: advertise our listen addresses as
                            // confirmed external addresses. Without this the relay
                            // grants reservations with an EMPTY address list, and
                            // libp2p's `make_reservation` on the destination rejects
                            // an empty-address reservation (`NoAddressesInReservation`)
                            // → the destination's relay-client never enters the
                            // `Reservation::Accepted` state → it answers every inbound
                            // circuit STOP with `NO_RESERVATION`, which the relay
                            // surfaces to the dialer as `UNEXPECTED_MESSAGE`. Net
                            // effect without this line: client↔client relayed DM can
                            // NEVER establish. A relay-server is publicly reachable by
                            // definition, so treating its bound addresses as external
                            // is correct.
                            if self.config.enable_relay_server {
                                swarm.add_external_address(address.clone());
                            }
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, endpoint, num_established, .. } => {
                            info!("Connected to: {} via {:?}", peer_id, endpoint);
                            let addr = endpoint.get_remote_address();
                            self.connected_peers.insert(peer_id, addr.clone());
                            // PEX writeback. A completed connection means
                            // TCP + Noise XX + Yamux all succeeded — far
                            // more than a port-scanner can fake, so the
                            // peer is worth remembering for cold-start
                            // dialing next time. We store the address
                            // WITH the `/p2p/<peer_id>` suffix appended
                            // so the cached value is directly dial-able
                            // by Kademlia on the next startup.
                            if let Some(ref store) = self.message_store {
                                let dialable: Multiaddr = addr
                                    .clone()
                                    .with(libp2p::multiaddr::Protocol::P2p(peer_id));
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_secs() as i64)
                                    .unwrap_or(0);
                                // F29 (WP-N): record provenance. Only OUTBOUND
                                // direct dials are re-served by recent_good, so an
                                // inbound Sybil flood (or a relay circuit) can't
                                // poison cold-start.
                                let is_outbound = matches!(
                                    endpoint,
                                    libp2p::core::ConnectedPoint::Dialer { .. }
                                );
                                let relayed = addr.iter().any(|p| {
                                    matches!(p, libp2p::multiaddr::Protocol::P2pCircuit)
                                });
                                let source = if relayed {
                                    "relayed"
                                } else if is_outbound {
                                    "dialed"
                                } else {
                                    "inbound"
                                };
                                let dial_direction =
                                    if is_outbound && !relayed { "outbound" } else { "inbound" };
                                if let Err(e) = store.peer_cache_upsert(
                                    &peer_id.to_bytes(),
                                    &dialable.to_string(),
                                    source,
                                    dial_direction,
                                    now,
                                ) {
                                    debug!("PEX upsert failed for {}: {}", peer_id, e);
                                }
                            }
                            // Send anything queued for this peer while they
                            // were offline — but ONLY on the offline→online
                            // transition (the first connection). With mutual
                            // auto-dial + DCUtR a peer can have several
                            // connections; draining on every one of them races
                            // the outbox/X3DH bootstrap and can deliver a queued
                            // message twice. The first connection is the moment
                            // the peer becomes reachable, so drain there.
                            if num_established.get() == 1 {
                                self.drain_outbox_for(&mut swarm, peer_id);
                            }
                        }
                        SwarmEvent::ConnectionClosed { peer_id, cause, num_established, .. } => {
                            warn!("Connection closed to: {} (cause: {:?})", peer_id, cause);
                            // A peer can hold several connections at once (mutual
                            // relay dials, a relayed circuit + a DCUtR direct
                            // upgrade, …). `connected_peers` is keyed by PeerId,
                            // so only treat the peer as gone once the LAST
                            // connection closes — otherwise one circuit reset
                            // flips us to a false "offline", which re-queues sends
                            // into the outbox and triggers duplicate delivery on
                            // the next reconnect.
                            if num_established == 0 {
                                self.connected_peers.remove(&peer_id);
                            }
                        }
                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                            warn!("Outgoing connection error to {:?}: {}", peer_id, error);
                        }
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            warn!("Incoming connection error: {}", error);
                        }
                        SwarmEvent::Behaviour(event) => {
                            self.handle_behaviour_event(&mut swarm, event)?;
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }

    /// Handle a swarm-level behaviour event.
    ///
    /// `swarm` is passed explicitly because `self.swarm` is taken by the
    /// event-loop in `run_with_commands` and is therefore `None` for the
    /// duration of the loop.
    fn handle_behaviour_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: crate::network::BehaviourEvent,
    ) -> Result<()> {
        match event {
            crate::network::BehaviourEvent::Kademlia(kad_event) => {
                self.handle_kad_event(swarm, kad_event);
            }
            crate::network::BehaviourEvent::Gossipsub(gs_event) => {
                // Gossipsub is kept in the behaviour for future public-channel
                // use, but we intentionally do NOT treat incoming pubsub traffic
                // as direct messages — see commit-history note about plaintext
                // broadcast leak.
                match gs_event {
                    libp2p::gossipsub::Event::Message { propagation_source, .. } => {
                        info!(
                            "Ignoring gossipsub message from {} (DMs use request-response)",
                            propagation_source
                        );
                    }
                    libp2p::gossipsub::Event::Subscribed { peer_id, topic } => {
                        info!("Peer {} subscribed to {:?}", peer_id, topic);
                    }
                    libp2p::gossipsub::Event::Unsubscribed { peer_id, topic } => {
                        info!("Peer {} unsubscribed from {:?}", peer_id, topic);
                    }
                    _ => {}
                }
            }
            crate::network::BehaviourEvent::Mdns(mdns_event) => match mdns_event {
                libp2p::mdns::Event::Discovered(list) => {
                    for (peer_id, addr) in list {
                        info!("mDNS discovered peer {} at {}", peer_id, addr);
                        self.connected_peers.insert(peer_id, addr);
                        // Drain any queued messages for this peer now
                        // that we know how to reach them. libp2p's
                        // request-response behaviour will auto-dial as
                        // needed when send_request is called.
                        self.drain_outbox_for(swarm, peer_id);
                    }
                }
                libp2p::mdns::Event::Expired(list) => {
                    for (peer_id, _) in list {
                        info!("mDNS peer {} expired", peer_id);
                        self.connected_peers.remove(&peer_id);
                    }
                }
            },
            crate::network::BehaviourEvent::IdentifyBehaviour(id_event) => match id_event {
                libp2p::identify::Event::Received { peer_id, info } => {
                    // Audit F7: full identify payload includes the
                    // peer's listening addresses, agent string, and
                    // protocol set. None is plaintext-secret but all
                    // is network-topology metadata; demote to debug
                    // so it doesn't reach remote log aggregators
                    // configured at INFO. Keep only the PeerId +
                    // count-of-protocols at info level for liveness
                    // visibility.
                    debug!("Identify from {}: agent={:?} protocols={:?} listen_addrs={:?}",
                        peer_id, info.agent_version, info.protocols, info.listen_addrs);
                    info!(
                        "Identify from {} ({} protocols announced)",
                        peer_id,
                        info.protocols.len()
                    );
                }
                libp2p::identify::Event::Sent { peer_id } => {
                    debug!("Sent identify info to {}", peer_id);
                }
                libp2p::identify::Event::Pushed { peer_id, .. } => {
                    debug!("Pushed identify info to {}", peer_id);
                }
                libp2p::identify::Event::Error { peer_id, error } => {
                    warn!("Identify error with {}: {:?}", peer_id, error);
                }
            },
            crate::network::BehaviourEvent::RequestResponse(req_event) => match req_event {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request { request, .. } => {
                        self.process_incoming_dm(swarm, peer, &request.0);
                    }
                    request_response::Message::Response { .. } => {
                        // DMs are one-shot — we never send a response.
                    }
                },
                request_response::Event::ResponseSent { peer, .. } => {
                    info!("DM response sent to {}", peer);
                }
                request_response::Event::InboundFailure { peer, error, .. } => {
                    warn!("DM inbound failure from {}: {:?}", peer, error);
                }
                request_response::Event::OutboundFailure { peer, error, .. } => {
                    warn!("DM outbound failure to {}: {:?}", peer, error);
                }
            },
            crate::network::BehaviourEvent::Prekey(req_event) => {
                self.handle_prekey_event(swarm, req_event);
            }
            // Circuit-relay + hole-punching events. Logged for observability
            // — no state transitions to drive here; libp2p handles the
            // protocol bookkeeping inside the behaviours.
            crate::network::BehaviourEvent::RelayClient(ev) => {
                debug!("Relay client event: {:?}", ev);
            }
            crate::network::BehaviourEvent::RelayServer(ev) => {
                debug!("Relay server event: {:?}", ev);
            }
            crate::network::BehaviourEvent::Dcutr(ev) => {
                debug!("DCUtR event: {:?}", ev);
            }
        }
        Ok(())
    }

    /// Prekey request-response protocol.
    ///
    /// Inbound `Request`: reply with our own signed prekey.
    /// Inbound `Response`: verify, cache, then drain any pending sends /
    /// recvs that were waiting on this prekey.
    fn handle_prekey_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<PrekeyRequest, PrekeyResponse>,
    ) {
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request { request: _, channel, .. } => {
                    // Phase 5 OTPK-pool-drain defence: only attach an
                    // OTPK if this peer hasn't fetched one recently. The
                    // signed prekey is ALWAYS sent (it's our public,
                    // long-term, signed key — nothing to drain). The
                    // OTPK is the consumable resource, so it's the one
                    // we gate.
                    let attach_otpk = self.should_attach_otpk(peer);
                    let otpk_bundle = if attach_otpk {
                        self.pop_one_otpk_bundle()
                    } else {
                        debug!(
                            "Skipping OTPK for {}: rate-limited (within {}s cooldown)",
                            peer,
                            Self::OTPK_FETCH_COOLDOWN_SECS
                        );
                        None
                    };
                    // Phase 2 PQ-X3DH: attach our long-term ML-KEM-768
                    // encapsulation key with its Ed25519 signature. Old
                    // initiators ignore the unknown field; new initiators
                    // use it to upgrade to hybrid X3DH.
                    let pq_prekey = Some(crate::network::MlKemPrekey {
                        ek: self.identity.ml_kem_ek_bytes().to_vec(),
                        signature: self.identity.ml_kem_signature().to_bytes(),
                    });
                    // WP-W (F13/F17): assert EXACTLY the prekey kinds we offer and
                    // sign that assertion, so a downstream strip of otpk/pq_prekey
                    // is detectable by the initiator.
                    let suites = crate::core::identity::SUITE_CLASSICAL
                        | if otpk_bundle.is_some() { crate::core::identity::SUITE_OTPK } else { 0 }
                        | if pq_prekey.is_some() { crate::core::identity::SUITE_PQ } else { 0 };
                    let capability_sig = Some(
                        self.identity
                            .sign_prekey_capability(
                                suites,
                                otpk_bundle.as_ref().map(|o| o.id),
                                otpk_bundle.as_ref().map(|o| &o.x25519_public),
                            )
                            .to_bytes(),
                    );
                    let resp = PrekeyResponse {
                        x25519_public: *self.identity.x25519_public().as_bytes(),
                        signature: self.identity.x25519_signature().to_bytes(),
                        otpk: otpk_bundle,
                        pq_prekey,
                        suites,
                        capability_sig,
                    };
                    if swarm
                        .behaviour_mut()
                        .prekey
                        .send_response(channel, resp)
                        .is_err()
                    {
                        warn!("Failed to send prekey response to {}", peer);
                    }
                }
                request_response::Message::Response { response, .. } => {
                    match self.verify_and_store_prekey(peer, &response) {
                        Ok(prekey_pub) => {
                            info!("Cached verified prekey from {}", peer);
                            // Verify and cache OTPK if attached.
                            if let Some(ref otpk) = response.otpk {
                                if self.verify_otpk(peer, otpk).is_ok() {
                                    info!("Cached verified OTPK id={} from {}", otpk.id, peer);
                                    self.cached_otpks.insert(peer, otpk.clone());
                                } else {
                                    warn!("Dropping unverifiable OTPK from {}", peer);
                                }
                            }
                            // Phase 2 PQ-X3DH: verify and cache the PQ prekey
                            // if attached. A bad signature is a soft failure —
                            // session continues with classical X3DH.
                            // Phase 2.B: ALSO persist to SQLite so a node
                            // restart doesn't lose the PQ pubkey.
                            if let Some(ref pq) = response.pq_prekey {
                                match self.verify_pq_prekey(peer, pq) {
                                    Ok(()) => {
                                        info!(
                                            "Cached verified PQ prekey ({}B) from {}",
                                            pq.ek.len(),
                                            peer
                                        );
                                        self.cached_pq_prekeys.insert(peer, pq.ek.clone());
                                        if let Some(ref store) = self.message_store {
                                            if let Err(e) =
                                                store.save_pq_prekey(&peer.to_bytes(), &pq.ek)
                                            {
                                                warn!("Failed to persist PQ prekey for {}: {}", peer, e);
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Dropping PQ prekey from {} (classical fallback): {}",
                                            peer, e
                                        );
                                    }
                                }
                            }
                            self.inflight_prekey_fetches.remove(&peer);
                            self.process_pending(swarm, peer, prekey_pub);
                        }
                        Err(e) => {
                            warn!("Dropping prekey response from {}: {}", peer, e);
                            self.inflight_prekey_fetches.remove(&peer);
                        }
                    }
                }
            },
            request_response::Event::OutboundFailure { peer, error, .. } => {
                warn!("Prekey outbound failure to {}: {:?}", peer, error);
                self.inflight_prekey_fetches.remove(&peer);
            }
            request_response::Event::InboundFailure { peer, error, .. } => {
                warn!("Prekey inbound failure from {}: {:?}", peer, error);
            }
            request_response::Event::ResponseSent { .. } => {}
        }
    }

    /// Phase 2 PQ-X3DH. Verify the Ed25519 signature on a peer's
    /// `MlKemPrekey` bundle. Signature is over
    /// `ML_KEM_PREKEY_SIG_DOMAIN || ek` using the peer's identity
    /// Ed25519 key (extracted from their PeerId-embedded inline pubkey).
    /// Returns Ok(()) on valid sig + correct ek length; caller is
    /// responsible for inserting into `cached_pq_prekeys`.
    fn verify_pq_prekey(
        &self,
        sender: PeerId,
        pq: &crate::network::MlKemPrekey,
    ) -> Result<()> {
        if pq.ek.len() != crate::core::identity::ML_KEM_EK_LEN {
            anyhow::bail!(
                "wrong ek length: expected {}, got {}",
                crate::core::identity::ML_KEM_EK_LEN,
                pq.ek.len()
            );
        }
        let multihash = sender.as_ref();
        if multihash.code() != 0 {
            anyhow::bail!("peer id does not embed an inline public key");
        }
        let libp2p_pk = libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest())
            .map_err(|e| anyhow::anyhow!("decode peer pubkey: {}", e))?;
        let ed_bytes = libp2p_pk
            .try_into_ed25519()
            .map_err(|_| anyhow::anyhow!("peer is not Ed25519"))?
            .to_bytes();
        let verifying = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|e| anyhow::anyhow!("ed25519 key decode: {}", e))?;
        let sig = Ed25519Sig::from_bytes(&pq.signature);
        verifying
            .verify_strict(
                &crate::core::identity::ml_kem_prekey_signing_bytes(&pq.ek),
                &sig,
            )
            .map_err(|_| anyhow::anyhow!("PQ prekey signature did not verify"))
    }

    /// Verify the Ed25519 signature on a prekey response and persist it.
    /// Returns the verified X25519 public key for immediate use by the
    /// caller (avoids a round-trip through the store).
    fn verify_and_store_prekey(
        &self,
        sender: PeerId,
        resp: &PrekeyResponse,
    ) -> Result<X25519Pub> {
        let multihash = sender.as_ref();
        if multihash.code() != 0 {
            anyhow::bail!("peer id does not embed an inline public key");
        }
        let libp2p_pk = libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest())
            .map_err(|e| anyhow::anyhow!("decode peer pubkey: {}", e))?;
        let ed_bytes = libp2p_pk
            .try_into_ed25519()
            .map_err(|_| anyhow::anyhow!("peer is not Ed25519"))?
            .to_bytes();
        let verifying = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|e| anyhow::anyhow!("ed25519 key decode: {}", e))?;

        let sig = Ed25519Sig::from_bytes(&resp.signature);
        verifying
            .verify_strict(&prekey_signing_bytes(&resp.x25519_public), &sig)
            .map_err(|_| anyhow::anyhow!("prekey signature did not verify"))?;

        // WP-W (F13/F17): if the responder asserted a capability set, verify it
        // so a stripped/transplanted otpk/pq_prekey fails CLOSED. `suites == 0`
        // = legacy peer with no assertion (per-field verify only, as before).
        if resp.suites != 0 {
            if !capability_consistent(resp.suites, resp.otpk.is_some(), resp.pq_prekey.is_some()) {
                anyhow::bail!(
                    "prekey capability mismatch from {} (suites={:#x}, otpk={}, pq={}) — \
                     stripped or transplanted field",
                    sender,
                    resp.suites,
                    resp.otpk.is_some(),
                    resp.pq_prekey.is_some()
                );
            }
            let cap_sig = resp
                .capability_sig
                .ok_or_else(|| anyhow::anyhow!("capability suites set but no capability_sig"))?;
            let cap_bytes = crate::core::identity::prekey_capability_signing_bytes(
                resp.suites,
                &resp.x25519_public,
                resp.otpk.as_ref().map(|o| o.id),
                resp.otpk.as_ref().map(|o| &o.x25519_public),
                resp.pq_prekey.as_ref().map(|p| p.ek.as_slice()),
            );
            verifying
                .verify_strict(&cap_bytes, &Ed25519Sig::from_bytes(&cap_sig))
                .map_err(|_| anyhow::anyhow!("prekey capability signature did not verify"))?;
        }

        // WP-W (F13) TOFU downgrade pin: if we have previously stored a PQ prekey
        // from this peer, a later response that omits PQ is a downgrade — reject.
        // (Reuses the existing pq-prekey persistence as the pin; first contact
        // has no pin so it is allowed.)
        let prev_pq_seen = self
            .message_store
            .as_ref()
            .map(|s| matches!(s.load_pq_prekey(&sender.to_bytes()), Ok(Some(_))))
            .unwrap_or(false);
        if is_pq_downgrade(prev_pq_seen, resp.pq_prekey.is_some()) {
            anyhow::bail!(
                "PQ-capable peer {} sent a prekey response without PQ — downgrade rejected",
                sender
            );
        }

        // WP-W (F13/F17) PQ-mandatory cutover: when configured for a uniform PQ
        // deployment, reject any response with no PQ prekey. This closes the
        // full-strip-to-legacy gap (a stripped response that mimics a pre-PQ
        // peer with suites=0) — at the cost of refusing genuinely pre-Phase-2
        // peers. Off by default; flip on for the cutover.
        if self.config.pq_mandatory && resp.pq_prekey.is_none() {
            anyhow::bail!("pq_mandatory: peer {} offers no PQ prekey — rejecting", sender);
        }

        if let Some(ref store) = self.message_store {
            store.save_prekey(&sender.to_bytes(), &resp.x25519_public, &resp.signature)?;
        }
        Ok(X25519Pub::from(resp.x25519_public))
    }

    // ============================================================
    // Ratchet integration: send path
    // ============================================================

    /// Best-effort dial of `peer` through every configured relay, using
    /// the deterministically-constructible circuit address
    /// `<relay>/p2p-circuit/p2p/<peer>`. No DHT lookup is needed: we know
    /// the relay (it is hardcoded / `--relay`) and the target PeerId (it
    /// is the contact). `PeerCondition::DisconnectedAndNotDialing` makes
    /// this a no-op when we are already connected to or dialing the peer,
    /// so calling it on every send-to-offline-peer is cheap and safe.
    fn dial_via_relay(&self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
        for relay in &self.config.relay_addrs {
            let circuit: Multiaddr = match format!("{}/p2p-circuit/p2p/{}", relay, peer).parse() {
                Ok(a) => a,
                Err(e) => {
                    warn!("Bad relay-circuit addr from {:?}: {}", relay, e);
                    continue;
                }
            };
            let opts = DialOpts::peer_id(peer)
                .addresses(vec![circuit])
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .build();
            match swarm.dial(opts) {
                Ok(()) => info!("Relay-dialing {} via {}", peer, relay),
                Err(e) => debug!("Relay dial to {} skipped/failed: {}", peer, e),
            }
        }
    }

    /// User-initiated send. Three cases:
    /// 1. Session already exists  → encrypt and send straight away.
    /// 2. No session, but we have the peer's prekey cached/loaded
    ///    → run X3DH-lite as initiator, create session, send (with the
    ///    X3DH ephemeral attached in the first message header).
    /// 3. No session and no prekey → queue the plaintext, fire a
    ///    prekey fetch, drain on response.
    fn try_send_or_queue(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        plaintext: String,
    ) {
        // If the peer isn't currently connected, persist the message to
        // the outbox and stop. The ConnectionEstablished handler will
        // drain the outbox the next time the peer becomes reachable —
        // including across our own restarts (the outbox is on disk).
        // We accept that this doesn't help the "both never online at
        // once" case; that needs a relay layer, which is its own feature.
        if !self.connected_peers.contains_key(&peer) {
            // Best-effort relayed dial. Two NAT'd peers that are each
            // only connected to the relay never form an A<->B link on
            // their own — so a first message would sit in the outbox
            // forever (the mailbox can't help before a prekey is
            // cached). The relay-circuit address is fully constructible
            // from the known relay + the target PeerId, so we can dial
            // it directly with NO DHT lookup. If/when the dial lands,
            // ConnectionEstablished drains this very outbox, fetches the
            // prekey, runs X3DH and delivers. Idempotent across repeated
            // sends via PeerCondition::DisconnectedAndNotDialing.
            self.dial_via_relay(swarm, peer);

            // Phase 5 encrypt-once. If we can ratchet-encrypt right
            // now (session exists OR cached prekey allows X3DH
            // bootstrap), do it ONCE and feed the same ciphertext into
            // BOTH the outbox AND the mailbox publish — so when the
            // recipient eventually receives the message via either
            // path, the OTHER path's copy is byte-identical and the
            // ratchet's already-consumed-mk check makes the second
            // arrival a silent no-op. No more F8 duplicate delivery.
            //
            // If we can't encrypt yet (no session, no cached prekey),
            // fall through to the legacy plaintext outbox path. The
            // mailbox can't help — the recipient hasn't published a
            // prekey to us — so they must come online to us directly
            // for the first message.
            let outbox_result = if let Some(wire_bytes) =
                self.try_encrypt_offline(peer, &plaintext)
            {
                self.put_mailbox_drop_bytes(swarm, peer, &wire_bytes);
                self.message_store.as_ref().map(|store| {
                    store.outbox_add_wire(&peer.to_bytes(), &wire_bytes, 7 * 24 * 3600)
                })
            } else {
                self.message_store.as_ref().map(|store| {
                    store.outbox_add(&peer.to_bytes(), plaintext.as_bytes(), 7 * 24 * 3600)
                })
            };
            match outbox_result {
                Some(Ok(_)) => {
                    info!("Peer {} not connected — queued in outbox", peer);
                    println!(
                        "📭 Peer not connected — message queued (will send when peer appears)"
                    );
                }
                Some(Err(e)) => {
                    error!("Failed to add to outbox for {}: {}", peer, e);
                }
                None => {
                    error!("No message store available; message to {} is lost", peer);
                }
            }
            return;
        }

        if self.restore_session_if_persisted(&peer) {
            self.encrypt_and_send_existing(swarm, peer, &plaintext, None);
            return;
        }

        if let Some(prekey_pub) = self.cached_prekey(&peer) {
            self.bootstrap_initiator_and_send(swarm, peer, &plaintext, prekey_pub);
            return;
        }

        // Need to fetch the prekey first. Queue this message.
        self.pending_sends.entry(peer).or_default().push(plaintext);
        if self.inflight_prekey_fetches.insert(peer) {
            info!("Fetching prekey from {} before send", peer);
            swarm
                .behaviour_mut()
                .prekey
                .send_request(&peer, PrekeyRequest);
        }
    }

    /// Drain the on-disk outbox for `peer`. Called when a peer becomes
    /// reachable (ConnectionEstablished or mDNS discovery). Two row
    /// kinds, distinguished by `is_wire_bytes`:
    ///
    /// - `false` (legacy / no-session-at-queue-time): content is
    ///   plaintext. Re-feed through `try_send_or_queue`, which encrypts
    ///   now (session probably exists by now, having just connected).
    /// - `true` (Phase 5 encrypt-once): content is the already-encrypted
    ///   `ProtocolMessage` wire bytes. Send directly via
    ///   `request_response::send_request` so the recipient sees the
    ///   byte-identical ciphertext that was published to the DHT —
    ///   ratchet dedup makes the second arrival a no-op.
    ///
    /// The outbox row is deleted only after the message is handed off.
    fn drain_outbox_for(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        let entries = match self.message_store.as_ref() {
            Some(store) => match store.outbox_get_for(&peer.to_bytes()) {
                Ok(v) => v,
                Err(e) => {
                    warn!("Failed to read outbox for {}: {}", peer, e);
                    return;
                }
            },
            None => return,
        };

        if entries.is_empty() {
            return;
        }
        info!("Draining {} outbox entries for {}", entries.len(), peer);

        for (row_id, content, is_wire) in entries {
            if is_wire {
                // Phase 5 encrypt-once: send the stored ProtocolMessage
                // bytes directly. The ratchet has already advanced for
                // this message at outbox-add time; re-encrypting now
                // would produce a different ciphertext and the
                // recipient would treat them as two distinct messages.
                debug!("Draining outbox row {} for {} as wire bytes ({}B)",
                    row_id, peer, content.len());
                swarm
                    .behaviour_mut()
                    .request_response
                    .send_request(&peer, DirectMessageRequest(content));
            } else {
                let plaintext = String::from_utf8_lossy(&content).into_owned();
                self.try_send_or_queue(swarm, peer, plaintext);
            }
            if let Some(ref store) = self.message_store {
                if let Err(e) = store.outbox_delete(row_id) {
                    warn!("Failed to delete outbox row {}: {}", row_id, e);
                }
            }
        }
    }

    /// Run the initiator side of X3DH and create a new session.
    /// Uses the 3-DH (OTPK) variant if a one-time prekey is cached for
    /// `peer`, otherwise falls back to the 2-DH variant. The first
    /// message carries `x3dh_eph` and, when applicable, `otpk_id`.
    fn bootstrap_initiator_and_send(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        plaintext: &str,
        their_prekey_pub: X25519Pub,
    ) {
        let hello = self.build_x3dh_hello(peer, their_prekey_pub);
        self.encrypt_and_send_existing(swarm, peer, plaintext, Some(hello));
    }

    /// Run the initiator side of X3DH. Picks one of four variants
    /// based on what's cached for this peer:
    ///
    ///   classical 2-DH   — no OTPK,  no PQ prekey
    ///   classical 3-DH   — OTPK,     no PQ prekey
    ///   hybrid    2-DH   — no OTPK,  PQ prekey  → initiator_derive_hybrid
    ///   hybrid    3-DH   — OTPK,     PQ prekey  → initiator_derive_with_otpk_hybrid
    ///
    /// Inserts the resulting ratchet state into `self.sessions` and
    /// returns the `FirstMessageHello` payload (ephemeral pub, optional
    /// OTPK id, optional ML-KEM ciphertext) that the caller wraps into
    /// the first message's `EncryptedPayload`.
    fn build_x3dh_hello(
        &mut self,
        peer: PeerId,
        their_prekey_pub: X25519Pub,
    ) -> FirstMessageHello {
        // PQ encapsulation is optional. Run it once up-front so both
        // OTPK / no-OTPK branches can use the same `pq_ss`. A failure
        // here downgrades the session to classical with a warn log.
        // Phase 2.B: if the in-memory cache is empty (e.g. after node
        // restart) fall back to the SQLite store, then re-populate
        // the in-memory cache for subsequent sessions.
        if !self.cached_pq_prekeys.contains_key(&peer) {
            if let Some(ref store) = self.message_store {
                if let Ok(Some(ek)) = store.load_pq_prekey(&peer.to_bytes()) {
                    debug!("Loaded PQ prekey for {} from store ({}B)", peer, ek.len());
                    self.cached_pq_prekeys.insert(peer, ek);
                }
            }
        }
        let pq_pair = self
            .cached_pq_prekeys
            .get(&peer)
            .and_then(|ek| match x3dh::pq_encapsulate(ek) {
                Ok((ct, ss)) => Some((ct, ss)),
                Err(e) => {
                    warn!("PQ encapsulate failed for {}: {} (classical fallback)", peer, e);
                    None
                }
            });

        let otpk = self.cached_otpks.remove(&peer);

        match (otpk, &pq_pair) {
            (Some(otpk_bundle), Some((_ct, pq_ss))) => {
                let otpk_pub = X25519Pub::from(otpk_bundle.x25519_public);
                let (eph_pub, sk) = x3dh::initiator_derive_with_otpk_hybrid(
                    self.identity.x25519_secret(),
                    &their_prekey_pub,
                    &otpk_pub,
                    pq_ss,
                );
                let session = RatchetState::new_initiator(sk, their_prekey_pub);
                self.sessions.insert(peer, session);
                FirstMessageHello {
                    x3dh_eph: eph_pub,
                    otpk_id: Some(otpk_bundle.id),
                    ml_kem_ct: pq_pair.map(|(ct, _)| ct),
                }
            }
            (Some(otpk_bundle), None) => {
                let otpk_pub = X25519Pub::from(otpk_bundle.x25519_public);
                let (eph_pub, sk) = x3dh::initiator_derive_with_otpk(
                    self.identity.x25519_secret(),
                    &their_prekey_pub,
                    &otpk_pub,
                );
                let session = RatchetState::new_initiator(sk, their_prekey_pub);
                self.sessions.insert(peer, session);
                FirstMessageHello {
                    x3dh_eph: eph_pub,
                    otpk_id: Some(otpk_bundle.id),
                    ml_kem_ct: None,
                }
            }
            (None, Some((_ct, pq_ss))) => {
                let (eph_pub, sk) = x3dh::initiator_derive_hybrid(
                    self.identity.x25519_secret(),
                    &their_prekey_pub,
                    pq_ss,
                );
                let session = RatchetState::new_initiator(sk, their_prekey_pub);
                self.sessions.insert(peer, session);
                FirstMessageHello {
                    x3dh_eph: eph_pub,
                    otpk_id: None,
                    ml_kem_ct: pq_pair.map(|(ct, _)| ct),
                }
            }
            (None, None) => {
                let (eph_pub, sk) = x3dh::initiator_derive(
                    self.identity.x25519_secret(),
                    &their_prekey_pub,
                );
                let session = RatchetState::new_initiator(sk, their_prekey_pub);
                self.sessions.insert(peer, session);
                FirstMessageHello {
                    x3dh_eph: eph_pub,
                    otpk_id: None,
                    ml_kem_ct: None,
                }
            }
        }
    }

    /// Encrypt `plaintext` with the existing ratchet session for `peer`
    /// and dispatch it via the DM request-response protocol. Persists
    /// the local plaintext copy + the updated session blob.
    ///
    /// `hello` carries the X3DH ephemeral pubkey and (optionally) the
    /// OTPK id, both of which appear ONLY in the first message of a
    /// fresh session and are `None` after that.
    fn encrypt_and_send_existing(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        plaintext: &str,
        hello: Option<FirstMessageHello>,
    ) {
        let Some((wire_bytes, ttl)) = self.ratchet_encrypt_and_wrap(peer, plaintext, hello) else {
            return;
        };

        // F16 (WP-R): persist the advanced ratchet state BEFORE the ciphertext
        // leaves the host. On persist failure, do NOT send — a reload would
        // reuse the (message_key, zero-nonce) pair for a different plaintext.
        if !self.persist_session(&peer) {
            warn!("Aborting send to {}: session persist failed (nonce-reuse risk)", peer);
            return;
        }

        swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer, DirectMessageRequest(wire_bytes));

        // Local plaintext copy (so history shows it) — not session state, so
        // fine to write after the send.
        if let Some(ref store) = self.message_store {
            if let Err(e) = store.store_message(
                &self.identity.peer_id().to_bytes(),
                &peer.to_bytes(),
                plaintext.as_bytes(),
                ttl,
            ) {
                warn!("Failed to store local plaintext copy: {}", e);
            }
        }

        println!("📤 Encrypted message sent to {}", peer);
    }

    /// Phase-4-mailbox helper. Ratchet-encrypts `plaintext` for `peer`,
    /// wraps it in a signed `ProtocolMessage`, returns the wire bytes
    /// AND the message's TTL. Side-effects (advance ratchet state, log
    /// errors) are identical to the send path, but no actual network
    /// I/O happens — the caller decides whether to `send_request` or
    /// `put_record` the bytes. Returns `None` on any encrypt/serialize
    /// failure (every internal error path is logged at `error!`).
    ///
    /// Caller must ensure a session exists for `peer` first — typically
    /// by calling `restore_session_if_persisted` and only invoking this
    /// when that succeeded. `hello` is `None` for an existing-session
    /// send and `Some(...)` only for the first message of a fresh X3DH
    /// session.
    fn ratchet_encrypt_and_wrap(
        &mut self,
        peer: PeerId,
        plaintext: &str,
        hello: Option<FirstMessageHello>,
    ) -> Option<(Vec<u8>, i64)> {
        self.ratchet_encrypt_and_wrap_bytes(peer, plaintext.as_bytes(), hello, 0)
    }

    /// Bytes-and-kind variant of [`Self::ratchet_encrypt_and_wrap`].
    /// Group send paths (Phase 5) use this directly so they can stamp
    /// the right `kind` (1 = GroupControl, 2 = GroupMessageEnvelope)
    /// onto the produced `EncryptedPayload`. The legacy text-DM helper
    /// above forwards here with `kind=0`.
    fn ratchet_encrypt_and_wrap_bytes(
        &mut self,
        peer: PeerId,
        plaintext: &[u8],
        hello: Option<FirstMessageHello>,
        kind: u8,
    ) -> Option<(Vec<u8>, i64)> {
        let ad = Self::ratchet_ad(&self.identity.peer_id(), &peer);

        let ratchet_msg = {
            let session = self.sessions.get_mut(&peer)?;
            match session.encrypt(plaintext, &ad) {
                Ok(m) => m,
                Err(e) => {
                    error!("Ratchet encrypt failed for {}: {}", peer, e);
                    return None;
                }
            }
        };

        let payload = EncryptedPayload {
            dh: ratchet_msg.header.dh,
            pn: ratchet_msg.header.pn,
            n: ratchet_msg.header.n,
            ct: ratchet_msg.ciphertext,
            x3dh_eph: hello.as_ref().map(|h| *h.x3dh_eph.as_bytes()),
            otpk_id: hello.as_ref().and_then(|h| h.otpk_id),
            kind,
            // Phase 2: ml_kem_ct is set ONLY for the first message of a
            // fresh PQ-hybrid session — `build_x3dh_hello` populates it
            // when the responder's `cached_pq_prekeys` entry exists.
            // Steady-state encrypts pass `hello = None` → ml_kem_ct = None.
            // `.take()` would be ideal but `hello` is borrowed; we
            // `.clone()` the ct bytes (one-shot copy, 1088 bytes max).
            ml_kem_ct: hello.as_ref().and_then(|h| h.ml_kem_ct.clone()),
        };

        let payload_bytes = match payload.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                error!("Failed to serialize EncryptedPayload: {}", e);
                return None;
            }
        };

        // Phase 5 sealed sender: if we know the recipient's X25519
        // prekey (cached from a previous fetch or current X3DH path)
        // use `new_sealed` so transport-layer observers see only `to`
        // and the encrypted payload — not our own sender PeerId.
        // Falls back to the legacy direct path when the prekey isn't
        // cached (typically only the very first send to a brand-new
        // contact before the prekey-fetch reply has landed).
        //
        // Phase 3 deniable variants are selected per `config.deniable_dm`.
        // When set, the per-message Ed25519 signature is omitted (empty
        // signature on direct path, empty inner sig in sealed cert).
        // Receivers' AEAD-via-ratchet provides authenticity; no third
        // party can prove which session participant authored a given
        // message. Wire-incompatible with pre-Phase-3 recipients (they
        // require a non-empty signature) — opt-in for a reason.
        let proto_msg_result = if let Some(recipient_prekey) = self.cached_prekey(&peer) {
            if self.config.deniable_dm {
                ProtocolMessage::new_sealed_deniable(
                    peer.to_bytes(),
                    self.identity.peer_id().to_bytes(),
                    payload_bytes,
                    recipient_prekey.as_bytes(),
                )
            } else {
                ProtocolMessage::new_sealed(
                    peer.to_bytes(),
                    self.identity.peer_id().to_bytes(),
                    payload_bytes,
                    self.identity.keypair(),
                    recipient_prekey.as_bytes(),
                )
            }
        } else if self.config.deniable_dm {
            Ok(ProtocolMessage::new_direct_deniable(
                peer.to_bytes(),
                self.identity.peer_id().to_bytes(),
                payload_bytes,
            ))
        } else {
            ProtocolMessage::new_direct_signed(
                peer.to_bytes(),
                self.identity.peer_id().to_bytes(),
                payload_bytes,
                self.identity.keypair(),
            )
        };
        let proto_msg = match proto_msg_result {
            Ok(m) => m,
            Err(e) => {
                error!("Failed to build outbound envelope: {}", e);
                return None;
            }
        };

        let ttl = proto_msg.ttl;
        let wire_bytes = match proto_msg.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                error!("Failed to serialize ProtocolMessage: {}", e);
                return None;
            }
        };

        Some((wire_bytes, ttl))
    }

    /// Phase 5 encrypt-once helper. Performs the ratchet encryption
    /// (existing session OR fresh X3DH bootstrap from a cached prekey)
    /// for `peer` and returns the resulting `ProtocolMessage` wire
    /// bytes. Returns `None` if neither encryption path is available
    /// (no session and no cached prekey — typical for a brand-new
    /// contact whose prekey we've never fetched).
    ///
    /// Centralizing the encryption here lets the offline branch of
    /// `try_send_or_queue` encrypt EXACTLY ONCE and feed the same
    /// wire bytes into both the persistent outbox and the DHT mailbox
    /// publish path, so the recipient sees one ciphertext (not two
    /// distinct ones at different ratchet positions — audit F8).
    fn try_encrypt_offline(&mut self, peer: PeerId, plaintext: &str) -> Option<Vec<u8>> {
        let wire = if self.restore_session_if_persisted(&peer) {
            self.ratchet_encrypt_and_wrap(peer, plaintext, None)
                .map(|(b, _ttl)| b)
        } else {
            let prekey_pub = self.cached_prekey(&peer)?;
            // Inline X3DH bootstrap (parallel to `bootstrap_initiator_and_send`
            // but without the network send — the wire bytes are returned to the
            // caller for delivery via outbox + mailbox). Uses the same
            // `build_x3dh_hello` helper so the PQ-hybrid logic stays in one place.
            let hello = self.build_x3dh_hello(peer, prekey_pub);
            self.ratchet_encrypt_and_wrap(peer, plaintext, Some(hello))
                .map(|(b, _ttl)| b)
        };
        // F32 (WP-K): persist the ADVANCED ratchet state to disk BEFORE the
        // caller queues the ciphertext (mailbox drop + outbox). Otherwise a
        // crash/restart would reload a stale session and the next send could
        // reuse a (message_key, zero-nonce) pair for a different plaintext
        // (the F16 two-time-pad). Mirrors the online path, which persists after
        // every ratchet advance (encrypt_and_send_existing).
        if wire.is_some() && !self.persist_session(&peer) {
            warn!("offline send: session persist failed for {}, dropping (nonce-reuse risk)", peer);
            return None;
        }
        wire
    }

    /// Phase 5 encrypt-once helper. Publishes pre-encrypted
    /// `ProtocolMessage` wire bytes to the DHT mailbox at
    /// `(slot_kad_key(recipient, slot), drop_kad_key(recipient, self, slot))`.
    /// Records the drop locally so the republish loop keeps it alive
    /// until `expires_at` or recipient ACK.
    ///
    /// The caller supplies the wire bytes — typically from
    /// `try_encrypt_offline` — so the same ciphertext can also be
    /// queued into the outbox via `outbox_add_wire`.
    fn put_mailbox_drop_bytes(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        wire_bytes: &[u8],
    ) {
        let now = unix_seconds_now();
        let slot = mailbox::slot_id_for(now);
        let recipient_bytes = peer.to_bytes();
        let sender_bytes = self.identity.peer_id().to_bytes();
        let slot_key = mailbox::slot_kad_key(&recipient_bytes, slot);
        let drop_key = mailbox::drop_kad_key(&recipient_bytes, &sender_bytes, slot);

        if let Err(e) = swarm.behaviour_mut().kademlia.start_providing(slot_key.clone()) {
            warn!("Mailbox start_providing({}) failed: {:?}", peer, e);
        }

        let record = kad::Record {
            key: drop_key.clone(),
            value: wire_bytes.to_vec(),
            publisher: None,
            // F25 (WP-S): stamp the intended TTL so foreign DHT nodes retain the
            // drop for the full window instead of their shorter default.
            expires: Some(
                std::time::Instant::now()
                    + std::time::Duration::from_secs(mailbox::DEFAULT_DROP_TTL_SECS as u64),
            ),
        };
        match swarm
            .behaviour_mut()
            .kademlia
            .put_record(record, kad::Quorum::One)
        {
            Ok(_qid) => {
                debug!(
                    "Mailbox put_record submitted for {} at slot {} ({}B)",
                    peer,
                    slot,
                    wire_bytes.len()
                );
            }
            Err(e) => {
                warn!("Mailbox put_record({}) failed: {:?}", peer, e);
                return;
            }
        }

        if let Some(ref store) = self.message_store {
            let expires_at = now + mailbox::DEFAULT_DROP_TTL_SECS;
            if let Err(e) = store.mailbox_drop_record(&recipient_bytes, slot, wire_bytes, expires_at)
            {
                warn!("Failed to persist mailbox_drop for {}: {}", peer, e);
            }
        }

        // Phase 4 session-keyed parallel publish. When we already have
        // a Double-Ratchet session with `peer`, derive the shared
        // session_id and additionally PUT the same wire bytes under
        // `session_drop_kad_key(session_id, slot)`. A passive observer
        // sees only the opaque session-hash; only the recipient can
        // re-derive the same key. During the Phase-4 migration window
        // we keep publishing the legacy key too so pre-Phase-4
        // recipients (no session-keyed poll loop) can still fetch.
        if let Some(sid) = self
            .sessions
            .get(&peer)
            .map(|s| s.session_id())
        {
            let session_drop_key = mailbox::session_drop_kad_key(&sid, slot);
            let session_record = kad::Record {
                key: session_drop_key,
                value: wire_bytes.to_vec(),
                publisher: None,
                expires: Some(
                    std::time::Instant::now()
                        + std::time::Duration::from_secs(mailbox::DEFAULT_DROP_TTL_SECS as u64),
                ),
            };
            match swarm
                .behaviour_mut()
                .kademlia
                .put_record(session_record, kad::Quorum::One)
            {
                Ok(_) => debug!(
                    "Mailbox session put_record for {} at slot {} ({}B)",
                    peer,
                    slot,
                    wire_bytes.len()
                ),
                Err(e) => warn!("Mailbox session put_record({}) failed: {:?}", peer, e),
            }
        }

        info!("📨 Mailbox drop published for {} (slot {})", peer, slot);
    }

    /// Phase-4-mailbox republish tick body. Reads
    /// `mailbox_drops_due_for_republish(REPUBLISH_AFTER_SECS)` and
    /// re-`put_record` + re-`start_providing` each row. Touches the
    /// `last_published_at` column on each successful put so it isn't
    /// re-due next tick.
    ///
    /// We process all due rows in a single tick — typically just a
    /// handful, since each republish is on a ~30-minute interval and
    /// most users send only intermittent DMs. Worst case (a burst of
    /// offline sends followed by a republish), Kad backpressures
    /// internally; `put_record` returns immediately whether or not
    /// the query has actually finished.
    fn republish_mailbox_drops(&mut self, swarm: &mut Swarm<Behaviour>) {
        let Some(ref store) = self.message_store else {
            return;
        };
        let due = match store.mailbox_drops_due_for_republish(mailbox::REPUBLISH_AFTER_SECS) {
            Ok(v) => v,
            Err(e) => {
                warn!("mailbox_drops_due_for_republish failed: {}", e);
                return;
            }
        };
        if due.is_empty() {
            return;
        }
        info!("Republishing {} mailbox drop(s)", due.len());
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        for (id, recipient_pid, slot, wire_bytes) in due {
            let slot_key = mailbox::slot_kad_key(&recipient_pid, slot);
            let drop_key = mailbox::drop_kad_key(&recipient_pid, &my_pid_bytes, slot);
            let ack_key = mailbox::ack_kad_key(&recipient_pid, &my_pid_bytes, slot);

            // Phase 5 mailbox ACK polling. Issue a `get_record` against
            // the recipient's ACK key for this drop. If they've already
            // ingested + ACK'd, the response handler will call
            // `mailbox_drop_ack(id)` and the next republish tick skips
            // this row entirely. We still issue the put_record below
            // optimistically — one wasted republish per drop after the
            // ACK lands but before our query sees it is acceptable.
            let ack_qid = swarm.behaviour_mut().kademlia.get_record(ack_key);
            self.pending_ack_queries.insert(ack_qid, id);

            // Phase 4.B session-keyed ACK poll. If we have a session
            // for this recipient, also poll the session-keyed ACK key
            // — Phase-4 recipients publish only there (not the legacy
            // ack_key). Without this, sender would republish forever
            // even after Phase-4 recipient ingested.
            let session_id_opt = match PeerId::from_bytes(&recipient_pid) {
                Ok(pid) => self.sessions.get(&pid).map(|s| s.session_id()),
                Err(_) => None,
            };
            if let Some(sid) = session_id_opt {
                let session_ack_key = mailbox::session_ack_kad_key(&sid, slot);
                let qid = swarm.behaviour_mut().kademlia.get_record(session_ack_key);
                self.pending_ack_queries.insert(qid, id);
            }

            if let Err(e) = swarm.behaviour_mut().kademlia.start_providing(slot_key) {
                warn!("Republish start_providing failed for id={}: {:?}", id, e);
            }
            let record = kad::Record {
                key: drop_key,
                value: wire_bytes.clone(),
                publisher: None,
                expires: Some(
                    std::time::Instant::now()
                        + std::time::Duration::from_secs(mailbox::DEFAULT_DROP_TTL_SECS as u64),
                ),
            };
            match swarm
                .behaviour_mut()
                .kademlia
                .put_record(record, kad::Quorum::One)
            {
                Ok(_qid) => {
                    if let Err(e) = store.mailbox_drop_touch(id) {
                        warn!("mailbox_drop_touch({}) failed: {}", id, e);
                    }
                }
                Err(e) => warn!("Republish put_record failed for id={}: {:?}", id, e),
            }

            // Phase 4.B session-keyed parallel republish. Keep the
            // session-keyed copy alive on the DHT in step with the
            // legacy copy. Same backoff cadence (the touch happened
            // above; this is just another put_record on the same row).
            if let Some(sid) = session_id_opt {
                let session_drop_key = mailbox::session_drop_kad_key(&sid, slot);
                let session_record = kad::Record {
                    key: session_drop_key,
                    value: wire_bytes,
                    publisher: None,
                    expires: Some(
                        std::time::Instant::now()
                            + std::time::Duration::from_secs(mailbox::DEFAULT_DROP_TTL_SECS as u64),
                    ),
                };
                if let Err(e) = swarm
                    .behaviour_mut()
                    .kademlia
                    .put_record(session_record, kad::Quorum::One)
                {
                    warn!("Republish session put_record failed for id={}: {:?}", id, e);
                }
            }
        }
    }

    /// Phase-4-mailbox poll tick body. Queries the providers DHT for
    /// every slot in `last_polled..now_slot`, capped at the last 24
    /// slots so a fresh install doesn't fan out into a week of queries.
    /// Results come in async via `OutboundQueryProgressed` events,
    /// correlated through `pending_provider_queries`.
    ///
    /// We optimistically set `last_polled_slot = now_slot - 1` AFTER
    /// kicking off the queries — re-querying the in-progress slot on
    /// every tick ensures drops added during the current hour are
    /// still picked up, while completed past slots only need one
    /// query attempt.
    fn poll_mailbox_slots(&mut self, swarm: &mut Swarm<Behaviour>) {
        let Some(ref store) = self.message_store else {
            return;
        };
        let now_slot = mailbox::slot_id_for(unix_seconds_now());
        let last_polled = store.mailbox_last_polled_slot().unwrap_or(0);
        // Cap range to 24 slots so a long-offline recipient doesn't
        // blast the DHT with a 168-slot fan-out. Older drops are
        // still kept alive by the sender's republish loop.
        let start = std::cmp::max(last_polled + 1, now_slot - 23);
        if start > now_slot {
            return;
        }

        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let mut queued = 0;
        for slot in start..=now_slot {
            let slot_key = mailbox::slot_kad_key(&my_pid_bytes, slot);
            let qid = swarm.behaviour_mut().kademlia.get_providers(slot_key);
            self.pending_provider_queries.insert(qid, slot);
            queued += 1;
        }
        if queued > 0 {
            debug!("Mailbox poll: queued {} provider queries (slots {}..={})",
                queued, start, now_slot);
        }

        // Phase 4 session-keyed parallel poll. For each Double-Ratchet
        // session we hold, derive its session_id and `get_record` the
        // session_drop_key for every slot in our range. Result comes
        // back through `pending_record_queries` and feeds the regular
        // `process_incoming_dm` pipeline — the wire bytes are the same
        // shape whether the source was legacy or session-keyed.
        //
        // For sessions that the corresponding sender hasn't yet
        // upgraded to Phase 4, the get_record simply returns "no
        // record" — no extra round-trip cost beyond the empty lookups.
        // F36: enumerate from DISK, not just `self.sessions` — an idle session
        // evicted for memory must still have its session-keyed slots polled.
        let active_sessions = self.persisted_session_ids();
        for (peer, sid) in active_sessions {
            for slot in start..=now_slot {
                let key = mailbox::session_drop_kad_key(&sid, slot);
                let qid = swarm.behaviour_mut().kademlia.get_record(key);
                // Reuse pending_record_queries; the value carries the
                // peer for attribution. Result handler doesn't need to
                // know whether the lookup was session- or pid-keyed.
                self.pending_record_queries.insert(qid, (slot, peer));
            }
        }

        // Bump last_polled to one before now_slot — the current slot
        // remains "in progress" and gets re-queried each tick.
        if now_slot > 0 {
            if let Err(e) = store.mailbox_set_last_polled_slot(now_slot - 1) {
                warn!("mailbox_set_last_polled_slot failed: {}", e);
            }
        }
    }

    /// Handle a Kademlia event. Most events we ignore (libp2p's kad
    /// behaviour is chatty); the two we care about are the results of
    /// our own `get_providers` and `get_record` queries, correlated
    /// back through `pending_provider_queries` / `pending_record_queries`.
    fn handle_kad_event(&mut self, swarm: &mut Swarm<Behaviour>, event: kad::Event) {
        let kad::Event::OutboundQueryProgressed { id, result, .. } = event else {
            // Bootstrap, routing-table updates, etc. — log only if
            // they look unusual; the default kad behaviour is very
            // verbose.
            return;
        };
        match result {
            kad::QueryResult::GetProviders(Ok(ok)) => {
                self.handle_mailbox_providers_result(swarm, id, ok);
            }
            kad::QueryResult::GetProviders(Err(e)) => {
                if let Some(slot) = self.pending_provider_queries.remove(&id) {
                    debug!("Mailbox get_providers for slot {} failed: {:?}", slot, e);
                }
            }
            kad::QueryResult::GetRecord(Ok(ok)) => {
                // Phase 5: GetRecord results come from two distinct
                // query sources — the recipient-side drop fetch
                // (`pending_record_queries`) and the sender-side ACK
                // poll (`pending_ack_queries`). Dispatch by which map
                // owns the QueryId. We check ACK first because it has
                // simpler semantics (no decrypt path).
                if self.pending_ack_queries.contains_key(&id) {
                    self.handle_mailbox_ack_result(id, ok);
                } else {
                    self.handle_mailbox_record_result(swarm, id, ok);
                }
            }
            kad::QueryResult::GetRecord(Err(e)) => {
                if let Some(drop_id) = self.pending_ack_queries.remove(&id) {
                    debug!("Mailbox ACK get_record for drop_id={} failed: {:?}", drop_id, e);
                } else if let Some((slot, sender)) = self.pending_record_queries.remove(&id) {
                    debug!("Mailbox get_record for slot {} sender {} failed: {:?}",
                        slot, sender, e);
                }
            }
            kad::QueryResult::PutRecord(_) | kad::QueryResult::StartProviding(_) => {
                // Our own put/announce queries; nothing more to do.
            }
            _ => {}
        }
    }

    /// Branch of `handle_kad_event` that processes a `GetProviders`
    /// result for one of our outstanding mailbox poll queries.
    fn handle_mailbox_providers_result(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        id: kad::QueryId,
        ok: kad::GetProvidersOk,
    ) {
        let Some(&slot) = self.pending_provider_queries.get(&id) else {
            return;
        };
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        match ok {
            kad::GetProvidersOk::FoundProviders { providers, .. } => {
                if providers.is_empty() {
                    return;
                }
                debug!(
                    "Mailbox slot {} has {} provider(s)",
                    slot,
                    providers.len()
                );
                for sender in providers {
                    if sender == self.identity.peer_id() {
                        // We see ourselves as a provider for our own
                        // outgoing drops — skip; we don't want to fetch
                        // our own records back.
                        continue;
                    }
                    let drop_key = mailbox::drop_kad_key(&my_pid_bytes, &sender.to_bytes(), slot);
                    let qid = swarm.behaviour_mut().kademlia.get_record(drop_key);
                    self.pending_record_queries.insert(qid, (slot, sender));
                }
            }
            kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. } => {
                // Final step for this query — clean up.
                self.pending_provider_queries.remove(&id);
            }
        }
    }

    /// Branch of `handle_kad_event` that processes a `GetRecord` result
    /// — i.e. the actual encrypted ProtocolMessage bytes for one drop.
    /// Routes through the same `process_incoming_dm` pipeline used for
    /// directly-delivered DMs, so signature verification, ratchet
    /// decrypt, dedup, etc. all happen identically.
    fn handle_mailbox_record_result(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        id: kad::QueryId,
        ok: kad::GetRecordOk,
    ) {
        let Some((slot, sender)) = self.pending_record_queries.get(&id).copied() else {
            return;
        };
        match ok {
            kad::GetRecordOk::FoundRecord(rec) => {
                let bytes = rec.record.value.clone();
                debug!(
                    "Mailbox drop fetched for slot {} sender {} ({}B)",
                    slot,
                    sender,
                    bytes.len()
                );
                // Reuse the existing DM ingestion pipeline. The
                // sender PeerId is the transport-level attribution
                // we'd normally get from the request-response source;
                // we pass it through here even though the bytes came
                // out of the DHT, because `process_incoming_dm`
                // cross-checks the signed envelope's `from` against
                // this value (INVARIANTS §2). A mailbox drop is
                // legitimate iff the signed envelope's `from` equals
                // the provider PeerId we fetched it from.
                let ingested = self.process_incoming_dm(swarm, sender, &bytes);

                // Phase 5 ACK loop. If ingestion succeeded, publish an
                // empty record at `ack_kad_key(self, sender, slot)`
                // so the sender's republish loop sees the ACK and
                // stops re-putting this drop. If ingestion FAILED
                // (envelope-verify mismatch, signature mismatch,
                // §2 cross-check failure, ratchet-decrypt failure),
                // we DON'T ACK — that tells the sender to keep
                // republishing, which is the right behaviour for a
                // legitimately-broken delivery attempt.
                if ingested {
                    self.publish_mailbox_ack(swarm, sender, slot, &bytes);
                }
            }
            kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. } => {
                self.pending_record_queries.remove(&id);
            }
        }
    }

    /// Phase 5 ACK consumer (sender side). A previously-issued
    /// `get_record(ack_kad_key)` returned a record — that means the
    /// recipient has fetched + ingested the drop we published. Call
    /// `mailbox_drop_ack(id)` so the storage row marks
    /// `acknowledged_at`; the next `mailbox_drops_due_for_republish`
    /// scan will skip it, and the next cleanup tick will GC it after
    /// the 24-hour ACK retention window.
    ///
    /// F24 (WP-S): the ACK record VALUE is now a recipient-signed Ed25519
    /// token. We look the drop up by id, recompute the per-drop discriminator
    /// (SHA-256 of the exact wire ciphertext we published), rebuild the
    /// canonical ACK bytes, recover the recipient's verifying key from its
    /// PeerId, and verify the signature before calling `mailbox_drop_ack`.
    /// This closes the unauthenticated-ACK delivery-suppression: a third
    /// party can no longer forge an ACK to stop republishing, and a genuine
    /// ACK for one drop cannot suppress a *different* drop sharing the same
    /// (recipient, sender, slot) key (slots are hour buckets). On any
    /// verification failure we leave the row unacked, so republish continues.
    fn handle_mailbox_ack_result(&mut self, id: kad::QueryId, ok: kad::GetRecordOk) {
        let Some(drop_id) = self.pending_ack_queries.remove(&id) else {
            return;
        };
        let kad::GetRecordOk::FoundRecord(rec) = ok else {
            return;
        };
        let sig_bytes = rec.record.value;
        let Some(ref store) = self.message_store else {
            return;
        };
        let (recipient_pid, slot, wire_ciphertext) = match store.mailbox_drop_by_id(drop_id) {
            Ok(Some(d)) => d,
            Ok(None) => {
                debug!("Mailbox ACK for unknown/cleaned drop_id={} — ignoring", drop_id);
                return;
            }
            Err(e) => {
                warn!("mailbox_drop_by_id({}) failed: {}", drop_id, e);
                return;
            }
        };
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        if !verify_mailbox_ack_token(
            &recipient_pid,
            &my_pid_bytes,
            slot,
            &wire_ciphertext,
            &sig_bytes,
        ) {
            warn!(
                "Mailbox ACK for drop_id={} failed signature verification — ignoring (F24)",
                drop_id
            );
            return;
        }
        debug!("Mailbox ACK verified for drop_id={}", drop_id);
        if let Err(e) = store.mailbox_drop_ack(drop_id) {
            warn!("mailbox_drop_ack({}) failed: {}", drop_id, e);
        }
    }

    /// Phase 5 ACK publisher. After successfully ingesting a mailbox-
    /// fetched drop from `sender` at `slot`, publish an ACK record at
    /// `ack_kad_key(self, sender, slot)`.
    ///
    /// F24 (WP-S): the value is a recipient-signed Ed25519 token over the
    /// canonical bytes `(recipient_pid, sender_pid, slot, drop_discriminator)`
    /// where the discriminator is SHA-256 of the exact wire ciphertext we
    /// ingested. The sender verifies this against the verifying key embedded
    /// in our PeerId before it stops republishing, so a third party can no
    /// longer forge an ACK and one drop's genuine ACK cannot suppress a
    /// different drop sharing the same slot. The same signed value is reused
    /// for the session-keyed ACK below (same drop, same discriminator).
    fn publish_mailbox_ack(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        sender: PeerId,
        slot: i64,
        drop_ciphertext: &[u8],
    ) {
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let sender_bytes = sender.to_bytes();
        let disc = mailbox::drop_discriminator(drop_ciphertext);
        let token = mailbox::ack_token_signing_bytes(&my_pid_bytes, &sender_bytes, slot, &disc);
        let ack_value = self.identity.sign(&token).to_bytes().to_vec();
        let ack_key = mailbox::ack_kad_key(&my_pid_bytes, &sender_bytes, slot);
        let record = kad::Record {
            key: ack_key,
            value: ack_value.clone(),
            publisher: None,
            expires: None,
        };
        match swarm
            .behaviour_mut()
            .kademlia
            .put_record(record, kad::Quorum::One)
        {
            Ok(_qid) => {
                debug!("Mailbox ACK published for sender {} at slot {}", sender, slot);
            }
            Err(e) => {
                warn!(
                    "Mailbox ACK put_record failed for sender {} at slot {}: {:?}",
                    sender, slot, e
                );
            }
        }

        // Phase 4.B session-keyed parallel ACK. If we hold a session
        // for this sender, also publish at the session-keyed ACK key
        // so a Phase-4 sender (who only checks the session ACK key,
        // because their drop went out under session_drop_key) sees it.
        // No-op for pre-Phase-4 senders (no session yet, no key to derive).
        if let Some(sid) = self.sessions.get(&sender).map(|s| s.session_id()) {
            let session_ack_key = mailbox::session_ack_kad_key(&sid, slot);
            let session_record = kad::Record {
                key: session_ack_key,
                value: ack_value,
                publisher: None,
                expires: None,
            };
            match swarm
                .behaviour_mut()
                .kademlia
                .put_record(session_record, kad::Quorum::One)
            {
                Ok(_) => debug!(
                    "Mailbox session-keyed ACK published for {} at slot {}",
                    sender, slot
                ),
                Err(e) => warn!(
                    "Mailbox session-keyed ACK put_record failed for {} at slot {}: {:?}",
                    sender, slot, e
                ),
            }
        }
    }

    // ============================================================
    // Ratchet integration: receive path
    // ============================================================

    /// Returns `true` iff the inbound message was successfully
    /// decrypted and stored. Used by the mailbox path to decide
    /// whether to publish an ACK (Phase 5). The boolean is `false` on
    /// any failure path (parse / signature / cross-check / expiry /
    /// payload-parse / decrypt) AND on the "queued waiting for prekey
    /// fetch" path — that case may eventually become a success but
    /// the caller can't know yet, and the sender should keep
    /// republishing until it does. The non-mailbox call-site
    /// (request-response Request handler) ignores the return value.
    fn process_incoming_dm(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        transport_peer: PeerId,
        request_bytes: &[u8],
    ) -> bool {
        // Step 1: parse the outer envelope.
        let proto_msg = match ProtocolMessage::from_bytes(request_bytes) {
            Ok(m) => m,
            Err(e) => {
                warn!("Failed to parse DM from {}: {}", transport_peer, e);
                return false;
            }
        };

        // Step 2: verify the application-layer Ed25519 signature.
        // Two paths: sealed envelopes need the recipient's X25519
        // prekey private to unseal; direct envelopes verify against
        // the clear `from` field.
        let sealed = proto_msg.is_sealed();
        let verified_sender = if sealed {
            match proto_msg.verify_sealed(self.identity.x25519_secret()) {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        "Dropping sealed DM from transport peer {}: {}",
                        transport_peer, e
                    );
                    return false;
                }
            }
        } else {
            match proto_msg.verify() {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        "Dropping DM from transport peer {}: signature verification failed ({})",
                        transport_peer, e
                    );
                    return false;
                }
            }
        };

        // Step 3: transport peer must equal the signed sender — for
        // direct envelopes only. Sealed envelopes intentionally
        // decouple the transport peer (a relay / DHT-mailbox provider)
        // from the signed sender; that's the whole point of Phase 5
        // sealed sender. The signature inside the seal authenticates
        // the sender; the transport peer is just a delivery agent.
        if !sealed && verified_sender != transport_peer {
            warn!(
                "Dropping DM: transport peer {} != signed sender {}",
                transport_peer, verified_sender
            );
            return false;
        }

        // Step 3.5 (audit F5): drop expired envelopes BEFORE doing any
        // state-modifying work.
        if proto_msg.is_expired() {
            debug!(
                "Dropping stale DM from {}: envelope past its TTL",
                verified_sender
            );
            return false;
        }

        // Step 4: parse the encrypted payload.
        let payload = match EncryptedPayload::from_bytes(&proto_msg.payload) {
            Ok(p) => p,
            Err(e) => {
                warn!("Malformed EncryptedPayload from {}: {}", verified_sender, e);
                return false;
            }
        };

        // Step 5: route to the right decrypt path.
        if self.restore_session_if_persisted(&verified_sender) {
            // An ordinary in-session message: decrypt with the existing
            // session. Only a bootstrap message (one carrying `x3dh_eph`)
            // needs the collision check, and even then our session might
            // legitimately own it (a duplicate/retransmit), so probe on a
            // CLONE first — a real `decrypt` mutates ratchet state before the
            // AEAD check, which would corrupt our session on a wrong-session
            // message.
            if payload.x3dh_eph.is_none()
                || self.session_decrypts_clone(&verified_sender, &payload)
            {
                return self.decrypt_and_store(swarm, verified_sender, &payload);
            }
            // Bootstrap message our session can't decrypt → simultaneous-init
            // collision or a peer that reset its session. Resolve it.
            return self.resolve_bootstrap_collision(swarm, verified_sender, &payload);
        }

        // No session yet — need responder bootstrap. We need both the
        // initiator's X3DH ephemeral (in the payload) AND the initiator's
        // long-term X25519 prekey (cached or fetched).
        let Some(eph_bytes) = payload.x3dh_eph else {
            warn!(
                "Dropping DM from {}: no session and no x3dh_eph in payload",
                verified_sender
            );
            return false;
        };

        if let Some(initiator_x25519) = self.cached_prekey(&verified_sender) {
            self.bootstrap_responder_and_decrypt(
                swarm,
                verified_sender,
                eph_bytes,
                initiator_x25519,
                &payload,
            )
        } else {
            // Queue and fetch. Caller treats this as a non-ACK case.
            self.pending_recvs
                .entry(verified_sender)
                .or_default()
                .push(payload);
            if self.inflight_prekey_fetches.insert(verified_sender) {
                info!(
                    "Fetching prekey from {} to complete responder X3DH",
                    verified_sender
                );
                swarm
                    .behaviour_mut()
                    .prekey
                    .send_request(&verified_sender, PrekeyRequest);
            }
            false
        }
    }

    /// Returns `true` iff bootstrap succeeded AND first-message decrypt
    /// succeeded. Used by `process_incoming_dm` to propagate
    /// success/fail up to the Phase 5 mailbox ACK loop.
    fn bootstrap_responder_and_decrypt(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        eph_bytes: [u8; 32],
        initiator_x25519: X25519Pub,
        payload: &EncryptedPayload,
    ) -> bool {
        self.bootstrap_responder_inner(swarm, peer, eph_bytes, initiator_x25519, payload, true)
    }

    /// Core of the responder bootstrap. `keep = true` installs the derived
    /// session as the peer's session (the normal path). `keep = false`
    /// derives a *throwaway* responder session, decrypts+dispatches the one
    /// first message, then discards it WITHOUT touching `self.sessions` or
    /// the persisted blob — used by the simultaneous-init tie-break winner to
    /// read the loser's colliding first message without abandoning its own
    /// (winning) session. Either way a consumed OTPK is marked spent.
    fn bootstrap_responder_inner(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        eph_bytes: [u8; 32],
        initiator_x25519: X25519Pub,
        payload: &EncryptedPayload,
        keep: bool,
    ) -> bool {
        // All fallible X3DH derivation below (PQ-decap, OTPK load) runs on
        // locals and returns early WITHOUT touching `self.sessions`. That is
        // what makes the `keep = false` throwaway path safe: we only perturb
        // `self.sessions` at the single swap point far below, so an early
        // return here can never drop the tie-break winner's real session.
        let eph_pub = X25519Pub::from(eph_bytes);

        // Phase 2 PQ-X3DH. If the initiator attached an ML-KEM
        // ciphertext, decapsulate it with our long-term ML-KEM dk to
        // recover the PQ shared secret. Decap failure with a present
        // ct is a hard error: the initiator's hybrid-derived SK and a
        // classical responder-derived SK don't match (different HKDF
        // info tags + different ikm), so AEAD would fail anyway —
        // better to drop loudly than silently corrupt the session.
        let pq_ss_opt: Option<[u8; 32]> = match &payload.ml_kem_ct {
            None => None,
            Some(ct) => match x3dh::pq_decapsulate(self.identity.ml_kem_dk_bytes(), ct) {
                Ok(ss) => Some(ss),
                Err(e) => {
                    warn!(
                        "Dropping first DM from {}: PQ decapsulate failed: {}",
                        peer, e
                    );
                    return false;
                }
            },
        };

        // Four-way switch over (OTPK present?) × (PQ present?). The
        // OTPK path refuses to fall back to 2-DH because the initiator
        // definitely committed to 3-DH; a 2-DH derivation would yield
        // a different SK and AEAD would fail anyway.
        let sk = match (payload.otpk_id, pq_ss_opt) {
            (Some(otpk_id), pq_opt) => {
                let otpk_priv_bytes = match self
                    .message_store
                    .as_ref()
                    .and_then(|s| s.load_otpk_private(otpk_id).ok().flatten())
                {
                    Some(b) => b,
                    None => {
                        warn!(
                            "Dropping first DM from {}: OTPK id={} not found in our store",
                            peer, otpk_id
                        );
                        return false;
                    }
                };
                let otpk_secret = x25519_dalek::StaticSecret::from(otpk_priv_bytes);
                match pq_opt {
                    Some(pq_ss) => x3dh::responder_derive_with_otpk_hybrid(
                        self.identity.x25519_secret(),
                        &otpk_secret,
                        &eph_pub,
                        &initiator_x25519,
                        &pq_ss,
                    ),
                    None => x3dh::responder_derive_with_otpk(
                        self.identity.x25519_secret(),
                        &otpk_secret,
                        &eph_pub,
                        &initiator_x25519,
                    ),
                }
            }
            (None, Some(pq_ss)) => x3dh::responder_derive_hybrid(
                self.identity.x25519_secret(),
                &eph_pub,
                &initiator_x25519,
                &pq_ss,
            ),
            (None, None) => x3dh::responder_derive(
                self.identity.x25519_secret(),
                &eph_pub,
                &initiator_x25519,
            ),
        };

        // Clone our signed prekey secret for the ratchet's keepsake
        // (the original stays inside Identity).
        let my_spk_clone =
            x25519_dalek::StaticSecret::from(self.identity.x25519_secret().to_bytes());
        let session = RatchetState::new_responder(sk, my_spk_clone);

        // The single point where `self.sessions` is perturbed. `insert`
        // returns whatever occupied the slot — for `keep = false` that is the
        // tie-break winner's real session, which we restore immediately after
        // the one decrypt call on EVERY exit path (success or failure).
        let saved_session = self.sessions.insert(peer, session);
        let decrypted_ok = self.decrypt_first_message(swarm, peer, payload, keep);

        if !keep {
            // Throwaway responder session: the message was displayed (or not);
            // either way, put the winner's real session back exactly as it was
            // and drop the throwaway. The on-disk blob was never written
            // (decrypt_first_message skips persist when keep=false).
            match saved_session {
                Some(prev) => {
                    self.sessions.insert(peer, prev);
                }
                None => {
                    self.sessions.remove(&peer);
                }
            }
            if !decrypted_ok {
                return false;
            }
        } else if !decrypted_ok {
            // Audit F9: never leave a half-open session on a failed first
            // decrypt. (keep=true is only reached with an empty slot, so
            // `saved_session` is None; removing is correct.)
            self.sessions.remove(&peer);
            return false;
        }

        // Success path: the OTPK has now done its one job. Mark it
        // consumed — the audit-F3 replay gate, since `load_otpk_private`
        // refuses a spent OTPK, so a replay of this first message can't
        // re-bootstrap and overwrite chain progress — then GC the row.
        // The mark is the security-relevant step; the delete is pure
        // hygiene, hence a delete failure is only a warning.
        //
        // The failure path above intentionally leaves the OTPK
        // served-but-not-consumed: a deterministic re-attempt of the
        // same bad first message simply fails again, and the wasted
        // OTPK is what the pool size budgets for.
        if let (Some(id), Some(store)) = (payload.otpk_id, self.message_store.as_ref()) {
            if let Err(e) = store.mark_otpk_consumed(id) {
                warn!("Failed to mark OTPK id={} consumed: {}", id, e);
            }
            if let Err(e) = store.delete_otpk(id) {
                warn!("Failed to delete consumed OTPK id={}: {}", id, e);
            }
        }
        true
    }

    /// Non-mutating probe: does our existing session for `peer` decrypt
    /// `payload`? Runs `decrypt` on a CLONE so the live session's ratchet
    /// state is untouched whether the probe succeeds or fails. Used to tell a
    /// genuine duplicate/retransmit of a first message (which our session DOES
    /// own) apart from a simultaneous-init collision (which it does not).
    fn session_decrypts_clone(&self, peer: &PeerId, payload: &EncryptedPayload) -> bool {
        let Some(session) = self.sessions.get(peer) else {
            return false;
        };
        let ad = Self::ratchet_ad(peer, &self.identity.peer_id());
        let ratchet_msg = crate::crypto::ratchet::RatchetMessage {
            header: crate::crypto::ratchet::Header {
                dh: payload.dh,
                pn: payload.pn,
                n: payload.n,
            },
            ciphertext: payload.ct.clone(),
        };
        session.clone().decrypt(&ratchet_msg, &ad).is_ok()
    }

    /// Deterministic tie-break for a simultaneous X3DH initiation. Both
    /// peers compute the same answer from the same two PeerIds, so exactly
    /// one keeps its initiator session and the other adopts it. "We win" iff
    /// our PeerId sorts before theirs.
    fn wins_initiator_tiebreak(&self, peer: &PeerId) -> bool {
        self.identity.peer_id().to_bytes() < peer.to_bytes()
    }

    /// Resolve an inbound bootstrap message (`x3dh_eph` present) that our
    /// existing session could not decrypt. Two cases:
    ///
    /// **Simultaneous initiation only.** This fires exclusively when OUR
    /// session is an *unconfirmed initiator* session — we bootstrapped as
    /// initiator and have not yet decrypted any reply (`is_initiator &&
    /// !has_received`). That state is purely local: it exists only in the
    /// brief window after we sent our own first message, so an attacker
    /// cannot manufacture it by injecting traffic. When we're in it and the
    /// peer's *authenticated* first message can't decrypt under our session,
    /// both sides independently initiated. A deterministic PeerId tie-break
    /// picks the one surviving session:
    ///   - we win  → keep our session; decrypt their colliding first message
    ///     on a THROWAWAY responder session so it isn't lost, then discard
    ///     the throwaway (the peer adopts our session when our own first
    ///     message reaches them);
    ///   - we lose → drop our session (memory + disk) and adopt theirs.
    ///
    /// Any OTHER state — a confirmed session (either role) receiving a
    /// failing bootstrap — is deliberately DROPPED, not adopted. Adopting on
    /// a confirmed session would let a replayed/old authenticated first
    /// message tear down a healthy session (a session-reset DoS). Genuine
    /// session repair after a real loss is a separate, anti-replay-gated
    /// feature and is intentionally out of scope here.
    ///
    /// Returns whether a message was successfully decrypted and dispatched.
    fn resolve_bootstrap_collision(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
    ) -> bool {
        let Some(eph_bytes) = payload.x3dh_eph else {
            return false; // caller only routes here with x3dh_eph present
        };

        let unconfirmed_initiator = self
            .sessions
            .get(&peer)
            .map(|s| s.is_initiator() && !s.has_received())
            .unwrap_or(false);

        if !unconfirmed_initiator {
            // Confirmed/established session got a bootstrap it can't decrypt:
            // a stale retransmit, a replay, or garbage. Drop it — never tear
            // down a healthy session on an undecryptable message.
            debug!(
                "Dropping undecryptable bootstrap from {} against an established \
                 session (no reset-on-replay)",
                peer
            );
            return false;
        }

        if self.wins_initiator_tiebreak(&peer) {
            info!(
                "Simultaneous X3DH init with {}: we win the tie-break — keeping our \
                 session, decrypting the peer's colliding first message out-of-band",
                peer
            );
            // Read their first message WITHOUT abandoning our winning session.
            if let Some(initiator_x25519) = self.cached_prekey(&peer) {
                return self.bootstrap_responder_inner(
                    swarm, peer, eph_bytes, initiator_x25519, payload, /* keep = */ false,
                );
            }
            // Prekey not cached: we can't derive the throwaway session yet.
            // Queue and fetch; process_pending retries once it arrives. Our
            // winning session stays in place regardless.
            self.pending_recvs.entry(peer).or_default().push(payload.clone());
            if self.inflight_prekey_fetches.insert(peer) {
                info!("Fetching prekey from {} to read colliding first message", peer);
                swarm.behaviour_mut().prekey.send_request(&peer, PrekeyRequest);
            }
            return false;
        }

        // We lose the tie-break: drop our session (memory AND disk, so a
        // later restore/process_pending can't resurrect it) and adopt the
        // peer's via responder bootstrap.
        info!(
            "Simultaneous X3DH init with {}: peer wins the tie-break — adopting \
             their session",
            peer
        );
        self.sessions.remove(&peer);
        if let Some(store) = self.message_store.as_ref() {
            if let Err(e) = store.delete_session(&peer.to_bytes()) {
                warn!("Failed to delete abandoned session for {}: {}", peer, e);
            }
        }

        if let Some(initiator_x25519) = self.cached_prekey(&peer) {
            self.bootstrap_responder_and_decrypt(
                swarm, peer, eph_bytes, initiator_x25519, payload,
            )
        } else {
            self.pending_recvs.entry(peer).or_default().push(payload.clone());
            if self.inflight_prekey_fetches.insert(peer) {
                info!(
                    "Fetching prekey from {} to complete responder X3DH (session adopt)",
                    peer
                );
                swarm.behaviour_mut().prekey.send_request(&peer, PrekeyRequest);
            }
            false
        }
    }

    /// Variant of `decrypt_and_store` that returns a bool — used by the
    /// responder bootstrap path which needs to know whether the first
    /// message decrypted (to decide whether to clean up the OTPK row).
    fn decrypt_first_message(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
        keep: bool,
    ) -> bool {
        let ad = Self::ratchet_ad(&peer, &self.identity.peer_id());
        let ratchet_msg = crate::crypto::ratchet::RatchetMessage {
            header: crate::crypto::ratchet::Header {
                dh: payload.dh,
                pn: payload.pn,
                n: payload.n,
            },
            ciphertext: payload.ct.clone(),
        };
        let plaintext = match self
            .sessions
            .get_mut(&peer)
            .and_then(|s| s.decrypt(&ratchet_msg, &ad).ok())
        {
            Some(pt) => pt,
            None => {
                warn!("First-message decrypt failed from {}", peer);
                return false;
            }
        };

        // keep=false is the throwaway tie-break-winner path: display the
        // message but never persist the throwaway session (persisting would
        // overwrite the winner's real on-disk session with this discard).
        if keep {
            self.persist_session(&peer);
        }
        self.dispatch_decrypted_content(swarm, peer, payload.kind, &plaintext);
        true
    }

    /// Returns `true` iff the message was successfully ratchet-
    /// decrypted and stored. Phase 5 mailbox ACK path uses this signal.
    fn decrypt_and_store(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
    ) -> bool {
        let ad = Self::ratchet_ad(&peer, &self.identity.peer_id());

        let ratchet_msg = crate::crypto::ratchet::RatchetMessage {
            header: crate::crypto::ratchet::Header {
                dh: payload.dh,
                pn: payload.pn,
                n: payload.n,
            },
            ciphertext: payload.ct.clone(),
        };

        let plaintext = {
            let session = match self.sessions.get_mut(&peer) {
                Some(s) => s,
                None => {
                    error!("decrypt_and_store: no session for {}", peer);
                    return false;
                }
            };
            match session.decrypt(&ratchet_msg, &ad) {
                Ok(pt) => pt,
                Err(e) => {
                    warn!("Ratchet decrypt failed from {}: {}", peer, e);
                    return false;
                }
            }
        };

        self.persist_session(&peer);
        self.dispatch_decrypted_content(swarm, peer, payload.kind, &plaintext);
        true
    }

    /// Route a successfully ratchet-decrypted plaintext to its
    /// per-`kind` handler. Centralises the post-decrypt logic that
    /// previously lived in two near-identical tail blocks across
    /// `decrypt_first_message` and `decrypt_and_store`.
    ///
    /// kind=0: text DM — auto-add contact, persist plaintext, print,
    ///         emit DmReceived to the GUI.
    /// kind=1: GroupControl — parse JSON, verify signatures, install
    ///         membership / sender-key state.
    /// kind=2: GroupMessageEnvelope — wired in commit 4 of the group
    ///         track; debug-log for now.
    /// other:  warn and drop.
    fn dispatch_decrypted_content(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        kind: u8,
        plaintext: &[u8],
    ) {
        match kind {
            0 => {
                if let Some(ref store) = self.message_store {
                    if let Err(e) = store.add_contact(&peer.to_bytes(), &peer.to_bytes(), None) {
                        warn!("Failed to persist contact: {}", e);
                    }
                    if let Err(e) = store.store_message(
                        &peer.to_bytes(),
                        &self.identity.peer_id().to_bytes(),
                        plaintext,
                        7 * 24 * 3600,
                    ) {
                        warn!("Failed to store plaintext copy: {}", e);
                    }
                }
                let text = String::from_utf8_lossy(plaintext);
                // Plaintext stays at debug; the println! below is the
                // user-facing terminal output (INVARIANTS §19).
                debug!("Decrypted DM from {}: {}", peer, text);
                println!("\n🔓 {}: {}", peer, text);
                println!("> ");
                self.emit_gui(GuiEvent::DmReceived {
                    peer: peer.to_base58(),
                });
            }
            1 => match crate::protocol::GroupControl::from_bytes(plaintext) {
                Ok(ctrl) => self.process_group_control(swarm, peer, ctrl),
                Err(e) => warn!("Malformed GroupControl from {}: {}", peer, e),
            },
            2 => match crate::protocol::GroupMessageEnvelope::from_bytes(plaintext) {
                Ok(env) => self.process_group_message(peer, env),
                Err(e) => warn!("Malformed GroupMessageEnvelope from {}: {}", peer, e),
            },
            unknown => {
                warn!("Unknown EncryptedPayload.kind={} from {}", unknown, peer);
            }
        }
    }

    /// Handle an inbound GroupControl after signature checks. The
    /// outer 1:1 DR channel already authenticates `sender` — we trust
    /// that bind. Inner signatures (founder / leaver) are verified
    /// against the relevant PID's inlined Ed25519 pubkey before any
    /// state mutation.
    fn process_group_control(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        sender: PeerId,
        ctrl: crate::protocol::GroupControl,
    ) {
        use crate::protocol::GroupControl;
        match &ctrl {
            GroupControl::CreateGroup {
                group_id,
                name,
                founder_pid,
                members,
                epoch,
                founder_sig: _,
            } => {
                if let Err(e) = ctrl.verify_signature() {
                    warn!("CreateGroup from {} failed signature: {}", sender, e);
                    return;
                }
                if sender.to_bytes() != *founder_pid {
                    warn!(
                        "CreateGroup from {} doesn't match founder field — rejecting",
                        sender
                    );
                    return;
                }
                let my_pid = self.identity.peer_id().to_bytes();
                if !members.iter().any(|m| m == &my_pid) {
                    debug!(
                        "CreateGroup {} excludes me — ignoring",
                        hex::encode(group_id)
                    );
                    return;
                }
                let Some(ref store) = self.message_store else { return };
                // F20 (WP-G): founder authority is write-once. If we already hold
                // this group under a DIFFERENT founder, this is a takeover attempt
                // (or malicious re-create) — reject loudly, touch nothing.
                // (`group_upsert` is also a silent SQL backstop for this.)
                match store.group_get(group_id) {
                    Ok(Some(existing)) if existing.founder_pid != *founder_pid => {
                        warn!(
                            "CreateGroup for existing group {} with a DIFFERENT founder — \
                             rejecting founder-takeover attempt from {}",
                            hex::encode(group_id),
                            sender
                        );
                        return;
                    }
                    Err(e) => {
                        warn!("group_get failed: {}", e);
                        return;
                    }
                    _ => {}
                }
                if let Err(e) = store.group_upsert(group_id, name, founder_pid, *epoch) {
                    warn!("group_upsert failed: {}", e);
                    return;
                }
                for m in members {
                    if let Err(e) = store.group_member_add(group_id, m) {
                        warn!("group_member_add failed: {}", e);
                    }
                }
                info!(
                    "Joined group '{}' (id={}, founder={})",
                    name,
                    hex::encode(group_id),
                    sender
                );
            }
            GroupControl::MembershipUpdate {
                group_id,
                added,
                removed,
                epoch,
                founder_sig: _,
            } => {
                // Phase A: pre-flight + apply, all under an immutable
                // self-borrow. We collect what we need to react in
                // Phase B (rotation + onboarding) into owned locals so
                // the store borrow ends before the mutable calls.
                let group_id_local: crate::protocol::GroupId = *group_id;
                let new_epoch: u64 = *epoch;
                let added_local: Vec<Vec<u8>> = added.clone();
                let removed_nonempty = !removed.is_empty();
                {
                    let Some(ref store) = self.message_store else { return };
                    let row = match store.group_get(group_id) {
                        Ok(Some(r)) => r,
                        Ok(None) => {
                            debug!(
                                "MembershipUpdate for unknown group {} — ignoring",
                                hex::encode(group_id)
                            );
                            return;
                        }
                        Err(e) => {
                            warn!("group_get failed: {}", e);
                            return;
                        }
                    };
                    if *epoch <= row.epoch {
                        warn!(
                            "MembershipUpdate epoch {} <= stored {} for group {} — rejecting stale update",
                            epoch,
                            row.epoch,
                            hex::encode(group_id)
                        );
                        return;
                    }
                    if let Err(e) = ctrl.verify_membership_update(&row.founder_pid) {
                        warn!("MembershipUpdate from {} failed signature: {}", sender, e);
                        return;
                    }
                    for m in added {
                        let _ = store.group_member_add(group_id, m);
                    }
                    for m in removed {
                        let _ = store.group_member_remove(group_id, m);
                        let _ = store.their_sender_key_delete(group_id, m);
                    }
                    if let Err(e) = store.group_bump_epoch(group_id, *epoch) {
                        warn!("group_bump_epoch failed: {}", e);
                    }
                    info!(
                        "Applied MembershipUpdate to group {} (epoch -> {}, +{} -{})",
                        hex::encode(group_id),
                        epoch,
                        added.len(),
                        removed.len()
                    );
                }

                // Phase B: forward-secrecy rotation on remove + onboarding
                // distribution on add. Both need &mut self for the
                // swarm-touching deliver_kind_to_member call.
                if removed_nonempty {
                    self.rotate_my_sender_chain_and_broadcast(
                        swarm,
                        &group_id_local,
                        new_epoch,
                    );
                }
                for added_pid_bytes in &added_local {
                    let Ok(added_pid) = PeerId::from_bytes(added_pid_bytes) else {
                        continue;
                    };
                    self.send_my_bundle_to(swarm, &group_id_local, added_pid);
                }
            }
            GroupControl::SenderKeyDistribution { group_id, bundle, .. } => {
                let sender_bytes = sender.to_bytes();
                // F19/WP-G: verify the inner SKD signature against the DR-verified
                // sender BEFORE trusting (epoch, gen, verify_pub, chain_key). This
                // is the ONLY source of the (epoch, gen) the gate trusts.
                let (skd_epoch, skd_gen) = match ctrl.verify_skd(&sender_bytes) {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(
                            "SenderKeyDistribution from {} failed verify_skd ({}) — ignoring",
                            sender, e
                        );
                        return;
                    }
                };
                let Some(ref store) = self.message_store else { return };
                let members = match store.group_members(group_id) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!("group_members failed: {}", e);
                        return;
                    }
                };
                if !members.iter().any(|m| m == &sender_bytes) {
                    warn!(
                        "SenderKeyDistribution from {} who isn't a member of group {} — ignoring",
                        sender,
                        hex::encode(group_id)
                    );
                    return;
                }
                // F22: reject a bundle whose signed epoch predates the group epoch
                // we hold (a stale distribution must not reinstate an evicted chain).
                let group_epoch = match store.group_get(group_id) {
                    Ok(Some(row)) => row.epoch,
                    Ok(None) => 0,
                    Err(e) => {
                        warn!("group_get failed: {}", e);
                        return;
                    }
                };
                let (_w_epoch, w_gen, w_verify_pub) =
                    match store.their_sender_watermark_get(group_id, &sender_bytes) {
                        Ok(v) => v,
                        Err(e) => {
                            warn!("their_sender_watermark_get failed: {}", e);
                            return;
                        }
                    };
                // F21/F22 chain-identity replay gate — pure decision in
                // `skd_gate_decision` (adversarially unit-tested in skd_gate_tests).
                match skd_gate_decision(
                    skd_epoch,
                    group_epoch,
                    skd_gen,
                    &bundle.verify_pub,
                    w_gen,
                    &w_verify_pub,
                ) {
                    SkdGate::Accept => {}
                    SkdGate::StaleEpoch => {
                        warn!(
                            "SenderKeyDistribution from {} stale (epoch {} < group {}) — ignoring",
                            sender, skd_epoch, group_epoch
                        );
                        return;
                    }
                    SkdGate::Replay => {
                        warn!(
                            "SenderKeyDistribution from {} is a same-chain replay (gen {} <= stored {}) — ignoring",
                            sender, skd_gen, w_gen
                        );
                        return;
                    }
                }
                let receiver = crate::crypto::megolm::ReceiverChain::from_bundle(bundle);
                let blob = match receiver.to_json() {
                    Ok(b) => b,
                    Err(e) => {
                        warn!("Failed to serialize ReceiverChain: {}", e);
                        return;
                    }
                };
                // Atomic: chain blob + (epoch, gen, verify_pub) watermark in one tx
                // so a crash can't leave the chain installed with a stale watermark.
                if let Err(e) = store.their_sender_key_install_atomic(
                    group_id,
                    &sender_bytes,
                    &blob,
                    skd_epoch,
                    skd_gen,
                    &bundle.verify_pub,
                ) {
                    warn!("their_sender_key_install_atomic failed: {}", e);
                    return;
                }
                info!(
                    "Installed sender-key from {} in group {} at index {} (epoch {}, gen {})",
                    sender,
                    hex::encode(group_id),
                    bundle.index,
                    skd_epoch,
                    skd_gen
                );
            }
            GroupControl::Leave {
                group_id,
                leaver_pid,
                epoch,
                leaver_sig: _,
            } => {
                if let Err(e) = ctrl.verify_signature() {
                    warn!("Leave from {} failed signature: {}", sender, e);
                    return;
                }
                let leave_epoch = *epoch;
                // F23 (WP-G): reject a REPLAYED Leave. leaver_sig binds the epoch,
                // so a captured Leave can't be re-applied to evict a member who has
                // since been re-added at a higher epoch.
                {
                    let Some(ref store) = self.message_store else { return };
                    if let Ok(Some(last)) = store.group_leave_epoch_get(group_id, leaver_pid) {
                        if leave_epoch <= last {
                            warn!(
                                "Leave from {} for {} is a replay (epoch {} <= applied {}) — ignoring",
                                sender,
                                hex::encode(leaver_pid),
                                leave_epoch,
                                last
                            );
                            return;
                        }
                    }
                }
                let group_id_local: crate::protocol::GroupId = *group_id;
                let rotation_epoch = {
                    let Some(ref store) = self.message_store else { return };
                    let _ = store.group_member_remove(group_id, leaver_pid);
                    let _ = store.their_sender_key_delete(group_id, leaver_pid);
                    let _ = store.group_leave_epoch_record(group_id, leaver_pid, leave_epoch);
                    info!(
                        "Removed member {} from group {} (Leave, epoch {})",
                        hex::encode(leaver_pid),
                        hex::encode(group_id),
                        leave_epoch
                    );
                    store
                        .group_get(group_id)
                        .ok()
                        .flatten()
                        .map(|r| r.epoch)
                        .unwrap_or(0)
                };
                // Forward-secrecy: rotate my chain so the leaver's
                // cached copy of my chain key can't decrypt anything
                // we send post-Leave. Reuses the existing epoch (no
                // bump — Leave isn't a founder-issued state change).
                self.rotate_my_sender_chain_and_broadcast(
                    swarm,
                    &group_id_local,
                    rotation_epoch,
                );
            }
        }
    }

    // ─────────────────── Phase 5 group send / receive ───────────────────

    /// User-facing group send entry point. Loads (or creates) my
    /// per-group Megolm SenderChain, encrypts the plaintext once,
    /// fans out the resulting `GroupMessageEnvelope` as N-1 unicasts
    /// via the existing 1:1 Double Ratchet channel.
    ///
    /// When the chain is freshly created (first send to this group),
    /// a `SenderKeyDistribution` control message is broadcast to
    /// every other member FIRST so they can install our chain at
    /// index 0 — without that they'd be unable to decrypt the first
    /// message. Members without an active DR session at the moment
    /// of the call are skipped with a warn (membership-rotation
    /// flows in task #6 cover the new-member prekey-fetch dance).
    pub fn group_send(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
        plaintext: &str,
    ) {
        // Read-only borrows of the store happen in short scopes so the
        // subsequent `&mut self` calls (ratchet encrypt, send_request)
        // don't conflict with them.
        let group_row = {
            let Some(store) = self.message_store.as_ref() else {
                error!("group_send: no message store");
                return;
            };
            match store.group_get(&group_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    warn!("group_send: unknown group {}", hex::encode(group_id));
                    return;
                }
                Err(e) => {
                    warn!("group_send: group_get failed: {}", e);
                    return;
                }
            }
        };
        let members = {
            let Some(store) = self.message_store.as_ref() else { return };
            match store.group_members(&group_id) {
                Ok(m) => m,
                Err(e) => {
                    warn!("group_send: group_members failed: {}", e);
                    return;
                }
            }
        };

        // Load or create my SenderChain for this group.
        let (mut my_chain, fresh) = {
            let Some(store) = self.message_store.as_ref() else { return };
            match store.my_sender_key_load(&group_id) {
                Ok(Some(blob)) => match crate::crypto::megolm::SenderChain::from_json(&blob) {
                    Ok(c) => (c, false),
                    Err(e) => {
                        warn!("group_send: SenderChain deser failed: {}", e);
                        return;
                    }
                },
                Ok(None) => (crate::crypto::megolm::SenderChain::new(), true),
                Err(e) => {
                    warn!("group_send: my_sender_key_load failed: {}", e);
                    return;
                }
            }
        };

        let my_pid_bytes = self.identity.peer_id().to_bytes();

        // First send to this group: distribute my chain bundle to every
        // other member before the first message. Recipients without an
        // active session at this moment are skipped — the chain still
        // advances on our end and they'll catch up after their session
        // bootstraps, but they'll see MessageKeyMissing for any messages
        // we sent before they installed the bundle (chain-install
        // forward secrecy is the design).
        if fresh {
            let bundle = my_chain.current_bundle();
            let ctrl = match crate::protocol::GroupControl::new_sender_key_distribution_signed(
                group_id,
                bundle,
                group_row.epoch,
                &my_pid_bytes,
                self.identity.keypair(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    warn!("group_send: sign SenderKeyDistribution failed: {}", e);
                    return;
                }
            };
            let ctrl_bytes = match ctrl.to_bytes() {
                Ok(b) => b,
                Err(e) => {
                    warn!("group_send: GroupControl serialize failed: {}", e);
                    return;
                }
            };
            for member_bytes in &members {
                if member_bytes == &my_pid_bytes {
                    continue;
                }
                let member_pid = match PeerId::from_bytes(member_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!("group_send: bad member PID: {}", e);
                        continue;
                    }
                };
                self.deliver_kind_to_member(swarm, member_pid, 1, &ctrl_bytes);
            }
        }

        // Megolm-encrypt the user plaintext.
        let group_ad = crate::protocol::build_group_ad(&group_id, &my_pid_bytes);
        let encrypted_msg = my_chain.encrypt(plaintext.as_bytes(), &group_ad);

        // Persist advanced chain state + local plaintext copy.
        if let Some(store) = self.message_store.as_ref() {
            // F16 (WP-R): persist the advanced sender chain BEFORE fan-out. On
            // failure abort the send — a reload would reuse (message_key, nonce=0).
            match my_chain.to_json() {
                Ok(blob) => {
                    if let Err(e) = store.my_sender_key_save(&group_id, &blob) {
                        warn!("group_send: my_sender_key_save failed, aborting send: {}", e);
                        return;
                    }
                }
                Err(e) => {
                    warn!("group_send: chain serialize failed, aborting send: {}", e);
                    return;
                }
            }
            let _ = store.group_message_store(
                &group_id,
                &my_pid_bytes,
                plaintext.as_bytes(),
                7 * 24 * 3600,
            );
        }

        // Wrap as kind=2 envelope and fan out.
        let envelope = crate::protocol::GroupMessageEnvelope {
            group_id,
            msg: encrypted_msg,
        };
        let envelope_bytes = match envelope.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                warn!("group_send: envelope serialize failed: {}", e);
                return;
            }
        };

        let mut delivered = 0usize;
        let mut targeted = 0usize;
        for member_bytes in &members {
            if member_bytes == &my_pid_bytes {
                continue;
            }
            targeted += 1;
            let member_pid = match PeerId::from_bytes(member_bytes) {
                Ok(p) => p,
                Err(e) => {
                    warn!("group_send: bad member PID: {}", e);
                    continue;
                }
            };
            if self.deliver_kind_to_member(swarm, member_pid, 2, &envelope_bytes) {
                delivered += 1;
            }
        }
        info!(
            "Group send to {}: {}/{} member(s) reached",
            hex::encode(group_id),
            delivered,
            targeted
        );
        println!(
            "📨 Group message sent to {}/{} member(s) of {}",
            delivered,
            targeted,
            hex::encode(group_id)
        );
    }

    /// Encrypt `body` with the 1:1 DR session to `peer` and send it as
    /// a request-response message tagged with `kind`. Used by group
    /// fan-out (kind=2 messages and kind=1 control distribution).
    ///
    /// Returns `true` on a successful send (queued onto the libp2p
    /// outbound queue), `false` if no session exists yet or encrypt
    /// failed. Group ops drop on `false` rather than mailbox-queueing
    /// to keep this commit small — task #6 will wire mailbox + outbox
    /// fallbacks for control-message delivery.
    fn deliver_kind_to_member(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        kind: u8,
        body: &[u8],
    ) -> bool {
        // Require an established session. Group ops in v0 expect a
        // live (or persisted-and-restored) DR session with every
        // member; the CLI surfaces a warning to the user if any are
        // missing, and task #6 wires the prekey-fetch onboarding for
        // new members.
        let have_session = self.sessions.contains_key(&peer)
            || self.restore_session_if_persisted(&peer);
        if !have_session {
            warn!(
                "deliver_kind: no session with {} (kind={}); group payload dropped",
                peer, kind
            );
            return false;
        }
        let Some((wire_bytes, _ttl)) =
            self.ratchet_encrypt_and_wrap_bytes(peer, body, None, kind)
        else {
            return false;
        };
        // F16 (WP-R): persist the advanced DR ratchet BEFORE this group-fanout
        // ciphertext leaves the host; on persist failure, do NOT send.
        if !self.persist_session(&peer) {
            warn!("deliver_kind: session persist failed for {}, not sending", peer);
            return false;
        }
        swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer, DirectMessageRequest(wire_bytes));
        true
    }

    /// Handle an inbound `GroupMessageEnvelope` after the outer 1:1 DR
    /// has decrypted it (kind=2). Sender is the DR-verified peer
    /// identity — we trust that bind. Verifies sender is a member of
    /// the group, loads the cached `ReceiverChain` for their sender
    /// chain, decrypts the Megolm payload (which itself verifies the
    /// per-message Ed25519 signature), persists the advanced chain
    /// state + plaintext copy, prints + emits GUI event.
    fn process_group_message(
        &mut self,
        sender: PeerId,
        env: crate::protocol::GroupMessageEnvelope,
    ) {
        let Some(store) = self.message_store.as_ref() else { return };
        let sender_bytes = sender.to_bytes();

        // Membership cross-check: non-members can't send into the group.
        let members = match store.group_members(&env.group_id) {
            Ok(m) => m,
            Err(e) => {
                warn!("process_group_message: group_members: {}", e);
                return;
            }
        };
        if !members.iter().any(|m| m == &sender_bytes) {
            warn!(
                "Group message from non-member {} in group {} — dropping",
                sender,
                hex::encode(env.group_id)
            );
            return;
        }

        // Load sender's ReceiverChain. If absent, we haven't been told
        // their bundle yet — this happens when a message races ahead of
        // its SenderKeyDistribution. Drop with warn; sender will retry
        // (in v0, sender's perspective is "send succeeded" but
        // recipient saw chain-not-installed).
        let blob = match store.their_sender_key_load(&env.group_id, &sender_bytes) {
            Ok(Some(b)) => b,
            Ok(None) => {
                warn!(
                    "No sender-key for {} in group {} — dropping (their distribution hasn't arrived?)",
                    sender,
                    hex::encode(env.group_id)
                );
                return;
            }
            Err(e) => {
                warn!("their_sender_key_load: {}", e);
                return;
            }
        };
        let mut receiver = match crate::crypto::megolm::ReceiverChain::from_json(&blob) {
            Ok(r) => r,
            Err(e) => {
                warn!("ReceiverChain deserialize: {}", e);
                return;
            }
        };

        let ad = crate::protocol::build_group_ad(&env.group_id, &sender_bytes);
        let plaintext = match receiver.decrypt(&env.msg, &ad) {
            Ok(p) => p,
            Err(e) => {
                warn!(
                    "Megolm decrypt failed from {} in group {}: {}",
                    sender,
                    hex::encode(env.group_id),
                    e
                );
                return;
            }
        };

        // Persist advanced chain + plaintext copy.
        if let Ok(blob) = receiver.to_json() {
            if let Err(e) = store.their_sender_key_save(&env.group_id, &sender_bytes, &blob) {
                warn!("their_sender_key_save failed: {}", e);
            }
        }
        let _ = store.group_message_store(
            &env.group_id,
            &sender_bytes,
            &plaintext,
            7 * 24 * 3600,
        );

        let text = String::from_utf8_lossy(&plaintext);
        debug!(
            "Decrypted group msg from {} in {}: {}",
            sender,
            hex::encode(env.group_id),
            text
        );
        // Print a short group-id prefix to disambiguate concurrent groups
        // in the CLI terminal. The full hex hits debug-level only.
        println!(
            "\n👥 [{}] {}: {}",
            hex::encode(&env.group_id[..4]),
            sender,
            text
        );
        println!("> ");
        self.emit_gui(GuiEvent::GroupMessageReceived {
            group_id: hex::encode(env.group_id),
            sender: sender.to_base58(),
        });
    }

    // ───────────────────── Phase 5 group CLI handlers ─────────────────────

    /// Founder-side group creation. Generates a random 32-byte
    /// `group_id`, builds a signed `CreateGroup` control message,
    /// installs the group locally, then broadcasts the control
    /// message to each (non-self) member via the existing 1:1 DR
    /// channel.
    ///
    /// Self is implicitly included in the member list if the caller
    /// didn't already put us there. The first `group send` after
    /// create will trigger `SenderKeyDistribution` for our chain
    /// (task #4 wired that already).
    fn handle_group_create(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        name: String,
        mut members: Vec<PeerId>,
    ) {
        let my_pid = self.identity.peer_id();
        if !members.contains(&my_pid) {
            members.insert(0, my_pid);
        }

        // Random 32-byte group id. OsRng matches the convention used
        // elsewhere (otpk gen, x25519 ephemeral gen). The id is
        // unlinkable (no founder bits leaked into the bytes).
        let mut group_id = [0u8; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut group_id);

        let founder_pid_bytes = my_pid.to_bytes();
        let member_bytes: Vec<Vec<u8>> =
            members.iter().map(|p| p.to_bytes()).collect();

        let ctrl = match crate::protocol::GroupControl::new_create_group(
            group_id,
            name.clone(),
            founder_pid_bytes.clone(),
            member_bytes.clone(),
            0,
            self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(e) => {
                println!("❌ Group create: signature failed: {}", e);
                return;
            }
        };
        let ctrl_bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                println!("❌ Group create: serialize failed: {}", e);
                return;
            }
        };

        // Install locally before broadcast so a partial fan-out
        // doesn't leave the founder without their own row.
        let Some(store) = self.message_store.as_ref() else {
            println!("❌ Group create: no message store");
            return;
        };
        if let Err(e) = store.group_upsert(&group_id, &name, &founder_pid_bytes, 0) {
            println!("❌ Group create: group_upsert failed: {}", e);
            return;
        }
        for m in &member_bytes {
            let _ = store.group_member_add(&group_id, m);
        }

        let mut delivered = 0usize;
        let mut targeted = 0usize;
        for peer in &members {
            if *peer == my_pid {
                continue;
            }
            targeted += 1;
            if self.deliver_kind_to_member(swarm, *peer, 1, &ctrl_bytes) {
                delivered += 1;
            }
        }

        println!(
            "✅ Created group '{}' id={}",
            name,
            hex::encode(group_id)
        );
        println!(
            "   Broadcast CreateGroup to {}/{} member(s) — your sender-key bundle is distributed on first `group send`",
            delivered, targeted
        );
    }

    /// Print all local groups with member counts.
    fn handle_group_list(&self) {
        let Some(store) = self.message_store.as_ref() else {
            println!("Group store not available");
            return;
        };
        let rows = match store.group_list() {
            Ok(r) => r,
            Err(e) => {
                println!("Error loading groups: {}", e);
                return;
            }
        };
        if rows.is_empty() {
            println!("\nGroups: (none)");
            return;
        }
        println!("\nGroups:");
        println!("─────────────────────────────────────");
        for row in rows {
            let members = store.group_members(&row.group_id).unwrap_or_default();
            let founder = PeerId::from_bytes(&row.founder_pid)
                .map(|p| p.to_string())
                .unwrap_or_else(|_| "?".to_string());
            println!(
                "  {} '{}' epoch={} members={} founder={}",
                hex::encode(row.group_id),
                row.name,
                row.epoch,
                members.len(),
                founder,
            );
        }
        println!("─────────────────────────────────────");
    }

    /// GUI-shaped read: return every local group as a `GroupDto`.
    /// `is_founder` is set when the row's founder_pid matches our
    /// own PeerId so the webview can hide founder-only controls
    /// without an extra round-trip.
    fn query_groups(&self) -> Vec<GroupDto> {
        let Some(store) = self.message_store.as_ref() else {
            return Vec::new();
        };
        let rows = match store.group_list() {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        rows.into_iter()
            .map(|r| {
                let founder_pid = PeerId::from_bytes(&r.founder_pid)
                    .map(|p| p.to_base58())
                    .unwrap_or_else(|_| "?".to_string());
                let member_count = store.group_members(&r.group_id).map(|v| v.len()).unwrap_or(0);
                GroupDto {
                    group_id: hex::encode(r.group_id),
                    name: r.name,
                    founder: founder_pid,
                    epoch: r.epoch,
                    member_count,
                    is_founder: r.founder_pid == my_pid_bytes,
                }
            })
            .collect()
    }

    /// GUI-shaped read: return the local message history for `group_id`.
    fn query_group_messages(&self, group_id: &crate::protocol::GroupId) -> Vec<GroupMessageDto> {
        let Some(store) = self.message_store.as_ref() else {
            return Vec::new();
        };
        let me_bytes = self.identity.peer_id().to_bytes();
        match store.group_messages_get(group_id) {
            Ok(rows) => rows
                .into_iter()
                .map(|m| {
                    let is_own = m.sender == me_bytes;
                    let sender = PeerId::from_bytes(&m.sender)
                        .map(|p| p.to_base58())
                        .unwrap_or_else(|_| "?".to_string());
                    GroupMessageDto {
                        sender,
                        content: String::from_utf8_lossy(&m.plaintext).into_owned(),
                        timestamp: m.timestamp,
                        is_own,
                    }
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Founder-side member add. Bumps the local epoch, builds a
    /// signed `MembershipUpdate`, applies it locally, and broadcasts
    /// to every group member (including the newly-added one — they
    /// need the update to know they're now a member). Sender-key
    /// distribution to/from the new joiner is wired in task #6.
    fn handle_group_add(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
        new_member: PeerId,
    ) {
        let row = {
            let Some(store) = self.message_store.as_ref() else {
                println!("❌ no message store");
                return;
            };
            match store.group_get(&group_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    println!("❌ unknown group {}", hex::encode(group_id));
                    return;
                }
                Err(e) => {
                    println!("❌ group_get: {}", e);
                    return;
                }
            }
        };

        let my_pid_bytes = self.identity.peer_id().to_bytes();
        if row.founder_pid != my_pid_bytes {
            println!("❌ group add: only the founder can add members");
            return;
        }

        let new_epoch = row.epoch + 1;
        let new_member_bytes = new_member.to_bytes();

        let ctrl = match crate::protocol::GroupControl::new_membership_update(
            group_id,
            vec![new_member_bytes.clone()],
            vec![],
            new_epoch,
            self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(e) => {
                println!("❌ MembershipUpdate sign failed: {}", e);
                return;
            }
        };
        let ctrl_bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                println!("❌ MembershipUpdate serialize failed: {}", e);
                return;
            }
        };

        // Apply locally first.
        let Some(store) = self.message_store.as_ref() else { return };
        let _ = store.group_member_add(&group_id, &new_member_bytes);
        let _ = store.group_bump_epoch(&group_id, new_epoch);

        // Broadcast to the FULL new member set (existing + newly added).
        let current_members = store.group_members(&group_id).unwrap_or_default();
        let mut delivered = 0usize;
        let mut targeted = 0usize;
        for m_bytes in &current_members {
            if m_bytes == &my_pid_bytes {
                continue;
            }
            targeted += 1;
            let member_pid = match PeerId::from_bytes(m_bytes) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if self.deliver_kind_to_member(swarm, member_pid, 1, &ctrl_bytes) {
                delivered += 1;
            }
        }

        // Onboarding: if I (the founder) already have a SenderChain
        // for this group, send my current bundle to the new joiner
        // straight away so they can decrypt my next message without
        // waiting for my next `group send` to trigger fresh-chain
        // distribution. Other current members react symmetrically on
        // receiving the MembershipUpdate (see process_group_control).
        self.send_my_bundle_to(swarm, &group_id, new_member);

        println!(
            "✅ Added {} to group {} (epoch {} → {}); broadcast to {}/{} member(s)",
            new_member,
            hex::encode(group_id),
            row.epoch,
            new_epoch,
            delivered,
            targeted,
        );
    }

    /// Founder-side member remove. Mirrors `handle_group_add` but
    /// deletes the removed member from local state and drops their
    /// cached sender-chain. Sender-chain rotation on our own end
    /// (to deny the removed member future plaintext) is task #6.
    fn handle_group_remove(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
        gone: PeerId,
    ) {
        let row = {
            let Some(store) = self.message_store.as_ref() else {
                println!("❌ no message store");
                return;
            };
            match store.group_get(&group_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    println!("❌ unknown group {}", hex::encode(group_id));
                    return;
                }
                Err(e) => {
                    println!("❌ group_get: {}", e);
                    return;
                }
            }
        };
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        if row.founder_pid != my_pid_bytes {
            println!("❌ group remove: only the founder can remove members");
            return;
        }

        let new_epoch = row.epoch + 1;
        let gone_bytes = gone.to_bytes();

        let ctrl = match crate::protocol::GroupControl::new_membership_update(
            group_id,
            vec![],
            vec![gone_bytes.clone()],
            new_epoch,
            self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(e) => {
                println!("❌ MembershipUpdate sign failed: {}", e);
                return;
            }
        };
        let ctrl_bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                println!("❌ MembershipUpdate serialize failed: {}", e);
                return;
            }
        };

        // Apply locally first.
        let Some(store) = self.message_store.as_ref() else { return };
        let _ = store.group_member_remove(&group_id, &gone_bytes);
        let _ = store.their_sender_key_delete(&group_id, &gone_bytes);
        let _ = store.group_bump_epoch(&group_id, new_epoch);

        // Broadcast to remaining members only. We deliberately do
        // NOT send the update to the removed peer — they'll learn
        // they're out from the absence of subsequent messages.
        let remaining = store.group_members(&group_id).unwrap_or_default();
        let mut delivered = 0usize;
        let mut targeted = 0usize;
        for m_bytes in &remaining {
            if m_bytes == &my_pid_bytes || m_bytes == &gone_bytes {
                continue;
            }
            targeted += 1;
            let member_pid = match PeerId::from_bytes(m_bytes) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if self.deliver_kind_to_member(swarm, member_pid, 1, &ctrl_bytes) {
                delivered += 1;
            }
        }

        // Forward-secrecy step: rotate MY sender chain so the removed
        // peer's cached chain key is dead-on-arrival for any future
        // message of mine. Remaining members rotate themselves in
        // response to the MembershipUpdate (see process_group_control).
        self.rotate_my_sender_chain_and_broadcast(swarm, &group_id, new_epoch);

        println!(
            "✅ Removed {} from group {} (epoch {} → {}); broadcast to {}/{} remaining member(s); rotated my chain",
            gone,
            hex::encode(group_id),
            row.epoch,
            new_epoch,
            delivered,
            targeted,
        );
    }

    /// Self-issued leave. Builds a `Leave` control message signed by
    /// our identity, broadcasts to every other member, then drops the
    /// group from local state.
    fn handle_group_leave(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
    ) {
        // Phase A: collect the snapshot we need under an immutable
        // self-borrow, then drop it before any &mut self calls.
        let (row_epoch, members) = {
            let Some(store) = self.message_store.as_ref() else { return };
            let row = match store.group_get(&group_id) {
                Ok(Some(r)) => r,
                Ok(None) => {
                    println!("❌ unknown group {}", hex::encode(group_id));
                    return;
                }
                Err(e) => {
                    println!("❌ group_get: {}", e);
                    return;
                }
            };
            let members = store.group_members(&group_id).unwrap_or_default();
            (row.epoch, members)
        };

        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let ctrl = match crate::protocol::GroupControl::new_leave(
            group_id,
            my_pid_bytes.clone(),
            row_epoch,
            self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(e) => {
                println!("❌ Leave sign failed: {}", e);
                return;
            }
        };
        let ctrl_bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                println!("❌ Leave serialize failed: {}", e);
                return;
            }
        };

        // Phase B: mutable fan-out.
        let mut delivered = 0usize;
        let mut targeted = 0usize;
        for m_bytes in &members {
            if m_bytes == &my_pid_bytes {
                continue;
            }
            targeted += 1;
            let member_pid = match PeerId::from_bytes(m_bytes) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if self.deliver_kind_to_member(swarm, member_pid, 1, &ctrl_bytes) {
                delivered += 1;
            }
        }

        // Phase C: drop the group locally. Group-message history rows
        // survive (group_forget keeps the history table for audit).
        if let Some(store) = self.message_store.as_ref() {
            if let Err(e) = store.group_forget(&group_id) {
                println!("⚠ group_forget failed: {}", e);
            }
        }

        println!(
            "✅ Left group {}; Leave broadcast to {}/{} member(s)",
            hex::encode(group_id),
            delivered,
            targeted,
        );
    }

    // ────────────────── Phase 5 membership rotation (task #6) ──────────────────

    /// Rotate my SenderChain for `group_id`: drop the old chain,
    /// generate a fresh one, overwrite the stored `my_sender_keys`
    /// row, and broadcast the new bundle as a kind=1
    /// `SenderKeyDistribution` to every other member. Called on
    /// remove / leave events so the removed-or-departed peer can no
    /// longer decrypt our future messages even if they cached the
    /// old chain key.
    ///
    /// `new_epoch` is stamped onto the SenderKeyDistribution.epoch
    /// field so recipients can spot a distribution that pre-dates a
    /// MembershipUpdate they haven't seen yet.
    ///
    /// Members without an active 1:1 DR session are skipped with a
    /// warn — same v0 limitation as the rest of group fan-out.
    fn rotate_my_sender_chain_and_broadcast(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: &crate::protocol::GroupId,
        new_epoch: u64,
    ) {
        // F21 (WP-G): rotate to a FRESH chain with a new identity (verify_pub)
        // and an incremented gen, so recipients accept it as a genuine new chain
        // (different verify_pub) while a replay of the old chain is rejected.
        let prev_gen = self
            .message_store
            .as_ref()
            .and_then(|s| s.my_sender_key_load(group_id).ok().flatten())
            .and_then(|blob| crate::crypto::megolm::SenderChain::from_json(&blob).ok())
            .map(|c| c.gen())
            .unwrap_or(0);
        let new_chain = crate::crypto::megolm::SenderChain::rotated(prev_gen);
        let bundle = new_chain.current_bundle();
        let blob = match new_chain.to_json() {
            Ok(b) => b,
            Err(e) => {
                warn!("rotate: SenderChain serialize failed: {}", e);
                return;
            }
        };

        // Phase A: write under a short immutable self.message_store borrow.
        let members = {
            let Some(store) = self.message_store.as_ref() else { return };
            if let Err(e) = store.my_sender_key_save(group_id, &blob) {
                warn!("rotate: my_sender_key_save failed: {}", e);
                return;
            }
            store.group_members(group_id).unwrap_or_default()
        };

        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let ctrl = match crate::protocol::GroupControl::new_sender_key_distribution_signed(
            *group_id, bundle, new_epoch, &my_pid_bytes, self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(e) => {
                warn!("rotate: sign SenderKeyDistribution failed: {}", e);
                return;
            }
        };
        let ctrl_bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(e) => {
                warn!("rotate: SenderKeyDistribution serialize failed: {}", e);
                return;
            }
        };

        // Phase B: mutable fan-out.
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let mut delivered = 0usize;
        for m_bytes in &members {
            if m_bytes == &my_pid_bytes {
                continue;
            }
            let member_pid = match PeerId::from_bytes(m_bytes) {
                Ok(p) => p,
                Err(_) => continue,
            };
            if self.deliver_kind_to_member(swarm, member_pid, 1, &ctrl_bytes) {
                delivered += 1;
            }
        }
        info!(
            "Rotated sender-chain for group {} at epoch {}; redistributed bundle to {} member(s)",
            hex::encode(group_id),
            new_epoch,
            delivered
        );
    }

    /// Send my CURRENT (non-rotated) SenderChain bundle for
    /// `group_id` to `peer` as kind=1 SenderKeyDistribution. Used on
    /// member-add: existing members onboard the new joiner by
    /// forwarding their current bundle. No-op if I don't have a
    /// chain for the group yet — the new joiner will pick it up
    /// from the freshman bundle distribution on my next `group_send`.
    fn send_my_bundle_to(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: &crate::protocol::GroupId,
        peer: PeerId,
    ) -> bool {
        let (bundle, epoch) = {
            let Some(store) = self.message_store.as_ref() else { return false };
            let row = match store.group_get(group_id) {
                Ok(Some(r)) => r,
                _ => return false,
            };
            let blob = match store.my_sender_key_load(group_id) {
                Ok(Some(b)) => b,
                _ => return false,
            };
            let chain = match crate::crypto::megolm::SenderChain::from_json(&blob) {
                Ok(c) => c,
                Err(_) => return false,
            };
            (chain.current_bundle(), row.epoch)
        };
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let ctrl = match crate::protocol::GroupControl::new_sender_key_distribution_signed(
            *group_id, bundle, epoch, &my_pid_bytes, self.identity.keypair(),
        ) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let bytes = match ctrl.to_bytes() {
            Ok(b) => b,
            Err(_) => return false,
        };
        self.deliver_kind_to_member(swarm, peer, 1, &bytes)
    }

    /// Drain any queued sends / recvs that were waiting on this prekey.
    /// Called after [`Self::verify_and_store_prekey`] succeeds.
    fn process_pending(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        prekey_pub: X25519Pub,
    ) {
        // Pending recvs first — these are messages from the peer that need
        // responder bootstrap. Order matters: we must process them before
        // pending sends so a session exists if both directions are queued.
        if let Some(payloads) = self.pending_recvs.remove(&peer) {
            for payload in payloads {
                if self.restore_session_if_persisted(&peer) {
                    // Mirror process_incoming_dm step 5: a bootstrap message
                    // our session can't decrypt is a simultaneous-init
                    // collision / peer reset, not an ordinary in-session DM.
                    if payload.x3dh_eph.is_none()
                        || self.session_decrypts_clone(&peer, &payload)
                    {
                        self.decrypt_and_store(swarm, peer, &payload);
                    } else {
                        self.resolve_bootstrap_collision(swarm, peer, &payload);
                    }
                } else if let Some(eph_bytes) = payload.x3dh_eph {
                    self.bootstrap_responder_and_decrypt(swarm, peer, eph_bytes, prekey_pub, &payload);
                } else {
                    warn!(
                        "Pending recv from {} has no x3dh_eph and no session; dropping",
                        peer
                    );
                }
            }
        }

        if let Some(plaintexts) = self.pending_sends.remove(&peer) {
            for plaintext in plaintexts {
                if self.restore_session_if_persisted(&peer) {
                    self.encrypt_and_send_existing(swarm, peer, &plaintext, None);
                } else {
                    self.bootstrap_initiator_and_send(swarm, peer, &plaintext, prekey_pub);
                }
            }
        }
    }

    // ============================================================
    // Helpers
    // ============================================================

    /// Associated data the ratchet AEAD is bound to. Includes both peer
    /// IDs so a message captured from session A→B can't be replayed into
    /// session B→A or any other session with a different recipient.
    fn ratchet_ad(sender: &PeerId, recipient: &PeerId) -> Vec<u8> {
        let s = sender.to_bytes();
        let r = recipient.to_bytes();
        let mut out = Vec::with_capacity(8 + s.len() + r.len());
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(&s);
        out.extend_from_slice(&(r.len() as u32).to_be_bytes());
        out.extend_from_slice(&r);
        out
    }

    /// Try to retrieve a peer's prekey from the persistent cache. Does not
    /// re-verify the signature — `verify_and_store_prekey` did that before
    /// the row was inserted.
    fn cached_prekey(&self, peer: &PeerId) -> Option<X25519Pub> {
        let store = self.message_store.as_ref()?;
        match store.load_prekey(&peer.to_bytes()) {
            Ok(Some((pub_bytes, _sig))) => Some(X25519Pub::from(pub_bytes)),
            _ => None,
        }
    }

    /// Serialize the current ratchet state for a peer and write it to the
    /// store. Called after every encrypt and decrypt.
    /// Persist the in-memory session. Returns `true` if it is safe to proceed
    /// with a send (state durable, or nothing to persist), `false` on an actual
    /// persist failure. F16 (WP-R): send-critical callers MUST NOT emit a
    /// ciphertext when this returns `false` — a reload could otherwise reuse a
    /// (message_key, zero-nonce) pair. Receive-side callers may ignore it.
    fn persist_session(&self, peer: &PeerId) -> bool {
        let Some(store) = self.message_store.as_ref() else { return true; };
        let Some(session) = self.sessions.get(peer) else { return true; };
        match session.to_json() {
            Ok(json) => match store.save_session(&peer.to_bytes(), json.as_bytes()) {
                Ok(()) => true,
                Err(e) => {
                    warn!("Failed to persist session for {}: {}", peer, e);
                    false
                }
            },
            Err(e) => {
                warn!("Failed to serialize session for {}: {}", peer, e);
                false
            }
        }
    }

    /// Target size of the unused one-time prekey pool. Each `prekey/Request`
    /// from a peer pops one OTPK; we top the pool back up at startup and
    /// whenever it gets depleted. Bumped to 100 in Phase 5 for higher
    /// raw cost-to-drain — combined with [`Self::OTPK_FETCH_COOLDOWN_SECS`]
    /// per-peer rate limiting, an attacker controlling N Sybil
    /// identities still needs `100 / (1 + uptime_seconds / cooldown)`
    /// distinct identities active simultaneously to keep the pool
    /// depleted, which scales linearly with attacker resources.
    const OTPK_POOL_TARGET: i64 = 100;

    /// Phase 5 OTPK-pool-drain defence: minimum gap between two
    /// honored OTPK-attached PrekeyResponses to the same remote peer.
    /// Within this window, repeat PrekeyRequests from the same peer
    /// still get a valid signed-prekey response, but without an OTPK
    /// attached — forcing rapid-fire fetchers to fall back to 2-DH
    /// X3DH on their subsequent attempts.
    ///
    /// 60 seconds is a deliberately loose window: legitimate retry
    /// scenarios (network glitch, peer briefly disconnected mid-
    /// handshake) typically resolve in much less than that, so the
    /// only callers that hit the gate are scripts or attackers.
    /// A motivated attacker who can Sybil their PeerId can bypass
    /// the per-peer limit, which is why we ALSO bumped
    /// `OTPK_POOL_TARGET` to 100 — raising the per-identity throw-
    /// away cost.
    const OTPK_FETCH_COOLDOWN_SECS: i64 = 60;

    /// Ensure we have at least `OTPK_POOL_TARGET` unused OTPKs by
    /// generating fresh ones and signing them with our Ed25519 identity.
    /// Safe to call any number of times — only generates the deficit.
    pub fn replenish_otpk_pool(&self) -> Result<()> {
        let Some(store) = self.message_store.as_ref() else {
            return Ok(());
        };
        let unused = store.unused_otpk_count()?;
        if unused >= Self::OTPK_POOL_TARGET {
            return Ok(());
        }
        let needed = (Self::OTPK_POOL_TARGET - unused) as usize;
        for _ in 0..needed {
            let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
            let public = X25519Pub::from(&secret);
            // Reuse the same Ed25519 domain-separated signing layout as
            // the long-term signed prekey — recipients verify both with
            // `prekey_signing_bytes`.
            let sig = self
                .identity
                .signing_key()
                .sign(&prekey_signing_bytes(public.as_bytes()));
            store.add_my_otpk(&secret.to_bytes(), public.as_bytes(), &sig.to_bytes())?;
        }
        info!(
            "Replenished OTPK pool: generated {} new keys (was {} unused, target {})",
            needed,
            unused,
            Self::OTPK_POOL_TARGET
        );
        Ok(())
    }

    /// Phase 5 OTPK-pool-drain defence. Returns `true` iff we should
    /// attach a one-time prekey to a `PrekeyResponse` for `peer` right
    /// now. The signed prekey is always sent regardless; only the OTPK
    /// is gated.
    ///
    /// Updates `recent_otpk_fetches[peer]` to the current timestamp on
    /// an honored attempt, so the next request from the same peer is
    /// rate-limited until `OTPK_FETCH_COOLDOWN_SECS` has elapsed.
    fn should_attach_otpk(&mut self, peer: PeerId) -> bool {
        check_and_update_otpk_gate(
            &mut self.recent_otpk_fetches,
            peer,
            unix_seconds_now(),
            Self::OTPK_FETCH_COOLDOWN_SECS,
        )
    }

    /// Periodic prune of the OTPK-fetch tracking map. Drops entries
    /// older than `OTPK_FETCH_COOLDOWN_SECS` since they no longer
    /// affect the gate. Called from the hourly cleanup tick so the
    /// map can't grow unboundedly under a high-churn workload.
    fn prune_recent_otpk_fetches(&mut self) {
        let now = unix_seconds_now();
        let cutoff = now - Self::OTPK_FETCH_COOLDOWN_SECS;
        self.recent_otpk_fetches.retain(|_, last| *last >= cutoff);
    }

    /// Pop one unused OTPK from the store for inclusion in a prekey
    /// response. Returns `None` if the pool is empty (responder will
    /// reply without an OTPK and the initiator falls back to 2-DH).
    /// After popping, asynchronously top up the pool.
    fn pop_one_otpk_bundle(&mut self) -> Option<OneTimePrekey> {
        let store = self.message_store.as_ref()?;
        let popped = match store.pop_unused_otpk() {
            Ok(Some((id, pub_arr, sig_arr))) => Some(OneTimePrekey {
                id,
                x25519_public: pub_arr,
                signature: sig_arr,
            }),
            Ok(None) => {
                warn!("OTPK pool empty — peer will fall back to 2-DH X3DH");
                None
            }
            Err(e) => {
                warn!("Failed to pop OTPK: {}", e);
                None
            }
        };
        // Best-effort top-up; failures are logged inside.
        if let Err(e) = self.replenish_otpk_pool() {
            warn!("Failed to replenish OTPK pool: {}", e);
        }
        popped
    }

    /// Verify the Ed25519 signature on an OTPK bundle against `peer`'s
    /// PeerId-embedded identity key. Same verification path as the
    /// long-term signed prekey.
    fn verify_otpk(&self, peer: PeerId, otpk: &OneTimePrekey) -> Result<()> {
        let multihash = peer.as_ref();
        if multihash.code() != 0 {
            anyhow::bail!("peer id does not embed an inline public key");
        }
        let libp2p_pk = libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest())
            .map_err(|e| anyhow::anyhow!("decode peer pubkey: {}", e))?;
        let ed_bytes = libp2p_pk
            .try_into_ed25519()
            .map_err(|_| anyhow::anyhow!("peer is not Ed25519"))?
            .to_bytes();
        let verifying = VerifyingKey::from_bytes(&ed_bytes)
            .map_err(|e| anyhow::anyhow!("ed25519 key decode: {}", e))?;
        let sig = Ed25519Sig::from_bytes(&otpk.signature);
        verifying
            .verify_strict(&prekey_signing_bytes(&otpk.x25519_public), &sig)
            .map_err(|_| anyhow::anyhow!("OTPK signature did not verify"))?;
        Ok(())
    }

    /// Lazily restore an in-memory session from the persistent store. Called
    /// before paths that look up `self.sessions`; returns true if a session
    /// now exists for the peer.
    fn restore_session_if_persisted(&mut self, peer: &PeerId) -> bool {
        if self.sessions.contains_key(peer) {
            return true;
        }
        let Some(store) = self.message_store.as_ref() else { return false; };
        match store.load_session(&peer.to_bytes()) {
            Ok(Some(blob)) => match std::str::from_utf8(&blob)
                .ok()
                .and_then(|s| RatchetState::from_json(s).ok())
            {
                Some(state) => {
                    self.sessions.insert(*peer, state);
                    true
                }
                None => {
                    warn!("Stored session blob for {} is corrupt; ignoring", peer);
                    false
                }
            },
            Ok(None) => false,
            Err(e) => {
                warn!("Failed to load session for {}: {}", peer, e);
                false
            }
        }
    }

    /// F36 (WP-S): enumerate `(peer, session_id)` for every PERSISTED ratchet
    /// session — not only the in-memory ones — so the mailbox poll keeps
    /// polling a peer's session-keyed slots even after the session is evicted
    /// for being idle. Resident sessions use their in-memory `session_id`;
    /// for non-resident persisted sessions we derive it transiently from the
    /// on-disk blob WITHOUT inserting into `self.sessions`, so eviction stays
    /// effective (no silent re-population). `session_id` is fixed at session
    /// creation, so the derived value is exactly what the live session would
    /// have produced.
    fn persisted_session_ids(&self) -> Vec<(PeerId, [u8; 32])> {
        let Some(store) = self.message_store.as_ref() else {
            return Vec::new();
        };
        let peer_ids = match store.all_session_peer_ids() {
            Ok(v) => v,
            Err(e) => {
                warn!("all_session_peer_ids failed: {}", e);
                return Vec::new();
            }
        };
        let mut out = Vec::with_capacity(peer_ids.len());
        for pb in peer_ids {
            let Ok(peer) = PeerId::from_bytes(&pb) else {
                continue;
            };
            if let Some(st) = self.sessions.get(&peer) {
                out.push((peer, st.session_id()));
                continue;
            }
            match store.load_session(&pb) {
                Ok(Some(blob)) => {
                    if let Some(st) = std::str::from_utf8(&blob)
                        .ok()
                        .and_then(|s| RatchetState::from_json(s).ok())
                    {
                        out.push((peer, st.session_id()));
                    }
                }
                Ok(None) => {}
                Err(e) => warn!("load_session (poll enumerate) failed: {}", e),
            }
        }
        out
    }

    /// F36 (WP-S): evict in-memory ratchet sessions idle on disk longer than
    /// [`SESSION_IDLE_EVICT_SECS`], bounding unbounded-session memory growth
    /// from accumulating one-shot contacts. Lossless: every ratchet mutation
    /// is persisted (F16/F32) so `updated_at` is truthful; we persist once
    /// more before dropping (belt-and-suspenders), and only evict if that
    /// succeeds. `restore_session_if_persisted` reloads on the next outbound
    /// use and `poll_mailbox_slots` enumerates from disk, so neither inbound
    /// nor outbound delivery is affected.
    fn evict_idle_sessions(&mut self) {
        let threshold = unix_seconds_now() - SESSION_IDLE_EVICT_SECS;
        let idle: Vec<Vec<u8>> = {
            let Some(store) = self.message_store.as_ref() else {
                return;
            };
            match store.idle_session_peer_ids(threshold) {
                Ok(v) => v,
                Err(e) => {
                    warn!("idle_session_peer_ids failed: {}", e);
                    return;
                }
            }
        };
        let mut evicted = 0usize;
        for pb in idle {
            let Ok(peer) = PeerId::from_bytes(&pb) else {
                continue;
            };
            if !self.sessions.contains_key(&peer) {
                continue;
            }
            if self.persist_session(&peer) {
                self.sessions.remove(&peer);
                evicted += 1;
            }
        }
        if evicted > 0 {
            debug!("Session eviction: dropped {} idle in-memory session(s)", evicted);
        }
    }
}

/// F36 (WP-S): in-memory ratchet sessions untouched on disk for this long are
/// evicted from `self.sessions` (the on-disk copy is authoritative and is
/// restored on next use). Seven days balances memory against the cost of a
/// reload + skipped-key-cache rebuild for a peer that resumes messaging.
const SESSION_IDLE_EVICT_SECS: i64 = 7 * 24 * 60 * 60;

/// Format timestamp as HH:MM:SS
fn unix_seconds_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Phase 5 pure helper for the OTPK rate-limit gate. Factored out of
/// `P2PNode::should_attach_otpk` so the cooldown logic is testable
/// without spinning up a full P2PNode.
///
/// Returns `true` iff `peer` should be honored with an OTPK attached
/// right now. On `true`, the map is updated with `now` so the next
/// call within `cooldown_secs` returns `false`.
fn check_and_update_otpk_gate(
    recent: &mut HashMap<PeerId, i64>,
    peer: PeerId,
    now: i64,
    cooldown_secs: i64,
) -> bool {
    let allow = match recent.get(&peer) {
        Some(&last) if now - last < cooldown_secs => false,
        _ => true,
    };
    if allow {
        recent.insert(peer, now);
    }
    allow
}

/// F21/F22 (WP-G) install-gate decision for a *verified* SenderKeyDistribution.
/// Pure (no I/O) so the security-critical replay logic is adversarially
/// unit-testable without a P2PNode. The SKD signature MUST already be verified
/// (so `skd_epoch`/`skd_gen`/`bundle_verify_pub` are trusted) before this runs.
/// `wm_*` is the stored watermark for (group, sender); an EMPTY `wm_verify_pub`
/// means "no prior chain identity" (bootstrap / accept-and-seed).
#[derive(Debug, PartialEq, Eq)]
enum SkdGate {
    /// Install allowed: new chain identity, strict gen advance, or bootstrap.
    Accept,
    /// Signed epoch predates the current group epoch — stale distribution.
    StaleEpoch,
    /// Same chain identity, gen not advancing — replay / rewind.
    Replay,
}

fn skd_gate_decision(
    skd_epoch: u64,
    group_epoch: u64,
    skd_gen: u64,
    bundle_verify_pub: &[u8],
    wm_gen: u64,
    wm_verify_pub: &[u8],
) -> SkdGate {
    if skd_epoch < group_epoch {
        return SkdGate::StaleEpoch;
    }
    // A genuinely new chain (different — or absent — identity) is accepted even
    // at gen 0 / same epoch (a rotation or a state-loss rejoin). Because the SKD
    // is signed, a new verify_pub is authentic, so this cannot reopen replay.
    let new_chain = wm_verify_pub.is_empty() || wm_verify_pub != bundle_verify_pub;
    if new_chain || skd_gen > wm_gen {
        SkdGate::Accept
    } else {
        SkdGate::Replay
    }
}

/// WP-W (F13/F17) prekey-capability consistency check (pure, unit-tested). True
/// iff the asserted `suites` bitset exactly matches which optional fields are
/// present: every set bit has its field, and every present field has its bit.
/// A mismatch means a stripped field (bit set, field gone) or a transplant
/// (field present, bit unset) — either way the assertion must be rejected.
fn capability_consistent(suites: u32, has_otpk: bool, has_pq: bool) -> bool {
    use crate::core::identity::{SUITE_OTPK, SUITE_PQ};
    (suites & SUITE_OTPK != 0) == has_otpk && (suites & SUITE_PQ != 0) == has_pq
}

/// WP-W (F13) TOFU downgrade check (pure, unit-tested). True iff this is a PQ
/// downgrade: we have previously seen this peer offer a PQ prekey but the
/// current response omits it (a malicious/colluding responder dropping PQ to
/// weaken harvest-now-decrypt-later protection). First contact (no prior PQ
/// seen) is never a downgrade.
fn is_pq_downgrade(prev_pq_seen: bool, resp_has_pq: bool) -> bool {
    prev_pq_seen && !resp_has_pq
}

/// F24 (WP-S): verify a recipient-signed mailbox ACK token. Returns `true`
/// iff `sig_bytes` is a valid Ed25519 signature, by the verifying key embedded
/// in `recipient_pid`, over the canonical ACK bytes binding
/// `(recipient_pid, sender_pid, slot, SHA-256(wire_ciphertext))`. The sender
/// calls this before it stops republishing a drop, so a forged ACK (wrong /
/// missing key), a cross-drop replay (same slot, different ciphertext → a
/// different discriminator), or a truncated value all fail closed. Pure (no
/// `&self` / swarm) so those cases are unit-tested.
fn verify_mailbox_ack_token(
    recipient_pid: &[u8],
    sender_pid: &[u8],
    slot: i64,
    wire_ciphertext: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let sig_arr: [u8; 64] = match sig_bytes.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let Ok(rpid) = PeerId::from_bytes(recipient_pid) else {
        return false;
    };
    let multihash = rpid.as_ref();
    if multihash.code() != 0 {
        // PeerId does not embed an inline public key — can't authenticate.
        return false;
    }
    let Ok(libp2p_pk) = libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest()) else {
        return false;
    };
    let Ok(ed) = libp2p_pk.try_into_ed25519() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&ed.to_bytes()) else {
        return false;
    };
    let disc = mailbox::drop_discriminator(wire_ciphertext);
    let token = mailbox::ack_token_signing_bytes(recipient_pid, sender_pid, slot, &disc);
    vk.verify_strict(&token, &Ed25519Sig::from_bytes(&sig_arr))
        .is_ok()
}

#[cfg(test)]
mod capability_tests {
    use super::*;
    use crate::core::identity::{SUITE_CLASSICAL, SUITE_OTPK, SUITE_PQ};

    #[test]
    fn matching_suites_and_fields_ok() {
        assert!(capability_consistent(SUITE_CLASSICAL | SUITE_OTPK | SUITE_PQ, true, true));
        assert!(capability_consistent(SUITE_CLASSICAL, false, false));
        assert!(capability_consistent(SUITE_CLASSICAL | SUITE_PQ, false, true));
    }

    #[test]
    fn stripped_field_detected() {
        // Bit set but field gone (the F13 strip) → inconsistent.
        assert!(!capability_consistent(SUITE_CLASSICAL | SUITE_PQ, false, false));
        assert!(!capability_consistent(SUITE_CLASSICAL | SUITE_OTPK, false, false));
    }

    #[test]
    fn transplanted_field_detected() {
        // Field present but bit unset (re-add of a stripped field) → inconsistent.
        assert!(!capability_consistent(SUITE_CLASSICAL, false, true));
        assert!(!capability_consistent(SUITE_CLASSICAL, true, false));
    }

    #[test]
    fn pq_downgrade_pin() {
        // Previously PQ-capable, now no PQ → downgrade.
        assert!(is_pq_downgrade(true, false));
        // First contact (no pin) or still-PQ → not a downgrade.
        assert!(!is_pq_downgrade(false, false));
        assert!(!is_pq_downgrade(false, true));
        assert!(!is_pq_downgrade(true, true));
    }
}

#[cfg(test)]
mod mailbox_ack_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use libp2p::identity::Keypair;

    /// Build a recipient whose libp2p PeerId embeds the same Ed25519 key the
    /// returned `SigningKey` signs with — so a token it signs verifies against
    /// the PeerId, exactly as in production.
    fn recipient(seed: u8) -> (Vec<u8>, SigningKey) {
        let secret = [seed; 32];
        let pid = Keypair::ed25519_from_bytes(secret)
            .unwrap()
            .public()
            .to_peer_id()
            .to_bytes();
        (pid, SigningKey::from_bytes(&secret))
    }

    fn signed_ack(
        sk: &SigningKey,
        recipient_pid: &[u8],
        sender_pid: &[u8],
        slot: i64,
        wire: &[u8],
    ) -> Vec<u8> {
        let disc = mailbox::drop_discriminator(wire);
        let token = mailbox::ack_token_signing_bytes(recipient_pid, sender_pid, slot, &disc);
        sk.sign(&token).to_bytes().to_vec()
    }

    #[test]
    fn genuine_ack_verifies() {
        let (rpid, rsk) = recipient(7);
        let spid = vec![2u8; 38];
        let wire = b"the-exact-wire-ciphertext";
        let sig = signed_ack(&rsk, &rpid, &spid, 42, wire);
        assert!(verify_mailbox_ack_token(&rpid, &spid, 42, wire, &sig));
    }

    #[test]
    fn forged_ack_by_wrong_key_rejected() {
        // Attacker signs an ACK that CLAIMS to be from `rpid` but uses its own
        // key — the key recovered from `rpid` won't verify it.
        let (rpid, _rsk) = recipient(7);
        let (_attacker_pid, attacker_sk) = recipient(9);
        let spid = vec![2u8; 38];
        let wire = b"x";
        let sig = signed_ack(&attacker_sk, &rpid, &spid, 1, wire);
        assert!(!verify_mailbox_ack_token(&rpid, &spid, 1, wire, &sig));
    }

    #[test]
    fn cross_drop_replay_rejected() {
        // A genuine ACK for drop A cannot suppress drop B sharing the same
        // (recipient, sender, slot) — the discriminator differs.
        let (rpid, rsk) = recipient(7);
        let spid = vec![2u8; 38];
        let sig = signed_ack(&rsk, &rpid, &spid, 5, b"drop-A-ciphertext");
        assert!(!verify_mailbox_ack_token(&rpid, &spid, 5, b"drop-B-ciphertext", &sig));
        // A different slot is rejected too.
        assert!(!verify_mailbox_ack_token(&rpid, &spid, 6, b"drop-A-ciphertext", &sig));
    }

    #[test]
    fn malformed_signature_rejected() {
        let (rpid, _rsk) = recipient(7);
        let spid = vec![2u8; 38];
        assert!(!verify_mailbox_ack_token(&rpid, &spid, 1, b"x", &[0u8; 10]));
        assert!(!verify_mailbox_ack_token(&rpid, &spid, 1, b"x", &[]));
    }
}

#[cfg(test)]
mod skd_gate_tests {
    use super::*;

    const VP1: &[u8] = &[1u8; 32];
    const VP2: &[u8] = &[2u8; 32];

    #[test]
    fn bootstrap_empty_watermark_accepts() {
        // No prior chain identity → accept and seed (even gen 0 / epoch 0).
        assert_eq!(skd_gate_decision(0, 0, 0, VP1, 0, &[]), SkdGate::Accept);
        assert_eq!(skd_gate_decision(5, 5, 7, VP1, 0, &[]), SkdGate::Accept);
    }

    #[test]
    fn same_chain_replay_rejected() {
        // Same verify_pub, gen not strictly advancing → replay.
        assert_eq!(skd_gate_decision(5, 5, 3, VP1, 3, VP1), SkdGate::Replay);
        assert_eq!(skd_gate_decision(5, 5, 2, VP1, 3, VP1), SkdGate::Replay);
    }

    #[test]
    fn same_chain_advance_accepted() {
        // Same verify_pub, strict gen advance → accept.
        assert_eq!(skd_gate_decision(5, 5, 4, VP1, 3, VP1), SkdGate::Accept);
    }

    #[test]
    fn rotation_new_identity_accepted_even_if_gen_resets() {
        // Different verify_pub (rotation / state-loss rejoin) → accept even when
        // gen is NOT greater than stored — the F21 self-DoS fix. A replay can't
        // exploit this because forging a new verify_pub needs the sender's key.
        assert_eq!(skd_gate_decision(5, 5, 0, VP2, 9, VP1), SkdGate::Accept);
        assert_eq!(skd_gate_decision(5, 5, 1, VP2, 1, VP1), SkdGate::Accept);
    }

    #[test]
    fn stale_epoch_rejected_regardless_of_chain() {
        // Epoch floor takes precedence over the chain decision.
        assert_eq!(skd_gate_decision(4, 5, 100, VP2, 0, &[]), SkdGate::StaleEpoch);
        assert_eq!(skd_gate_decision(4, 5, 100, VP1, 1, VP1), SkdGate::StaleEpoch);
    }
}

#[cfg(test)]
mod otpk_gate_tests {
    use super::*;

    fn fresh_peer() -> PeerId {
        // Generate a unique PeerId from a random Ed25519 keypair —
        // each test gets distinct identities for free.
        let kp = libp2p::identity::Keypair::generate_ed25519();
        PeerId::from(kp.public())
    }

    #[test]
    fn first_call_allows_and_records() {
        let mut recent = HashMap::new();
        let p = fresh_peer();
        assert!(check_and_update_otpk_gate(&mut recent, p, 1_000, 60));
        assert_eq!(recent.get(&p), Some(&1_000));
    }

    #[test]
    fn repeat_within_cooldown_is_blocked() {
        let mut recent = HashMap::new();
        let p = fresh_peer();
        assert!(check_and_update_otpk_gate(&mut recent, p, 1_000, 60));
        // Same peer at +30s → still within 60s cooldown → blocked.
        assert!(!check_and_update_otpk_gate(&mut recent, p, 1_030, 60));
        // Map timestamp not updated on blocked attempt — the original
        // "last honored" timestamp stands.
        assert_eq!(recent.get(&p), Some(&1_000));
    }

    #[test]
    fn repeat_past_cooldown_is_allowed() {
        let mut recent = HashMap::new();
        let p = fresh_peer();
        assert!(check_and_update_otpk_gate(&mut recent, p, 1_000, 60));
        // Same peer at +60s → boundary is exclusive; allowed.
        assert!(check_and_update_otpk_gate(&mut recent, p, 1_060, 60));
        assert_eq!(recent.get(&p), Some(&1_060));
    }

    #[test]
    fn distinct_peers_do_not_share_the_cooldown() {
        let mut recent = HashMap::new();
        let p1 = fresh_peer();
        let p2 = fresh_peer();
        assert!(check_and_update_otpk_gate(&mut recent, p1, 1_000, 60));
        // Different peer is independent.
        assert!(check_and_update_otpk_gate(&mut recent, p2, 1_001, 60));
        assert_eq!(recent.get(&p1), Some(&1_000));
        assert_eq!(recent.get(&p2), Some(&1_001));
    }
}

fn chrono_format(timestamp: i64) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let duration = SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(timestamp as u64))
        .unwrap_or(UNIX_EPOCH);
    
    let datetime = duration.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = datetime.as_secs();
    
    // Get hours, minutes, seconds
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;
    
    format!("{:02}:{:02}:{:02}", hours, minutes, seconds)
}

/// Truncate a string for display. Operates on `char`s (not bytes) so it
/// never panics on a non-ASCII boundary — `peer` here is usually a base58
/// PeerId (ASCII) but the same helper is also used on message content,
/// which can be arbitrary UTF-8 (e.g. Cyrillic). Byte-slicing such a
/// string at `max_len - 3` could land inside a multi-byte code point and
/// panic; counting/taking `char`s is boundary-safe.
fn truncate_peer(peer: &str, max_len: usize) -> String {
    if peer.chars().count() > max_len {
        let keep = max_len.saturating_sub(3);
        let truncated: String = peer.chars().take(keep).collect();
        format!("{}...", truncated)
    } else {
        peer.to_string()
    }
}
