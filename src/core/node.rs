use anyhow::Result;
use libp2p::futures::StreamExt;
use libp2p::{
    kad, noise, request_response, swarm::Swarm, yamux, Multiaddr, PeerId, SwarmBuilder,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::core::identity::prekey_signing_bytes;
use crate::core::{Config, Identity, ProfileLock};
use crate::crypto::{ratchet::RatchetState, x3dh};
use crate::network::{
    Behaviour, DirectMessageRequest, DirectMessageResponse, OneTimePrekey, PrekeyRequest,
    PrekeyResponse,
};
use crate::protocol::{EncryptedPayload, ProtocolMessage};
use crate::storage::MessageStore;

fn filter_addrs_for_policy(
    policy: crate::network::TransportPolicy,
    lab_ports: bool,
    addrs: Vec<String>,
    kind: &str,
) -> Vec<String> {
    if !policy.rejects_raw_p2p() {
        return addrs;
    }
    let opts = crate::network::admission::AdmitOpts {
        allow_non_443: lab_ports,
        privileged_ingress: false,
    };
    let mut out = Vec::new();
    for s in addrs {
        match s.parse::<Multiaddr>() {
            Ok(ma) if crate::network::admission::admit_dial(policy, &ma, opts).is_ok() => {
                out.push(s);
            }
            Ok(_) => {
                warn!("HttpsOnly: dropping {kind} address (policy): {s}");
            }
            Err(e) => {
                warn!("HttpsOnly: dropping malformed {kind} address {s}: {e}");
            }
        }
    }
    out
}
#[cfg(test)]
use crate::network::mailbox;
use ed25519_dalek::{Signature as Ed25519Sig, Signer, VerifyingKey};
use x25519_dalek::PublicKey as X25519Pub;

#[path = "group_delivery.rs"]
mod group_delivery;
#[path = "group_recovery.rs"]
mod group_recovery;
#[path = "mailbox_v2.rs"]
mod mailbox_v2;
#[path = "metadata.rs"]
mod metadata;
#[path = "mailbox_receive.rs"]
mod mailbox_receive;
#[path = "pq_policy.rs"]
mod pq_policy;
#[path = "prekey_rotation.rs"]
mod prekey_rotation;
use crate::crypto::ratchet::EstablishmentSuite as Suite;
use pq_policy::PqPolicyError;
#[cfg(test)]
#[path = "prekey_rotation_tests.rs"]
mod prekey_rotation_tests;
#[path = "relay_recovery.rs"]
mod relay_recovery;
#[cfg(all(test, feature = "https-transport"))]
#[path = "https_ingress_tests.rs"]
mod https_ingress_tests;
#[cfg(all(test, feature = "https-transport"))]
#[path = "https_discovery_tests.rs"]
mod https_discovery_tests;
#[cfg(all(test, feature = "https-transport"))]
#[path = "https_recovery_tests.rs"]
mod https_recovery_tests;
#[path = "seed_recovery.rs"]
mod seed_recovery;
pub use seed_recovery::ServerListSource;
#[path = "session_repair.rs"]
mod session_repair;
#[path = "voice.rs"]
mod voice;
#[cfg(test)]
#[path = "session_repair_tests.rs"]
mod session_repair_tests;

struct PendingReceive {
    payload: EncryptedPayload,
    expires_at: i64,
    buffered_until: i64,
}

/// P2P Node - the core networking engine
pub struct P2PNode {
    #[cfg(test)]
    force_pq_encapsulation_failure: bool,
    config: Config,
    identity: Identity,
    swarm: Option<Swarm<Behaviour>>,
    transport_started: bool,
    transport_error: Option<crate::network::TransportFailureKind>,
    message_store: Option<MessageStore>,
    mailbox_keeper: Option<crate::storage::KeeperStore>,
    /// Effective routes preserve signed provenance outside persisted config.
    mailbox_routes: Vec<String>,
    #[cfg(feature = "https-transport")]
    https_authority: crate::network::https_transport::HttpsAuthority,
    inflight_mailbox: HashMap<request_response::OutboundRequestId,mailbox_v2::PendingRpc>,
    mailbox_next_list:HashMap<PeerId,i64>,
    alias_rpc: metadata::AliasRpc,
    voice: voice::VoiceRuntime,
    /// Connected peers cache: PeerId -> Multiaddr
    connected_peers: HashMap<PeerId, Multiaddr>,
    connections: HashMap<libp2p::swarm::ConnectionId, (PeerId, Multiaddr, bool)>,
    relay_recovery: relay_recovery::RelayRecovery,
    seed_recovery: seed_recovery::SeedRecovery,
    discovery: Option<seed_recovery::Discovery>,
    /// In-memory ratchet sessions, one per remote peer. Loaded lazily
    /// from `MessageStore::load_session` on first use; saved back on
    /// every successful encrypt or decrypt.
    sessions: HashMap<PeerId, RatchetState>,
    /// Outbound prekey-fetch requests we already sent, to avoid storming
    /// the network when the user fires `send` repeatedly before the
    /// response arrives.
    inflight_prekey_fetches: HashSet<PeerId>,
    /// Request IDs are bound to the authenticated transport peer and a durable
    /// outbox row. Transport failure/timeout never deletes that row.
    inflight_dms: HashMap<request_response::OutboundRequestId, (PeerId, i64)>,
    inflight_group_recovery: HashMap<
        request_response::OutboundRequestId,
        crate::protocol::group_recovery::RecoveryRequest,
    >,
    inflight_session_repair:
        HashMap<request_response::OutboundRequestId, crate::protocol::session_repair::RepairFrame>,
    /// Inbound encrypted payloads whose sender we don't yet have an
    /// X3DH-able prekey for (responder bootstrap requires the initiator's
    /// long-term X25519 prekey to verify the X3DH derivation).
    pending_recvs: HashMap<PeerId, Vec<PendingReceive>>,
    /// In-memory cache of one-time prekey bundles received from peers.
    /// Each OTPK is consumed (removed) on the next outbound session
    /// bootstrap to that peer. A miss falls back to the 2-DH variant.
    cached_otpks: HashMap<PeerId, OneTimePrekey>,
    /// Our own listen addresses, tracked from `NewListenAddr` events
    /// so the `addr` CLI command can print shareable multiaddrs.
    listen_addrs: Vec<Multiaddr>,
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
    /// Monotonic UI revision: bumps on local commits and inbound GuiEvents so
    /// the webview can detect missed push (bounded channel overflow) and force
    /// a full history resync instead of trusting a single subscribe/timer.
    ui_revision: AtomicU64,
    /// Numbers of the latest group requests that did create a group.
    group_requests: std::collections::VecDeque<[u8; 16]>,
    /// The same for texts, see [`Self::send_text_once`].
    text_requests: std::collections::VecDeque<group_delivery::TextRequest>,
    /// Declared last so storage, sessions and network handles drop first.
    _profile_lock: ProfileLock,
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
    /// A part of our own recording was handed over. `client_id` is 32 hex
    /// digits, `voice_id` the local key from [`super::voice_api::VoiceDto`].
    VoiceProgress { client_id: String, voice_id: String, sent_parts: u32, total_parts: u32 },
    /// A direct recording from `peer` is complete. Follows its `DmReceived`,
    /// for Android, which can play it aloud with no page. `voice_id` is the
    /// local key of [`NodeCommand::QueryVoiceBlob`].
    VoiceReceived { peer: String, voice_id: i64 },
}

/// Inputs that travel only on the first message of a fresh session:
/// the X3DH ephemeral pubkey, plus (optionally) the OTPK id consumed
/// and (optionally) the ML-KEM-768 ciphertext from Phase 2 PQ-X3DH.
struct FirstMessageHello {
    x3dh_identity: crate::protocol::prekey::SignedPrekeyRef,
    x3dh_responder: crate::protocol::prekey::PrekeyLocator,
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
    /// GUI success means the local DM intent and history have committed.
    SendStored(
        PeerId,
        String,
        tokio::sync::oneshot::Sender<Result<i64, String>>,
    ),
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
    /// GUI/API membership success follows the local atomic commit, not enqueue.
    GroupMembershipStored {
        group_id: crate::protocol::GroupId,
        peer_id: PeerId,
        adding: bool,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    /// Self-issued: leave the group.
    GroupLeave(crate::protocol::GroupId),
    /// GUI/bridge commands acknowledge the durable commit, not channel enqueue.
    /// The third field numbers the user's request: when an answer was lost or came
    /// too late and the page asks again with the same number, nothing is created.
    GroupCreateStored(String, Vec<PeerId>, Option<[u8; 16]>, tokio::sync::oneshot::Sender<Result<(), String>>),
    GroupSendStored(crate::protocol::GroupId, String, tokio::sync::oneshot::Sender<Result<(), String>>),
    GroupLeaveStored(crate::protocol::GroupId, tokio::sync::oneshot::Sender<Result<(), String>>),


    // ---- GUI-shaped, structured reply ----
    /// Return the local PeerId as a base58 string.
    QueryPeerId(tokio::sync::oneshot::Sender<String>),
    /// Return all stored contacts.
    QueryContacts(tokio::sync::oneshot::Sender<Vec<ContactDto>>),
    /// Return conversation history with a specific peer (newest last).
    /// A text to a person or a group under a number chosen by the interface, 16
    /// random bytes. Repeating it after a lost answer never stores a second
    /// message. The reply is the history row, `None` for a group.
    SendOnce([u8; 16], super::voice_api::VoiceChat, String, tokio::sync::oneshot::Sender<Result<Option<i64>, String>>),
    QueryMessages(PeerId, tokio::sync::oneshot::Sender<Vec<MessageDto>>),
    QueryMessagePage(
        PeerId,
        Option<(i64, i64)>,
        tokio::sync::oneshot::Sender<Result<Vec<MessageDto>, String>>,
    ),
    QueryStatus(tokio::sync::oneshot::Sender<NodeStatusDto>),
    QueryDeliveryStatus(
        i64,
        tokio::sync::oneshot::Sender<Result<Option<crate::storage::DeliverySnapshot>, String>>,
    ),
    RetryDm(i64, tokio::sync::oneshot::Sender<Result<(), String>>),
    /// Success (history row id) means the recording and its delivery intent have
    /// committed locally, like [`Self::SendStored`]; the network is not awaited.
    SendVoiceStored(super::voice_api::VoiceSend, tokio::sync::oneshot::Sender<Result<i64, String>>),
    /// Read one complete recording by its local key.
    QueryVoiceBlob(i64, tokio::sync::oneshot::Sender<Result<super::voice_api::VoiceBlob, String>>),
    /// Retry failed recipients of our own recording (direct or group) with the
    /// same stored bytes.
    RetryVoice(i64, tokio::sync::oneshot::Sender<Result<(), String>>),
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
    /// The owner's own name, kept on this device only.
    QueryDisplayName(tokio::sync::oneshot::Sender<Result<Option<String>, String>>),
    /// Reply is the name as stored.
    SetDisplayName(String, tokio::sync::oneshot::Sender<Result<Option<String>, String>>),
    QuerySafety(PeerId, tokio::sync::oneshot::Sender<Result<super::safety::SafetyDto, String>>),
    /// `Some(number)` marks the key as compared, and only if that is still the
    /// current number; `None` removes the mark.
    SetVerified(PeerId, Option<String>, tokio::sync::oneshot::Sender<Result<super::safety::SafetyDto, String>>),
    /// Phase 5 GUI: return all local groups as GroupDto rows.
    QueryGroups(tokio::sync::oneshot::Sender<Vec<GroupDto>>),
    QueryGroupMessagePage(
        crate::protocol::GroupId, Option<(i64,i64)>,
        tokio::sync::oneshot::Sender<Result<Vec<GroupMessageDto>, String>>,
    ),
    /// Phase 5 GUI: return the message history for `group_id` (newest last).
    QueryGroupMessages(
        crate::protocol::GroupId,
        tokio::sync::oneshot::Sender<Vec<GroupMessageDto>>,
    ),
}

/// DTO returned to the GUI by `QueryContacts`. PeerId becomes a base58
/// string so the webview can render it without further conversion.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContactDto {
    pub peer_id: String,
    pub alias: Option<String>,
    pub latest_message: Option<MessageDto>,
    pub last_incoming_id: i64,
    pub verification: super::safety::Verification,
    /// The peer supported fixed message sizes once and then withdrew that.
    pub format_withdrawn: bool,
}

/// DTO returned to the GUI by `QueryMessages`. `is_own` lets the
/// webview pick the "sent" bubble style vs the "received" one.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MessageDto {
    pub id: i64,
    pub expires_at: i64,
    pub sender: String,
    pub content: String,
    pub timestamp: i64,
    pub is_own: bool,
    /// Local queue state or receiver commit acknowledgement; never a read receipt.
    pub delivery: Option<crate::storage::DeliverySnapshot>,
    pub voice: Option<super::voice_api::VoiceDto>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct NodeStatusDto {
    pub connected_peers: usize,
    pub relay_reservations: usize,
    pub relayed_peers: Vec<String>,
    pub listen_addresses: Vec<String>,
    pub platform: &'static str,
    pub transport_policy: crate::network::TransportPolicy,
    /// The strict transport boundary is installed, even while routes are down.
    pub strict_active: bool,
    pub transport_degraded: bool,
    pub transport_error: Option<crate::network::TransportFailureKind>,
    /// Which server list HttpsOnly runs on, and until when a signed one is valid.
    pub server_list: ServerListSource,
    pub server_list_expires_at: Option<i64>,
    /// Monotonic counter of UI-relevant commits/events for revision-based resync.
    pub ui_revision: u64,
    /// Own text messages not yet confirmed; `None` if the store cannot tell.
    pub pending_outgoing: Option<i64>,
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
    pub latest_message: Option<GroupMessageDto>,
    pub last_incoming_id: i64,
}

/// DTO returned to the GUI by `QueryGroupMessages`. Mirrors `MessageDto`
/// (sender base58, content as a UTF-8-lossy string, timestamp seconds,
/// `is_own` for bubble styling).
#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupMessageDto {
    pub id: i64,
    pub expires_at: i64,
    pub sender: String,
    pub content: String,
    pub timestamp: i64,
    pub is_own: bool,
    pub voice: Option<super::voice_api::VoiceDto>,
}

impl P2PNode {
    /// Create a new P2P node.
    ///
    /// `dek` is the 32-byte data-encryption key used to AEAD-encrypt
    /// at-rest blobs (currently ratchet session state). Obtain it from
    /// [`crate::crypto::keyring::load_or_create_dek`] using the same
    /// profile name as `config.profile`. Acquire `profile_lock` BEFORE loading
    /// identity or DEK; the node takes ownership for its entire lifetime.
    pub async fn new(
        config: Config,
        mut identity: Identity,
        dek: [u8; 32],
        dek_source: crate::crypto::keyring::DekSource,
        profile_lock: ProfileLock,
    ) -> Result<Self> {
        anyhow::ensure!(
            config.data_dir.canonicalize()? == profile_lock.directory(),
            "profile lock does not match node data directory"
        );
        config.metadata.validate()?;
        anyhow::ensure!(
            !(config.metadata.sealed_mailbox && config.obfs_key.is_some()),
            "metadata privacy: sealed-mailbox does not work with the obfuscated transport"
        );
        let mut config = config;
        config.data_dir = profile_lock.directory().to_path_buf();
        for address in config.remove_revoked_peers() {
            error!("Ignoring configured server {address}: its identity is revoked (compromised). Remove it from the settings or launch options.");
        }
        Self::validate_https_ingress_identity(&config, identity.peer_id())?;
        // P07: rotate once after downtime before any prekey is advertised.
        identity.maintain_prekeys_at(&profile_lock, unix_seconds_now())?;
        let message_store = MessageStore::open_with_source(&config.data_dir, dek, dek_source)?;
        let mailbox_keeper = if config.enable_mailbox_keeper {
            Some(crate::storage::KeeperStore::open(&config.data_dir,dek,identity.peer_id())?)
        } else {None};
        let relay_addrs = if config.transport_policy.rejects_raw_p2p() {
            // Strict routes are selected only after verified discovery at start.
            Vec::new()
        } else { filter_addrs_for_policy(
            config.transport_policy,
            config.https_lab_ports,
            config.effective_relays(),
            "relay",
        ) };
        let relay_recovery = relay_recovery::RelayRecovery::new(relay_addrs)?;
        let mailbox_routes = config.effective_mailbox_keepers();
        #[cfg(feature = "https-transport")]
        let https_authority = crate::network::https_transport::HttpsAuthority::new(
            crate::network::admission::AdmitOpts { allow_non_443: config.https_lab_ports, privileged_ingress: false },
        );

        Ok(Self {
            #[cfg(test)]
            force_pq_encapsulation_failure: false,
            config,
            identity,
            swarm: None,
            transport_started: false,
            transport_error: None,
            message_store: Some(message_store),
            mailbox_keeper,
            mailbox_routes,
            #[cfg(feature = "https-transport")]
            https_authority,
            inflight_mailbox: HashMap::new(),
            mailbox_next_list:HashMap::new(),
            alias_rpc: Default::default(),
            voice: voice::VoiceRuntime::new(),
            connected_peers: HashMap::new(),
            connections: HashMap::new(),
            relay_recovery,
            seed_recovery: seed_recovery::SeedRecovery::new(Vec::new()),
            discovery: None,
            inflight_group_recovery: HashMap::new(),
            inflight_session_repair: HashMap::new(),
            sessions: HashMap::new(),
            inflight_prekey_fetches: HashSet::new(),
            inflight_dms: HashMap::new(),
            pending_recvs: HashMap::new(),
            cached_otpks: HashMap::new(),
            listen_addrs: Vec::new(),
            recent_otpk_fetches: HashMap::new(),
            cached_pq_prekeys: HashMap::new(),
            gui_tx: None,
            ui_revision: AtomicU64::new(0),
            group_requests: Default::default(),
            text_requests: Default::default(),
            _profile_lock: profile_lock,
        })
    }

    /// Install a push-refresh channel. Call before [`Self::run_with_commands`]
    /// if a Tauri frontend wants `GuiEvent::DmReceived` notifications;
    /// the CLI path leaves this `None`.
    pub fn set_gui_event_sender(&mut self, tx: mpsc::Sender<GuiEvent>) {
        self.gui_tx = Some(tx);
    }

    fn local_store(&self) -> Result<&MessageStore> {
        self.message_store.as_ref().ok_or_else(|| anyhow::anyhow!("Message store unavailable"))
    }

    fn safety(&self, peer: &PeerId) -> Result<super::safety::SafetyDto> {
        let safety_number = super::safety::safety_number(&self.identity.peer_id(), peer);
        let mark = self.local_store()?.verified_number(&peer.to_bytes())?;
        let verification = super::safety::Verification::of(mark.as_deref(), &safety_number);
        Ok(super::safety::SafetyDto { safety_number, verification })
    }

    fn set_verified(&self, peer: &PeerId, number: Option<String>) -> Result<super::safety::SafetyDto> {
        if let Some(number) = &number {
            anyhow::ensure!(*peer != self.identity.peer_id() && *number == self.safety(peer)?.safety_number,
                "Код безопасности изменился. Сверьте его ещё раз.");
        }
        self.local_store()?.set_verified_number(&peer.to_bytes(), number.as_deref())?;
        self.safety(peer)
    }

    fn bump_ui_revision(&self) -> u64 {
        self.ui_revision.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    /// Fire-and-forget event push. `try_send` drops on full/closed —
    /// see the `gui_tx` field comment for why that's intentional.
    /// Always advances [`Self::ui_revision`] so a dropped push is still
    /// visible as a revision gap on the next status/snapshot poll.
    fn emit_gui(&self, ev: GuiEvent) {
        self.bump_ui_revision();
        if let Some(tx) = &self.gui_tx {
            let _ = tx.try_send(ev);
        }
    }

    /// Start the P2P node (begin listening)
    pub async fn start(&mut self) -> Result<()> {
        self.start_with_manifest_source(crate::network::bootstrap::ManifestSource::Production).await
    }

    async fn start_with_manifest_source(&mut self, source: crate::network::bootstrap::ManifestSource) -> Result<()> {
        let https_ingress = Self::validate_https_ingress_identity(&self.config, self.peer_id())?;
        let use_wss = self.config.transport_policy.requires_wss();
        #[cfg(not(feature = "https-transport"))]
        if use_wss {
            return Err(anyhow::anyhow!("HttpsOnly requires --features https-transport"));
        }
        // No swarm, socket or reservation exists before this trusted startup
        // snapshot has resolved policy, verified discovery and effective roles.
        let prepared = self.load_bootstrap_seeds(&source).await?;
        self.transport_error = if use_wss && prepared.explicit.is_empty() && prepared.signed.is_empty() {
            Some(crate::network::TransportFailureKind::EndpointMissing)
        } else { None };
        #[cfg(feature = "https-transport")]
        if use_wss {
            let authority = crate::network::https_transport::HttpsAuthority::new(
                crate::network::admission::AdmitOpts { allow_non_443: self.config.https_lab_ports, privileged_ingress: false },
            );
            for address in &prepared.explicit { authority.authorize_explicit(address)?; }
            if let Some(expiry) = prepared.signed_expires_at {
                authority.replace_signed(&prepared.signed, expiry)?;
            } else {
                anyhow::ensure!(prepared.signed.is_empty(), "signed HTTPS routes lack expiry");
            }
            self.https_authority = authority;
        }
        let relay_recovery = relay_recovery::RelayRecovery::new(prepared.relays)?;
        self.relay_recovery = if use_wss { relay_recovery.paced() } else { relay_recovery };
        self.mailbox_routes = prepared.keepers;
        self.seed_recovery = prepared.seeds;
        self.discovery = prepared.discovery;
        self.trusted_mailbox_peers()?;
        info!("Starting P2P node...");

        let admit_opts = crate::network::admission::AdmitOpts {
            allow_non_443: self.config.https_lab_ports,
            privileged_ingress: https_ingress.is_some(),
        };
        crate::network::admission::admit_obfs(
            self.config.transport_policy,
            self.config.obfs_key.is_some(),
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;

        // The HTTPS builder returns the single paired relay behaviour and
        // transport, with admission around the complete composed stack.
        let keypair = self.identity.keypair().clone();
        let obfs_key = self.config.obfs_key;
        let obfs_jitter_ms = self.config.obfs_jitter_ms;
        let identity_for_behaviour = self.identity.clone();
        let enable_relay_server = self.config.enable_relay_server;
        let disable_mdns = self.config.disable_mdns
            || https_ingress.is_some()
            || self.config.transport_policy.rejects_raw_p2p();
        let relay_only = self.config.relay_only
            || https_ingress.is_some()
            || self.config.transport_policy.rejects_raw_p2p();

        if obfs_key.is_some() {
            info!("ScrambleStream active: TCP traffic XOR'd with ChaCha20 keystream before Noise");
            if let Some(j) = obfs_jitter_ms {
                if j > 0 {
                    info!(
                        "ScrambleStream jitter active: per-frame uniform delay in [0, {}] ms",
                        j
                    );
                }
            }
        }

        // Transport selection (HC04):
        // - Legacy: RecoverableTcp(+Scramble) → Noise → Yamux, then Swarm DNS.
        // - HttpsOnly: WSS(DNS(TCP)) → Noise → Yamux; DNS stays *inside* WSS
        //   (do not wrap the whole stack with with_dns — that strips SNI host).
        #[cfg(feature = "https-transport")]
        let mut swarm = if use_wss {
            info!("TransportPolicy=HttpsOnly: assembling WSS(DNS(TCP))+Noise+Yamux");
            let tls = crate::network::https_transport::tls_for_node(
                &self.config.https_lab_trust_ders,
                &self.config.https_lab_server_cert_key,
            )?;
            let (transport, relay_client) =
                crate::network::https_transport::build_authorized_wss_relay_noise_yamux(
                    &keypair,
                    tls,
                    crate::network::admission::AdmitOpts {
                        allow_non_443: self.config.https_lab_ports,
                        privileged_ingress: https_ingress.is_some()
                            || self.config.https_lab_server_cert_key.is_some(),
                    },
                    self.https_authority.clone(),
                ).map_err(anyhow::Error::from_boxed)?;
            let transport = crate::network::bootstrap::revocation::guard_transport(transport);
            let behaviour = Behaviour::new(
                &identity_for_behaviour,
                relay_client,
                enable_relay_server,
                disable_mdns,
                relay_only,
            ).map_err(anyhow::Error::from_boxed)?.with_metadata(self.config.metadata);
            let behaviour = if let Some(ingress) = https_ingress.as_ref() {
                behaviour.with_loopback_ingress_quotas(self.peer_id(), ingress)
                    .map_err(anyhow::Error::from_boxed)?
            } else {
                behaviour
            };
            Swarm::new(
                transport,
                behaviour,
                keypair.public().to_peer_id(),
                libp2p::swarm::Config::with_tokio_executor()
                    .with_idle_connection_timeout(self.config.idle_connection_timeout()),
            )
        } else {
            Self::build_legacy_swarm(
                keypair,
                obfs_key.map(|key| (key, obfs_jitter_ms)),
                identity_for_behaviour,
                enable_relay_server,
                disable_mdns,
                relay_only,
                https_ingress.clone(),
                &self.config,
            )?
        };

        #[cfg(not(feature = "https-transport"))]
        let mut swarm = Self::build_legacy_swarm(
            keypair,
            obfs_key.map(|key| (key, obfs_jitter_ms)),
            identity_for_behaviour,
            enable_relay_server,
            disable_mdns,
            relay_only,
            https_ingress.clone(),
            &self.config,
        )?;

        if self.config.voice_lab_disabled {
            swarm.behaviour_mut().voice = None.into();
        }

        // Listen: Legacy raw public; HttpsOnly lab WSS or skip (dial-only).
        if use_wss {
            #[cfg(feature = "https-transport")]
            {
                if https_ingress.is_none() && self.config.https_lab_server_cert_key.is_some() {
                    let mut listen = Multiaddr::empty();
                    listen.push(libp2p::multiaddr::Protocol::Ip4(
                        std::net::Ipv4Addr::LOCALHOST.into(),
                    ));
                    listen.push(libp2p::multiaddr::Protocol::Tcp(self.config.listen_port));
                    listen.push(libp2p::multiaddr::Protocol::Wss(
                        crate::network::https_transport::DEFAULT_WSS_PATH.into(),
                    ));
                    crate::network::admission::admit_listen(
                        self.config.transport_policy,
                        &listen,
                        crate::network::admission::AdmitOpts {
                            allow_non_443: true,
                            privileged_ingress: true,
                        },
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let direct_listener = swarm.listen_on(listen.clone())?;
                    self.relay_recovery
                        .register_direct(direct_listener, listen.clone());
                    info!("HttpsOnly lab WSS listening on: {:?}", listen);
                } else if https_ingress.is_none() {
                    info!(
                        "HttpsOnly: no raw public listen (dial-only until WSS ingress/HC05)"
                    );
                }
            }
        } else {
            let listen_addr: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", self.config.listen_port)
                .parse()
                .expect("Valid listen address");

            crate::network::admission::admit_listen(
                self.config.transport_policy,
                &listen_addr,
                admit_opts,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;

            let direct_listener = swarm.listen_on(listen_addr.clone())?;
            self.relay_recovery
                .register_direct(direct_listener, listen_addr.clone());

            info!("Listening on: {:?}", listen_addr);
        }

        if let Some(ingress) = https_ingress {
            // Validated loopback-only plaintext WS terminates the local proxy hop.
            // Public WSS advertisements are added only after NewListenAddr confirms bind.
            let listener = swarm.listen_on(ingress.clone())?;
            self.relay_recovery.register_direct(listener, ingress.clone());
            info!("HTTPS proxy backend listening on: {}", ingress);
        }

        // Register every endpoint of a trusted keeper; replica accounting still
        // deduplicates PeerId in the mailbox layer.
        self.register_mailbox_routes(&mut swarm)?;
        self.retire_revoked_keeper_tasks();

        self.relay_recovery
            .maintain(&mut swarm, std::time::Instant::now());
        self.seed_recovery
            .maintain(&mut swarm, std::time::Instant::now());

        if self.config.enable_relay_server {
            info!("Relay-server mode: this node will accept circuit reservations from NAT'd peers");
        }

        self.swarm = Some(swarm);
        self.transport_started = true;

        // Ensure we have a healthy pool of one-time prekeys ready to
        // hand out on prekey-fetch requests. Failure is logged but
        // non-fatal — peers will just fall back to the 2-DH X3DH variant.
        if let Err(e) = self.replenish_otpk_pool() {
            warn!("OTPK pool init failed: {}", e);
        }

        Ok(())
    }

    fn register_mailbox_routes(&self, swarm: &mut Swarm<Behaviour>) -> Result<()> {
        for (peer, address) in self.trusted_mailbox_routes()? {
            swarm.add_peer_address(peer, address.clone());
            swarm.behaviour_mut().kademlia.add_address(&peer, address);
        }
        Ok(())
    }

    /// Downloads and acknowledgements still addressed to a revoked keeper can
    /// never complete, yet they stay "due" and would fill the bounded work batch
    /// ahead of the live keeper's tasks. Messages already downloaded are kept.
    fn retire_revoked_keeper_tasks(&self) {
        let Some(store) = &self.message_store else { return };
        let revoked = |keeper: &[u8]| PeerId::from_bytes(keeper)
            .is_ok_and(|peer| crate::network::bootstrap::revocation::is_revoked(&peer));
        let own = self.peer_id().to_bytes();
        let now = unix_seconds_now();
        let mut retired = 0;
        loop {
            let acks = store.mailbox_due_acks(&own, now, 128).unwrap_or_default();
            let fetches = store.mailbox_due_fetches(&own, now, 128).unwrap_or_default();
            let done = acks.iter()
                .filter(|task| revoked(&task.keeper) && store.mailbox_ack_stored(task).is_ok())
                .count()
                + fetches.iter()
                .filter(|task| task.record.is_none() && revoked(&task.key.keeper)
                    && store.mailbox_fetch_error(&task.key, "keeper_revoked", true).is_ok())
                .count();
            if done == 0 { break; }
            retired += done;
        }
        if retired > 0 { info!("Dropped {} pending tasks for a revoked mailbox keeper", retired); }
    }

    fn build_legacy_swarm(
        keypair: libp2p::identity::Keypair,
        obfs: Option<([u8; 32], Option<u32>)>,
        identity_for_behaviour: Identity,
        enable_relay_server: bool,
        disable_mdns: bool,
        relay_only: bool,
        https_ingress: Option<Multiaddr>,
        config: &Config,
    ) -> Result<Swarm<Behaviour>> {
        let (privacy, idle_timeout) = (config.metadata, config.idle_connection_timeout());
        // NOTE: .with_quic() is disabled while the "quic" libp2p feature is off.
        // Bypass `.with_tcp` to splice optional ScrambleStream before Noise
        // (audit/INVARIANTS.md §17 Phase 4b).
        let swarm = SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_other_transport(
                |kp| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                    use crate::network::{scramble_handshake, MaybeScrambled};
                    use libp2p::core::muxing::StreamMuxerBox;
                    use libp2p::core::transport::Transport as _;
                    use libp2p::core::upgrade::Version;
                    use libp2p::core::ConnectedPoint;

                    #[cfg(target_os = "windows")]
                    let base = crate::network::tcp_recovery::RecoverableTcp::new();
                    #[cfg(not(target_os = "windows"))]
                    let base = libp2p::tcp::tokio::Transport::new(
                        libp2p::tcp::Config::default().port_reuse(true).nodelay(true),
                    );

                    let inner = base.and_then(move |stream, endpoint| {
                        let is_dialer = matches!(endpoint, ConnectedPoint::Dialer { .. });
                        async move {
                            match obfs {
                                Some((k, jitter)) => scramble_handshake(stream, &k, is_dialer, jitter)
                                    .await
                                    .map(MaybeScrambled::Scrambled),
                                None => Ok(MaybeScrambled::Plain(stream)),
                            }
                        }
                    });

                    let noise_cfg = noise::Config::new(kp)?;
                    let transport = inner
                        .upgrade(Version::V1Lazy)
                        .authenticate(noise_cfg)
                        .multiplex(yamux::Config::default())
                        .map(|(p, c), _| (p, StreamMuxerBox::new(c)))
                        .boxed();
                    Ok(crate::network::bootstrap::revocation::guard_transport(transport))
                },
            )?;

        // Preserve the existing raw/Scramble branch and identity while adding a
        // separate plaintext WS proxy backend to the same Noise/Yamux swarm.
        #[cfg(feature = "https-transport")]
        let swarm = swarm.with_other_transport(
            |kp| -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
                use libp2p::core::transport::OptionalTransport;
                let transport = if https_ingress.is_some() {
                    OptionalTransport::some(crate::network::bootstrap::revocation::guard_transport(
                        crate::network::https_transport::build_wss_noise_yamux(
                            kp,
                            libp2p::websocket::tls::Config::client(),
                        )?,
                    ))
                } else {
                    OptionalTransport::none()
                };
                Ok(transport)
            },
        )?;

        #[cfg(target_os = "android")]
        let swarm = swarm.with_dns_config(
            libp2p::dns::ResolverConfig::cloudflare(),
            libp2p::dns::ResolverOpts::default(),
        );
        #[cfg(not(target_os = "android"))]
        let swarm = swarm.with_dns()?;

        Ok(swarm
            .with_relay_client(noise::Config::new, yamux::Config::default)?
            .with_behaviour(move |_kp, relay_client| {
                let behaviour = Behaviour::new(
                    &identity_for_behaviour,
                    relay_client,
                    enable_relay_server,
                    disable_mdns,
                    relay_only,
                )?
                .with_metadata(privacy);
                if let Some(ingress) = https_ingress.as_ref() {
                    behaviour.with_loopback_ingress_quotas(identity_for_behaviour.peer_id(), ingress)
                } else {
                    Ok(behaviour)
                }
            })?
            .with_swarm_config(|c| c.with_idle_connection_timeout(idle_timeout))
            .build())
    }

    fn validate_https_ingress_identity(config: &Config, peer: PeerId) -> Result<Option<Multiaddr>> {
        let ingress = config.validated_https_ingress()?;
        for value in &config.https_external_addrs {
            let address: Multiaddr = value.parse()?;
            anyhow::ensure!(
                matches!(address.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(id)) if id == peer),
                "HTTPS external address PeerId must match this node's identity"
            );
        }
        Ok(ingress)
    }

    fn is_https_ingress_listener(&self, id: libp2p::core::transport::ListenerId) -> bool {
        self.config.https_ingress_listen.as_ref()
            .and_then(|value| value.parse::<Multiaddr>().ok())
            .is_some_and(|address| self.relay_recovery.is_direct_listener_for(id, &address))
    }

    fn set_https_external_addresses(&self, swarm: &mut Swarm<Behaviour>, active: bool) {
        for value in &self.config.https_external_addrs {
            if let Ok(address) = value.parse::<Multiaddr>() {
                if active { swarm.add_external_address(address); }
                else { swarm.remove_external_address(&address); }
            }
        }
    }

    fn shareable_addresses(&self, swarm: &Swarm<Behaviour>) -> Vec<String> {
        if self.config.https_ingress_listen.is_some() {
            swarm.external_addresses().map(ToString::to_string).collect()
        } else {
            swarm.listeners().map(|address| {
                crate::network::bootstrap::with_peer_suffix(address.clone(), self.peer_id()).to_string()
            }).collect()
        }
    }

    /// The opt-in direct TLS lab listener is reachable as localhost, which is
    /// also the name checked by the lab certificate. Publish that exact DNS
    /// route so reservations preserve the caller's authorized outer origin.
    /// Production reverse-proxy addresses always come from explicit config.
    fn lab_wss_public_address(config: &Config, peer: PeerId, address: &Multiaddr) -> Option<Multiaddr> {
        use libp2p::multiaddr::Protocol;
        if config.transport_policy != crate::network::TransportPolicy::HttpsOnly
            || !config.https_lab_ports
            || config.https_lab_server_cert_key.is_none()
            || !config.enable_relay_server
            || config.https_ingress_listen.is_some()
        {
            return None;
        }
        let parts: Vec<_> = address.iter().collect();
        let (host, port, path) = match parts.as_slice() {
            [Protocol::Ip4(ip), Protocol::Tcp(port), Protocol::Wss(path)]
                if ip.is_loopback() && *port != 0 =>
            {
                (Protocol::Dns4("localhost".into()), *port, path.clone())
            }
            [Protocol::Ip6(ip), Protocol::Tcp(port), Protocol::Wss(path)]
                if ip.is_loopback() && *port != 0 =>
            {
                (Protocol::Dns6("localhost".into()), *port, path.clone())
            }
            _ => return None,
        };
        Some(Multiaddr::empty().with(host).with(Protocol::Tcp(port))
            .with(Protocol::Wss(path)).with(Protocol::P2p(peer)))
    }

    /// A Legacy relay behind HTTPS ingress still serves old raw clients. Keep
    /// only concrete public raw addresses in its shared advertisement set;
    /// the loopback WS backend and private interface addresses are never routes.
    fn public_raw_listener(address: &Multiaddr) -> bool {
        use libp2p::multiaddr::Protocol;
        let mut parts = address.iter();
        let host = parts.next();
        if !matches!(parts.next(), Some(Protocol::Tcp(port)) if port != 0) || parts.next().is_some() {
            return false;
        }
        match host {
            Some(Protocol::Ip4(ip)) => {
                let [a, b, c, _] = ip.octets();
                // Conservative exclusion of special-use, shared, private,
                // documentation, benchmarking, multicast and reserved ranges.
                !matches!(a, 0 | 10 | 127 | 224..=255)
                    && !(a == 100 && (64..=127).contains(&b))
                    && !(a == 169 && b == 254)
                    && !(a == 172 && (16..=31).contains(&b))
                    && !(a == 192 && (b == 168 || (b == 0 && matches!(c, 0 | 2)) || (b == 88 && c == 99)))
                    && !(a == 198 && (matches!(b, 18 | 19) || (b == 51 && c == 100)))
                    && !(a == 203 && b == 0 && c == 113)
            }
            Some(Protocol::Ip6(ip)) => {
                let words = ip.segments();
                // Accept native global unicast 2000::/3 conservatively; reject
                // IETF special-use 2001::/23, documentation and 6to4. This also
                // excludes mapped IPv4, loopback, ULA, link-local and multicast.
                words[0] & 0xe000 == 0x2000
                    && !(words[0] == 0x2001 && (words[1] <= 0x01ff || words[1] == 0x0db8))
                    && words[0] != 0x2002
                    && !(words[0] == 0x3fff && words[1] & 0xf000 == 0)
            }
            _ => false,
        }
    }

    /// Connect to a specific peer by Multiaddr
    pub fn connect_to_peer(&mut self, address: Multiaddr) -> Result<()> {
        let mut swarm = self
            .swarm
            .take()
            .ok_or_else(|| anyhow::anyhow!("Swarm not initialized"))?;
        let result = self.dial_manual_route(&mut swarm, address);
        self.swarm = Some(swarm);
        result
    }

    /// Manual dial (CLI `connect`, GUI typed address) against the swarm the
    /// caller owns. The running event loop has already taken `self.swarm`, so
    /// `NodeCommand::Connect` must use this instead of [`Self::connect_to_peer`]
    /// (which previously failed there with "Swarm not initialized" and never
    /// dialed).
    fn dial_manual_route(&mut self, swarm: &mut Swarm<Behaviour>, address: Multiaddr) -> Result<()> {
        // Typing an address is consent to connect, not to trust a leaked key.
        if let Err(error) = crate::network::bootstrap::revocation::ensure_address_allowed(&address) {
            self.note_transport_failure(crate::network::TransportFailureKind::PolicyDenied);
            return Err(error.into());
        }
        if let Err(error) = self.authorize_manual_route(&address) {
            self.note_transport_failure(crate::network::transport_failure::classify_transport_error(error.as_ref()));
            return Err(error);
        }
        let opts = crate::network::admission::AdmitOpts {
            allow_non_443: self.config.https_lab_ports,
            privileged_ingress: false,
        };
        if let Err(error) =
            crate::network::admission::admit_dial(self.config.transport_policy, &address, opts)
        {
            self.revoke_failed_manual_https(&address);
            self.note_transport_failure(crate::network::transport_failure::classify_transport_error(
                &error,
            ));
            return Err(error.into());
        }

        info!("Dialing peer: {}", address);
        if let Err(error) = swarm.dial(address.clone()) {
            self.revoke_failed_manual_https(&address);
            let err = anyhow::Error::from(error);
            self.note_transport_failure(crate::network::transport_failure::classify_transport_error(
                err.as_ref(),
            ));
            return Err(err);
        }

        Ok(())
    }

    fn revoke_failed_manual_https(&self, address: &Multiaddr) {
        #[cfg(feature = "https-transport")]
        if self.config.transport_policy.requires_wss() {
            let _ = self.https_authority.revoke_explicit(address);
        }
        #[cfg(not(feature = "https-transport"))]
        let _ = address;
    }

    fn authorize_manual_route(&self, address: &Multiaddr) -> Result<()> {
        #[cfg(not(feature = "https-transport"))]
        let _ = address;
        if self.config.transport_policy.requires_wss() {
            #[cfg(feature = "https-transport")]
            self.https_authority.authorize_explicit(address)?;
            #[cfg(not(feature = "https-transport"))]
            anyhow::bail!("HttpsOnly requires --features https-transport");
        }
        Ok(())
    }

    fn note_transport_failure(&mut self, kind: crate::network::TransportFailureKind) {
        if self.config.transport_policy.requires_wss() && self.transport_error != Some(kind) {
            self.transport_error = Some(kind);
            self.bump_ui_revision();
        }
    }

    fn authorized_direct_connection(&self, peer: PeerId, address: &Multiaddr) -> bool {
        #[cfg(feature = "https-transport")]
        {
            let address = crate::network::bootstrap::with_peer_suffix(address.clone(), peer);
            return matches!(crate::network::admission::classify(&address),
                crate::network::admission::AddrClass::Wss { peer: Some(expected), .. } if expected == peer)
                && self.https_authority.permit(&address).is_ok();
        }
        #[cfg(not(feature = "https-transport"))]
        { let _ = (peer, address); false }
    }

    fn transport_route_usable(&self) -> bool {
        self.relay_recovery.reservation_count() > 0
            || self.connections.values().any(|(peer, address, relayed)|
                !relayed && self.authorized_direct_connection(*peer, address))
    }

    fn refresh_transport_ready(&mut self) {
        if self.config.transport_policy.requires_wss() && self.transport_route_usable()
            && self.transport_error.take().is_some() {
            self.bump_ui_revision();
        }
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

        // Retry durable first-contact rows after a failed/timed-out prekey
        // request. An in-flight fetch is deduplicated per peer.
        let mut outbox_retry_tick = tokio::time::interval(Duration::from_secs(5));
        outbox_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut prekey_tick = tokio::time::interval(Duration::from_secs(60));
        let mut keeper_tick = tokio::time::interval(Duration::from_secs(60));
        keeper_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        prekey_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        prekey_tick.tick().await;
        loop {
            let voice_wake = tokio::time::Instant::from_std(self.voice.wake());
            tokio::select! {
                // Voice has its own timer: parts leave one by one, with
                // random pauses, and never on the 5 s tick of the text queue.
                _ = tokio::time::sleep_until(voice_wake) => self.run_voice(&mut swarm),
                // Handle CLI commands
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(NodeCommand::Connect(addr)) => {
                            // Same admission + authority gate as `connect_to_peer`
                            // (HC12-05): Legacy must still reject WSS; HttpsOnly
                            // must sticky-authorize before dial.
                            if let Err(e) = self.dial_manual_route(&mut swarm, addr) {
                                error!("Failed to dial: {}", e);
                            }
                        }
                        Some(NodeCommand::Send(peer_id, message)) => {
                            // `message` is plaintext — keep at debug so it
                            // doesn't end up in a remote log aggregator's
                            // info stream. INVARIANTS §19.
                            debug!("Send requested to {}: {}", peer_id, message);
                            if let Err(e) = self.try_send_or_queue(&mut swarm, peer_id, message) {
                                error!("Failed to save outgoing DM: {}", e);
                            }
                        }
                        Some(NodeCommand::SendStored(peer, content, reply)) => {
                            let result = self.try_send_or_queue(&mut swarm, peer, content).map_err(|e| e.to_string());
                            if result.is_ok() {
                                self.bump_ui_revision();
                            }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::SendOnce(request, chat, content, reply)) => {
                            let result = self.send_text_once(&mut swarm, request, chat, content).map_err(|e| e.to_string());
                            if result.is_ok() { self.bump_ui_revision(); }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::QueryDeliveryStatus(history_id, reply)) => {
                            let result = self.message_store.as_ref()
                                .ok_or_else(|| "Message store unavailable".to_string())
                                .and_then(|s| s.delivery_for_history(history_id).map_err(|e| e.to_string()));
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::SendVoiceStored(voice, reply)) => {
                            let _ = reply.send(self.send_voice_stored(&mut swarm, voice).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::QueryVoiceBlob(id, reply)) => {
                            let _ = reply.send(self.query_voice_blob(id).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::RetryVoice(id, reply)) => {
                            let _ = reply.send(self.retry_voice(id).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::RetryDm(history_id, reply)) => {
                            let result = self.message_store.as_ref()
                                .ok_or_else(|| anyhow::anyhow!("Message store unavailable"))
                                .and_then(|s| s.retry_delivery(history_id))
                                .and_then(|bytes| PeerId::from_bytes(&bytes).map_err(Into::into));
                            let result = result.map(|peer| {
                                self.drain_outbox_for(&mut swarm, peer);
                                if !swarm.is_connected(&peer) { self.dial_via_relay(&mut swarm, peer); }
                            }).map_err(|e| e.to_string());
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::QueryStatus(reply)) => {
                            let _ = reply.send(NodeStatusDto {
                                connected_peers: swarm.connected_peers().count(),
                                relay_reservations: self.relay_recovery.reservation_count(),
                                relayed_peers: self.connections.values().filter(|(_, _, relayed)| *relayed)
                                    .map(|(peer, _, _)| peer.to_string()).collect::<HashSet<_>>().into_iter().collect(),
                                listen_addresses: self.shareable_addresses(&swarm),
                                platform: std::env::consts::OS,
                                transport_policy: self.config.transport_policy,
                                strict_active: self.transport_started && self.config.transport_policy.requires_wss(),
                                transport_degraded: self.config.transport_policy.requires_wss() && !self.transport_route_usable(),
                                transport_error: self.transport_error,
                                server_list: self.discovery.as_ref().map(|d| d.list).unwrap_or_default(),
                                server_list_expires_at: self.discovery.as_ref().and_then(|d| d.expires_at),
                                ui_revision: self.ui_revision.load(Ordering::SeqCst),
                                pending_outgoing: self.message_store.as_ref().and_then(|s| s.pending_outgoing().ok()),
                            });
                        }
                        Some(NodeCommand::QueryMessagePage(peer, before, reply)) => {
                            let result = (|| -> Result<Vec<MessageDto>> {
                                let store = self.message_store.as_ref()
                                    .ok_or_else(|| anyhow::anyhow!("Message store unavailable"))?;
                                let own = self.identity.peer_id().to_bytes();
                                store.get_conversation_before(&own, &peer.to_bytes(), 60, before)?
                                    .into_iter().map(|m| Ok(MessageDto {
                                        id: m.id,
                                        delivery: store.delivery_for_history(m.id)?,
                                        voice: store.voice_for_history(false, m.id)?,
                                        expires_at: m.timestamp.saturating_add(m.ttl),
                                        is_own: m.sender == own,
                                        sender: PeerId::from_bytes(&m.sender).map(|p| p.to_string()).unwrap_or_default(),
                                        content: String::from_utf8_lossy(&m.ciphertext).into_owned(),
                                        timestamp: m.timestamp,
                                    })).collect()
                            })().map_err(|error| error.to_string());
                            let _ = reply.send(result);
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
                                        PeerId::from_bytes(&pid_bytes).ok().map(|pid| {
                                            let me = self.identity.peer_id().to_bytes();
                                            let latest_message = s.get_conversation(&me, &pid_bytes, 1).ok()
                                                .and_then(|rows| rows.into_iter().next()).map(|m| MessageDto {
                                                    id: m.id, is_own: m.sender == me, delivery: None,
                                                    voice: s.voice_for_history(false, m.id).unwrap_or(None),
                                                    expires_at: m.timestamp.saturating_add(m.ttl),
                                                    sender: PeerId::from_bytes(&m.sender).map(|p| p.to_string()).unwrap_or_default(),
                                                    content: String::from_utf8_lossy(&m.ciphertext).into_owned(), timestamp: m.timestamp,
                                                });
                                            ContactDto { peer_id: pid.to_string(), alias, latest_message,
                                                last_incoming_id: s.last_incoming_message_id(&me, &pid_bytes).unwrap_or(0),
                                                // Unreadable is "not verified", never "verified".
                                                verification: self.safety(&pid).map(|s| s.verification).unwrap_or_default(),
                                                format_withdrawn: self.hides_sizes_or_authors() && matches!(s.metadata_support(&pid_bytes), Ok(Some(false))) }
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
                                            id: m.id,
                                            delivery: None,
                                            voice: s.voice_for_history(false, m.id).unwrap_or(None),
                                            expires_at: m.timestamp.saturating_add(m.ttl),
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
                        Some(NodeCommand::QueryDisplayName(reply)) => {
                            let _ = reply.send(self.local_store().and_then(|s| s.display_name()).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::SetDisplayName(name, reply)) => {
                            let _ = reply.send(self.local_store().and_then(|s| s.set_display_name(&name)).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::QuerySafety(peer, reply)) => {
                            let _ = reply.send(self.safety(&peer).map_err(|e| e.to_string()));
                        }
                        Some(NodeCommand::SetVerified(peer, number, reply)) => {
                            let result = self.set_verified(&peer, number);
                            if result.is_ok() { self.bump_ui_revision(); }
                            let _ = reply.send(result.map_err(|e| e.to_string()));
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
                            let addresses = self.shareable_addresses(&swarm);
                            if addresses.is_empty() {
                                println!("\nNo listen addresses bound yet.");
                            } else {
                                println!("\nYour shareable multiaddrs:");
                                println!("─────────────────────────────────────");
                                for addr in &addresses {
                                    println!("  {}", addr);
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
                            self.bump_ui_revision();
                        }
                        Some(NodeCommand::GroupCreateStored(name, members, request, reply)) => {
                            let result = self.create_group_once(&mut swarm, name, members, request).map_err(|e| e.to_string());
                            if result.is_ok() { self.bump_ui_revision(); }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::GroupSendStored(group, content, reply)) => {
                            let result = self.durable_group_send(&mut swarm, group, &content).map_err(|e| e.to_string());
                            if result.is_ok() { self.bump_ui_revision(); }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::GroupLeaveStored(group, reply)) => {
                            let result = self.durable_group_leave(&mut swarm, group).map_err(|e| e.to_string());
                            if result.is_ok() { self.bump_ui_revision(); }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::GroupList) => {
                            self.handle_group_list();
                        }
                        Some(NodeCommand::GroupSend(group_id, content)) => {
                            self.group_send(&mut swarm, group_id, &content);
                            self.bump_ui_revision();
                        }
                        Some(NodeCommand::GroupAdd(group_id, peer_id)) => {
                            self.handle_group_add(&mut swarm, group_id, peer_id);
                        }
                        Some(NodeCommand::GroupRemove(group_id, peer_id)) => {
                            self.handle_group_remove(&mut swarm, group_id, peer_id);
                        }
                        Some(NodeCommand::GroupMembershipStored { group_id, peer_id, adding, reply }) => {
                            let result = self.durable_group_change(&mut swarm, group_id, peer_id, adding)
                                .map_err(|e| e.to_string());
                            if result.is_ok() {
                                self.bump_ui_revision();
                            }
                            let _ = reply.send(result);
                        }
                        Some(NodeCommand::GroupLeave(group_id)) => {
                            self.handle_group_leave(&mut swarm, group_id);
                        }
                        Some(NodeCommand::QueryGroups(reply)) => {
                            let dtos = self.query_groups();
                            let _ = reply.send(dtos);
                        }
                        Some(NodeCommand::QueryGroupMessagePage(group_id, before, reply)) => {
                            let result = self.query_group_page(&group_id, 60, before).map_err(|e| e.to_string());
                            let _ = reply.send(result);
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
                _ = prekey_tick.tick() => {
                    // A failed durable replacement stops this node rather than
                    // advertising key state whose persistence is uncertain.
                    if self.identity.maintain_prekeys_at(&self._profile_lock, unix_seconds_now())? {
                        info!("Signed prekey maintenance completed, generation {}", self.identity.signed_prekey_gen());
                    }
                }
                _ = keeper_tick.tick() => {
                    self.retire_revoked_keeper_tasks();
                    if let Some(store)=&self.message_store {
                        if let Err(e)=store.mailbox_cleanup(unix_seconds_now()) {warn!("Offline expiry cleanup failed: {}",e);}
                    }
                    if let Some(keeper)=&self.mailbox_keeper {
                        if let Err(e)=keeper.cleanup(unix_seconds_now()) {
                            warn!("Keeper expiry cleanup failed: {}",e);
                        }
                    }
                }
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

                Some(reply) = self.alias_rpc.replies.recv() => self.accept_alias_reply(reply),
                _ = outbox_retry_tick.tick() => {
                    if let Some(pause) = self.jittered_retry() {
                        outbox_retry_tick.reset_after(pause);
                    }
                    self.maintain_mailbox_receiver(&mut swarm);
                    self.maintain_mailbox_sender(&mut swarm);
                    self.prune_pending_recvs();
                    self.maintain_group_recovery(&mut swarm);
                    self.maintain_session_repairs(&mut swarm);
                    self.retry_pending_connections(&mut swarm);
                    self.seed_recovery.maintain(&mut swarm, std::time::Instant::now());
                    self.maintain_discovery(&mut swarm);
                    let peers: Vec<_> = swarm.connected_peers().copied().collect();
                    for peer in peers {
                        self.drain_outbox_for(&mut swarm, peer);
                    }
                }

                // Handle swarm events
                event = swarm.select_next_some() => {
                    match event {
                        SwarmEvent::NewListenAddr { listener_id, address } => {
                            self.relay_recovery.listener_ready(listener_id, std::time::Instant::now());
                            self.refresh_transport_ready();
                            info!("Listening on: {}", address);
                            if !self.listen_addrs.contains(&address) {
                                self.listen_addrs.push(address.clone());
                            }
                            // WSS routes require the loopback backend to be bound.
                            // Legacy additionally retains public raw routes so old
                            // clients receive usable raw circuit reservation addresses.
                            // HttpsOnly and the WS backend never gain that raw exception.
                            if self.is_https_ingress_listener(listener_id) {
                                self.set_https_external_addresses(&mut swarm, true);
                            } else if let Some(public) = Self::lab_wss_public_address(&self.config, self.peer_id(), &address) {
                                swarm.add_external_address(public);
                            } else if self.config.enable_relay_server
                                && (self.config.https_ingress_listen.is_none()
                                    || (self.config.transport_policy == crate::network::TransportPolicy::Legacy
                                        && Self::public_raw_listener(&address))) {
                                swarm.add_external_address(address.clone());
                            }
                        }
                        SwarmEvent::ExpiredListenAddr { listener_id, address } => {
                            if self.relay_recovery.is_relay_listener(listener_id) {
                                self.note_transport_failure(crate::network::TransportFailureKind::IngressUnavailable);
                            }
                            if self.is_https_ingress_listener(listener_id) {
                                self.set_https_external_addresses(&mut swarm, false);
                            }
                            self.listen_addrs.retain(|addr| *addr != address);
                            swarm.remove_external_address(&address);
                            if let Some(public) = Self::lab_wss_public_address(&self.config, self.peer_id(), &address) {
                                swarm.remove_external_address(&public);
                            }
                            if self.relay_recovery.is_relay_listener(listener_id) {
                                self.relay_recovery.listener_failed(listener_id, std::time::Instant::now());
                                swarm.remove_listener(listener_id);
                            }
                        }
                        SwarmEvent::ListenerClosed { listener_id, addresses, .. } => {
                            if self.relay_recovery.is_relay_listener(listener_id) {
                                self.note_transport_failure(crate::network::TransportFailureKind::IngressUnavailable);
                            }
                            if self.is_https_ingress_listener(listener_id) {
                                self.set_https_external_addresses(&mut swarm, false);
                            }
                            self.listen_addrs.retain(|addr| !addresses.contains(addr));
                            for address in &addresses {
                                swarm.remove_external_address(address);
                                if let Some(public) = Self::lab_wss_public_address(&self.config, self.peer_id(), address) {
                                    swarm.remove_external_address(&public);
                                }
                            }
                            self.relay_recovery.listener_failed(listener_id, std::time::Instant::now());
                        }
                        SwarmEvent::ListenerError { listener_id, error } => {
                            warn!("Listener failed: {}", error);
                            if self.relay_recovery.is_relay_listener(listener_id) {
                                self.note_transport_failure(crate::network::transport_failure::classify_transport_error(&error));
                                self.relay_recovery.listener_failed(listener_id, std::time::Instant::now());
                                swarm.remove_listener(listener_id);
                            }
                        }
                        // The transport guard refuses revoked peers on direct
                        // links; a circuit through a healthy relay ends here.
                        SwarmEvent::ConnectionEstablished { peer_id, .. }
                            if crate::network::bootstrap::revocation::is_revoked(&peer_id) =>
                        {
                            warn!("Closing connection to revoked peer {}", peer_id);
                            let _ = swarm.disconnect_peer_id(peer_id);
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, num_established, .. } => {
                            info!("Connected to: {} via {:?}", peer_id, endpoint);
                            let addr = endpoint.get_remote_address();
                            self.record_connection_open(connection_id, peer_id, addr.clone(), endpoint.is_relayed());
                            if self.authorized_direct_connection(peer_id, addr) {
                                self.refresh_transport_ready();
                                self.bump_ui_revision();
                            }
                            self.relay_recovery.connected(peer_id);
                            self.seed_recovery.connected(peer_id, std::time::Instant::now());
                            if self.seed_recovery.is_seed(peer_id) {
                                let _ = swarm.behaviour_mut().kademlia.bootstrap();
                            }
                            // PEX writeback. A completed connection means
                            // TCP + Noise XX + Yamux all succeeded — far
                            // more than a port-scanner can fake, so the
                            // peer is worth remembering for cold-start
                            // dialing next time. We store the address
                            // WITH the `/p2p/<peer_id>` suffix appended
                            // so the cached value is directly dial-able
                            // by Kademlia on the next startup.
                            if let Some(ref store) = self.message_store {
                                let dialable = crate::network::bootstrap::with_peer_suffix(addr.clone(), peer_id);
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
                                let relayed = endpoint.is_relayed();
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
                                self.resume_session_repair(&mut swarm, peer_id);
                                self.drain_outbox_for(&mut swarm, peer_id);
                            }
                        }
                        SwarmEvent::ConnectionClosed { peer_id, connection_id, endpoint, cause, num_established, .. } => {
                            let authorized_direct = self.authorized_direct_connection(peer_id, endpoint.get_remote_address());
                            self.record_connection_closed(connection_id, peer_id, num_established);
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
                                if self.relay_recovery.is_relay(peer_id) || authorized_direct {
                                    self.note_transport_failure(crate::network::TransportFailureKind::IngressUnavailable);
                                }
                                self.relay_recovery.peer_disconnected(&mut swarm, peer_id, std::time::Instant::now());
                                self.seed_recovery.failed(peer_id, std::time::Instant::now());
                            }
                        }
                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                            if let Some(kind) = crate::network::transport_failure::classify_dial_error(&error) {
                                self.note_transport_failure(kind);
                            }
                            if let Some(peer) = peer_id { self.relay_recovery.dial_failed(peer); }
                            if let Some(peer) = peer_id { self.seed_recovery.failed(peer, std::time::Instant::now()); }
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
            crate::network::BehaviourEvent::Limits(never) => match never {},
            crate::network::BehaviourEvent::Kademlia(kad_event) => {
                self.handle_kad_event(swarm, kad_event);
            }
            crate::network::BehaviourEvent::Mdns(mdns_event) => match mdns_event {
                libp2p::mdns::Event::Discovered(list) => {
                    for (peer_id, addr) in list {
                        info!("mDNS discovered peer {} at {}", peer_id, addr);
                        // Discovery supplies a dial candidate, never presence.
                        // Behaviour learns addresses from mDNS directly. A live
                        // connection event is the point at which we drain jobs.
                        swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                    }
                }
                libp2p::mdns::Event::Expired(list) => {
                    for (peer_id, addr) in list {
                        info!("mDNS peer {} expired", peer_id);
                        swarm
                            .behaviour_mut()
                            .kademlia
                            .remove_address(&peer_id, &addr);
                    }
                }
            },
            crate::network::BehaviourEvent::IdentifyBehaviour(id_event) => match id_event {
                libp2p::identify::Event::Received { peer_id, info } => {
                    self.seed_recovery.identified(
                        peer_id,
                        info.protocols
                            .iter()
                            .any(|p| p.as_ref() == "/ME55/kad/1.0.0"),
                    );
                    let voice = info.protocols.iter()
                        .any(|p| p.as_ref() == crate::protocol::voice::VOICE_PROTOCOL);
                    self.note_voice_support(swarm, peer_id, voice);
                    let metadata = info.protocols.iter()
                        .any(|p| p.as_ref() == crate::protocol::metadata::METADATA_PROTOCOL);
                    self.note_metadata_support(peer_id, metadata, unix_seconds_now());
                    // Audit F7: full identify payload includes the
                    // peer's listening addresses, agent string, and
                    // protocol set. None is plaintext-secret but all
                    // is network-topology metadata; demote to debug
                    // so it doesn't reach remote log aggregators
                    // configured at INFO. Keep only the PeerId +
                    // count-of-protocols at info level for liveness
                    // visibility.
                    debug!(
                        "Identify from {}: agent={:?} protocols={:?} listen_addrs={:?}",
                        peer_id, info.agent_version, info.protocols, info.listen_addrs
                    );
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
                    request_response::Message::Request {
                        request, channel, ..
                    } => {
                        self.voice.charge(&peer, request.0.len());
                        let committed = if self.voice_enabled() && crate::protocol::voice::is_voice_wire(&request.0) {
                            // Voice has a stream of its own, with its own limits.
                            DirectMessageResponse::Rejected { reason: crate::network::RejectionReason::InvalidContent }
                        } else {
                            self.process_incoming_dm(swarm, peer, &request.0)
                        };
                        let _ = swarm
                            .behaviour_mut()
                            .request_response
                            .send_response(channel, committed);
                    }
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        self.handle_direct_ack(peer, request_id, response);
                    }
                },
                request_response::Event::ResponseSent { peer, .. } => {
                    info!("DM response sent to {}", peer);
                }
                request_response::Event::InboundFailure { peer, error, .. } => {
                    warn!("DM inbound failure from {}: {:?}", peer, error);
                }
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    if let Some((expected, id)) = self.inflight_dms.get(&request_id).copied() {
                        if peer == expected {
                            self.inflight_dms.remove(&request_id);
                            if let Some(store) = &self.message_store {
                                if let Err(e) =
                                    store.delivery_failed_attempt(id, "transport_failed")
                                {
                                    warn!("Failed to record delivery failure: {}", e);
                                }
                            }
                        }
                    }
                    warn!("DM outbound failure to {}: {:?}", peer, error);
                }
            },
            crate::network::BehaviourEvent::Prekey(req_event) => {
                self.handle_prekey_event(swarm, req_event);
            }
            crate::network::BehaviourEvent::GroupRecovery(event) => {
                self.handle_group_recovery_event(swarm, event)
            }
            crate::network::BehaviourEvent::SessionRepair(event) => {
                self.handle_session_repair_event(swarm, event)
            }
            // libp2p renews accepted reservations; listener/connection failures
            // feed our retry coordinator rather than remaining log-only.
            crate::network::BehaviourEvent::Mailbox(event) => {
                self.handle_mailbox_event(swarm, event);
            }
            crate::network::BehaviourEvent::Voice(event) => {
                self.handle_voice_event(swarm, event);
            }
            crate::network::BehaviourEvent::RelayClient(ev) => {
                if let libp2p::relay::client::Event::ReservationReqAccepted {
                    relay_peer_id, ..
                } = &ev
                {
                    self.relay_recovery.reservation_accepted(*relay_peer_id);
                    self.refresh_transport_ready();
                }
                debug!("Relay client event: {:?}", ev);
            }
            crate::network::BehaviourEvent::RelayServer(ev) => {
                debug!("Relay server event: {:?}", ev);
            }
            crate::network::BehaviourEvent::Dcutr(ev) => {
                debug!("DCUtR event: {:?}", ev);
            }
            crate::network::BehaviourEvent::Ping(ev) => {
                // Success is expected every ~15s on live links; only
                // surface failures so a dying NAT mapping is visible.
                if let libp2p::ping::Event {
                    peer,
                    result: Err(e),
                    ..
                } = ev
                {
                    debug!("Ping failure with {}: {:?}", peer, e);
                }
            }
            crate::network::BehaviourEvent::JitterPing(ev) => {
                if let Err(e) = ev.result {
                    debug!("Ping failure with {}: {:?}", ev.peer, e);
                }
            }
            // Only the name matters: nobody sends anything over it.
            crate::network::BehaviourEvent::Metadata(_) => {}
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
                request_response::Message::Request {
                    request: _,
                    channel,
                    ..
                } => {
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
                        | if otpk_bundle.is_some() {
                            crate::core::identity::SUITE_OTPK
                        } else {
                            0
                        }
                        | if pq_prekey.is_some() {
                            crate::core::identity::SUITE_PQ
                        } else {
                            0
                        };
                    let capability_sig = Some(
                        self.identity
                            .sign_prekey_capability(
                                suites,
                                otpk_bundle.as_ref().map(|o| o.id),
                                otpk_bundle.as_ref().map(|o| &o.x25519_public),
                            )
                            .to_bytes(),
                    );
                    let mut resp = PrekeyResponse {
                        prekey: None,
                        x25519_public: *self.identity.x25519_public().as_bytes(),
                        signature: self.identity.x25519_signature().to_bytes(),
                        otpk: otpk_bundle,
                        pq_prekey,
                        suites,
                        capability_sig,
                    };
                    if let Err(e) = self.identity.attest_prekey_bundle(&mut resp) {
                        warn!("Cannot attest prekey: {}", e);
                        return;
                    }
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
                            if let Some(pq) = &response.pq_prekey {
                                self.cached_pq_prekeys.insert(peer, pq.ek.clone());
                            }
                            self.inflight_prekey_fetches.remove(&peer);
                            if let Some(store) = &self.message_store {
                                if let Err(e) = store.delivery_prekey_result(&peer.to_bytes(), true)
                                {
                                    warn!("Failed to record prekey completion: {}", e);
                                }
                            }
                            self.process_pending(swarm, peer, prekey_pub);
                            self.drain_outbox_for(swarm, peer);
                        }
                        Err(e) => {
                            if let Some(code) =
                                e.downcast_ref::<PqPolicyError>().map(PqPolicyError::code)
                            {
                                if let Some(store) = &self.message_store {
                                    let _ = store.fail_peer_policy(&peer.to_bytes(), code);
                                }
                            }
                            warn!("Dropping prekey response from {}: {}", peer, e);
                            self.inflight_prekey_fetches.remove(&peer);
                            if let Some(store) = &self.message_store {
                                if let Err(e) =
                                    store.delivery_prekey_result(&peer.to_bytes(), false)
                                {
                                    warn!("Failed to record prekey rejection: {}", e);
                                }
                            }
                        }
                    }
                }
            },
            request_response::Event::OutboundFailure { peer, error, .. } => {
                warn!("Prekey outbound failure to {}: {:?}", peer, error);
                self.inflight_prekey_fetches.remove(&peer);
                if let Some(store) = &self.message_store {
                    if let Err(e) = store.delivery_prekey_result(&peer.to_bytes(), false) {
                        warn!("Failed to record prekey failure: {}", e);
                    }
                }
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
    fn verify_pq_prekey(&self, sender: PeerId, pq: &crate::network::MlKemPrekey) -> Result<()> {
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
    fn verify_and_store_prekey(&self, sender: PeerId, resp: &PrekeyResponse) -> Result<X25519Pub> {
        let key = self.validate_prekey_bundle(sender, resp)?;
        if let Some(store) = &self.message_store {
            store.save_verified_prekey_bundle(&sender.to_bytes(), resp)?;
        }
        Ok(key)
    }

    // Shared establishment policy: repair cannot bypass signatures,
    // capability assertions, PQ pinning or the mandatory policy.
    fn validate_prekey_bundle(&self, sender: PeerId, resp: &PrekeyResponse) -> Result<X25519Pub> {
        self.validate_prekey_bundle_at(sender, resp, unix_seconds_now())
    }
    fn validate_prekey_bundle_at(
        &self,
        sender: PeerId,
        resp: &PrekeyResponse,
        at: i64,
    ) -> Result<X25519Pub> {
        anyhow::ensure!(
            resp.prekey.is_some()
                && resp.suites & crate::core::identity::SUITE_CLASSICAL != 0
                && resp.suites & !7 == 0
                && resp.capability_sig.is_some(),
            "missing/invalid v2 prekey capability proof"
        );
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
            let cap_bytes = if let Some(reference) = &resp.prekey {
                reference.verify(&sender, at)?;
                crate::protocol::prekey::capability_signing_bytes(resp)?
            } else {
                crate::core::identity::prekey_capability_signing_bytes(
                    resp.suites,
                    &resp.x25519_public,
                    resp.otpk.as_ref().map(|o| o.id),
                    resp.otpk.as_ref().map(|o| &o.x25519_public),
                    resp.pq_prekey.as_ref().map(|p| p.ek.as_slice()),
                )
            };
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
            .ok_or_else(|| anyhow::anyhow!("missing policy store"))?
            .peer_requires_pq(&sender.to_bytes())?;
        if is_pq_downgrade(prev_pq_seen, resp.pq_prekey.is_some()) {
            return Err(PqPolicyError::Required.into());
        }

        // WP-W (F13/F17) PQ-mandatory cutover: when configured for a uniform PQ
        // deployment, reject any response with no PQ prekey. This closes the
        // full-strip-to-legacy gap (a stripped response that mimics a pre-PQ
        // peer with suites=0) — at the cost of refusing genuinely pre-Phase-2
        // peers. Off by default; flip on for the cutover.
        if self.config.pq_mandatory && resp.pq_prekey.is_none() {
            return Err(PqPolicyError::Required.into());
        }

        crate::crypto::session_repair::validate_public(&resp.x25519_public)?;
        if let Some(otpk) = &resp.otpk {
            self.verify_otpk(sender, otpk)?;
            crate::crypto::session_repair::validate_public(&otpk.x25519_public)?;
        }
        if let Some(pq) = &resp.pq_prekey {
            self.verify_pq_prekey(sender, pq)?;
        }
        Ok(X25519Pub::from(resp.x25519_public))
    }

    // ============================================================
    // Ratchet integration: send path
    // ============================================================

    /// All candidates belong to one dial, so a failed first relay cannot
    /// suppress later candidates via DisconnectedAndNotDialing. Backoff and
    /// in-flight state are shared by immediate sends and periodic retries.
    fn dial_via_relay(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if peer != self.peer_id() {
            self.relay_recovery
                .dial_recipient(swarm, peer, std::time::Instant::now());
        }
    }

    /// Persist every user send before fetching keys or touching the network.
    /// The same outbox pipeline handles online, offline, and first-contact DMs.
    fn try_send_or_queue(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        plaintext: String,
    ) -> Result<i64> {
        anyhow::ensure!(
            !plaintext.trim().is_empty() && plaintext.len() <= 16_000,
            "Message must contain 1–16000 bytes"
        );
        let store = self
            .message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Message store unavailable"))?;
        let id = store.queue_dm(
            &self.identity.peer_id().to_bytes(),
            &peer.to_bytes(),
            plaintext.as_bytes(),
            7 * 24 * 3600,
        )?;
        self.drain_outbox_for(swarm, peer);
        if !swarm.is_connected(&peer) {
            self.dial_via_relay(swarm, peer);
        }
        Ok(id)
    }

    /// Promote each plaintext intent once, then resend exactly its persisted
    /// wire bytes until an authenticated commit response arrives. No history
    /// row is added during retry. Requests already in flight are not duplicated.
    fn drain_outbox_for(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if self.texts_wait_for_opening(peer, swarm.is_connected(&peer)) {
            return;
        }
        let mut entries = match self
            .message_store
            .as_ref()
            .map(|s| s.outbox_get_for(&peer.to_bytes()))
        {
            Some(Ok(entries)) => entries,
            Some(Err(e)) => {
                warn!("Failed to read outbox for {}: {}", peer, e);
                return;
            }
            None => return,
        };
        // A priority control must not steal the only X3DH hello from an older
        // application job. Once a response confirms its durable receive, later
        // recovery controls can bypass that application's dependency wait.
        let priority_ready = self.sessions.get(&peer).is_some_and(|s| s.has_received())
            || self
                .message_store
                .as_ref()
                .is_some_and(|s| s.bootstrap_lane_ready(&peer.to_bytes()).unwrap_or(false));
        if priority_ready {
            entries.sort_by_key(|(id, _, _)| {
                (
                    !self
                        .message_store
                        .as_ref()
                        .is_some_and(|s| s.outbox_priority(*id).unwrap_or(false)),
                    *id,
                )
            });
        }
        for (row_id, content, is_wire) in entries {
            if is_wire {
                let allowed = self
                    .message_store
                    .as_ref()
                    .and_then(|s| s.outbox_suite_for_wire(row_id, &content).ok())
                    .is_some_and(|suite| self.check_session_suite(peer, suite).is_ok());
                if !allowed {
                    if let Some(s) = &self.message_store {
                        let _ = s.delivery_policy_failure(row_id, "pq_policy_requires_resend");
                    }
                    continue;
                }
            }
            if self
                .inflight_dms
                .values()
                .any(|entry| *entry == (peer, row_id))
            {
                continue;
            }
            match self.message_store.as_ref().map(|s| {
                s.group_delivery_allowed(row_id, &self.peer_id().to_bytes(), &peer.to_bytes())
            }) {
                Some(Ok(true)) => {}
                Some(Ok(false)) => continue,
                _ => return,
            }
            match self.message_store.as_ref().map(|s| {
                s.delivery_recover_exhausted(row_id)?;
                s.delivery_can_attempt(row_id)
            }) {
                Some(Ok(true)) => {}
                Some(Ok(false)) => {
                    // A backed-off invitation/bootstrap must remain ahead of
                    // its SKD/payloads. Otherwise a later envelope can consume
                    // the sole X3DH hello before the group exists remotely.
                    let terminal = self
                        .message_store
                        .as_ref()
                        .and_then(|store| store.delivery_for_outbox(row_id).ok().flatten())
                        .is_some_and(|row| {
                            matches!(
                                row.state,
                                crate::storage::DeliveryState::Failed
                                    | crate::storage::DeliveryState::Expired
                                    | crate::storage::DeliveryState::Acknowledged
                            )
                        });
                    let waiting = self
                        .message_store
                        .as_ref()
                        .and_then(|s| s.delivery_for_outbox(row_id).ok().flatten())
                        .is_some_and(|s| {
                            s.state == crate::storage::DeliveryState::WaitingDependency
                        });
                    if terminal || waiting {
                        continue;
                    }
                    break;
                }
                _ => return,
            }
            let wire = if is_wire {
                content
            } else {
                let Some(wire) = self.prepare_queued_dm(swarm, peer, row_id, &content) else {
                    break;
                };
                if !swarm.is_connected(&peer) {
                    self.put_mailbox_drop_bytes(swarm, peer, row_id, &wire);
                }
                wire
            };
            if swarm.is_connected(&peer) {
                if self.inflight_dms.len() >= 128 {
                    break;
                }
                // This commit also rechecks expiry immediately before emitting
                // the request; a preparation/dequeue snapshot may already be old.
                match self
                    .message_store
                    .as_ref()
                    .map(|s| s.delivery_begin_send(row_id))
                {
                    Some(Ok(true)) => {}
                    Some(Ok(false)) => continue,
                    _ => return,
                }
                self.voice.charge(&peer, wire.len());
                let request = swarm
                    .behaviour_mut()
                    .request_response
                    .send_request(&peer, DirectMessageRequest(wire));
                self.inflight_dms.insert(request, (peer, row_id));
            }
        }
    }

    fn handle_direct_ack(
        &mut self,
        peer: PeerId,
        request: request_response::OutboundRequestId,
        response: DirectMessageResponse,
    ) {
        let Some(&(expected_peer, row_id)) = self.inflight_dms.get(&request) else {
            return;
        };
        if peer != expected_peer {
            return;
        }
        self.inflight_dms.remove(&request);
        if response.is_applied() {
            if let Some(store) = self.message_store.as_ref() {
                if let Err(e) = store.acknowledge_outbox_dm(row_id) {
                    warn!("Failed to retire acknowledged outbox row {}: {}", row_id, e);
                }
            }
        } else if let Some(store) = &self.message_store {
            let result = match response {
                DirectMessageResponse::Deferred { retry_after } => {
                    store.delivery_deferred(row_id, retry_after)
                }
                DirectMessageResponse::Rejected {
                    reason: crate::network::RejectionReason::RetryLater,
                } => match store.voice_pending_hello(&peer.to_bytes()) {
                    // The voice part that opens the session is still on its way.
                    Ok(Some(hello))
                        if !self.voice.opening_is_refused(hello.outbox_id)
                            && !store.voice_opening_answered(hello.outbox_id).unwrap_or(true) =>
                    {
                        store.delivery_postpone(row_id)
                    }
                    _ => store.delivery_failed_attempt(row_id, "recipient_rejected"),
                },
                DirectMessageResponse::Rejected { reason } => {
                    store.delivery_rejected(row_id, reason)
                }
                DirectMessageResponse::Applied => unreachable!(),
            };
            if let Err(e) = result {
                warn!("Failed to record delivery response: {}", e);
            }
        }
    }

    fn prepare_queued_dm(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        row_id: i64,
        plaintext: &[u8],
    ) -> Option<Vec<u8>> {
        let expires_at = self
            .message_store
            .as_ref()?
            .outbox_expires_at(row_id)
            .ok()?;
        if expires_at <= unix_seconds_now() {
            return None;
        }
        let restored = self.restore_session_if_persisted(&peer);
        if restored && self.begin_policy_upgrade_if_required(peer).unwrap_or(true) {
            if !self.config.pq_mandatory {
                let _ = self
                    .message_store
                    .as_ref()?
                    .delivery_policy_failure(row_id, "pq_session_upgrade_required");
                return None;
            }
            let confirmation = self
                .message_store
                .as_ref()?
                .pending_repair(&peer.to_bytes())
                .ok()
                .flatten()
                .is_some_and(|p| p.commit.is_some());
            let _ = self
                .message_store
                .as_ref()?
                .delivery_wait_pq_upgrade(row_id, confirmation);
            self.maintain_session_repairs(swarm);
            return None;
        }
        if self
            .repair_store_pending_or_lost(peer, restored)
            .unwrap_or(true)
        {
            if !restored {
                let _ = self.start_session_repair(peer);
            }
            let _ = self
                .message_store
                .as_ref()?
                .delivery_wait_session_repair(row_id, &peer.to_bytes());
            self.maintain_session_repairs(swarm);
            return None;
        }
        let prekey = if restored {
            None
        } else {
            self.cached_prekey(&peer)
        };
        if (restored && self.reply_prekey(&peer).is_none())
            || (!restored && self.cached_prekey(&peer).is_none()) {
            if self
                .message_store
                .as_ref()?
                .delivery_awaiting_keys(row_id)
                .is_err()
            {
                return None;
            }
            if self.inflight_prekey_fetches.insert(peer) {
                swarm
                    .behaviour_mut()
                    .prekey
                    .send_request(&peer, PrekeyRequest);
            }
            return None;
        }
        let previous = self.sessions.get(&peer).cloned();
        let previous_otpk = self.cached_otpks.get(&peer).cloned();
        let hello = match prekey {
            Some(key) => Some(match self.build_x3dh_hello(peer, key) {
                Ok(h) => h,
                Err(e) => {
                    let code = e
                        .downcast_ref::<PqPolicyError>()
                        .map_or("prepare_failed", PqPolicyError::code);
                    let _ = self
                        .message_store
                        .as_ref()?
                        .delivery_policy_failure(row_id, code);
                    return None;
                }
            }),
            None => None,
        };
        let result = (|| -> Result<Vec<u8>> {
            let kind = self
                .message_store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing store"))?
                .outbox_kind(row_id)?;
            let (wire, _) = self
                .ratchet_encrypt_and_wrap_bytes_expiring(peer, plaintext, hello, kind, expires_at)
                .ok_or_else(|| anyhow::anyhow!("failed to encrypt queued DM"))?;
            let state = self
                .sessions
                .get(&peer)
                .ok_or_else(|| anyhow::anyhow!("missing ratchet"))?
                .to_json()?;
            self.message_store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing store"))?
                .prepare_outbox_dm(row_id, &peer.to_bytes(), &wire, state.as_bytes())?;
            Ok(wire)
        })();
        match result {
            Ok(wire) => Some(wire),
            Err(e) => {
                // No bytes left the host. Restore the pre-attempt state and
                // keep the original intent, including its expiry, for retry.
                match previous {
                    Some(session) => {
                        self.sessions.insert(peer, session);
                    }
                    None => {
                        self.sessions.remove(&peer);
                    }
                }
                if let Some(otpk) = previous_otpk {
                    self.cached_otpks.insert(peer, otpk);
                }
                if let Some(store) = &self.message_store {
                    if let Err(status_error) =
                        store.delivery_failed_attempt(row_id, "prepare_failed")
                    {
                        warn!("Failed to record preparation failure: {}", status_error);
                    }
                }
                warn!("Failed to prepare durable DM for {}: {}", peer, e);
                None
            }
        }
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
    ) -> Result<FirstMessageHello> {
        let bundle = self
            .cached_verified_bundle(&peer)
            .ok_or_else(|| anyhow::anyhow!("awaiting_fresh_prekey"))?;
        let responder = bundle
            .prekey
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing key reference"))?
            .locator;
        anyhow::ensure!(
            responder.public == *their_prekey_pub.as_bytes(),
            "prekey snapshot changed"
        );
        self.identity
            .prekey_locator()
            .valid_for_send(unix_seconds_now())?;
        let initiator = self.identity.signed_prekey_ref()?;
        // One verified snapshot supplies all operands. Offered PQ failure is terminal.
        let pq = self.encapsulate_checked_bundle(peer, &bundle)?;
        let otpk = bundle
            .otpk
            .as_ref()
            .map(|o| X25519Pub::from(o.x25519_public));
        let (eph, root) = match (&otpk, &pq) {
            (Some(o), Some((_, ss))) => x3dh::initiator_derive_with_otpk_hybrid(
                self.identity.x25519_secret(),
                &their_prekey_pub,
                o,
                ss,
            ),
            (None, Some((_, ss))) => {
                x3dh::initiator_derive_hybrid(self.identity.x25519_secret(), &their_prekey_pub, ss)
            }
            (Some(o), None) => x3dh::initiator_derive_with_otpk(
                self.identity.x25519_secret(),
                &their_prekey_pub,
                o,
            ),
            (None, None) => {
                x3dh::initiator_derive(self.identity.x25519_secret(), &their_prekey_pub)
            }
        };
        let suite = if pq.is_some() {
            Suite::HybridX25519MlKem768
        } else {
            Suite::ClassicalX25519
        };
        self.sessions.insert(
            peer,
            RatchetState::new_initiator(root, their_prekey_pub).with_establishment_suite(suite),
        );
        self.cached_otpks.remove(&peer);
        Ok(FirstMessageHello {
            x3dh_identity: initiator,
            x3dh_responder: responder,
            x3dh_eph: eph,
            otpk_id: bundle.otpk.as_ref().map(|o| o.id),
            ml_kem_ct: pq.map(|(ct, _)| ct),
        })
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
    #[cfg(test)]
    fn ratchet_encrypt_and_wrap(
        &mut self,
        peer: PeerId,
        plaintext: &str,
        hello: Option<FirstMessageHello>,
    ) -> Option<(Vec<u8>, i64)> {
        self.ratchet_encrypt_and_wrap_bytes(peer, plaintext.as_bytes(), hello, 0)
    }

    /// Test-only helper; production delivery always supplies the persisted
    /// intent's original expires_at to the expiring variant below.
    #[cfg(test)]
    fn ratchet_encrypt_and_wrap_bytes(
        &mut self,
        peer: PeerId,
        plaintext: &[u8],
        hello: Option<FirstMessageHello>,
        kind: u8,
    ) -> Option<(Vec<u8>, i64)> {
        self.ratchet_encrypt_and_wrap_bytes_expiring(
            peer,
            plaintext,
            hello,
            kind,
            unix_seconds_now() + 7 * 24 * 3600,
        )
    }

    fn ratchet_encrypt_and_wrap_bytes_expiring(
        &mut self,
        peer: PeerId,
        plaintext: &[u8],
        hello: Option<FirstMessageHello>,
        kind: u8,
        expires_at: i64,
    ) -> Option<(Vec<u8>, i64)> {
        self.check_session_suite(peer, self.sessions.get(&peer)?.establishment_suite())
            .ok()?;
        let recipient_prekey = self.reply_prekey(&peer)?;
        let timestamp = unix_seconds_now();
        // R4: one of a few fixed sizes, with the real kind inside, for a peer that
        // has proven it reads them. Everybody else gets the ordinary envelope.
        let padding = self.config.metadata.padding && kind < crate::protocol::voice::KIND_VOICE_DM;
        let frame = (padding && self.peer_accepts_metadata(&peer))
            .then(|| crate::protocol::metadata::seal_frame(kind, plaintext, hello.is_some()).ok())
            .flatten();
        let padded = frame.is_some();
        let (plaintext, kind) = match &frame {
            Some(frame) => (frame.as_slice(), crate::protocol::metadata::KIND_PADDED),
            None => (plaintext, kind),
        };
        let repair_tag = self
            .message_store
            .as_ref()?
            .session_anchor(&peer.to_bytes())
            .ok()?
            .and_then(|a| a.repair_tag);
        let legacy = Self::ratchet_ad(&self.peer_id(), &peer);
        let base = match repair_tag {
            Some(tag) => crate::crypto::session_repair::associated_data(&legacy, &tag),
            None => legacy,
        };
        let mut payload = EncryptedPayload {
            ad_ver: 2,
            authored_at: Some(timestamp),
            recipient_prekey: Some(recipient_prekey),
            x3dh_identity: hello.as_ref().map(|h| h.x3dh_identity.clone()),
            x3dh_responder: hello.as_ref().map(|h| h.x3dh_responder),
            dh: [0; 32],
            pn: 0,
            n: 0,
            ct: Vec::new(),
            x3dh_eph: hello.as_ref().map(|h| *h.x3dh_eph.as_bytes()),
            otpk_id: hello.as_ref().and_then(|h| h.otpk_id),
            kind,
            ml_kem_ct: hello.as_ref().and_then(|h| h.ml_kem_ct.clone()),
            repair_tag,
        };
        let ad = payload.associated_data_v2(&base, expires_at).ok()?;
        let ratchet_msg = self.sessions.get_mut(&peer)?.encrypt(plaintext, &ad).ok()?;
        payload.dh = ratchet_msg.header.dh;
        payload.pn = ratchet_msg.header.pn;
        payload.n = ratchet_msg.header.n;
        payload.ct = ratchet_msg.ciphertext;

        // Audio would grow by a half in the JSON envelope, so kinds 3 and 4
        // have a binary one, padded to a few fixed sizes.
        let voice = !padded && kind >= crate::protocol::voice::KIND_VOICE_DM;
        let encoded = if voice {
            crate::protocol::voice::encode_payload(&payload).map_err(Into::into)
        } else if padded {
            crate::protocol::metadata::encode_payload(&payload).map_err(Into::into)
        } else {
            payload.to_bytes().map_err(anyhow::Error::from).map(|mut json| {
                if self.accepts_metadata() && !self.config.deniable_dm {
                    crate::protocol::metadata::announce(&mut json);
                }
                json
            })
        };
        let payload_bytes = match encoded {
            Ok(b) => b,
            Err(e) => {
                error!("Failed to serialize EncryptedPayload: {}", e);
                return None;
            }
        };

        let proto_msg_result = ProtocolMessage::new_v2_expiring(
            crate::protocol::EnvelopeV2 {
                recipient: peer.to_bytes(),
                recipient_prekey: Some(recipient_prekey),
                timestamp,
                expires_at,
                deniable: self.config.deniable_dm,
            },
            payload_bytes,
            self.identity.keypair(),
        );
        let proto_msg = match proto_msg_result {
            Ok(m) => m,
            Err(e) => {
                error!("Failed to build outbound envelope: {}", e);
                return None;
            }
        };

        let ttl = proto_msg.ttl;
        let encoded = if voice {
            crate::protocol::voice::encode_wire(&proto_msg).map_err(Into::into)
        } else if padded {
            crate::protocol::metadata::encode_wire(&proto_msg).map_err(Into::into)
        } else {
            proto_msg.to_bytes().map_err(anyhow::Error::from).map(|mut wire| {
                if padding {
                    crate::protocol::metadata::pad_legacy_wire(&mut wire);
                }
                wire
            })
        };
        let wire_bytes = match encoded {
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
    #[cfg(test)]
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
            let hello = self.build_x3dh_hello(peer, prekey_pub).ok()?;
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
            warn!(
                "offline send: session persist failed for {}, dropping (nonce-reuse risk)",
                peer
            );
            return None;
        }
        wire
    }

    /// Persist exact prepared bytes in the immutable queue; no DHT mailbox writes.
    fn put_mailbox_drop_bytes(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId,
        outbox_id: i64, wire_bytes: &[u8]) {
        let result = (|| -> Result<()> {
            let store=self.message_store.as_ref().ok_or_else(||anyhow::anyhow!("missing store"))?;
            let suite=store.outbox_suite_for_wire(outbox_id,wire_bytes)?;
            self.check_session_suite(peer,suite)?;
            let now=unix_seconds_now();
            let record=store.mailbox_sign_record(wire_bytes.to_vec(),self.identity.keypair(),now,
                store.outbox_expires_at(outbox_id)?,self.config.metadata.sealed_mailbox)?;
            anyhow::ensure!(record.recipient==peer.to_bytes(),"offline recipient mismatch");
            store.mailbox_enqueue_outbox(outbox_id,record,now)?;
            Ok(())
        })();
        if let Err(e)=result {warn!("Cannot queue offline message: {}",e);return;}
        self.maintain_mailbox_sender(swarm);
    }

    fn handle_kad_event(&mut self, _swarm: &mut Swarm<Behaviour>, event: kad::Event) {
        if let kad::Event::OutboundQueryProgressed{result:kad::QueryResult::Bootstrap(Err(error)),..}=event {
            debug!("DHT bootstrap deferred: {}",error);
        }
    }

    // ============================================================
    // Ratchet integration: receive path
    // ============================================================

    /// Applied means application commit; Deferred means outer DR and group
    /// dependency committed without displaying content. Rejected/pending
    /// prekey paths do not accept responsibility. Only Applied authorizes a
    /// mailbox ACK. The direct v5 response is Noise/request-bound.
    fn process_incoming_dm(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        transport_peer: PeerId,
        request_bytes: &[u8],
    ) -> DirectMessageResponse {
        let outcome = self.process_incoming_dm_inner(swarm, transport_peer, request_bytes);
        if outcome.is_durable() {
            let remember = (|| -> Result<()> {
                let (envelope, payload) = self.open_incoming(request_bytes)?;
                if let Some(reference) = &payload.x3dh_identity {
                    let sender = self.verify_envelope_sender(&envelope)?;
                    self.check_payload_metadata(&envelope, &payload)?;
                    self.message_store.as_ref().ok_or_else(||anyhow::anyhow!("missing store"))?
                        .remember_return_prekey(&sender.to_bytes(), reference, envelope.timestamp)?;
                }
                self.note_metadata_proof(&envelope, &payload)
            })();
            if let Err(error) = remember {
                warn!("Cannot persist authenticated reply prekey: {}", error);
                return DirectMessageResponse::Rejected { reason: crate::network::RejectionReason::RetryLater };
            }
        }
        outcome
    }

    fn process_incoming_dm_inner(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        transport_peer: PeerId,
        request_bytes: &[u8],
    ) -> DirectMessageResponse {
        // Step 1: parse the outer envelope.
        let voice = self.voice_enabled() && crate::protocol::voice::is_voice_wire(request_bytes);
        let padded = !voice
            && self.accepts_metadata()
            && crate::protocol::metadata::is_padded_wire(request_bytes);
        let mut binary_payload = None;
        let proto_msg = if voice || padded {
            let decoded = if voice {
                crate::protocol::voice::decode_wire(request_bytes)
            } else {
                crate::protocol::metadata::decode_wire(request_bytes)
            };
            match decoded {
                Ok((message, payload)) => {
                    binary_payload = Some(payload);
                    message
                }
                Err(e) => {
                    warn!("Malformed message of fixed size from {}: {}", transport_peer, e);
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::InvalidContent,
                    };
                }
            }
        } else {
            match ProtocolMessage::from_bytes(request_bytes) {
                Ok(m) => m,
                Err(e) => {
                    warn!("Failed to parse DM from {}: {}", transport_peer, e);
                    return DirectMessageResponse::rejected();
                }
            }
        };

        // Step 2: verify the application-layer Ed25519 signature.
        // Two paths: sealed envelopes need the recipient's X25519
        // prekey private to unseal; direct envelopes verify against
        // the clear `from` field.
        let verified_sender = match self.verify_envelope_sender(&proto_msg) {
            Ok(sender) => sender,
            Err(e) => {
                warn!("DM envelope rejected from {}: {}", transport_peer, e);
                use crate::protocol::prekey::PrekeySelectionError as K;
                let reason = match e.downcast_ref::<K>() {
                    Some(K::Expired) => crate::network::RejectionReason::ExpiredPrekey,
                    Some(K::UnknownGeneration) => {
                        crate::network::RejectionReason::UnknownPrekeyGeneration
                    }
                    _ => crate::network::RejectionReason::InvalidContent,
                };
                return DirectMessageResponse::Rejected { reason };
            }
        };

        // Step 3: the transport peer must be the author, sealed or not. The
        // seal may name anyone (a deniable certificate carries no signature),
        // so a stranger would otherwise learn from our answer, and from what
        // we do next, whether we have a session with the person it names.
        // Nothing below may run before this check. No release sends a message
        // of somebody else over this protocol; `apply_mailbox_record` checks
        // the publisher itself and passes the author here.
        if verified_sender != transport_peer {
            // The claimed name stays out of the log: it proves nothing.
            warn!("Dropping DM from {}: it is not its author", transport_peer);
            return DirectMessageResponse::rejected();
        }

        if proto_msg.to != self.identity.peer_id().to_bytes() {
            return DirectMessageResponse::rejected();
        }

        // Step 3.5 (audit F5): drop expired envelopes BEFORE doing any
        // state-modifying work.
        if proto_msg.is_expired() {
            debug!(
                "Dropping stale DM from {}: envelope past its TTL",
                verified_sender
            );
            return DirectMessageResponse::rejected();
        }

        // Step 4: parse the encrypted payload.
        let payload = match binary_payload {
            Some(payload) => payload,
            None => match EncryptedPayload::from_bytes(&proto_msg.payload) {
                Ok(p) => p,
                Err(e) => {
                    warn!("Malformed EncryptedPayload from {}: {}", verified_sender, e);
                    return DirectMessageResponse::rejected();
                }
            },
        };
        if !voice && !padded && (self.voice_enabled() || self.accepts_metadata())
            && payload.kind >= crate::protocol::voice::KIND_VOICE_DM {
            // The voice kinds exist only in the voice envelope, whose size and
            // structure are checked before anything is decrypted.
            return DirectMessageResponse::Rejected {
                reason: crate::network::RejectionReason::InvalidContent,
            };
        }

        let expires_at = proto_msg.timestamp.saturating_add(proto_msg.ttl);
        match self.has_committed_dm(verified_sender, &payload) {
            Ok(true) => return DirectMessageResponse::Applied,
            Err(e) => {
                warn!("Cannot read DM receipt: {}", e);
                return DirectMessageResponse::rejected();
            }
            Ok(false) => {}
        }
        if let Some(store) = self.message_store.as_ref().filter(|_| !voice) {
            match store.buffered_response(
                &verified_sender.to_bytes(),
                &self.peer_id().to_bytes(),
                &crate::protocol::voice::receipt_payload(&payload).unwrap_or_default(),
            ) {
                Ok(Some(response)) => return response,
                Ok(None) => {}
                Err(_) => return DirectMessageResponse::rejected(),
            }
        }

        if payload.ad_ver == 1 && payload.x3dh_eph.is_some() {
            return DirectMessageResponse::Rejected {
                reason: crate::network::RejectionReason::ProtocolUpgrade,
            };
        }
        if self.check_payload_metadata(&proto_msg, &payload).is_err() {
            return DirectMessageResponse::Rejected {
                reason: crate::network::RejectionReason::InvalidContent,
            };
        }

        if voice {
            if let Some(answer) = self.repeated_opening(swarm, verified_sender, &payload) {
                return answer;
            }
        }

        // A losing simultaneous-init burst is independent of the winning active
        // session, including after restart/eviction of either state.
        if let Some(store) = &self.message_store {
            match store.expired_branch_matches(
                &verified_sender.to_bytes(),
                &crate::crypto::ratchet::Header {
                    dh: payload.dh,
                    pn: payload.pn,
                    n: payload.n,
                },
            ) {
                Ok(true) => {
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::SessionReplaced,
                    }
                }
                Err(_) => return DirectMessageResponse::rejected(),
                Ok(false) => {}
            }
            match store.load_receive_branch(&verified_sender.to_bytes()) {
                Ok(Some((branch, _expiry)))
                    if branch.matches_header(&crate::crypto::ratchet::Header {
                        dh: payload.dh,
                        pn: payload.pn,
                        n: payload.n,
                    }) =>
                {
                    return self.decrypt_received_content(
                        swarm,
                        verified_sender,
                        &payload,
                        false,
                        None,
                        expires_at,
                        Some(branch),
                        false,
                    )
                }
                Ok(_) => {}
                Err(e) => {
                    warn!("Cannot load collision branch: {}", e);
                    return DirectMessageResponse::rejected();
                }
            }
            match store.session_anchor(&verified_sender.to_bytes()) {
                Ok(Some(anchor))
                    if anchor.repair_tag.is_some() && anchor.repair_tag != payload.repair_tag =>
                {
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::SessionReplaced,
                    }
                }
                Err(_) => return DirectMessageResponse::rejected(),
                _ => {}
            }
        }

        // Step 5: route to the right decrypt path.
        if self.restore_session_if_persisted(&verified_sender) {
            // An ordinary in-session message: decrypt with the existing
            // session. Only a bootstrap message (one carrying `x3dh_eph`)
            // needs the collision check, and even then our session might
            // legitimately own it (a duplicate/retransmit), so probe on a
            // CLONE first to distinguish successful decryption from collision
            // handling without consuming the message key in this probe.
            if payload.x3dh_eph.is_none()
                || self.session_decrypts_clone(&verified_sender, &payload, expires_at)
            {
                return self.decrypt_and_store(swarm, verified_sender, &payload, expires_at);
            }
            // Bootstrap message our session can't decrypt → simultaneous-init
            // collision or a peer that reset its session. Resolve it.
            return self.resolve_bootstrap_collision(swarm, verified_sender, &payload, expires_at);
        }

        if self
            .repair_store_pending_or_lost(verified_sender, false)
            .unwrap_or(true)
        {
            let _ = self.start_session_repair(verified_sender);
            self.maintain_session_repairs(swarm);
            return DirectMessageResponse::rejected();
        }

        // No session yet — need responder bootstrap. We need both the
        // initiator's X3DH ephemeral (in the payload) AND the initiator's
        // long-term X25519 prekey (cached or fetched).
        let Some(eph_bytes) = payload.x3dh_eph else {
            if voice {
                // It stays with its sender or keeper, the buffer is for texts.
                return DirectMessageResponse::rejected();
            }
            // Independent request streams can overtake the first X3DH packet
            // or arrive while its initiator-prekey fetch is in flight.
            self.queue_pending_recv(
                verified_sender,
                payload,
                proto_msg.timestamp.saturating_add(proto_msg.ttl),
            );
            return DirectMessageResponse::rejected();
        };

        if let Some(initiator_x25519) = payload
            .x3dh_identity
            .as_ref()
            .map(|r| X25519Pub::from(r.locator.public))
        {
            let accepted = self.bootstrap_responder_and_decrypt(
                swarm,
                verified_sender,
                eph_bytes,
                initiator_x25519,
                &payload,
                expires_at,
            );
            if accepted.is_durable() || (voice && self.sessions.contains_key(&verified_sender)) {
                self.process_pending(swarm, verified_sender, initiator_x25519);
            }
            accepted
        } else if voice {
            DirectMessageResponse::rejected()
        } else {
            // Queue and fetch. Caller treats this as a non-ACK case.
            if !self.queue_pending_recv(
                verified_sender,
                payload,
                proto_msg.timestamp.saturating_add(proto_msg.ttl),
            ) {
                return DirectMessageResponse::rejected();
            }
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
            DirectMessageResponse::rejected()
        }
    }

    /// Preserve a responder session after either Applied or durable Deferred.
    fn bootstrap_responder_and_decrypt(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        eph_bytes: [u8; 32],
        initiator_x25519: X25519Pub,
        payload: &EncryptedPayload,
        expires_at: i64,
    ) -> DirectMessageResponse {
        self.bootstrap_responder_inner(
            swarm,
            peer,
            eph_bytes,
            initiator_x25519,
            payload,
            true,
            expires_at,
        )
    }

    /// Core of the responder bootstrap. `keep = true` installs the derived
    /// session as the peer's session (the normal path). `keep = false`
    /// derives a *throwaway* responder session, decrypts+dispatches the one
    /// first message, then discards it WITHOUT touching `self.sessions` or
    /// the persisted blob — used by the simultaneous-init tie-break winner to
    /// read the loser's colliding first message without abandoning its own
    /// (winning) session. Either way a consumed OTPK is marked spent.
    #[allow(clippy::too_many_arguments)]
    fn bootstrap_responder_inner(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        eph_bytes: [u8; 32],
        _initiator_x25519: X25519Pub,
        payload: &EncryptedPayload,
        keep: bool,
        expires_at: i64,
    ) -> DirectMessageResponse {
        // All fallible X3DH derivation below (PQ-decap, OTPK load) runs on
        // locals and returns early WITHOUT touching `self.sessions`. That is
        // what makes the `keep = false` throwaway path safe: we only perturb
        // `self.sessions` at the single swap point far below, so an early
        // return here can never drop the tie-break winner's real session.
        let (responder_secret, initiator_x25519) =
            match self.hello_operands(peer, payload, expires_at) {
                Ok(operands) => operands,
                Err(e) => {
                    warn!("Bootstrap operands rejected: {}", e);
                    return DirectMessageResponse::rejected();
                }
            };
        let eph_pub = X25519Pub::from(eph_bytes);

        // Phase 2 PQ-X3DH. If the initiator attached an ML-KEM
        // ciphertext, decapsulate it with our long-term ML-KEM dk to
        // recover the PQ shared secret. Decap failure with a present
        // ct is a hard error: the initiator's hybrid-derived SK and a
        // classical responder-derived SK don't match (different HKDF
        // info tags + different ikm), so AEAD would fail anyway —
        // better to drop loudly than silently corrupt the session.
        if payload.ml_kem_ct.is_none() && self.requires_hybrid(peer).unwrap_or(true) {
            return DirectMessageResponse::Rejected {
                reason: crate::network::RejectionReason::PqRequired,
            };
        }
        let pq_ss_opt: Option<[u8; 32]> = match &payload.ml_kem_ct {
            None => None,
            Some(ct) => match x3dh::pq_decapsulate(self.identity.ml_kem_dk_bytes(), ct) {
                Ok(ss) => Some(ss),
                Err(e) => {
                    warn!(
                        "Dropping first DM from {}: PQ decapsulate failed: {}",
                        peer, e
                    );
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::PqInvalidCiphertext,
                    };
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
                        return DirectMessageResponse::rejected();
                    }
                };
                let otpk_secret = x25519_dalek::StaticSecret::from(otpk_priv_bytes);
                match pq_opt {
                    Some(pq_ss) => x3dh::responder_derive_with_otpk_hybrid(
                        &responder_secret,
                        &otpk_secret,
                        &eph_pub,
                        &initiator_x25519,
                        &pq_ss,
                    ),
                    None => x3dh::responder_derive_with_otpk(
                        &responder_secret,
                        &otpk_secret,
                        &eph_pub,
                        &initiator_x25519,
                    ),
                }
            }
            (None, Some(pq_ss)) => x3dh::responder_derive_hybrid(
                &responder_secret,
                &eph_pub,
                &initiator_x25519,
                &pq_ss,
            ),
            (None, None) => x3dh::responder_derive(&responder_secret, &eph_pub, &initiator_x25519),
        };

        // Clone our signed prekey secret for the ratchet's keepsake
        // (the original stays inside Identity).
        let my_spk_clone = x25519_dalek::StaticSecret::from(responder_secret.to_bytes());
        let suite = if payload.ml_kem_ct.is_some() {
            Suite::HybridX25519MlKem768
        } else {
            Suite::ClassicalX25519
        };
        let session = RatchetState::new_responder(sk, my_spk_clone).with_establishment_suite(suite);

        // The single point where `self.sessions` is perturbed. `insert`
        // returns whatever occupied the slot — for `keep = false` that is the
        // tie-break winner's real session, which we restore immediately after
        // the one decrypt call on EVERY exit path (success or failure).
        let saved_session = self.sessions.insert(peer, session);
        let decrypted_ok = self.decrypt_first_message(swarm, peer, payload, keep, expires_at);
        // A recording may be refused for good although the session it opens is
        // committed and installed.
        let opened = decrypted_ok.is_durable()
            || self.sessions.get(&peer).is_some_and(|s| s.has_received());

        if !keep || !opened {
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
        }
        if !decrypted_ok.is_durable() {
            // A refused recording must look refused, not worth a retry.
            return if payload.kind >= crate::protocol::voice::KIND_VOICE_DM {
                decrypted_ok
            } else {
                DirectMessageResponse::rejected()
            };
        }

        // All payload kinds consume OTPKs in the atomic receive commit.

        decrypted_ok
    }

    /// Non-mutating probe: does our existing session for `peer` decrypt
    /// `payload`? Runs `decrypt` on a CLONE so the live session's ratchet
    /// state is untouched whether the probe succeeds or fails. Used to tell a
    /// genuine duplicate/retransmit of a first message (which our session DOES
    /// own) apart from a simultaneous-init collision (which it does not).
    fn session_decrypts_clone(
        &self,
        peer: &PeerId,
        payload: &EncryptedPayload,
        expires_at: i64,
    ) -> bool {
        let Some(session) = self.sessions.get(peer) else {
            return false;
        };
        let Ok(ad) = self.received_session_ad(*peer, payload, expires_at) else {
            return false;
        };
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
    ///   - we lose → replace our session only after their message commits.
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
        expires_at: i64,
    ) -> DirectMessageResponse {
        let Some(eph_bytes) = payload.x3dh_eph else {
            return DirectMessageResponse::rejected(); // caller only routes here with x3dh_eph present
        };

        let unconfirmed_initiator = self
            .sessions
            .get(&peer)
            .map(|s| s.is_initiator() && !s.has_received())
            .unwrap_or(false);

        if self
            .message_store
            .as_ref()
            .and_then(|s| s.session_anchor(&peer.to_bytes()).ok().flatten())
            .is_some_and(|a| a.repair_tag.is_some())
        {
            return DirectMessageResponse::rejected();
        }

        if !unconfirmed_initiator {
            // Confirmed/established session got a bootstrap it can't decrypt:
            // a stale retransmit, a replay, or garbage. Drop it — never tear
            // down a healthy session on an undecryptable message.
            debug!(
                "Dropping undecryptable bootstrap from {} against an established \
                 session (no reset-on-replay)",
                peer
            );
            return DirectMessageResponse::rejected();
        }

        if self.wins_initiator_tiebreak(&peer) {
            info!(
                "Simultaneous X3DH init with {}: we win the tie-break — keeping our \
                 session, decrypting the peer's colliding first message out-of-band",
                peer
            );
            // Read their first message WITHOUT abandoning our winning session.
            if let Some(initiator_x25519) = payload
                .x3dh_identity
                .as_ref()
                .map(|r| X25519Pub::from(r.locator.public))
            {
                return self.bootstrap_responder_inner(
                    swarm,
                    peer,
                    eph_bytes,
                    initiator_x25519,
                    payload,
                    /* keep = */ false,
                    expires_at,
                );
            }
            // Prekey not cached: we can't derive the throwaway session yet.
            // Queue and fetch; process_pending retries once it arrives. Our
            // winning session stays in place regardless.
            if !self.queue_pending_recv(peer, payload.clone(), expires_at) {
                return DirectMessageResponse::rejected();
            }
            if self.inflight_prekey_fetches.insert(peer) {
                info!(
                    "Fetching prekey from {} to read colliding first message",
                    peer
                );
                swarm
                    .behaviour_mut()
                    .prekey
                    .send_request(&peer, PrekeyRequest);
            }
            return DirectMessageResponse::rejected();
        }

        // Keep the losing session until the authenticated replacement commits.
        // A failed decrypt/write must not destroy our only recoverable state.
        info!(
            "Simultaneous X3DH init with {}: peer wins the tie-break — adopting \
             their session",
            peer
        );

        if let Some(initiator_x25519) = payload
            .x3dh_identity
            .as_ref()
            .map(|r| X25519Pub::from(r.locator.public))
        {
            self.bootstrap_responder_and_decrypt(
                swarm,
                peer,
                eph_bytes,
                initiator_x25519,
                payload,
                expires_at,
            )
        } else {
            if !self.queue_pending_recv(peer, payload.clone(), expires_at) {
                return DirectMessageResponse::rejected();
            }
            if self.inflight_prekey_fetches.insert(peer) {
                info!(
                    "Fetching prekey from {} to complete responder X3DH (session adopt)",
                    peer
                );
                swarm
                    .behaviour_mut()
                    .prekey
                    .send_request(&peer, PrekeyRequest);
            }
            DirectMessageResponse::rejected()
        }
    }

    /// First-message receive consumes OTPK in the same application/defer commit.
    fn decrypt_first_message(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
        keep: bool,
        expires_at: i64,
    ) -> DirectMessageResponse {
        self.decrypt_received_content(
            swarm,
            peer,
            payload,
            keep,
            payload.otpk_id,
            expires_at,
            None,
            /* bootstrap = */ true,
        )
    }

    fn decrypt_and_store(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
        expires_at: i64,
    ) -> DirectMessageResponse {
        self.decrypt_received_content(swarm, peer, payload, true, None, expires_at, None, false)
    }

    fn has_committed_dm(&self, peer: PeerId, payload: &EncryptedPayload) -> Result<bool> {
        let padded = self.accepts_metadata() && payload.kind == crate::protocol::metadata::KIND_PADDED;
        if payload.kind > crate::protocol::voice::KIND_VOICE_GROUP && !padded {
            return Ok(false);
        }
        let store = self
            .message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing store"))?;
        store.has_dm_receipt(
            &peer.to_bytes(),
            &self.identity.peer_id().to_bytes(),
            &crate::protocol::voice::receipt_payload(payload)?,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn decrypt_received_content(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        payload: &EncryptedPayload,
        keep: bool,
        otpk_id: Option<i64>,
        expires_at: i64,
        mut branch: Option<crate::crypto::ratchet::ReceiveOnlyChain>,
        bootstrap: bool,
    ) -> DirectMessageResponse {
        let last_kind = if self.voice_enabled() { crate::protocol::voice::KIND_VOICE_GROUP } else { 2 };
        let padded = self.accepts_metadata() && payload.kind == crate::protocol::metadata::KIND_PADDED;
        if expires_at <= unix_seconds_now() || (payload.kind > last_kind && !padded) {
            return DirectMessageResponse::rejected();
        }
        match self.has_committed_dm(peer, payload) {
            Ok(true) => return DirectMessageResponse::Applied,
            Err(e) => {
                warn!("Cannot read DM receipt: {}", e);
                return DirectMessageResponse::rejected();
            }
            Ok(false) => {}
        }
        let mut candidate = if branch.is_none() {
            self.sessions.get(&peer).cloned()
        } else {
            None
        };
        if candidate.is_none() && branch.is_none() {
            return DirectMessageResponse::rejected();
        }
        let suite = branch
            .as_ref()
            .map(|s| s.establishment_suite())
            .or_else(|| candidate.as_ref().map(|s| s.establishment_suite()))
            .unwrap_or_default();
        if self.check_session_suite(peer, suite).is_err() {
            if branch.is_none() {
                let _ = self.begin_policy_upgrade_if_required(peer);
                self.maintain_session_repairs(swarm);
            }
            return DirectMessageResponse::Rejected {
                reason: crate::network::RejectionReason::PqSessionUpgradeRequired,
            };
        }
        let ad = if branch.is_some() {
            let legacy = Self::ratchet_ad(&peer, &self.peer_id());
            let base = match payload.repair_tag {
                Some(tag) => crate::crypto::session_repair::associated_data(&legacy, &tag),
                None => legacy,
            };
            if payload.ad_ver == 2 {
                match payload.associated_data_v2(&base, expires_at) {
                    Ok(ad) => ad,
                    Err(_) => return DirectMessageResponse::rejected(),
                }
            } else {
                base
            }
        } else {
            match self.received_session_ad(peer, payload, expires_at) {
                Ok(ad) => ad,
                Err(_) => return DirectMessageResponse::rejected(),
            }
        };
        let ratchet_msg = crate::crypto::ratchet::RatchetMessage {
            header: crate::crypto::ratchet::Header {
                dh: payload.dh,
                pn: payload.pn,
                n: payload.n,
            },
            ciphertext: payload.ct.clone(),
        };
        let plaintext = match if let Some(branch) = branch.as_mut() {
            branch.decrypt(&ratchet_msg, &ad)
        } else {
            candidate
                .as_mut()
                .expect("candidate checked")
                .decrypt(&ratchet_msg, &ad)
        } {
            Ok(pt) => pt,
            Err(e) => {
                warn!("Ratchet decrypt failed from {}: {}", peer, e);
                if payload.x3dh_eph.is_some() && payload.ml_kem_ct.is_some() {
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::PqInvalidCiphertext,
                    };
                }
                return DirectMessageResponse::rejected();
            }
        };
        // A successfully authenticated colliding hello yields receiving keys
        // only. The active winner is restored by bootstrap_responder_inner.
        if !keep && branch.is_none() {
            branch = match crate::crypto::ratchet::ReceiveOnlyChain::from_authenticated_bootstrap(
                candidate.as_ref().expect("bootstrap candidate"),
                &ratchet_msg.header,
            ) {
                Ok(branch) => Some(branch),
                Err(_) => return DirectMessageResponse::rejected(),
            };
        }
        // From here on the message is what the frame carries.
        let (kind, plaintext) = if padded {
            match crate::protocol::metadata::open_frame(&plaintext) {
                Ok((kind, content)) => (kind, content.to_vec()),
                Err(e) => {
                    warn!("Malformed padded message from {}: {}", peer, e);
                    return DirectMessageResponse::Rejected {
                        reason: crate::network::RejectionReason::InvalidContent,
                    };
                }
            }
        } else {
            (payload.kind, plaintext)
        };
        if kind >= crate::protocol::voice::KIND_VOICE_DM {
            return self.commit_voice_part(swarm, peer, payload, &plaintext, candidate, branch, keep, otpk_id, expires_at, bootstrap);
        }
        let mut group_event = None;
        let mut deferred = false;
        let result = (|| -> Result<bool> {
            let store = self
                .message_store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing store"))?;
            let state = if let Some(branch) = &branch {
                branch.to_json()?
            } else {
                candidate
                    .as_ref()
                    .expect("active candidate")
                    .to_json()?
                    .into_bytes()
            };
            let state = Some(if branch.is_some() {
                crate::storage::ReceiveState::Branch(&state)
            } else {
                crate::storage::ReceiveState::Active(&state)
            });
            let receipt = crate::protocol::voice::receipt_payload(payload)?;
            if kind == 0 {
                store.commit_received_dm_state(
                    &peer.to_bytes(),
                    &self.identity.peer_id().to_bytes(),
                    &receipt,
                    &plaintext,
                    state,
                    otpk_id,
                    expires_at,
                )
            } else {
                let outcome = store.commit_received_group(
                    crate::storage::GroupReceived {
                        sender: &peer.to_bytes(),
                        recipient: &self.peer_id().to_bytes(),
                        payload: &receipt,
                        content: &plaintext,
                        kind,
                        state,
                        otpk_id,
                        expires_at,
                    },
                    self.identity.keypair(),
                )?;
                group_event = outcome.message_group;
                deferred = outcome.deferred;
                Ok(outcome.inserted)
            }
        })();
        match result {
            Ok(false) => DirectMessageResponse::Applied, // Receipt replay; never install a stale candidate.
            Ok(true) => {
                if keep {
                    self.sessions
                        .insert(peer, candidate.expect("active candidate"));
                }
                if kind == 0 {
                    self.dispatch_decrypted_content(swarm, peer, kind, &plaintext);
                } else {
                    if let Some(group) = group_event {
                        self.emit_gui(GuiEvent::GroupMessageReceived {
                            group_id: hex::encode(group),
                            sender: peer.to_base58(),
                        });
                    }
                    self.maintain_group_recovery(swarm);
                    self.kick_group_deliveries(swarm);
                }
                if deferred {
                    DirectMessageResponse::Deferred { retry_after: 5 }
                } else {
                    DirectMessageResponse::Applied
                }
            }
            Err(e) => {
                warn!("Receive commit failed for {}: {}", peer, e);
                DirectMessageResponse::rejected()
            }
        }
    }

    /// Route a successfully ratchet-decrypted plaintext to its
    /// per-`kind` handler. Centralises the post-decrypt logic that
    /// previously lived in two near-identical tail blocks across
    /// `decrypt_first_message` and `decrypt_and_store`.
    ///
    /// kind=0: already-committed DM — print and notify the GUI.
    /// kind=1: GroupControl — parse JSON, verify signatures, install
    ///         membership / sender-key state.
    /// kind=2: GroupMessageEnvelope — dispatch to the group handler.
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
            GroupControl::MembershipSnapshot { .. } | GroupControl::RecoveryResponse { .. } => {
                // Only the P03 transactional receive pipeline may install a
                // snapshot together with its DR state, receipt and key jobs.
                warn!("Membership snapshot requires atomic receive processing");
            }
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
                let Some(ref store) = self.message_store else {
                    return;
                };
                match store.group_create_atomic(group_id, name, founder_pid, members, *epoch) {
                    Ok(true) => {}
                    Ok(false) => {
                        debug!(
                            "Ignoring repeated CreateGroup for {}",
                            hex::encode(group_id)
                        );
                        return;
                    }
                    Err(e) => {
                        warn!("CreateGroup commit failed: {}", e);
                        return;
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
                let group_id_local = *group_id;
                let added_local = added.clone();
                let removed_nonempty = !removed.is_empty();
                let Some(store) = self.message_store.as_ref() else {
                    return;
                };
                match store.group_apply_membership_update_atomic(
                    &ctrl,
                    &self.identity.peer_id().to_bytes(),
                ) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        warn!("MembershipUpdate from {} not committed: {}", sender, e);
                        return;
                    }
                }
                info!(
                    "Applied MembershipUpdate to group {} (epoch -> {}, +{} -{})",
                    hex::encode(group_id),
                    epoch,
                    added.len(),
                    removed.len()
                );

                // Keys were rotated in the commit. Distribute the persisted
                // bundle after it succeeds, and onboard added peers.
                if removed_nonempty {
                    self.broadcast_my_sender_bundle(swarm, &group_id_local);
                }
                for added_pid_bytes in &added_local {
                    let Ok(added_pid) = PeerId::from_bytes(added_pid_bytes) else {
                        continue;
                    };
                    self.send_my_bundle_to(swarm, &group_id_local, added_pid);
                }
            }
            GroupControl::SenderKeyDistribution {
                group_id, bundle, ..
            } => {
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
                let Some(ref store) = self.message_store else {
                    return;
                };
                let members = match store.group_members(group_id) {
                    Ok(m) => m,
                    Err(e) => {
                        warn!("group_members failed: {}", e);
                        return;
                    }
                };
                if !members.contains(&self.identity.peer_id().to_bytes())
                    || !members.iter().any(|m| m == &sender_bytes)
                {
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
                let Some(store) = self.message_store.as_ref() else {
                    return;
                };
                match store.group_apply_leave_atomic(&ctrl, &self.identity.peer_id().to_bytes()) {
                    Ok(true) => {}
                    Ok(false) => return,
                    Err(e) => {
                        warn!("Leave from {} not committed: {}", sender, e);
                        return;
                    }
                }
                info!(
                    "Removed member {} from group {} (Leave, epoch {})",
                    hex::encode(leaver_pid),
                    hex::encode(group_id),
                    epoch
                );
                self.broadcast_my_sender_bundle(swarm, group_id);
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
        if let Err(error) = self.durable_group_send(swarm, group_id, plaintext) { warn!("Group send was not committed: {}", error); }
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
        self.durable_group_intent(swarm, peer, kind, body)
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
        let Some(store) = self.message_store.as_ref() else {
            return;
        };
        let sender_bytes = sender.to_bytes();

        // Membership cross-check: non-members can't send into the group.
        let members = match store.group_members(&env.group_id) {
            Ok(m) => m,
            Err(e) => {
                warn!("process_group_message: group_members: {}", e);
                return;
            }
        };
        if !members.contains(&self.identity.peer_id().to_bytes())
            || !members.iter().any(|m| m == &sender_bytes)
        {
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
        let _ = store.group_message_store(&env.group_id, &sender_bytes, &plaintext, 7 * 24 * 3600);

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
        members: Vec<PeerId>,
    ) {
        if let Err(error) = self.durable_group_create(swarm, name, members) { warn!("Group creation was not committed: {}", error); }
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
                let member_count = store
                    .group_members(&r.group_id)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let history = self.query_group_messages(&r.group_id);
                let last_incoming_id = history
                    .iter()
                    .filter(|m| !m.is_own)
                    .map(|m| m.id)
                    .max()
                    .unwrap_or(0);
                GroupDto {
                    group_id: hex::encode(r.group_id),
                    name: r.name,
                    founder: founder_pid,
                    epoch: r.epoch,
                    member_count,
                    is_founder: r.founder_pid == my_pid_bytes,
                    latest_message: history.into_iter().last(),
                    last_incoming_id,
                }
            })
            .collect()
    }

    /// GUI-shaped read: return the local message history for `group_id`.
    fn query_group_messages(&self, group_id: &crate::protocol::GroupId) -> Vec<GroupMessageDto> {
        self.query_group_page(group_id, 500, None).unwrap_or_default()
    }

    fn query_group_page(&self, group_id: &crate::protocol::GroupId, limit: usize, before: Option<(i64,i64)>) -> Result<Vec<GroupMessageDto>> {
        let store = self.message_store.as_ref().ok_or_else(|| anyhow::anyhow!("message store unavailable"))?;
        let me = self.identity.peer_id().to_bytes();
        store.group_messages_before(group_id, limit, before)?.into_iter().map(|m| Ok(GroupMessageDto {
            id: m.id, expires_at: m.timestamp.saturating_add(m.ttl), is_own: m.sender == me,
            sender: PeerId::from_bytes(&m.sender).map(|p| p.to_base58()).unwrap_or_default(),
            content: String::from_utf8_lossy(&m.plaintext).into_owned(), timestamp: m.timestamp,
            voice: store.voice_for_history(true, m.id)?,
        })).collect()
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
        if let Err(e) = self.durable_group_change(swarm, group_id, new_member, true) {
            warn!("Group add was not committed: {}", e);
        }
    }

    /// Founder-side member remove. Mirrors `handle_group_add` but
    /// removes membership and receiver state and rotates our sender chain
    /// in the same transaction, before broadcasting either control.
    fn handle_group_remove(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
        gone: PeerId,
    ) {
        if let Err(e) = self.durable_group_change(swarm, group_id, gone, false) {
            warn!("Group removal was not committed: {}", e);
        }
    }

    /// Self-issued leave. Builds a `Leave` control message signed by
    /// our identity, broadcasts to every other member, then drops the
    /// group from local state.
    fn handle_group_leave(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: crate::protocol::GroupId,
    ) {
        if let Err(error) = self.durable_group_leave(swarm, group_id) { warn!("Group leave was not committed: {}", error); }
    }

    // ────────────────── Phase 5 membership rotation (task #6) ──────────────────

    /// Distribute the sender chain already committed with a membership change.
    /// Missing DR sessions remain a group delivery limitation (M06).
    fn broadcast_my_sender_bundle(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group_id: &crate::protocol::GroupId,
    ) {
        let my_pid_bytes = self.identity.peer_id().to_bytes();
        let (bundle, new_epoch, members) = {
            let Some(store) = self.message_store.as_ref() else {
                return;
            };
            let Ok(Some(row)) = store.group_get(group_id) else {
                return;
            };
            let Ok(members) = store.group_members(group_id) else {
                return;
            };
            if !members.contains(&my_pid_bytes) {
                return;
            }
            let Ok(Some(blob)) = store.my_sender_key_load(group_id) else {
                return;
            };
            let Ok(chain) = crate::crypto::megolm::SenderChain::from_json(&blob) else {
                return;
            };
            (chain.current_bundle(), row.epoch, members)
        };
        let ctrl = match crate::protocol::GroupControl::new_sender_key_distribution_signed(
            *group_id,
            bundle,
            new_epoch,
            &my_pid_bytes,
            self.identity.keypair(),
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
            "Redistributed committed sender-chain for group {} at epoch {} to {} member(s)",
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
            let Some(store) = self.message_store.as_ref() else {
                return false;
            };
            let row = match store.group_get(group_id) {
                Ok(Some(r)) => r,
                _ => return false,
            };
            let Ok(members) = store.group_members(group_id) else {
                return false;
            };
            if !members.contains(&self.identity.peer_id().to_bytes())
                || !members.contains(&peer.to_bytes())
            {
                return false;
            }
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
            *group_id,
            bundle,
            epoch,
            &my_pid_bytes,
            self.identity.keypair(),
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

    fn prune_pending_recvs(&mut self) {
        let now = unix_seconds_now();
        self.pending_recvs.retain(|_, entries| {
            entries.retain(|entry| entry.expires_at > now && entry.buffered_until > now);
            !entries.is_empty()
        });
    }

    /// Bounded, short-lived buffering before AEAD authentication. This is not
    /// a durable receipt: buffered input must never cause a mailbox ACK.
    fn queue_pending_recv(
        &mut self,
        peer: PeerId,
        payload: EncryptedPayload,
        expires_at: i64,
    ) -> bool {
        self.prune_pending_recvs();
        let buffered_until = expires_at.min(unix_seconds_now() + 30);
        if expires_at <= unix_seconds_now() {
            return false;
        }
        let entries = self.pending_recvs.get(&peer);
        if entries.is_some_and(|items| items.iter().any(|entry| entry.payload == payload)) {
            return true;
        }
        let size =
            |p: &EncryptedPayload| p.ct.len() + p.ml_kem_ct.as_ref().map_or(0, Vec::len) + 128;
        let count: usize = self.pending_recvs.values().map(Vec::len).sum();
        let bytes: usize = self
            .pending_recvs
            .values()
            .flatten()
            .map(|entry| size(&entry.payload))
            .sum();
        if entries.is_some_and(|items| items.len() >= 32)
            || count >= 128
            || bytes.saturating_add(size(&payload)) > 2 * 1024 * 1024
        {
            warn!(
                "Pre-session receive buffer full; dropping packet from {}",
                peer
            );
            return false;
        }
        self.pending_recvs
            .entry(peer)
            .or_default()
            .push(PendingReceive {
                payload,
                expires_at,
                buffered_until,
            });
        true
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
        self.prune_pending_recvs();
        if let Some(mut payloads) = self.pending_recvs.remove(&peer) {
            // Bootstrap before ordinary packets, even if request streams
            // delivered them in the opposite order.
            payloads.sort_by_key(|entry| entry.payload.x3dh_eph.is_none());
            for entry in payloads {
                let payload = entry.payload;
                match self.has_committed_dm(peer, &payload) {
                    Ok(true) => continue,
                    Err(e) => {
                        warn!("Cannot read buffered DM receipt: {}", e);
                        continue;
                    }
                    Ok(false) => {}
                }
                if let Some(store) = &self.message_store {
                    match store.buffered_response(
                        &peer.to_bytes(),
                        &self.peer_id().to_bytes(),
                        &crate::protocol::voice::receipt_payload(&payload).unwrap_or_default(),
                    ) {
                        Ok(Some(_)) => continue,
                        Err(_) => continue,
                        Ok(None) => {}
                    }
                    match store.load_receive_branch(&peer.to_bytes()) {
                        Ok(Some((branch, _expiry)))
                            if branch.matches_header(&crate::crypto::ratchet::Header {
                                dh: payload.dh,
                                pn: payload.pn,
                                n: payload.n,
                            }) =>
                        {
                            self.decrypt_received_content(
                                swarm,
                                peer,
                                &payload,
                                false,
                                None,
                                entry.expires_at,
                                Some(branch),
                                false,
                            );
                            continue;
                        }
                        Err(_) => continue,
                        _ => {}
                    }
                }
                let restored = self.restore_session_if_persisted(&peer);
                if !restored
                    && self
                        .repair_store_pending_or_lost(peer, false)
                        .unwrap_or(true)
                {
                    let _ = self.start_session_repair(peer);
                    self.maintain_session_repairs(swarm);
                    continue;
                }
                if restored {
                    // Mirror process_incoming_dm step 5: a bootstrap message
                    // our session can't decrypt is a simultaneous-init
                    // collision / peer reset, not an ordinary in-session DM.
                    if payload.x3dh_eph.is_none()
                        || self.session_decrypts_clone(&peer, &payload, entry.expires_at)
                    {
                        self.decrypt_and_store(swarm, peer, &payload, entry.expires_at);
                    } else {
                        self.resolve_bootstrap_collision(swarm, peer, &payload, entry.expires_at);
                    }
                } else if let Some(eph_bytes) = payload.x3dh_eph {
                    self.bootstrap_responder_and_decrypt(
                        swarm,
                        peer,
                        eph_bytes,
                        prekey_pub,
                        &payload,
                        entry.expires_at,
                    );
                } else {
                    self.queue_pending_recv(peer, payload, entry.expires_at);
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
    fn cached_verified_bundle(&self, peer: &PeerId) -> Option<PrekeyResponse> {
        let bundle = self
            .message_store
            .as_ref()?
            .load_verified_prekey_bundle(&peer.to_bytes())
            .ok()??;
        self.validate_prekey_bundle(*peer, &bundle).ok()?;
        Some(bundle)
    }
    fn cached_prekey(&self, peer: &PeerId) -> Option<X25519Pub> {
        self.cached_verified_bundle(peer)
            .map(|bundle| X25519Pub::from(bundle.x25519_public))
    }

    /// A signed hello provides a reply address for an already-established DR.
    /// It never supplies a capability bundle for a new X3DH/PQ establishment.
    fn reply_prekey(&self, peer: &PeerId) -> Option<crate::protocol::prekey::PrekeyLocator> {
        self.cached_verified_bundle(peer).and_then(|b|b.prekey.map(|r|r.locator))
            .or_else(|| self.message_store.as_ref()?.return_prekey(&peer.to_bytes(),unix_seconds_now()).ok().flatten())
    }

    /// Serialize the current ratchet state for a peer and write it to the
    /// store. Used by legacy group sends; DMs use delivery transactions.
    /// Persist the in-memory session. Returns `true` if it is safe to proceed
    /// with a send (state durable, or nothing to persist), `false` on an actual
    /// persist failure. F16 (WP-R): send-critical callers MUST NOT emit a
    /// ciphertext when this returns `false` — a reload could otherwise reuse a
    /// (message_key, zero-nonce) pair.
    fn persist_session(&self, peer: &PeerId) -> bool {
        let Some(store) = self.message_store.as_ref() else {
            return true;
        };
        let Some(session) = self.sessions.get(peer) else {
            return true;
        };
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
        let mut keys = zeroize::Zeroizing::new(Vec::with_capacity(needed));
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
            keys.push((secret.to_bytes(), public.to_bytes(), sig.to_bytes()));
        }
        store.add_my_otpks(&keys)?;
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
        // A quota refusal must not keep generating/signing keys under a flood.
        if popped.is_some() {
        if let Err(e) = self.replenish_otpk_pool() {
            warn!("Failed to replenish OTPK pool: {}", e);
        }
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
        let Some(store) = self.message_store.as_ref() else {
            return false;
        };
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
    #[cfg(test)]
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
        match store.receive_branch_session_ids() {
            Ok(branches) => {
                for (peer, sid) in branches {
                    if let Ok(peer) = PeerId::from_bytes(&peer) {
                        out.push((peer, sid));
                    }
                }
            }
            Err(e) => warn!("Collision mailbox enumeration failed: {}", e),
        }
        out
    }

    /// F36 (WP-S): evict in-memory ratchet sessions idle on disk longer than
    /// [`SESSION_IDLE_EVICT_SECS`], bounding unbounded-session memory growth
    /// from accumulating one-shot contacts. Lossless: every ratchet mutation
    /// is persisted (F16/F32) so `updated_at` is truthful; we persist once
    /// more before dropping (belt-and-suspenders), and only evict if that
    /// succeeds. `restore_session_if_persisted` reloads on the next outbound
    /// use; mailbox discovery uses the durable keeper index, so neither inbound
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
            debug!(
                "Session eviction: dropped {} idle in-memory session(s)",
                evicted
            );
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
    const MAX_TRACKED_PEERS: usize = 4096;
    if !recent.contains_key(&peer) && recent.len() >= MAX_TRACKED_PEERS {
        recent.retain(|_, last| now.saturating_sub(*last) < cooldown_secs);
        if recent.len() >= MAX_TRACKED_PEERS { return false; }
    }
    let allow = match recent.get(&peer) {
        Some(&last) if now.saturating_sub(last) < cooldown_secs => false,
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
pub(crate) enum SkdGate {
    /// Install allowed: new chain identity, strict gen advance, or bootstrap.
    Accept,
    /// Signed epoch predates the current group epoch — stale distribution.
    StaleEpoch,
    /// Same chain identity, gen not advancing — replay / rewind.
    Replay,
}

pub(crate) fn skd_gate_decision(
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
    // Old signed distributions remain signed. A different identity alone
    // cannot prove freshness: require a strict generation advance too.
    let first_chain = wm_verify_pub.is_empty();
    let rotation = wm_verify_pub != bundle_verify_pub && skd_gen > wm_gen;
    if first_chain || rotation {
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
#[cfg(test)]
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
mod pending_delivery_tests {
    use super::*;
    use crate::crypto::keyring::DekSource;

    pub(super) async fn node() -> (tempfile::TempDir, P2PNode) {
        node_with(Default::default()).await
    }
    pub(super) async fn node_with(metadata: crate::core::MetadataPrivacy) -> (tempfile::TempDir, P2PNode) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::with_profile("pending-test")
            .with_data_dir(dir.path().into())
            .with_port(0);
        config.disable_mdns = true;
        config.use_default_bootstraps = false;
        config.bootstrap_nodes.clear();
        config.relay_addrs.clear();
        config.metadata = metadata;
        let profile_lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(
            config,
            Identity::generate(),
            [0; 32],
            DekSource::Ephemeral,
            profile_lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        (dir, node)
    }

    pub(super) fn cache_prekey(node: &P2PNode, identity: &Identity) {
        let mut bundle = PrekeyResponse {
            prekey: None,
            x25519_public: *identity.x25519_public().as_bytes(),
            signature: identity.x25519_signature().to_bytes(),
            otpk: None,
            pq_prekey: Some(crate::network::MlKemPrekey {
                ek: identity.ml_kem_ek_bytes().to_vec(),
                signature: identity.ml_kem_signature().to_bytes(),
            }),
            suites: crate::core::identity::SUITE_CLASSICAL | crate::core::identity::SUITE_PQ,
            capability_sig: None,
        };
        identity.attest_prekey_bundle(&mut bundle).unwrap();
        node.verify_and_store_prekey(identity.peer_id(), &bundle)
            .unwrap();
    }

    pub(super) fn cache_otpk(node: &mut P2PNode, remote: &Identity, otpk: OneTimePrekey) {
        let mut bundle = node
            .message_store
            .as_ref()
            .unwrap()
            .load_verified_prekey_bundle(&remote.peer_id().to_bytes())
            .unwrap()
            .unwrap();
        bundle.otpk = Some(otpk.clone());
        bundle.suites |= crate::core::identity::SUITE_OTPK;
        remote.attest_prekey_bundle(&mut bundle).unwrap();
        node.verify_and_store_prekey(remote.peer_id(), &bundle)
            .unwrap();
        node.cached_otpks.insert(remote.peer_id(), otpk);
    }

    pub(super) async fn established_pair(
    ) -> (tempfile::TempDir, P2PNode, tempfile::TempDir, P2PNode) {
        established_pair_with(Default::default()).await
    }
    pub(super) async fn established_pair_with(
        metadata: crate::core::MetadataPrivacy,
    ) -> (tempfile::TempDir, P2PNode, tempfile::TempDir, P2PNode) {
        let (ad, mut a) = node_with(metadata).await;
        let (bd, mut b) = node_with(metadata).await;
        cache_prekey(&a, &b.identity);
        cache_prekey(&b, &a.identity);
        let first = a.try_encrypt_offline(b.peer_id(), "old hello").unwrap();
        let mut bs = b.swarm.take().unwrap();
        assert!(b
            .process_incoming_dm(&mut bs, a.peer_id(), &first)
            .is_applied());
        b.swarm = Some(bs);
        let reply = b.try_encrypt_offline(a.peer_id(), "old reply").unwrap();
        let mut asw = a.swarm.take().unwrap();
        assert!(a
            .process_incoming_dm(&mut asw, b.peer_id(), &reply)
            .is_applied());
        a.swarm = Some(asw);
        (ad, a, bd, b)
    }

    /// The formats of the previous release and of this one.
    pub(super) fn both_formats() -> [crate::core::MetadataPrivacy; 2] {
        let padded = crate::core::MetadataPrivacy {
            padding: true,
            ..Default::default()
        };
        [crate::core::MetadataPrivacy::OFF, padded]
    }
    /// Sign a changed payload again as its real author would, in its own format.
    pub(super) fn rewrap(
        from: &P2PNode,
        to: PeerId,
        payload: &EncryptedPayload,
        expires_at: i64,
        deniable: bool,
    ) -> Vec<u8> {
        use crate::protocol::metadata;
        let padded = payload.kind == metadata::KIND_PADDED;
        let body = if padded {
            metadata::encode_payload(payload).unwrap()
        } else {
            payload.to_bytes().unwrap()
        };
        let envelope = crate::protocol::EnvelopeV2 {
            recipient: to.to_bytes(),
            recipient_prekey: payload.recipient_prekey,
            timestamp: payload.authored_at.unwrap(),
            expires_at,
            deniable,
        };
        let message =
            ProtocolMessage::new_v2_expiring(envelope, body, from.identity.keypair()).unwrap();
        if padded {
            metadata::encode_wire(&message).unwrap()
        } else {
            message.to_bytes().unwrap()
        }
    }

    #[tokio::test]
    async fn session_repair_both_roles_commit_restart_lost_ack_and_tag_binding() {
        use crate::protocol::{metadata, session_repair::RepairBody as Body, voice::open_wire};
        for (metadata, lose_lower) in
            both_formats().into_iter().flat_map(|m| [(m, false), (m, true)])
        {
            let (ad, mut a, bd, mut b) = established_pair_with(metadata).await;
            let (lower, upper, ld, ud) = if a.wins_initiator_tiebreak(&b.peer_id()) {
                (&mut a, &mut b, &ad, &bd)
            } else {
                (&mut b, &mut a, &bd, &ad)
            };
            let old = lower
                .message_store
                .as_ref()
                .unwrap()
                .session_anchor(&upper.peer_id().to_bytes())
                .unwrap()
                .unwrap();
            let (lost, peer) = if lose_lower {
                (&mut *lower, upper.peer_id())
            } else {
                (&mut *upper, lower.peer_id())
            };
            lost.sessions.remove(&peer);
            lost.message_store
                .as_ref()
                .unwrap()
                .delete_session(&peer.to_bytes())
                .unwrap();
            lost.start_session_repair(peer).unwrap();
            let mut frame = lost
                .message_store
                .as_ref()
                .unwrap()
                .pending_repair(&peer.to_bytes())
                .unwrap()
                .unwrap()
                .outgoing
                .clone();
            if matches!(frame.body, Body::Probe) {
                frame = lower
                    .process_session_repair(upper.peer_id(), &frame)
                    .unwrap()
                    .unwrap();
            }
            assert!(matches!(frame.body, Body::Offer { .. }));
            let offer = frame.clone();
            let challenge = upper
                .process_session_repair(lower.peer_id(), &frame)
                .unwrap()
                .unwrap();
            let commit = lower
                .process_session_repair(upper.peer_id(), &challenge)
                .unwrap()
                .unwrap();
            assert!(matches!(commit.body, Body::Commit { .. }));
            assert!(serde_json::to_vec(&commit).unwrap().len() <= 16 * 1024);
            // Crash/reopen both pending records, then commit at the responder.
            for (client, dir) in [(&mut *lower, ld), (&mut *upper, ud)] {
                client.sessions.clear();
                client.message_store.take();
                client.message_store = Some(MessageStore::open(dir.path(), [0; 32]).unwrap());
            }
            let ack = upper
                .process_session_repair(lower.peer_id(), &commit)
                .unwrap()
                .unwrap();
            // The coordinator has not replaced the old session before signed ACK.
            assert_eq!(
                lower
                    .message_store
                    .as_ref()
                    .unwrap()
                    .session_anchor(&upper.peer_id().to_bytes())
                    .unwrap()
                    .unwrap()
                    .commitment,
                old.commitment
            );
            let upper_state = upper
                .message_store
                .as_ref()
                .unwrap()
                .load_session(&lower.peer_id().to_bytes())
                .unwrap()
                .unwrap();
            let repeated = upper
                .process_session_repair(lower.peer_id(), &commit)
                .unwrap()
                .unwrap();
            assert_eq!(
                upper
                    .message_store
                    .as_ref()
                    .unwrap()
                    .load_session(&lower.peer_id().to_bytes())
                    .unwrap()
                    .unwrap(),
                upper_state
            );
            assert_eq!(ack.body, repeated.body);
            assert!(lower
                .process_session_repair(upper.peer_id(), &repeated)
                .unwrap()
                .is_none());
            assert!(upper
                .process_session_repair(lower.peer_id(), &offer)
                .is_err());
            let la = lower
                .message_store
                .as_ref()
                .unwrap()
                .session_anchor(&upper.peer_id().to_bytes())
                .unwrap()
                .unwrap();
            let ua = upper
                .message_store
                .as_ref()
                .unwrap()
                .session_anchor(&lower.peer_id().to_bytes())
                .unwrap()
                .unwrap();
            assert_eq!(la.commitment, ua.commitment);
            assert_ne!(la.commitment, old.commitment);
            assert_eq!(la.generation, 1);
            assert_eq!(la.repair_tag, ua.repair_tag);
            // Upper can speak first: the Commit authenticated DR initialization.
            let wire = upper
                .try_encrypt_offline(lower.peer_id(), "repaired upper first")
                .unwrap();
            let mut sw = lower.swarm.take().unwrap();
            assert_eq!(metadata::is_padded_wire(&wire), metadata.padding);
            let (envelope, mut stripped) = open_wire(&wire).unwrap();
            assert!(stripped.repair_tag.take().is_some());
            // Only the tag differs: the same expiry and author as the original.
            let expires_at = envelope.timestamp + envelope.ttl;
            let mut forgeries =
                vec![rewrap(upper, lower.peer_id(), &stripped, expires_at, false)];
            if !metadata.padding {
                let v1 = ProtocolMessage::new_dm_expiring(
                    lower.peer_id().to_bytes(),
                    upper.peer_id().to_bytes(),
                    stripped.to_bytes().unwrap(),
                    upper.identity.keypair(),
                    None,
                    false,
                    unix_seconds_now() + 600,
                );
                forgeries.push(v1.unwrap().to_bytes().unwrap());
            }
            let before = lower
                .message_store
                .as_ref()
                .unwrap()
                .load_session(&upper.peer_id().to_bytes())
                .unwrap()
                .unwrap();
            for forged in forgeries {
                assert!(!lower
                    .process_incoming_dm(&mut sw, upper.peer_id(), &forged)
                    .is_applied());
                assert_eq!(
                    lower
                        .message_store
                        .as_ref()
                        .unwrap()
                        .load_session(&upper.peer_id().to_bytes())
                        .unwrap()
                        .unwrap(),
                    before
                );
            }
            assert!(lower
                .process_incoming_dm(&mut sw, upper.peer_id(), &wire)
                .is_applied());
            lower.swarm = Some(sw);
            let wire = lower
                .try_encrypt_offline(upper.peer_id(), "repaired lower")
                .unwrap();
            let mut sw = upper.swarm.take().unwrap();
            assert!(upper
                .process_incoming_dm(&mut sw, lower.peer_id(), &wire)
                .is_applied());
            upper.swarm = Some(sw);
        }
    }

    #[tokio::test]
    async fn simultaneous_twenty_message_bursts_survive_restart_reordering_and_lost_ack() {
        let (adir, mut a) = node().await;
        let (bdir, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        cache_prekey(&b, &a.identity);
        let aw: Vec<_> = (0..20)
            .map(|i| {
                a.try_encrypt_offline(b.peer_id(), &format!("a{i}"))
                    .unwrap()
            })
            .collect();
        let bw: Vec<_> = (0..20)
            .map(|i| {
                b.try_encrypt_offline(a.peer_id(), &format!("b{i}"))
                    .unwrap()
            })
            .collect();
        let mut aswarm = a.swarm.take().unwrap();
        let mut bswarm = b.swarm.take().unwrap();
        assert!(a
            .process_incoming_dm(&mut aswarm, b.peer_id(), &bw[0])
            .is_applied());
        assert!(b
            .process_incoming_dm(&mut bswarm, a.peer_id(), &aw[0])
            .is_applied());
        let (winner, peer) = if a.wins_initiator_tiebreak(&b.peer_id()) {
            (&a, b.peer_id())
        } else {
            (&b, a.peer_id())
        };
        assert!(winner
            .message_store
            .as_ref()
            .unwrap()
            .load_receive_branch(&peer.to_bytes())
            .unwrap()
            .is_some());
        assert_eq!(
            winner
                .persisted_session_ids()
                .iter()
                .filter(|(p, _)| *p == peer)
                .count(),
            2
        );
        // Reopen both stores and discard all transient session/prekey/receive state.
        for (client, dir) in [(&mut a, &adir), (&mut b, &bdir)] {
            client.sessions.clear();
            client.pending_recvs.clear();
            client.message_store.take();
            client.message_store = Some(MessageStore::open(dir.path(), [0; 32]).unwrap());
        }
        for i in (1..20).rev() {
            assert!(
                a.process_incoming_dm(&mut aswarm, b.peer_id(), &bw[i])
                    .is_applied(),
                "b{i}"
            );
            assert!(
                b.process_incoming_dm(&mut bswarm, a.peer_id(), &aw[i])
                    .is_applied(),
                "a{i}"
            );
        }
        // Lost ACKs replay the immutable first and later wire, displaying once.
        for i in [0, 1, 19] {
            assert!(a
                .process_incoming_dm(&mut aswarm, b.peer_id(), &bw[i])
                .is_applied());
            assert!(b
                .process_incoming_dm(&mut bswarm, a.peer_id(), &aw[i])
                .is_applied());
        }
        for (client, peer) in [(&a, b.peer_id()), (&b, a.peer_id())] {
            assert_eq!(
                client
                    .message_store
                    .as_ref()
                    .unwrap()
                    .get_conversation(&client.peer_id().to_bytes(), &peer.to_bytes(), 50)
                    .unwrap()
                    .len(),
                20
            );
        }
        let reply = b.try_encrypt_offline(a.peer_id(), "active reply").unwrap();
        assert!(a
            .process_incoming_dm(&mut aswarm, b.peer_id(), &reply)
            .is_applied());
        let reply = a
            .try_encrypt_offline(b.peer_id(), "active response")
            .unwrap();
        assert!(b
            .process_incoming_dm(&mut bswarm, a.peer_id(), &reply)
            .is_applied());
    }

    #[tokio::test]
    async fn group_control_commit_failure_and_bootstrap_replay_preserve_membership() {
        use crate::protocol::GroupControl;
        let (dir, mut node) = node().await;
        let mut swarm = node.swarm.take().unwrap();
        let founder = Identity::generate();
        let gone = Identity::generate();
        let me = node.identity.peer_id().to_bytes();
        let gid = [87; 32];
        let create = GroupControl::new_create_group(
            gid,
            "team".into(),
            founder.peer_id().to_bytes(),
            vec![
                me.clone(),
                founder.peer_id().to_bytes(),
                gone.peer_id().to_bytes(),
            ],
            0,
            founder.keypair(),
        )
        .unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), create.clone());
        let chain = crate::crypto::megolm::SenderChain::new().to_json().unwrap();
        node.message_store
            .as_ref()
            .unwrap()
            .my_sender_key_save(&gid, &chain)
            .unwrap();
        let update = GroupControl::new_membership_update(
            gid,
            vec![],
            vec![gone.peer_id().to_bytes()],
            1,
            founder.keypair(),
        )
        .unwrap();
        let db = rusqlite::Connection::open(dir.path().join("messages.db")).unwrap();
        db.execute_batch("CREATE TRIGGER fail_epoch BEFORE UPDATE ON groups BEGIN SELECT RAISE(ABORT, 'injected epoch failure'); END;").unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), update.clone());
        let store = node.message_store.as_ref().unwrap();
        assert_eq!(store.group_get(&gid).unwrap().unwrap().epoch, 0);
        assert!(store
            .group_members(&gid)
            .unwrap()
            .contains(&gone.peer_id().to_bytes()));
        assert_eq!(store.my_sender_key_load(&gid).unwrap().unwrap(), chain);
        db.execute_batch("DROP TRIGGER fail_epoch").unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), update);
        node.process_group_control(&mut swarm, founder.peer_id(), create);
        let store = node.message_store.as_ref().unwrap();
        assert_eq!(store.group_get(&gid).unwrap().unwrap().epoch, 1);
        assert!(!store
            .group_members(&gid)
            .unwrap()
            .contains(&gone.peer_id().to_bytes()));
    }

    #[tokio::test]
    async fn removed_local_member_cannot_send_install_keys_or_receive_group_messages() {
        use crate::crypto::megolm::{ReceiverChain, SenderChain};
        use crate::protocol::{GroupControl, GroupMessageEnvelope};
        let (_dir, mut node) = node().await;
        let mut swarm = node.swarm.take().unwrap();
        let founder = Identity::generate();
        let me = node.identity.peer_id().to_bytes();
        let gid = [88; 32];
        let create = GroupControl::new_create_group(
            gid,
            "team".into(),
            founder.peer_id().to_bytes(),
            vec![me.clone(), founder.peer_id().to_bytes()],
            0,
            founder.keypair(),
        )
        .unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), create.clone());
        let remove = GroupControl::new_membership_update(
            gid,
            vec![],
            vec![me.clone()],
            1,
            founder.keypair(),
        )
        .unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), remove);
        node.process_group_control(&mut swarm, founder.peer_id(), create);
        node.group_send(&mut swarm, gid, "must not send");
        assert!(!node.send_my_bundle_to(&mut swarm, &gid, founder.peer_id()));
        let mut chain = SenderChain::new();
        let bundle = chain.current_bundle();
        let skd = GroupControl::new_sender_key_distribution_signed(
            gid,
            bundle.clone(),
            1,
            &founder.peer_id().to_bytes(),
            founder.keypair(),
        )
        .unwrap();
        node.process_group_control(&mut swarm, founder.peer_id(), skd);
        assert!(node
            .message_store
            .as_ref()
            .unwrap()
            .their_sender_key_load(&gid, &founder.peer_id().to_bytes())
            .unwrap()
            .is_none());
        // Even if an old receiver key remains on disk, local exclusion gates
        // decryption before advancing it or writing history.
        let receiver = ReceiverChain::from_bundle(&bundle).to_json().unwrap();
        node.message_store
            .as_ref()
            .unwrap()
            .their_sender_key_save(&gid, &founder.peer_id().to_bytes(), &receiver)
            .unwrap();
        let msg = chain.encrypt(
            b"must not receive",
            &crate::protocol::build_group_ad(&gid, &founder.peer_id().to_bytes()),
        );
        node.process_group_message(
            founder.peer_id(),
            GroupMessageEnvelope {
                ver: 0,
                epoch: 0,
                generation: 0,
                verify_pub: [0; 32],
                group_id: gid,
                msg,
            },
        );
        let store = node.message_store.as_ref().unwrap();
        assert!(store.group_messages_get(&gid).unwrap().is_empty());
        assert!(store.my_sender_key_load(&gid).unwrap().is_none());
        assert_eq!(
            store
                .their_sender_key_load(&gid, &founder.peer_id().to_bytes())
                .unwrap()
                .unwrap(),
            receiver
        );
    }

    #[tokio::test]
    async fn queued_prekey_wait_keeps_row_and_can_retry_after_failure() {
        let (_dir, mut node) = node().await;
        let peer = Identity::generate().peer_id();
        let mut swarm = node.swarm.take().unwrap();
        node.try_send_or_queue(&mut swarm, peer, "queued".into())
            .unwrap();
        let original = node
            .message_store
            .as_ref()
            .unwrap()
            .outbox_get_for(&peer.to_bytes())
            .unwrap();
        assert_eq!(original.len(), 1);
        node.drain_outbox_for(&mut swarm, peer);
        assert!(node.inflight_prekey_fetches.contains(&peer));
        node.drain_outbox_for(&mut swarm, peer);
        assert_eq!(
            node.message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&peer.to_bytes())
                .unwrap(),
            original
        );
        // Real request failure removes this marker. A retry must start another
        // fetch while retaining the original encrypted-at-rest pending row.
        node.inflight_prekey_fetches.remove(&peer);
        node.drain_outbox_for(&mut swarm, peer);
        assert!(node.inflight_prekey_fetches.contains(&peer));
        assert_eq!(
            node.message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&peer.to_bytes())
                .unwrap(),
            original
        );
    }

    #[tokio::test]
    async fn pre_session_packets_reorder_without_loss_or_duplicate_history() {
        for cached in [false, true] {
            for reverse in [false, true] {
                let (_a_dir, mut alice) = node().await;
                let (_b_dir, mut bob) = node().await;
                cache_prekey(&alice, &bob.identity);
                if cached {
                    cache_prekey(&bob, &alice.identity);
                }
                let first = alice.try_encrypt_offline(bob.peer_id(), "first").unwrap();
                let second = alice.try_encrypt_offline(bob.peer_id(), "second").unwrap();
                let mut swarm = bob.swarm.take().unwrap();
                let order = if reverse {
                    [&second, &first]
                } else {
                    [&first, &second]
                };
                for wire in order {
                    bob.process_incoming_dm(&mut swarm, alice.peer_id(), wire)
                        .is_applied();
                }
                if !cached {
                    cache_prekey(&bob, &alice.identity);
                    bob.process_pending(
                        &mut swarm,
                        alice.peer_id(),
                        *alice.identity.x25519_public(),
                    );
                }
                // A repeated ordinary packet must neither corrupt the live
                // session nor create a second visible history row.
                assert!(
                    bob.process_incoming_dm(&mut swarm, alice.peer_id(), &second)
                        .is_applied(),
                    "durable replay must be ACKed again"
                );
                let third = alice.try_encrypt_offline(bob.peer_id(), "third").unwrap();
                assert!(bob
                    .process_incoming_dm(&mut swarm, alice.peer_id(), &third)
                    .is_applied());
                let history = bob
                    .message_store
                    .as_ref()
                    .unwrap()
                    .get_conversation(&alice.peer_id().to_bytes(), &bob.peer_id().to_bytes(), 10)
                    .unwrap();
                assert!(
                    history.iter().all(|m| m.ttl > 600),
                    "RAM buffer lifetime shortened message retention"
                );
                let texts: Vec<_> = history
                    .into_iter()
                    .map(|m| String::from_utf8(m.ciphertext).unwrap())
                    .collect();
                assert_eq!(
                    texts,
                    ["first", "second", "third"],
                    "cached={cached}, reverse={reverse}"
                );
                assert!(bob.pending_recvs.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn pre_session_buffer_is_bounded_deduplicated_and_expires() {
        let (_dir, mut node) = node().await;
        let peer = Identity::generate().peer_id();
        let payload = EncryptedPayload {
            ad_ver: 1,
            authored_at: None,
            recipient_prekey: None,
            x3dh_identity: None,
            x3dh_responder: None,
            dh: [1; 32],
            pn: 0,
            n: 0,
            ct: vec![0; 16],
            x3dh_eph: None,
            otpk_id: None,
            kind: 0,
            ml_kem_ct: None,
            repair_tag: None,
        };
        assert!(!node.queue_pending_recv(peer, payload.clone(), unix_seconds_now() - 1));
        for _ in 0..40 {
            assert!(node.queue_pending_recv(peer, payload.clone(), i64::MAX));
        }
        assert_eq!(node.pending_recvs[&peer].len(), 1);
        for n in 1..32 {
            let mut next = payload.clone();
            next.n = n;
            assert!(node.queue_pending_recv(peer, next, i64::MAX));
        }
        let mut extra = payload.clone();
        extra.n = 32;
        assert!(!node.queue_pending_recv(peer, extra, i64::MAX));
        let other = Identity::generate().peer_id();
        let mut oversized = payload.clone();
        oversized.ct = vec![0; 2 * 1024 * 1024];
        assert!(!node.queue_pending_recv(other, oversized, i64::MAX));
        for entry in node.pending_recvs.get_mut(&peer).unwrap() {
            entry.expires_at = unix_seconds_now() - 1;
        }
        node.prune_pending_recvs();
        assert!(node.pending_recvs.is_empty());
    }

    #[tokio::test]
    async fn receive_commit_failure_preserves_live_state_otpk_and_replay_after_restart() {
        for first_message in [true, false] {
            let (_a_dir, mut alice) = node().await;
            let (b_dir, mut bob) = node().await;
            cache_prekey(&alice, &bob.identity);
            cache_prekey(&bob, &alice.identity);
            let otpk = bob.pop_one_otpk_bundle().unwrap();
            let otpk_id = otpk.id;
            cache_otpk(&mut alice, &bob.identity, otpk);
            let first = alice.try_encrypt_offline(bob.peer_id(), "first").unwrap();
            let mut swarm = bob.swarm.take().unwrap();
            let wire = if first_message {
                first
            } else {
                assert!(bob
                    .process_incoming_dm(&mut swarm, alice.peer_id(), &first)
                    .is_applied());
                alice.try_encrypt_offline(bob.peer_id(), "next").unwrap()
            };
            let (events, mut receiver) = mpsc::channel(8);
            bob.set_gui_event_sender(events);
            let before = bob
                .sessions
                .get(&alice.peer_id())
                .map(|s| s.to_json().unwrap());
            let disk_before = bob
                .message_store
                .as_ref()
                .unwrap()
                .load_session(&alice.peer_id().to_bytes())
                .unwrap();
            let fault_db = rusqlite::Connection::open(b_dir.path().join("messages.db")).unwrap();
            fault_db.execute_batch("CREATE TRIGGER fail_receive BEFORE INSERT ON messages BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
            assert!(!bob
                .process_incoming_dm(&mut swarm, alice.peer_id(), &wire)
                .is_applied());
            assert!(
                bob.sessions
                    .get(&alice.peer_id())
                    .map(|s| s.to_json().unwrap())
                    == before
            );
            assert!(
                bob.message_store
                    .as_ref()
                    .unwrap()
                    .load_session(&alice.peer_id().to_bytes())
                    .unwrap()
                    == disk_before
            );
            assert!(
                receiver.try_recv().is_err(),
                "uncommitted message notified GUI"
            );
            if first_message {
                assert!(bob
                    .message_store
                    .as_ref()
                    .unwrap()
                    .load_otpk_private(otpk_id)
                    .unwrap()
                    .is_some());
            }
            fault_db
                .execute_batch("DROP TRIGGER fail_receive;")
                .unwrap();
            drop(fault_db);
            assert!(bob
                .process_incoming_dm(&mut swarm, alice.peer_id(), &wire)
                .is_applied());
            assert!(receiver.try_recv().is_ok());
            assert!(bob
                .process_incoming_dm(&mut swarm, alice.peer_id(), &wire)
                .is_applied());
            assert!(receiver.try_recv().is_err(), "duplicate notified GUI");
            let config = bob.config.clone();
            let identity = bob.identity.clone();
            drop(bob);
            let profile_lock = ProfileLock::acquire(&config.data_dir).unwrap();
            let mut bob = P2PNode::new(
                config,
                identity,
                [0; 32],
                DekSource::Ephemeral,
                profile_lock,
            )
            .await
            .unwrap();
            assert!(
                bob.process_incoming_dm(&mut swarm, alice.peer_id(), &wire)
                    .is_applied(),
                "lost ACK retry after receiver restart"
            );
            let history = bob
                .message_store
                .as_ref()
                .unwrap()
                .get_conversation(&alice.peer_id().to_bytes(), &bob.peer_id().to_bytes(), 10)
                .unwrap();
            assert_eq!(history.len(), if first_message { 1 } else { 2 });
            assert!(bob
                .message_store
                .as_ref()
                .unwrap()
                .load_otpk_private(otpk_id)
                .unwrap()
                .is_none());
            let next = alice
                .try_encrypt_offline(bob.peer_id(), "after retry")
                .unwrap();
            assert!(bob
                .process_incoming_dm(&mut swarm, alice.peer_id(), &next)
                .is_applied());
        }
    }

    #[tokio::test]
    async fn send_commit_failure_rolls_back_and_ack_is_peer_request_bound() {
        let (a_dir, mut alice) = node().await;
        let (_b_dir, mut bob) = node().await;
        cache_prekey(&alice, &bob.identity);
        cache_prekey(&bob, &alice.identity);
        let otpk = bob.pop_one_otpk_bundle().unwrap();
        let otpk_id = otpk.id;
        cache_otpk(&mut alice, &bob.identity, otpk);
        let id = alice
            .message_store
            .as_ref()
            .unwrap()
            .queue_dm(
                &alice.peer_id().to_bytes(),
                &bob.peer_id().to_bytes(),
                b"durable",
                600,
            )
            .unwrap();
        let original = alice
            .message_store
            .as_ref()
            .unwrap()
            .outbox_get_for(&bob.peer_id().to_bytes())
            .unwrap();
        let expiry = alice
            .message_store
            .as_ref()
            .unwrap()
            .outbox_expires_at(id)
            .unwrap();
        let fault_db = rusqlite::Connection::open(a_dir.path().join("messages.db")).unwrap();
        fault_db.execute_batch("CREATE TRIGGER fail_send BEFORE INSERT ON ratchet_sessions BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        let mut swarm = alice.swarm.take().unwrap();
        assert!(alice
            .prepare_queued_dm(&mut swarm, bob.peer_id(), id, b"durable")
            .is_none());
        assert!(!alice.sessions.contains_key(&bob.peer_id()));
        assert_eq!(alice.cached_otpks[&bob.peer_id()].id, otpk_id);
        assert_eq!(
            alice
                .message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&bob.peer_id().to_bytes())
                .unwrap(),
            original
        );
        fault_db.execute_batch("DROP TRIGGER fail_send;").unwrap();
        drop(fault_db);
        let wire = alice
            .prepare_queued_dm(&mut swarm, bob.peer_id(), id, b"durable")
            .unwrap();
        let envelope = ProtocolMessage::from_bytes(&wire).unwrap();
        assert_eq!(envelope.timestamp + envelope.ttl, expiry);
        let config = alice.config.clone();
        let identity = alice.identity.clone();
        drop(alice);
        let profile_lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut alice = P2PNode::new(
            config,
            identity,
            [0; 32],
            DekSource::Ephemeral,
            profile_lock,
        )
        .await
        .unwrap();
        assert_eq!(
            alice
                .message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&bob.peer_id().to_bytes())
                .unwrap(),
            [(id, wire.clone(), true)]
        );
        let request = swarm
            .behaviour_mut()
            .request_response
            .send_request(&bob.peer_id(), DirectMessageRequest(wire.clone()));
        alice.inflight_dms.insert(request, (bob.peer_id(), id));
        alice.handle_direct_ack(
            Identity::generate().peer_id(),
            request,
            DirectMessageResponse::Applied,
        );
        assert!(alice.inflight_dms.contains_key(&request));
        alice.handle_direct_ack(bob.peer_id(), request, DirectMessageResponse::rejected());
        assert_eq!(
            alice
                .message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&bob.peer_id().to_bytes())
                .unwrap()
                .len(),
            1
        );
        let mut receiver_swarm = bob.swarm.take().unwrap();
        assert!(bob
            .process_incoming_dm(&mut receiver_swarm, alice.peer_id(), &wire)
            .is_applied());
        // Lose the response: retry the identical persisted wire, without another encryption.
        assert!(bob
            .process_incoming_dm(&mut receiver_swarm, alice.peer_id(), &wire)
            .is_applied());
        let retry = swarm
            .behaviour_mut()
            .request_response
            .send_request(&bob.peer_id(), DirectMessageRequest(wire));
        alice.inflight_dms.insert(retry, (bob.peer_id(), id));
        alice.handle_direct_ack(bob.peer_id(), request, DirectMessageResponse::Applied); // stale response from the earlier attempt
        assert_eq!(
            alice
                .message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&bob.peer_id().to_bytes())
                .unwrap()
                .len(),
            1
        );
        alice.handle_direct_ack(bob.peer_id(), retry, DirectMessageResponse::Applied);
        assert!(alice
            .message_store
            .as_ref()
            .unwrap()
            .outbox_get_for(&bob.peer_id().to_bytes())
            .unwrap()
            .is_empty());
        assert_eq!(
            bob.message_store
                .as_ref()
                .unwrap()
                .get_messages(&bob.peer_id().to_bytes())
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn legacy_protocol_negotiation_keeps_v8_outbox_pending() {
        let (_a_dir, mut alice) = node().await;
        let (_b_dir, mut bob) = node().await;
        cache_prekey(&alice, &bob.identity);
        let mut a_swarm = alice.swarm.take().unwrap();
        let mut b_swarm = bob.swarm.take().unwrap();
        b_swarm.behaviour_mut().request_response = request_response::cbor::Behaviour::new(
            [(
                libp2p::StreamProtocol::new("/ME55/direct-message/7.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default(),
        );
        let port = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } =
                    b_swarm.select_next_some().await
                {
                    if let Some(port) = address.iter().find_map(|p| match p {
                        libp2p::multiaddr::Protocol::Tcp(port) => Some(port),
                        _ => None,
                    }) {
                        break port;
                    }
                }
            }
        })
        .await
        .unwrap();
        a_swarm
            .dial(
                format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", port, bob.peer_id())
                    .parse::<Multiaddr>()
                    .unwrap(),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut sent = false;
            loop {
                if !sent && a_swarm.is_connected(&bob.peer_id()) {
                    alice.try_send_or_queue(&mut a_swarm, bob.peer_id(), "requires durable recipient".into()).unwrap();
                    sent = true;
                }
                tokio::select! {
                    event = a_swarm.select_next_some() => {
                        if let libp2p::swarm::SwarmEvent::Behaviour(event) = event {
                            let unsupported = matches!(&event,
                                crate::network::BehaviourEvent::RequestResponse(request_response::Event::OutboundFailure {
                                    error: request_response::OutboundFailure::UnsupportedProtocols, ..
                                }));
                            alice.handle_behaviour_event(&mut a_swarm, event).unwrap();
                            if unsupported { break; }
                        }
                    }
                    event = b_swarm.select_next_some() => {
                        if let libp2p::swarm::SwarmEvent::Behaviour(event) = event {
                            bob.handle_behaviour_event(&mut b_swarm, event).unwrap();
                        }
                    }
                }
            }
        }).await.expect("v3 peer did not reject v4 negotiation");
        let rows = alice
            .message_store
            .as_ref()
            .unwrap()
            .outbox_get_for(&bob.peer_id().to_bytes())
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].2);
        assert!(alice.inflight_dms.is_empty());
        assert!(bob
            .message_store
            .as_ref()
            .unwrap()
            .get_messages(&bob.peer_id().to_bytes())
            .unwrap()
            .is_empty());
    }
}

#[cfg(test)]
mod capability_tests {
    use super::*;
    use crate::core::identity::{SUITE_CLASSICAL, SUITE_OTPK, SUITE_PQ};

    #[test]
    fn matching_suites_and_fields_ok() {
        assert!(capability_consistent(
            SUITE_CLASSICAL | SUITE_OTPK | SUITE_PQ,
            true,
            true
        ));
        assert!(capability_consistent(SUITE_CLASSICAL, false, false));
        assert!(capability_consistent(
            SUITE_CLASSICAL | SUITE_PQ,
            false,
            true
        ));
    }

    #[test]
    fn stripped_field_detected() {
        // Bit set but field gone (the F13 strip) → inconsistent.
        assert!(!capability_consistent(
            SUITE_CLASSICAL | SUITE_PQ,
            false,
            false
        ));
        assert!(!capability_consistent(
            SUITE_CLASSICAL | SUITE_OTPK,
            false,
            false
        ));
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
        assert!(!verify_mailbox_ack_token(
            &rpid,
            &spid,
            5,
            b"drop-B-ciphertext",
            &sig
        ));
        // A different slot is rejected too.
        assert!(!verify_mailbox_ack_token(
            &rpid,
            &spid,
            6,
            b"drop-A-ciphertext",
            &sig
        ));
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
    fn same_identity_cannot_reset_index_by_changing_generation() {
        assert_eq!(skd_gate_decision(5, 5, 4, VP1, 3, VP1), SkdGate::Replay);
    }

    #[test]
    fn rotation_requires_fresh_identity_and_strict_generation_advance() {
        // A previously signed old key remains signed: identity difference
        // alone is not freshness. State loss must use explicit recovery.
        assert_eq!(skd_gate_decision(5, 5, 0, VP2, 9, VP1), SkdGate::Replay);
        assert_eq!(skd_gate_decision(5, 5, 1, VP2, 1, VP1), SkdGate::Replay);
        assert_eq!(skd_gate_decision(5, 5, 2, VP2, 1, VP1), SkdGate::Accept);
    }

    #[test]
    fn stale_epoch_rejected_regardless_of_chain() {
        // Epoch floor takes precedence over the chain decision.
        assert_eq!(
            skd_gate_decision(4, 5, 100, VP2, 0, &[]),
            SkdGate::StaleEpoch
        );
        assert_eq!(
            skd_gate_decision(4, 5, 100, VP1, 1, VP1),
            SkdGate::StaleEpoch
        );
    }
}

#[cfg(test)]
mod otpk_gate_tests {
    use super::*;

    /// A phone or a cheap laptop may need 20 ms and more for one wait, and the
    /// first start used to wait hundreds of times. Time is only printed: the
    /// number of waits is what this code decides.
    #[tokio::test]
    async fn the_first_start_does_not_wait_for_the_disk_hundreds_of_times() {
        use crate::storage::disk_meter;
        for delay in [Duration::ZERO, Duration::from_millis(20)] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = Config::with_profile("first-start-test")
                .with_data_dir(dir.path().into()).with_port(0);
            config.disable_mdns = true;
            config.use_default_bootstraps = false;
            config.bootstrap_nodes.clear();
            config.relay_addrs.clear();
            let identity = Identity::generate();
            let mut waits = Vec::new();
            for _ in 0..2 {
                let lock = ProfileLock::acquire(&config.data_dir).unwrap();
                let began = std::time::Instant::now();
                disk_meter::start(delay);
                let mut node = P2PNode::new(config.clone(), identity.clone(), [0; 32],
                    crate::crypto::keyring::DekSource::Ephemeral, lock).await.unwrap();
                let opened = (disk_meter::stop(), began.elapsed());
                disk_meter::start(delay);
                node.start().await.unwrap();
                let started = (disk_meter::stop(), began.elapsed());
                println!("disk waits with +{delay:?} each: open {opened:?}, start {started:?}");
                assert_eq!(node.message_store.as_ref().unwrap().unused_otpk_count().unwrap(), P2PNode::OTPK_POOL_TARGET);
                waits.push(opened.0 + started.0);
            }
            assert!(waits[0] > 0, "the meter saw nothing");
            assert!(waits[0] <= 12, "first start waited for the disk {} times", waits[0]);
            assert!(waits[1] <= 4, "an ordinary start waited for the disk {} times", waits[1]);
        }
    }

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

    #[test]
    fn sybil_gate_is_bounded_and_recovers_after_cooldown() {
        let mut recent = HashMap::new();
        for _ in 0..4096 {
            assert!(check_and_update_otpk_gate(&mut recent, PeerId::random(), 1000, 60));
        }
        let next = PeerId::random();
        assert!(!check_and_update_otpk_gate(&mut recent, next, 1001, 60));
        assert_eq!(recent.len(), 4096);
        assert!(check_and_update_otpk_gate(&mut recent, next, 1060, 60));
        assert_eq!(recent.len(), 1);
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

#[cfg(all(test, feature = "https-transport"))]
mod https_wss_node_tests {
    use super::*;
    use crate::crypto::keyring::DekSource;
    use crate::network::https_transport::DEFAULT_WSS_PATH;
    use crate::network::TransportPolicy;
    use libp2p::multiaddr::Protocol;
    use libp2p::swarm::SwarmEvent;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose,
    };

    fn lab_tls(host: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "ME55 HC04 Lab CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec![host.to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, host);
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .unwrap();
        (
            ca_cert.der().to_vec(),
            leaf.der().to_vec(),
            leaf_key.serialize_der(),
        )
    }

    async fn lab_node(
        dir: &std::path::Path,
        ca: Vec<u8>,
        cert: Vec<u8>,
        key: Vec<u8>,
    ) -> P2PNode {
        let config = Config {
            data_dir: dir.to_path_buf(),
            use_default_bootstraps: false,
            disable_mdns: true,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![ca],
            https_lab_server_cert_key: Some((cert, key)),
            listen_port: 0,
            ..Config::default()
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(
            config,
            Identity::generate(),
            [9u8; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        node
    }

    #[tokio::test]
    async fn two_p2p_nodes_establish_over_wss() {
        let a_dir = tempfile::tempdir().unwrap();
        let b_dir = tempfile::tempdir().unwrap();
        let (ca, cert, key) = lab_tls("localhost");
        let mut a = lab_node(a_dir.path(), ca.clone(), cert.clone(), key.clone()).await;
        let mut b = lab_node(b_dir.path(), ca, cert, key).await;
        let a_peer = a.peer_id();
        let mut swarm_a = a.swarm.take().unwrap();
        let mut swarm_b = b.swarm.take().unwrap();

        let a_listen = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm_a.select_next_some().await {
                    break address;
                }
            }
        })
        .await
        .expect("A NewListenAddr");
        let port = a_listen
            .iter()
            .find_map(|p| match p {
                Protocol::Tcp(p) => Some(p),
                _ => None,
            })
            .unwrap();
        let mut dial = Multiaddr::empty();
        dial.push(Protocol::Dns4("localhost".into()));
        dial.push(Protocol::Tcp(port));
        dial.push(Protocol::Wss(DEFAULT_WSS_PATH.into()));
        dial.push(Protocol::P2p(a_peer));
        b.authorize_manual_route(&dial).unwrap();
        swarm_b.dial(dial).unwrap();

        let mut ok = false;
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                tokio::select! {
                    ev = swarm_a.select_next_some() => {
                        if let SwarmEvent::ConnectionEstablished { peer_id, .. } = ev {
                            assert_eq!(peer_id, *swarm_b.local_peer_id());
                            ok = true;
                        }
                    }
                    ev = swarm_b.select_next_some() => {
                        match ev {
                            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                                assert_eq!(peer_id, a_peer);
                                ok = true;
                            }
                            SwarmEvent::OutgoingConnectionError { error, .. } => {
                                panic!("dial failed: {error}");
                            }
                            _ => {}
                        }
                    }
                }
                if ok {
                    break;
                }
            }
        })
        .await
        .expect("wss p2p connect");
    }
}
