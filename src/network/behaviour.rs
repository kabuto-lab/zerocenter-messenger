use libp2p::{
    dcutr, gossipsub, identify, kad, mdns,
    multiaddr::Protocol,
    ping, relay, request_response,
    swarm::{behaviour::toggle::Toggle, NetworkBehaviour},
    Multiaddr, PeerId, StreamProtocol,
};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use crate::core::Identity;

/// Request-Response protocol for direct messaging
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectMessageRequest(pub Vec<u8>);

/// v5 distinguishes a durable dependency wait from an application commit.
/// Only Applied retires the sender's immutable outbox bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectMessageResponse {
    Applied,
    Deferred { retry_after: u32 },
    Rejected { reason: RejectionReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    InvalidContent,
    Expired,
    NotAuthorized,
    HistoryKeyUnavailable,
    SessionReplaced,
    ExpiredPrekey,
    UnknownPrekeyGeneration,
    ProtocolUpgrade,
    PqRequired,
    PqInvalidCiphertext,
    PqSessionUpgradeRequired,
    RetryLater,
}

impl DirectMessageResponse {
    pub fn is_applied(&self) -> bool {
        matches!(self, Self::Applied)
    }
    pub fn is_durable(&self) -> bool {
        matches!(self, Self::Applied | Self::Deferred { .. })
    }
    pub fn rejected() -> Self {
        Self::Rejected {
            reason: RejectionReason::RetryLater,
        }
    }
}

/// Request the responder's signed X25519 prekey. The request carries no
/// data — the responder already knows which prekey is "theirs".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrekeyRequest;

/// Signed prekey bundle returned by the responder. The Ed25519 signature
/// is over `prekey_signing_bytes(x25519_public)` (see core::identity) and
/// must be verified against the responder's PeerId-embedded Ed25519 pubkey
/// before the prekey is trusted.
///
/// Optionally also carries a **one-time prekey** (OTPK) bundle. When
/// present, the initiator uses the 3-DH variant of X3DH (additional
/// DH between initiator's ephemeral and this OTPK) for stronger forward
/// secrecy on the very first message. Each OTPK is consumed by the
/// responder after a single successful handshake.
///
/// Phase 2 PQ-X3DH adds an optional `pq_prekey` field carrying the
/// responder's signed ML-KEM-768 encapsulation key. When both peers
/// have populated it, the initial X3DH is **hybrid**: classical X25519
/// DH outputs are combined with the ML-KEM shared secret via HKDF,
/// secure as long as either primitive is unbroken. Old responders
/// without this field downgrade cleanly to pure classical X25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrekeyResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prekey: Option<crate::protocol::prekey::SignedPrekeyRef>,
    pub x25519_public: [u8; 32],
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],

    /// Optional OTPK bundle. Old responders (pre-3.5) omit this; old
    /// initiators ignore it (default-None on deserialize).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otpk: Option<OneTimePrekey>,

    /// Optional Phase 2 PQ prekey. When present, the initiator
    /// encapsulates against this ML-KEM-768 public key and feeds the
    /// resulting shared secret into the X3DH HKDF for hybrid security.
    /// Pre-Phase-2 peers omit this; the initiator falls back to pure
    /// X25519 X3DH (existing wire path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_prekey: Option<MlKemPrekey>,

    /// WP-W (F13/F17): the suite bits the responder asserts — exactly which
    /// prekey kinds (classical/otpk/pq) it is offering. 0 = legacy/pre-WP-W
    /// peer that sends no capability assertion. `#[serde(default)]` for wire
    /// compatibility with old peers.
    #[serde(default)]
    pub suites: u32,

    /// WP-W (F13/F17): Ed25519 signature over `prekey_capability_signing_bytes`
    /// (binds `suites` + the offered field bytes), so a MITM/old-responder strip
    /// of `otpk`/`pq_prekey` is DETECTABLE — the initiator recomputes the bytes
    /// from what it received and the signature fails to verify on a strip.
    /// `None` = unsigned legacy peer.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::serde_opt_arr64"
    )]
    pub capability_sig: Option<[u8; 64]>,
}

/// Phase 2 PQ prekey bundle. `ek` is the raw 1184-byte ML-KEM-768
/// encapsulation key; `signature` is an Ed25519 signature over
/// `ml_kem_prekey_signing_bytes(ek)` made by the responder's
/// long-term identity key. The initiator MUST verify the signature
/// against the responder's PeerId-embedded Ed25519 pubkey before
/// encapsulating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlKemPrekey {
    /// Raw 1184-byte ML-KEM-768 encapsulation key.
    pub ek: Vec<u8>,
    /// Ed25519 signature over `ML_KEM_PREKEY_SIG_DOMAIN || ek`.
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}

/// One-time prekey bundle. `id` is the responder's local row id — the
/// initiator echoes it back in the first message header so the responder
/// can look up the matching private bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimePrekey {
    pub id: i64,
    pub x25519_public: [u8; 32],
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}

/// Combined network behaviour for the P2P node
#[derive(NetworkBehaviour)]
pub struct Behaviour {
    /// Kademlia DHT for peer discovery and content routing
    pub kademlia: kad::Behaviour<kad::store::MemoryStore>,

    /// Gossipsub for pubsub messaging
    pub gossipsub: gossipsub::Behaviour,

    /// mDNS for local network discovery. `Toggle<>` so it can be
    /// disabled via `--no-mdns` (handy when testing two instances on
    /// the same machine and you want them to go through the public
    /// bootstrap instead of finding each other instantly via the
    /// loopback multicast).
    pub mdns: Toggle<mdns::tokio::Behaviour>,

    /// Identify protocol for peer information exchange
    pub identify_behaviour: super::public_identify::PublicIdentify,

    /// Request-Response for direct messaging
    pub request_response:
        request_response::cbor::Behaviour<DirectMessageRequest, DirectMessageResponse>,

    /// Request-Response for fetching peer prekeys. Kept on a separate
    /// protocol from DMs so a peer that only wants to look up keys doesn't
    /// have to advertise full DM support, and so the two flows can evolve
    /// their wire formats independently.
    pub prekey: request_response::cbor::Behaviour<PrekeyRequest, PrekeyResponse>,

    pub group_recovery: request_response::Behaviour<super::group_recovery::RecoveryCodec>,
    pub session_repair: request_response::Behaviour<super::session_repair::RepairCodec>,
    pub mailbox: request_response::Behaviour<super::mailbox_codec::MailboxCodec>,
    /// Voice parts. Advertising it is the proof that this client accepts voice.
    /// Off only in tests, see `Config::voice_lab_disabled`.
    pub voice: Toggle<super::voice::VoiceBehaviour>,

    /// Circuit-relay v2 client. Lets this peer dial others through a
    /// relay node when both ends are behind NAT. Constructed externally
    /// via `relay::client::new(peer_id)` and passed into
    /// [`Behaviour::new`] because the relay-client transport and
    /// behaviour are conceptually one component.
    pub relay_client: relay::client::Behaviour,

    /// Circuit-relay v2 server. Toggled on per `--relay-server`. NAT'd
    /// nodes leave it off (they couldn't actually serve traffic);
    /// public-IP nodes turn it on so they can act as relays for others.
    pub relay_server: Toggle<relay::Behaviour>,

    /// Direct Connection Upgrade through Relay — hole-punching on top
    /// of an existing relay connection. After the initial circuit
    /// connect succeeds, both peers attempt to coordinate a direct
    /// TCP connection so the relay can drop out of the path.
    pub dcutr: Toggle<dcutr::Behaviour>,

    /// Keep-alive ping. Carrier CGNAT / idle firewalls drop silent TCP
    /// in ~30–90s; without this the phone flaps off the relay every
    /// minute even when `idle_connection_timeout` is hours, and
    /// circuit reservations die before a DM can land.
    pub ping: Toggle<ping::Behaviour>,
    /// The same ping at random moments, instead of `ping`, see `jitter_ping`.
    pub jitter_ping: Toggle<super::jitter_ping::Behaviour>,
    /// Only a name in Identify: the proof that this client accepts the formats of
    /// `protocol::metadata`. Off unless `Config::metadata.accept`.
    pub metadata: Toggle<request_response::cbor::Behaviour<(), ()>>,
}

/// The offline RPC, for a node and for the connection of an alias.
pub(crate) fn mailbox_behaviour(
) -> request_response::Behaviour<super::mailbox_codec::MailboxCodec> {
    request_response::Behaviour::with_codec(
        super::mailbox_codec::MailboxCodec::default(),
        [(
            StreamProtocol::new("/ME55/mailbox/1.0.0"),
            request_response::ProtocolSupport::Full,
        )],
        // A 120 KiB voice record needs more than 15 s on a slow uplink.
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(60))
            .with_max_concurrent_streams(16),
    )
}

impl Behaviour {
    /// Create a new network behaviour.
    ///
    /// `relay_client` comes from `libp2p::relay::client::new(peer_id)`
    /// — its companion relay-client transport must be spliced into the
    /// swarm's transport stack via `OrTransport` (or libp2p's
    /// `SwarmBuilder::with_relay_client`). `enable_relay_server`
    /// flips on the relay-server behaviour (only set this on nodes
    /// with a publicly reachable address).
    pub fn new(
        identity: &Identity,
        relay_client: relay::client::Behaviour,
        enable_relay_server: bool,
        disable_mdns: bool,
        relay_only: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let peer_id = identity.peer_id();
        let keypair = identity.keypair().clone();

        // Kademlia configuration
        let mut kademlia_config = kad::Config::default();
        kademlia_config.set_protocol_names(vec![StreamProtocol::new("/ME55/kad/1.0.0")]);

        let kademlia = kad::Behaviour::with_config(
            peer_id,
            kad::store::MemoryStore::new(peer_id),
            kademlia_config,
        );

        // Gossipsub configuration
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_interval(Duration::from_secs(10))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .message_id_fn(|msg| {
                // Custom message ID based on content
                let mut hasher = DefaultHasher::new();
                msg.data.hash(&mut hasher);
                gossipsub::MessageId::from(hasher.finish().to_string())
            })
            .build()
            .expect("Valid Gossipsub config");

        let mut gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(keypair),
            gossipsub_config,
        )
        .expect("Valid Gossipsub parameters");

        // Subscribe to global topic
        let global_topic = gossipsub::IdentTopic::new("/ME55/global");
        gossipsub.subscribe(&global_topic)?;

        // mDNS configuration — wrapped in Toggle so callers can flip
        // it off via `--no-mdns`. When disabled, the node skips
        // loopback/LAN multicast discovery entirely and relies on
        // Kademlia (bootstrap + DHT) for finding peers.
        let mdns: Toggle<mdns::tokio::Behaviour> = if disable_mdns || relay_only {
            None.into()
        } else {
            Some(mdns::tokio::Behaviour::new(
                mdns::Config::default(),
                peer_id,
            )?)
            .into()
        };

        // Identify configuration
        let public_key = identity.keypair().public();
        let identify_behaviour =
            super::public_identify::PublicIdentify::new(identify::Behaviour::new(
                identify::Config::new("/ME55/1.0.0".to_string(), public_key)
                    .with_agent_version(format!("ME55/{}", env!("CARGO_PKG_VERSION"))),
            ));

        // Request-Response configuration for direct messaging
        let request_response_config = request_response::Config::default();
        // Version 5 adds deferred ACKs, recovery and epoch-bound group messages.
        // No v4 fallback; old prepared group messages require explicit resend.
        let request_response = request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/ME55/direct-message/8.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            request_response_config.clone(),
        );

        let group_recovery = request_response::Behaviour::with_codec(
            super::group_recovery::RecoveryCodec,
            [(
                StreamProtocol::new("/ME55/group-recovery/1.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(15))
                .with_max_concurrent_streams(16),
        );

        let session_repair = request_response::Behaviour::with_codec(
            super::session_repair::RepairCodec,
            [(
                StreamProtocol::new("/ME55/session-repair/3.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(15))
                .with_max_concurrent_streams(16),
        );

        let mailbox = mailbox_behaviour();

        // Separate request-response instance for the prekey-fetch protocol.
        let prekey = request_response::cbor::Behaviour::new(
            [(
                StreamProtocol::new("/ME55/prekey/2.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            request_response_config,
        );

        // Relay server is a per-node opt-in. The Toggle wrapper lets us
        // keep the same Behaviour struct shape for both relay-server and
        // pure-client deployments.
        let relay_server: Toggle<relay::Behaviour> = if enable_relay_server {
            // F30 (WP-N): a public relay is INHERENTLY open — there is no
            // per-peer ACL that doesn't break the legitimate M3 path (see
            // WP-N-SPEC §1 reframe). So bound amplification/abuse instead:
            // Explicit byte/duration caps and per-peer/global quotas.
            let relay_config = relay_server_config(None);
            Some(relay::Behaviour::new(peer_id, relay_config)).into()
        } else {
            None.into()
        };

        // DCUtR — symmetric, both client and server roles share the same
        // behaviour type. Cheap to always include.
        let dcutr = (!relay_only).then(|| dcutr::Behaviour::new(peer_id)).into();

        // Ping every 15s (libp2p default) so NAT mappings to the relay
        // stay warm. Failure is logged by the event handler; we do not
        // tear down on a single lost ping.
        let ping = Some(ping::Behaviour::new(ping::Config::new())).into();

        Ok(Self {
            kademlia,
            gossipsub,
            mdns,
            identify_behaviour,
            request_response,
            prekey,
            group_recovery,
            session_repair,
            mailbox,
            jitter_ping: None.into(),
            metadata: None.into(),
            voice: Some(super::voice::behaviour()).into(),
            relay_client,
            relay_server,
            dcutr,
            ping,
        })
    }

    /// Apply before the swarm is built. The default changes nothing.
    pub fn with_metadata(mut self, privacy: crate::core::MetadataPrivacy) -> Self {
        if privacy.jitter {
            self.ping = None.into();
            self.jitter_ping = Some(super::jitter_ping::Behaviour::default()).into();
        }
        if privacy.accept {
            self.metadata = Some(request_response::cbor::Behaviour::new(
                [(
                    StreamProtocol::new(crate::protocol::metadata::METADATA_PROTOCOL),
                    request_response::ProtocolSupport::Inbound,
                )],
                request_response::Config::default().with_max_concurrent_streams(1),
            ))
            .into();
        }
        self
    }

    /// Configure a freshly constructed server before the swarm is polled.
    /// Only the explicitly configured loopback WS backend uses edge IP limits;
    /// Noise peer, global reservation/circuit, byte and duration limits remain.
    pub fn with_loopback_ingress_quotas(
        mut self,
        local_peer_id: PeerId,
        ingress: &Multiaddr,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let exemption = LoopbackIngress::parse(ingress)?;
        if self.relay_server.as_ref().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "loopback ingress quotas require relay-server mode",
            )
            .into());
        }
        self.relay_server = Some(relay::Behaviour::new(
            local_peer_id,
            relay_server_config(Some(&exemption)),
        ))
        .into();
        self.identify_behaviour.hide_listen_addresses();
        Ok(self)
    }
}

#[derive(Clone)]
struct LoopbackIngress {
    ip: IpAddr,
    path: String,
}

impl LoopbackIngress {
    fn parse(addr: &Multiaddr) -> std::io::Result<Self> {
        let parts: Vec<_> = addr.iter().collect();
        let ip = match parts.first() {
            Some(Protocol::Ip4(ip)) => IpAddr::V4(*ip),
            Some(Protocol::Ip6(ip)) => IpAddr::V6(*ip),
            _ => return Err(Self::invalid()),
        };
        match parts.as_slice() {
            [_, Protocol::Tcp(port), Protocol::Ws(path)]
                if ip.is_loopback() && *port != 0 && path.starts_with('/') =>
            {
                Ok(Self {
                    ip,
                    path: path.to_string(),
                })
            }
            _ => Err(Self::invalid()),
        }
    }

    fn invalid() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ingress must be an explicit loopback IP/TCP(nonzero)/WS(path) address",
        )
    }

    fn matches(&self, addr: &Multiaddr) -> bool {
        let parts: Vec<_> = addr.iter().collect();
        // libp2p-websocket appends the local listener's WS path to the remote
        // socket address. This distinguishes proxy ingress from raw loopback.
        // The TCP port here is the proxy's ephemeral source port, not its target.
        match parts.as_slice() {
            [Protocol::Ip4(ip), Protocol::Tcp(_), Protocol::Ws(path)] => {
                self.ip == IpAddr::V4(*ip) && path.as_ref() == self.path
            }
            [Protocol::Ip6(ip), Protocol::Tcp(_), Protocol::Ws(path)] => {
                self.ip == IpAddr::V6(*ip) && path.as_ref() == self.path
            }
            _ => false,
        }
    }
}

fn exempt_proxy_ip(
    mut limiter: Box<dyn relay::RateLimiter>,
    ingress: Option<&LoopbackIngress>,
) -> Box<dyn relay::RateLimiter> {
    let Some(ingress) = ingress.cloned() else {
        return limiter;
    };
    Box::new(move |peer, addr: &Multiaddr, now| {
        ingress.matches(addr) || limiter.try_next(peer, addr, now)
    })
}

fn relay_server_config(ingress: Option<&LoopbackIngress>) -> relay::Config {
    // Keep the locked upstream token buckets exactly: peer burst 30/refill 120s,
    // IP burst 60/refill 60s. Build IP buckets separately so only they are wrapped;
    // never depend on private/default limiter ordering or exempt peer limits.
    let per_peer = NonZeroU32::new(30).unwrap();
    let per_ip = NonZeroU32::new(60).unwrap();
    let mut ip_buckets = relay::Config {
        reservation_rate_limiters: Vec::new(),
        circuit_src_rate_limiters: Vec::new(),
        ..relay::Config::default()
    }
    .reservation_rate_per_ip(per_ip, Duration::from_secs(60))
    .circuit_src_per_ip(per_ip, Duration::from_secs(60));
    let mut config = relay::Config {
        max_circuit_bytes: 512 * 1024,
        // Slow hybrid/prekey round trips retain the existing one-hour circuit.
        max_circuit_duration: Duration::from_secs(3600),
        // Locked 0.17.2 checks existing_count > limit before insertion:
        // configured 1 permits two reservations; the third is denied.
        max_reservations_per_peer: 1,
        max_circuits_per_peer: 4,
        max_reservations: 128,
        max_circuits: 16,
        reservation_rate_limiters: Vec::new(),
        circuit_src_rate_limiters: Vec::new(),
        ..relay::Config::default()
    }
    .reservation_rate_per_peer(per_peer, Duration::from_secs(120))
    .circuit_src_per_peer(per_peer, Duration::from_secs(120));
    config.reservation_rate_limiters.push(exempt_proxy_ip(
        ip_buckets
            .reservation_rate_limiters
            .pop()
            .expect("one IP bucket"),
        ingress,
    ));
    config.circuit_src_rate_limiters.push(exempt_proxy_ip(
        ip_buckets
            .circuit_src_rate_limiters
            .pop()
            .expect("one IP bucket"),
        ingress,
    ));
    config
}

#[cfg(test)]
mod ingress_quota_tests {
    use super::*;

    fn backend() -> Multiaddr {
        Multiaddr::empty()
            .with(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST))
            .with(Protocol::Tcp(4101))
            .with(Protocol::Ws("/me55/transport/v1".into()))
    }

    fn admitted(
        config: &mut relay::Config,
        circuit: bool,
        peers: &[PeerId],
        addr: &Multiaddr,
    ) -> usize {
        let now = std::time::Instant::now();
        let buckets = if circuit {
            &mut config.circuit_src_rate_limiters
        } else {
            &mut config.reservation_rate_limiters
        };
        peers
            .iter()
            .filter(|peer| buckets.iter_mut().all(|b| b.try_next(**peer, addr, now)))
            .count()
    }

    #[test]
    fn ingress_relieves_only_exact_proxy_ip_aggregation_and_keeps_all_caps() {
        let addr = backend();
        let ingress = LoopbackIngress::parse(&addr).unwrap();
        let peers: Vec<_> = (0..61).map(|_| PeerId::random()).collect();
        for circuit in [false, true] {
            assert_eq!(
                admitted(&mut relay_server_config(None), circuit, &peers, &addr),
                60
            );
            assert_eq!(
                admitted(
                    &mut relay_server_config(Some(&ingress)),
                    circuit,
                    &peers,
                    &addr
                ),
                61
            );
            let mut protected = relay_server_config(Some(&ingress));
            assert_eq!(
                admitted(&mut protected, circuit, &vec![PeerId::random(); 31], &addr),
                30
            );
            assert_eq!(
                admitted(&mut protected, circuit, &[PeerId::random()], &addr),
                1
            );
            for other in [
                "/ip4/127.0.0.1/tcp/4101",
                "/ip4/127.0.0.1/tcp/4101/ws",
                "/ip4/127.0.0.1/tcp/4101/wss",
                "/ip4/127.0.0.2/tcp/4101/ws",
                "/ip4/192.0.2.1/tcp/4101/ws",
                "/ip6/::1/tcp/4101/ws",
            ] {
                assert_eq!(
                    admitted(
                        &mut relay_server_config(Some(&ingress)),
                        circuit,
                        &peers,
                        &other.parse().unwrap()
                    ),
                    60
                );
            }
        }
        let a = relay_server_config(None);
        let b = relay_server_config(Some(&ingress));
        assert_eq!((b.max_reservations, b.max_reservations_per_peer), (128, 1));
        assert_eq!((b.max_circuits, b.max_circuits_per_peer), (16, 4));
        assert_eq!(b.max_circuit_bytes, 512 * 1024);
        assert_eq!(b.max_circuit_duration, Duration::from_secs(3600));
        assert_eq!(a.reservation_duration, b.reservation_duration);
        assert_eq!(b.reservation_rate_limiters.len(), 2);
        assert_eq!(b.circuit_src_rate_limiters.len(), 2);
    }

    #[test]
    fn ingress_quota_exemption_requires_an_explicit_loopback_ws_listener() {
        for addr in [
            "/ip4/0.0.0.0/tcp/4101/ws",
            "/ip4/192.0.2.1/tcp/4101/ws",
            "/ip4/127.0.0.1/tcp/0/ws",
            "/ip4/127.0.0.1/tcp/4101/wss",
            "/dns4/localhost/tcp/4101/ws",
            "/ip4/127.0.0.1/tcp/4101",
        ] {
            assert!(LoopbackIngress::parse(&addr.parse().unwrap()).is_err());
        }
        let ipv6: Multiaddr = "/ip6/::1/tcp/4101/ws".parse().unwrap();
        assert!(LoopbackIngress::parse(&ipv6).unwrap().matches(&ipv6));
    }
}
