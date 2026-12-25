use crate::network::TransportPolicy;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Shared desktop/mobile fallback. Reachability is recovered at runtime;
/// this address is not a claim of operator availability or bootstrap trust.
/// The same list names the default mailbox keepers. With one entry there is one
/// stored copy of an offline message, not two: while that keeper is down,
/// messages wait in the sender's outbox.
pub const DEFAULT_RELAYS: &[&str] = &[
    "/ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1",
];

/// R4, `plans/RELEASE_100/reports/R4_ADR.md`. With [`MetadataPrivacy::OFF`]
/// behaviour and wire bytes are those of the previous release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetadataPrivacy {
    /// Understand the new formats and say so. Ship this before any sender.
    pub accept: bool,
    /// Publish texts at keepers under a one-time alias to peers that accept it.
    pub sealed_mailbox: bool,
    /// Send texts and group messages in a few fixed sizes.
    pub padding: bool,
    /// Random pings and polls instead of exact periods. Local, no peer support.
    pub jitter: bool,
}

/// Whether texts leave in fixed sizes by default. Every client of this release
/// reads them already, so this one word is all there is to change. It waits for
/// an outside review of the new message kind (5), which R4 asked for, or for the
/// owner's decision to go without.
const SEND_PADDED_BY_DEFAULT: bool = false;

/// The owner's decision for 1.0.0. Aliases at keepers wait for a second server;
/// until then this release only understands them.
impl Default for MetadataPrivacy {
    fn default() -> Self {
        Self {
            accept: true,
            padding: SEND_PADDED_BY_DEFAULT,
            jitter: true,
            ..Self::OFF
        }
    }
}

impl MetadataPrivacy {
    pub const OFF: Self = Self {
        accept: false,
        sealed_mailbox: false,
        padding: false,
        jitter: false,
    };
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.accept || !(self.sealed_mailbox || self.padding),
            "metadata privacy: sending requires accept"
        );
        Ok(())
    }
}

impl std::str::FromStr for MetadataPrivacy {
    type Err = anyhow::Error;
    /// Exactly what is listed: `accept`, `sealed-mailbox`, `padding`, `jitter`,
    /// separated by commas, or `all`, or `off`.
    fn from_str(list: &str) -> anyhow::Result<Self> {
        let mut out = Self::OFF;
        if list.trim() == "off" {
            return Ok(out);
        }
        for name in list.split(',').map(str::trim) {
            match name {
                "accept" => out.accept = true,
                "sealed-mailbox" => out.sealed_mailbox = true,
                "padding" => out.padding = true,
                "jitter" => out.jitter = true,
                "all" => {
                    out = Self {
                        accept: true,
                        sealed_mailbox: true,
                        padding: true,
                        jitter: true,
                    }
                }
                _ => anyhow::bail!("unknown metadata privacy option {name:?}"),
            }
        }
        out.validate()?;
        Ok(out)
    }
}

/// Configuration for a ME55 node
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    /// Profile name (e.g., "alice", "bob")
    pub profile: String,

    /// Data directory for this profile
    pub data_dir: PathBuf,

    /// Port to listen on (0 = random)
    pub listen_port: u16,

    /// Bootstrap nodes to connect to
    pub bootstrap_nodes: Vec<String>,

    /// Optional 32-byte obfuscation key. When set, the TCP transport
    /// will be wrapped with `ScrambleStream` (Phase 4b — wiring pending).
    /// Both peers in a conversation must share this key out of band.
    pub obfs_key: Option<[u8; 32]>,

    /// Optional inter-arrival-time jitter cap, in milliseconds. Only
    /// effective when `obfs_key` is also set; the ScrambleStream waits
    /// `uniform(0..=obfs_jitter_ms)` ms before emitting each new frame.
    pub obfs_jitter_ms: Option<u32>,

    /// Circuit-relay multiaddrs to dial on startup. Each address must
    /// include a `/p2p/<PeerId>` suffix — the relay-server's PeerId.
    /// After a successful dial the node will `listen_on(addr/p2p-circuit)`
    /// so peers behind NAT can reach it through the relay. Combine with
    /// `bootstrap_nodes` so the same VPS-hosted node can serve both
    /// roles (DHT bootstrap + circuit relay).
    pub relay_addrs: Vec<String>,

    /// Diagnostics/private deployments: suppress mDNS, direct Identify address
    /// learning and DCUtR upgrades. Explicit bootstrap/connect addresses are
    /// still operator-controlled; use an isolated config to test only circuits.
    #[serde(default)]
    pub relay_only: bool,

    /// Run this node as a relay server. Public-IP / port-forwarded nodes
    /// set this to `true` so NAT'd peers can use them as relays for
    /// reaching each other. NAT'd peers themselves leave this `false`
    /// (they'd just be advertising a relay they can't actually serve).
    pub enable_relay_server: bool,
    /// Explicit durable storage service; ordinary clients never enable it.
    #[serde(default)]
    pub enable_mailbox_keeper: bool,
    /// Explicitly trusted mailbox peers. Empty uses the public fallback keepers
    /// only with default bootstrap enabled; PEX never supplies keeper authority.
    #[serde(default)]
    pub mailbox_keepers: Vec<String>,

    /// Whether to merge the hardcoded fallback bootstrap list
    /// ([`crate::network::bootstrap::DEFAULT_BOOTSTRAPS`]) into the
    /// effective bootstrap set on startup. On by default — this is the
    /// "install and works" path. Off when the user passed
    /// `--no-default-bootstrap` (e.g. private deployments, isolated
    /// test networks, or distrust of the shipped defaults).
    pub use_default_bootstraps: bool,

    /// Phase 3 deniable DMs. When true, outgoing 1:1 DMs use
    /// `new_direct_deniable` / `new_sealed_deniable` — empty
    /// per-message Ed25519 signature, authenticity carried by the
    /// downstream ratchet AEAD. Off by default for wire-compatibility
    /// with peers still on the legacy signed path.
    pub deniable_dm: bool,

    /// Metadata protection, off until the owner decides.
    #[serde(default)]
    pub metadata: MetadataPrivacy,

    /// Disable mDNS loopback/LAN discovery. Off (mDNS enabled) by
    /// default. Useful for testing the public-bootstrap path with two
    /// instances on the same machine — otherwise they'd find each
    /// other instantly via 224.0.0.251 multicast and the bootstrap
    /// path would never be exercised.
    pub disable_mdns: bool,

    /// Require proven hybrid establishment on every application path (default).
    /// Explicit false allows classical only for peers without a PQ pin.
    /// Changing this setting never relabels a persisted session.
    #[serde(default = "mandatory_pq_default")]
    pub pq_mandatory: bool,

    /// F35 (WP-N): enforce the signed manifest's `min_client_version`. When true,
    /// a client below the floor REFUSES to use that manifest's bootstraps (it
    /// still warns either way). Off by default = warn-only.
    pub enforce_min_version: bool,

    /// Outer transport policy (HC03). A missing persisted value defaults to Legacy.
    /// Unknown values are rejected by serde instead of weakening policy.
    #[serde(default)]
    pub transport_policy: TransportPolicy,

    /// Lab-only: allow WSS dial/listen on ports other than 443 under HttpsOnly.
    /// Not accepted from persisted/JSON Config (HC12-01/02); set only in-process.
    #[serde(default, skip_serializing, skip_deserializing)]
    pub https_lab_ports: bool,

    /// Lab-only: behave like a client from before voice messages. Never
    /// deserialized; set only in-process by tests.
    #[serde(default, skip_serializing, skip_deserializing)]
    pub voice_lab_disabled: bool,

    /// Lab-only extra TLS trust anchors (DER certificates). Empty → WebPKI roots.
    /// Never deserialized from Config JSON (HC12-02).
    #[serde(default, skip_serializing, skip_deserializing)]
    pub https_lab_trust_ders: Vec<Vec<u8>>,

    /// Lab-only WSS server certificate DER + PKCS#8 key DER for local listen.
    /// Never deserialized from Config JSON (HC12-02).
    #[serde(default, skip_serializing, skip_deserializing)]
    pub https_lab_server_cert_key: Option<(Vec<u8>, Vec<u8>)>,

    /// Explicit same-process loopback WS listener for a local HTTPS reverse proxy.
    /// Requires the https-transport feature and relay-server role. Never advertised.
    #[serde(default)]
    pub https_ingress_listen: Option<String>,

    /// Operator-supplied public WSS addresses of this node (including its PeerId).
    #[serde(default)]
    pub https_external_addrs: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profile: "default".to_string(),
            data_dir: PathBuf::from("./data"),
            listen_port: 0, // Random port
            bootstrap_nodes: vec![],
            obfs_key: None,
            obfs_jitter_ms: None,
            relay_addrs: vec![],
            relay_only: false,
            enable_relay_server: false,
            enable_mailbox_keeper: false,
            mailbox_keepers: vec![],
            use_default_bootstraps: true,
            deniable_dm: false,
            metadata: MetadataPrivacy::default(),
            disable_mdns: false,
            pq_mandatory: true,
            enforce_min_version: false,
            transport_policy: TransportPolicy::Legacy,
            https_lab_ports: false,
            voice_lab_disabled: false,
            https_lab_trust_ders: Vec::new(),
            https_lab_server_cert_key: None,
            https_ingress_listen: None,
            https_external_addrs: Vec::new(),
        }
    }
}

fn mandatory_pq_default() -> bool {
    true
}

impl Config {
    /// Validate the explicitly privileged proxy backend without opening a socket.
    pub fn validated_https_ingress(&self) -> anyhow::Result<Option<libp2p::Multiaddr>> {
        use libp2p::multiaddr::Protocol;
        anyhow::ensure!(self.https_external_addrs.len() <= 16, "too many HTTPS external addresses");
        let Some(value) = &self.https_ingress_listen else {
            anyhow::ensure!(self.https_external_addrs.is_empty(), "HTTPS external addresses require an explicit ingress listener");
            return Ok(None);
        };
        anyhow::ensure!(cfg!(feature = "https-transport"), "HTTPS ingress requires https-transport feature");
        anyhow::ensure!(self.enable_relay_server, "HTTPS ingress requires relay-server role");
        anyhow::ensure!(value.len() <= 1024, "ingress address too long");
        let address: libp2p::Multiaddr = value.parse()?;
        let parts: Vec<_> = address.iter().collect();
        let path = match parts.as_slice() {
            [Protocol::Ip4(ip), Protocol::Tcp(port), Protocol::Ws(path)]
                if ip.is_loopback() && *port != 0 => path,
            [Protocol::Ip6(ip), Protocol::Tcp(port), Protocol::Ws(path)]
                if ip.is_loopback() && *port != 0 => path,
            _ => anyhow::bail!("ingress must be an explicit loopback IP/TCP/nonzero-port/WS listener"),
        };
        anyhow::ensure!(crate::network::admission::valid_ws_path(path), "noncanonical ingress path");
        anyhow::ensure!(!self.https_external_addrs.is_empty(), "ingress requires public WSS advertisement");
        for value in &self.https_external_addrs {
            anyhow::ensure!(value.len() <= 1024, "external address too long");
            let external: libp2p::Multiaddr = value.parse()?;
            crate::network::admission::admit_dial(
                TransportPolicy::HttpsOnly, &external,
                crate::network::admission::AdmitOpts {
                    allow_non_443: self.https_lab_ports,
                    privileged_ingress: false,
                },
            )?;
            match crate::network::admission::classify(&external) {
                crate::network::admission::AddrClass::Wss { host, peer: Some(_), .. } => {
                    // A reverse proxy may rewrite several public aliases to
                    // one loopback backend. Admission above still validates
                    // the full canonical public route; node startup pins PeerId.
                    let host = host.to_ascii_lowercase();
                    anyhow::ensure!(self.https_lab_ports || (host != "localhost" && !host.ends_with(".localhost")), "localhost advertisement is lab-only");
                }
                _ => anyhow::bail!("external address must be direct WSS with this node's PeerId"),
            }
        }
        Ok(Some(address))
    }

    /// Remove revoked identities from explicitly configured routes (command line
    /// or saved settings) and return what was removed, so the caller can say so.
    /// A list that becomes empty falls back to normal discovery, if enabled.
    pub fn remove_revoked_peers(&mut self) -> Vec<String> {
        let mut removed = Vec::new();
        for list in [&mut self.bootstrap_nodes, &mut self.relay_addrs, &mut self.mailbox_keepers] {
            list.retain(|value| {
                // Malformed values are reported by their own validation later.
                let revoked = value.parse().is_ok_and(|address| {
                    crate::network::bootstrap::revocation::ensure_address_allowed(&address).is_err()
                });
                if revoked && !removed.contains(value) {
                    removed.push(value.clone());
                }
                !revoked
            });
        }
        removed
    }

    /// A public server does not keep connections nobody uses. A reservation, a
    /// circuit and the polls of a mailbox count as use.
    pub(crate) fn idle_connection_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(if self.enable_relay_server || self.enable_mailbox_keeper {
            10 * 60
        } else {
            24 * 3600
        })
    }

    pub fn effective_mailbox_keepers(&self) -> Vec<String> {
        if !self.mailbox_keepers.is_empty() {
            self.mailbox_keepers.clone()
        } else if self.use_default_bootstraps && !self.enable_relay_server
            && !self.transport_policy.rejects_raw_p2p() {
            DEFAULT_RELAYS.iter().map(|s| (*s).to_owned()).collect()
        } else {
            Vec::new()
        }
    }
    pub fn effective_relays(&self) -> Vec<String> {
        if !self.relay_addrs.is_empty() {
            self.relay_addrs.clone()
        } else if self.use_default_bootstraps && !self.enable_relay_server
            && !self.transport_policy.rejects_raw_p2p() {
            DEFAULT_RELAYS.iter().map(|s| (*s).to_owned()).collect()
        } else {
            Vec::new()
        }
    }

    /// Create a new config with the given profile
    pub fn with_profile(profile: impl Into<String>) -> Self {
        Self {
            profile: profile.into(),
            ..Default::default()
        }
    }

    /// Set the data directory
    pub fn with_data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = dir;
        self
    }

    /// Set the listen port
    pub fn with_port(mut self, port: u16) -> Self {
        self.listen_port = port;
        self
    }

    /// Add a bootstrap node
    pub fn with_bootstrap(mut self, node: impl Into<String>) -> Self {
        self.bootstrap_nodes.push(node.into());
        self
    }
}

#[cfg(test)]
mod hc12_lab_config_tests {
    use super::*;

    #[cfg(feature = "https-transport")]
    #[test]
    fn public_proxy_aliases_work_without_weakening_ingress_admission() {
        let peer = libp2p::PeerId::random();
        let mut config = Config {
            enable_relay_server: true,
            https_ingress_listen: Some("/ip4/127.0.0.1/tcp/9081/ws/me55/transport/v1".into()),
            https_external_addrs: vec![
                format!("/dns4/relay.example.test/tcp/443/wss/live/updates/p2p/{peer}"),
                format!("/dns4/relay.example.test/tcp/443/wss/me55/transport/v1/p2p/{peer}"),
            ],
            ..Config::default()
        };
        // Use the canonical multiaddr encoder for paths containing slashes.
        use libp2p::{Multiaddr, multiaddr::Protocol};
        config.https_ingress_listen = Some(Multiaddr::empty()
            .with(Protocol::Ip4([127,0,0,1].into())).with(Protocol::Tcp(9081))
            .with(Protocol::Ws("/me55/transport/v1".into())).to_string());
        config.https_external_addrs = ["/live/updates", "/me55/transport/v1"].iter().map(|path|
            Multiaddr::empty().with(Protocol::Dns4("relay.example.test".into()))
                .with(Protocol::Tcp(443)).with(Protocol::Wss((*path).into()))
                .with(Protocol::P2p(peer)).to_string()).collect();
        assert!(config.validated_https_ingress().unwrap().is_some());
        config.https_external_addrs = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")];
        assert!(config.validated_https_ingress().is_err());
        config.https_ingress_listen = Some("/ip4/0.0.0.0/tcp/9081/ws".into());
        assert!(config.validated_https_ingress().is_err());
    }

    #[test]
    fn lab_tls_and_ports_cannot_be_injected_via_config_json() {
        let mut injected = serde_json::to_value(Config {
            transport_policy: TransportPolicy::HttpsOnly,
            ..Config::default()
        })
        .expect("serialize baseline");
        injected["https_lab_ports"] = serde_json::json!(true);
        injected["voice_lab_disabled"] = serde_json::json!(true);
        injected["https_lab_trust_ders"] = serde_json::json!([[1, 2, 3, 4]]);
        injected["https_lab_server_cert_key"] = serde_json::json!([[9], [8]]);
        let config: Config = serde_json::from_value(injected).expect("config parse");
        assert!(!config.voice_lab_disabled);
        assert!(
            !config.https_lab_ports,
            "https_lab_ports must not deserialize from JSON"
        );
        assert!(
            config.https_lab_trust_ders.is_empty(),
            "lab trust anchors must not deserialize from JSON"
        );
        assert!(
            config.https_lab_server_cert_key.is_none(),
            "lab server cert/key must not deserialize from JSON"
        );
        assert_eq!(config.transport_policy, TransportPolicy::HttpsOnly);
    }
}
