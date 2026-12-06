use crate::network::TransportPolicy;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Shared desktop/mobile fallback. Reachability is recovered at runtime;
/// this address is not a claim of operator availability or bootstrap trust.
pub const DEFAULT_RELAYS: &[&str] = &[
    "/ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9",
    "/ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1",
];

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
    /// Explicitly trusted mailbox peers. Empty uses the two public fallbacks only
    /// with default bootstrap enabled; PEX never supplies keeper authority.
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
            disable_mdns: false,
            pq_mandatory: true,
            enforce_min_version: false,
            transport_policy: TransportPolicy::Legacy,
            https_lab_ports: false,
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
                crate::network::admission::AddrClass::Wss { host, path: public_path, peer: Some(_), .. } => {
                    anyhow::ensure!(public_path == path.as_ref(), "public WSS path must match ingress path");
                    let host = host.to_ascii_lowercase();
                    anyhow::ensure!(self.https_lab_ports || (host != "localhost" && !host.ends_with(".localhost")), "localhost advertisement is lab-only");
                }
                _ => anyhow::bail!("external address must be direct WSS with this node's PeerId"),
            }
        }
        Ok(Some(address))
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

    #[test]
    fn lab_tls_and_ports_cannot_be_injected_via_config_json() {
        let mut injected = serde_json::to_value(Config {
            transport_policy: TransportPolicy::HttpsOnly,
            ..Config::default()
        })
        .expect("serialize baseline");
        injected["https_lab_ports"] = serde_json::json!(true);
        injected["https_lab_trust_ders"] = serde_json::json!([[1, 2, 3, 4]]);
        injected["https_lab_server_cert_key"] = serde_json::json!([[9], [8]]);
        let config: Config = serde_json::from_value(injected).expect("config parse");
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
