//! Ultimate dial/listen admission (HC03). Pure — no sockets.
//!
//! `HttpsOnly` rejects raw TCP / plain WS / QUIC / IP-only WSS **before** I/O.
//! Classification uses typed `Protocol` variants only (never string `contains`).

use crate::network::transport_policy::TransportPolicy;
use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrClass {
    /// `/ip4|ip6/.../tcp/...` (+ optional `/p2p`) — raw outer hop.
    RawTcp {
        port: u16,
        peer: Option<PeerId>,
    },
    /// Cleartext WebSocket.
    PlainWs {
        port: u16,
        peer: Option<PeerId>,
    },
    /// TLS WebSocket with DNS name (SNI-capable).
    Wss {
        host: String,
        port: u16,
        path: String,
        peer: Option<PeerId>,
    },
    /// IP-literal WSS (no DNS name) — unsupported in v1 HttpsOnly.
    WssIpLiteral {
        port: u16,
        peer: Option<PeerId>,
    },
    /// Circuit: hop through a relay then target.
    Circuit {
        relay: Box<AddrClass>,
        target: Option<PeerId>,
    },
    Quic,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionDeny {
    PolicyDenied(&'static str),
    Malformed(&'static str),
    FeatureRequired(&'static str),
}

impl std::fmt::Display for AdmissionDeny {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyDenied(r) => write!(f, "transport policy denied: {r}"),
            Self::Malformed(r) => write!(f, "malformed multiaddr: {r}"),
            Self::FeatureRequired(r) => write!(f, "https-transport feature required: {r}"),
        }
    }
}

impl std::error::Error for AdmissionDeny {}

#[derive(Debug, Clone, Copy)]
pub struct AdmitOpts {
    /// Allow WSS on ports other than 443 (lab / local ingress backend).
    pub allow_non_443: bool,
    /// Explicit ingress may listen on loopback WS; never permits raw TCP.
    pub privileged_ingress: bool,
}

impl Default for AdmitOpts {
    fn default() -> Self {
        Self {
            allow_non_443: false,
            privileged_ingress: false,
        }
    }
}

/// Parse the whole stack, rejecting duplicate, reordered or trailing protocols.
/// A permissive scan for any WSS marker can otherwise bless a different outer hop.
pub fn classify(addr: &Multiaddr) -> AddrClass {
    let protocols: Vec<_> = addr.iter().collect();
    if let Some(idx) = protocols
        .iter()
        .position(|p| matches!(p, Protocol::P2pCircuit))
    {
        let target = match &protocols[idx + 1..] {
            [] => None,
            [Protocol::P2p(peer)] => Some(*peer),
            _ => return AddrClass::Unknown,
        };
        if !matches!(protocols.get(idx.wrapping_sub(1)), Some(Protocol::P2p(_))) {
            return AddrClass::Unknown;
        }
        let relay = protocols[..idx].iter().cloned().collect();
        return AddrClass::Circuit {
            relay: Box::new(classify(&relay)),
            target,
        };
    }
    let (base, peer) = match protocols.last() {
        Some(Protocol::P2p(peer)) => (&protocols[..protocols.len() - 1], Some(*peer)),
        _ => (protocols.as_slice(), None),
    };
    let host = match base.first() {
        Some(Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h)) => Some(h.to_string()),
        Some(Protocol::Ip4(_) | Protocol::Ip6(_)) => None,
        _ => return AddrClass::Unknown,
    };
    if matches!(
        base,
        [_, Protocol::Udp(_), Protocol::Quic | Protocol::QuicV1]
    ) {
        return AddrClass::Quic;
    }
    match base {
        [_, Protocol::Tcp(port)] => AddrClass::RawTcp { port: *port, peer },
        [_, Protocol::Tcp(port), Protocol::Ws(path)] if valid_ws_path(path) => {
            AddrClass::PlainWs { port: *port, peer }
        }
        [_, Protocol::Tcp(port), Protocol::Wss(path)] if valid_ws_path(path) => match host {
            Some(host) => AddrClass::Wss {
                host,
                port: *port,
                path: path.to_string(),
                peer,
            },
            None => AddrClass::WssIpLiteral { port: *port, peer },
        },
        _ => AddrClass::Unknown,
    }
}

pub(crate) fn valid_dns_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(crate) fn valid_ws_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 256
        && !path.contains("..")
        && !path.contains("//")
        && !path.split('/').any(|segment| segment == ".")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_.~".contains(&b))
}

fn is_loopback(addr: &Multiaddr) -> bool {
    matches!(addr.iter().next(), Some(Protocol::Ip4(ip)) if ip.is_loopback())
        || matches!(addr.iter().next(), Some(Protocol::Ip6(ip)) if ip.is_loopback())
}

fn wss_port_ok(port: u16, opts: AdmitOpts) -> bool {
    port != 0 && (port == 443 || opts.allow_non_443)
}

fn admit_class(
    policy: TransportPolicy,
    class: &AddrClass,
    opts: AdmitOpts,
) -> Result<(), AdmissionDeny> {
    match policy {
        TransportPolicy::Legacy => Ok(()),
        TransportPolicy::HttpsOnly => match class {
            AddrClass::Wss {
                port, path, host, ..
            } => {
                if !valid_dns_host(host) {
                    return Err(AdmissionDeny::PolicyDenied("empty or illegal WSS host"));
                }
                if !valid_ws_path(path) {
                    return Err(AdmissionDeny::PolicyDenied("noncanonical WSS path"));
                }
                if !wss_port_ok(*port, opts) {
                    return Err(AdmissionDeny::PolicyDenied(
                        "HttpsOnly requires TCP/443 for WSS",
                    ));
                }
                Ok(())
            }
            AddrClass::Circuit { relay, .. } => {
                admit_class(policy, relay, opts)?;
                match relay.as_ref() {
                    AddrClass::Wss { .. } => Ok(()),
                    _ => Err(AdmissionDeny::PolicyDenied(
                        "HttpsOnly circuit must traverse WSS relay hop",
                    )),
                }
            }
            AddrClass::RawTcp { .. } => Err(AdmissionDeny::PolicyDenied("raw TCP forbidden")),
            AddrClass::PlainWs { .. } => {
                Err(AdmissionDeny::PolicyDenied("cleartext ws:// forbidden"))
            }
            AddrClass::WssIpLiteral { .. } => Err(AdmissionDeny::PolicyDenied(
                "IP-literal WSS unsupported (SNI hostname required)",
            )),
            AddrClass::Quic => Err(AdmissionDeny::PolicyDenied("QUIC forbidden")),
            AddrClass::Unknown => Err(AdmissionDeny::Malformed("unrecognized multiaddr shape")),
        },
    }
}

/// Admit a dial candidate under the active policy.
pub fn admit_dial(
    policy: TransportPolicy,
    addr: &Multiaddr,
    opts: AdmitOpts,
) -> Result<(), AdmissionDeny> {
    let class = classify(addr);
    admit_class(policy, &class, opts)
}

/// Admit a listen address. HttpsOnly clients must not open public raw listeners.
pub fn admit_listen(
    policy: TransportPolicy,
    addr: &Multiaddr,
    opts: AdmitOpts,
) -> Result<(), AdmissionDeny> {
    match policy {
        TransportPolicy::Legacy => Ok(()),
        TransportPolicy::HttpsOnly => {
            let class = classify(addr);
            match class {
                AddrClass::Wss { .. } => admit_class(policy, &class, opts),
                // Lab/ingress loopback may bind IP+WSS; public dials still require DNS/SNI.
                AddrClass::WssIpLiteral { .. } | AddrClass::PlainWs { .. }
                    if opts.privileged_ingress && is_loopback(addr) =>
                {
                    Ok(())
                }
                AddrClass::RawTcp { .. } => Err(AdmissionDeny::PolicyDenied(
                    "HttpsOnly forbids raw public listen",
                )),
                AddrClass::PlainWs { .. } => Err(AdmissionDeny::PolicyDenied(
                    "HttpsOnly forbids cleartext WS listen without privileged ingress",
                )),
                other => admit_class(policy, &other, opts),
            }
        }
    }
}

/// Validate HttpsOnly + Scramble combination (forbidden as outer hop).
pub fn admit_obfs(policy: TransportPolicy, obfs_set: bool) -> Result<(), AdmissionDeny> {
    if policy == TransportPolicy::HttpsOnly && obfs_set {
        return Err(AdmissionDeny::PolicyDenied(
            "HttpsOnly cannot combine with --obfs-key (Scramble is not outer TLS)",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn ma(s: &str) -> Multiaddr {
        Multiaddr::from_str(s).unwrap()
    }

    #[test]
    fn rejects_raw_and_ws_and_quic() {
        let p = TransportPolicy::HttpsOnly;
        let opts = AdmitOpts::default();
        assert!(admit_dial(p, &ma("/ip4/1.2.3.4/tcp/4001"), opts).is_err());
        assert!(admit_dial(p, &ma("/ip4/1.2.3.4/tcp/443"), opts).is_err());
        assert!(admit_dial(p, &ma("/dns4/x.test/tcp/443/ws"), opts).is_err());
        assert!(admit_dial(p, &ma("/ip4/1.2.3.4/udp/4001/quic-v1"), opts).is_err());
        assert!(admit_dial(p, &ma("/ip4/1.2.3.4/tcp/443/wss"), opts).is_err()); // IP WSS
    }

    fn wss_ma(host: &str, port: u16, peer: PeerId) -> Multiaddr {
        let mut a = Multiaddr::empty();
        a.push(Protocol::Dns4(host.into()));
        a.push(Protocol::Tcp(port));
        a.push(Protocol::Wss("/me55/transport/v1".into()));
        a.push(Protocol::P2p(peer));
        a
    }

    #[test]
    fn accepts_good_wss_and_circuit() {
        let peer = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let relay = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let p = TransportPolicy::HttpsOnly;
        let opts = AdmitOpts::default();
        assert!(admit_dial(p, &wss_ma("ingress.example.test", 443, peer), opts).is_ok());
        let mut circuit = wss_ma("ingress.example.test", 443, relay);
        circuit.push(Protocol::P2pCircuit);
        circuit.push(Protocol::P2p(peer));
        assert!(admit_dial(p, &circuit, opts).is_ok());
        let raw_circuit = format!("/ip4/1.2.3.4/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}");
        assert!(admit_dial(p, &ma(&raw_circuit), opts).is_err());
    }

    #[test]
    fn legacy_allows_raw() {
        assert!(admit_dial(
            TransportPolicy::Legacy,
            &ma("/ip4/1.2.3.4/tcp/4001"),
            AdmitOpts::default()
        )
        .is_ok());
    }

    #[test]
    fn https_only_listen_raw_denied() {
        let p = TransportPolicy::HttpsOnly;
        assert!(admit_listen(p, &ma("/ip4/0.0.0.0/tcp/4001"), AdmitOpts::default()).is_err());
        assert!(admit_listen(
            p,
            &ma("/ip4/127.0.0.1/tcp/4101"),
            AdmitOpts {
                privileged_ingress: true,
                ..AdmitOpts::default()
            }
        )
        .is_err());
    }

    #[test]
    fn obfs_forbidden_with_https_only() {
        assert!(admit_obfs(TransportPolicy::HttpsOnly, true).is_err());
        assert!(admit_obfs(TransportPolicy::HttpsOnly, false).is_ok());
        assert!(admit_obfs(TransportPolicy::Legacy, true).is_ok());
    }

    #[test]
    fn lab_non_443_opt_in() {
        let peer = libp2p::identity::Keypair::generate_ed25519()
            .public()
            .to_peer_id();
        let addr = wss_ma("localhost", 8443, peer);
        assert!(admit_dial(TransportPolicy::HttpsOnly, &addr, AdmitOpts::default()).is_err());
        assert!(admit_dial(
            TransportPolicy::HttpsOnly,
            &addr,
            AdmitOpts {
                allow_non_443: true,
                ..AdmitOpts::default()
            }
        )
        .is_ok());
    }
}
