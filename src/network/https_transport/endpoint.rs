//! HTTPS endpoint grammar + Multiaddr construction (HC01 D03).

#![cfg(feature = "https-transport")]

use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::PeerId;
use std::str::FromStr;

pub const DEFAULT_WSS_PATH: &str = "/me55/transport/v1";
pub const MAX_HOST_BYTES: usize = 253;
pub const MAX_PATH_BYTES: usize = 256;
pub const MAX_ENDPOINT_BYTES: usize = 1024;
/// Enforced on both dial and listen sides (overrides upstream 256 MiB default).
pub const WS_MAX_DATA_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsEndpoint {
    pub peer_id: PeerId,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpsEndpointError {
    #[error("endpoint string too long")]
    TooLong,
    #[error("invalid host")]
    BadHost,
    #[error("invalid path")]
    BadPath,
    #[error("port must be 443 for https-only public endpoints (got {0})")]
    BadPort(u16),
    #[error("invalid peer id: {0}")]
    BadPeerId(String),
    #[error("forbidden character in endpoint")]
    ForbiddenChar,
}

pub fn validate_https_endpoint(
    peer_id: &str,
    host: &str,
    port: u16,
    path: &str,
) -> Result<HttpsEndpoint, HttpsEndpointError> {
    let joined = format!("{peer_id}|{host}|{port}|{path}");
    if joined.len() > MAX_ENDPOINT_BYTES {
        return Err(HttpsEndpointError::TooLong);
    }
    if !crate::network::admission::valid_dns_host(host) {
        return Err(HttpsEndpointError::BadHost);
    }
    // Public https-only grammar: port 443. Lab high ports use explicit test config.
    if port != 443 {
        return Err(HttpsEndpointError::BadPort(port));
    }
    let path = if path.is_empty() {
        DEFAULT_WSS_PATH.to_string()
    } else {
        path.to_string()
    };
    if !crate::network::admission::valid_ws_path(&path) {
        return Err(HttpsEndpointError::BadPath);
    }
    let peer_id =
        PeerId::from_str(peer_id).map_err(|e| HttpsEndpointError::BadPeerId(e.to_string()))?;
    Ok(HttpsEndpoint {
        peer_id,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

/// `/dns4/<host>/tcp/<port>/wss/<path>/p2p/<peer>` via typed Multiaddr API.
pub fn build_wss_multiaddr(ep: &HttpsEndpoint) -> Multiaddr {
    let mut addr = Multiaddr::empty();
    addr.push(Protocol::Dns4(ep.host.clone().into()));
    addr.push(Protocol::Tcp(ep.port));
    // Protocol::Wss holds the path without requiring manual `/wss/` concat.
    addr.push(Protocol::Wss(ep.path.clone().into()));
    addr.push(Protocol::P2p(ep.peer_id));
    addr
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity;

    #[test]
    fn builds_roundtrip_display() {
        let peer = identity::Keypair::generate_ed25519().public().to_peer_id();
        let ep = validate_https_endpoint(
            &peer.to_string(),
            "ingress.example.test",
            443,
            DEFAULT_WSS_PATH,
        )
        .unwrap();
        let ma = build_wss_multiaddr(&ep);
        let s = ma.to_string();
        assert!(s.contains("/dns4/ingress.example.test/tcp/443/"));
        assert!(s.contains("/p2p/"));
        let parsed: Multiaddr = s.parse().unwrap();
        assert_eq!(parsed, ma);
    }

    #[test]
    fn rejects_dot_dot_and_non_443() {
        let peer = identity::Keypair::generate_ed25519().public().to_peer_id();
        assert!(validate_https_endpoint(&peer.to_string(), "a..b", 443, "/x").is_err());
        assert!(validate_https_endpoint(&peer.to_string(), "ok.host", 8443, "/x").is_err());
    }
}
