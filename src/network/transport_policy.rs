//! Typed transport policy for HTTPS camouflage (HC01/HC03).
//!
//! `HttpsOnly` must reject raw TCP/Scramble/QUIC/public `ws://` **before** I/O.
//! Dial/listen enforcement lives in [`crate::network::admission`].

use serde::{Deserialize, Serialize};

/// How the node may open outer network hops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TransportPolicy {
    /// Existing behaviour: raw TCP (+ optional Scramble), relays on :4001, etc.
    #[default]
    Legacy,
    /// Only signed/explicit WSS :443 hops and circuits through them.
    HttpsOnly,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportPolicyError {
    #[error("transport policy denied candidate: {0}")]
    Denied(&'static str),
    #[error("invalid transport policy combination: {0}")]
    InvalidCombination(&'static str),
    #[error("unknown transport policy name: {0}")]
    Unknown(String),
}

impl TransportPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::HttpsOnly => "https-only",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "legacy" | "default" | "" => Some(Self::Legacy),
            "https_only" | "https-only" | "https" | "httpsonly" => Some(Self::HttpsOnly),
            _ => None,
        }
    }

    pub fn parse_name(s: &str) -> Option<Self> {
        Self::parse(s)
    }

    /// Missing persisted field → Legacy (deterministic migration).
    pub fn from_persisted(raw: Option<&str>) -> Self {
        raw.and_then(Self::parse).unwrap_or(Self::Legacy)
    }

    pub fn allows_raw_tcp(self) -> bool {
        matches!(self, Self::Legacy)
    }

    pub fn requires_wss(self) -> bool {
        matches!(self, Self::HttpsOnly)
    }

    pub fn rejects_raw_p2p(self) -> bool {
        matches!(self, Self::HttpsOnly)
    }

    pub fn validate_with_obfs(self, obfs_set: bool) -> Result<(), TransportPolicyError> {
        if self == Self::HttpsOnly && obfs_set {
            return Err(TransportPolicyError::InvalidCombination(
                "https-only cannot combine with --obfs-key (Scramble is not outer TLS)",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_roundtrip() {
        assert_eq!(TransportPolicy::parse("legacy"), Some(TransportPolicy::Legacy));
        assert_eq!(
            TransportPolicy::parse("https_only"),
            Some(TransportPolicy::HttpsOnly)
        );
        assert_eq!(TransportPolicy::parse("nope"), None);
        assert!(TransportPolicy::HttpsOnly.requires_wss());
        assert!(!TransportPolicy::HttpsOnly.allows_raw_tcp());
        assert_eq!(TransportPolicy::from_persisted(None), TransportPolicy::Legacy);
    }

    #[test]
    fn https_only_rejects_obfs() {
        assert!(TransportPolicy::HttpsOnly.validate_with_obfs(true).is_err());
        assert!(TransportPolicy::HttpsOnly.validate_with_obfs(false).is_ok());
    }
}
