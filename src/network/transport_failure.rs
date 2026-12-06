//! Stable transport diagnostics. These never represent application decryption or repair.
use serde::{Deserialize, Serialize};
use std::{error::Error, fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportFailureKind {
    PolicyDenied,
    EndpointMissing,
    DnsFailed,
    TcpFailed,
    TlsCertificateInvalid,
    TlsPolicyMismatch,
    WsUpgradeRejected,
    NoiseFailed,
    PeerMismatch,
    IngressUnavailable,
    Cancelled,
}

impl TransportFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDenied => "policy_denied",
            Self::EndpointMissing => "endpoint_missing",
            Self::DnsFailed => "dns_failed",
            Self::TcpFailed => "tcp_failed",
            Self::TlsCertificateInvalid => "tls_certificate_invalid",
            Self::TlsPolicyMismatch => "tls_policy_mismatch",
            Self::WsUpgradeRejected => "ws_upgrade_rejected",
            Self::NoiseFailed => "noise_failed",
            Self::PeerMismatch => "peer_mismatch",
            Self::IngressUnavailable => "ingress_unavailable",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for TransportFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl Error for TransportFailureKind {}

#[derive(Debug)]
struct TransportFailure {
    kind: TransportFailureKind,
    source: Box<dyn Error + Send + Sync>,
}
impl fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.source)
    }
}
impl Error for TransportFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub(crate) fn failure_io(
    kind: TransportFailureKind,
    source: impl Into<Box<dyn Error + Send + Sync>>,
) -> io::Error {
    let io_kind = if kind == TransportFailureKind::PolicyDenied {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(
        io_kind,
        TransportFailure {
            kind,
            source: source.into(),
        },
    )
}

/// Inspect concrete error types through libp2p's boxed I/O wrappers. No display
/// text is used: localized messages and nested TLS errors retain their category.
pub fn classify_transport_error(mut error: &(dyn Error + 'static)) -> TransportFailureKind {
    use TransportFailureKind as Kind;
    for _ in 0..32 {
        if let Some(dial) = error.downcast_ref::<libp2p::swarm::DialError>() {
            return classify_dial_error(dial).unwrap_or(Kind::Cancelled);
        }
        if let Some(failure) = error.downcast_ref::<TransportFailure>() {
            return failure.kind;
        }
        if let Some(kind) = error.downcast_ref::<Kind>() {
            return *kind;
        }
        if error.is::<super::admission::AdmissionDeny>()
            || error.is::<super::transport_policy::TransportPolicyError>()
        {
            return Kind::PolicyDenied;
        }
        #[cfg(feature = "https-transport")]
        {
            if let Some(tls) = error.downcast_ref::<libp2p::websocket::tls::Error>() {
                return match tls.failure_kind() {
                    libp2p::websocket::tls::FailureKind::CertificateInvalid => {
                        Kind::TlsCertificateInvalid
                    }
                    libp2p::websocket::tls::FailureKind::PolicyMismatch => Kind::TlsPolicyMismatch,
                    libp2p::websocket::tls::FailureKind::Unavailable => Kind::IngressUnavailable,
                };
            }
            if let Some(ws) =
                error.downcast_ref::<libp2p::websocket::Error<libp2p::dns::Error<io::Error>>>()
            {
                return websocket_failure(ws);
            }
            if let Some(ws) = error.downcast_ref::<libp2p::websocket::Error<io::Error>>() {
                return websocket_failure(ws);
            }
        }
        if let Some(dns) = error.downcast_ref::<libp2p::dns::Error<io::Error>>() {
            return match dns {
                libp2p::dns::Error::ResolveError(_) | libp2p::dns::Error::TooManyLookups => {
                    Kind::DnsFailed
                }
                libp2p::dns::Error::Transport(_) => Kind::TcpFailed,
                libp2p::dns::Error::MultiaddrNotSupported(_) => Kind::PolicyDenied,
            };
        }
        if error.is::<libp2p::noise::Error>() {
            return Kind::NoiseFailed;
        }
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            if let Some(inner) = io_error.get_ref() {
                error = inner;
                continue;
            }
            return match io_error.kind() {
                io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput => Kind::PolicyDenied,
                io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NotConnected
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof => Kind::TcpFailed,
                _ => Kind::IngressUnavailable,
            };
        }
        match error.source() {
            Some(source) => error = source,
            None => break,
        }
    }
    Kind::IngressUnavailable
}

#[cfg(feature = "https-transport")]
fn websocket_failure<E: Error + 'static>(
    error: &libp2p::websocket::Error<E>,
) -> TransportFailureKind {
    use libp2p::websocket::Error as Ws;
    match error {
        Ws::Timeout(_) => TransportFailureKind::IngressUnavailable,
        Ws::Transport(error) => classify_transport_error(error),
        Ws::Tls(error) => classify_transport_error(error),
        Ws::Handshake(_) | Ws::TooManyRedirects | Ws::InvalidRedirectLocation | Ws::Base(_) => {
            TransportFailureKind::WsUpgradeRejected
        }
        Ws::InvalidMultiaddr(_) => TransportFailureKind::PolicyDenied,
    }
}

pub fn classify_dial_error(error: &libp2p::swarm::DialError) -> Option<TransportFailureKind> {
    use libp2p::{core::transport::TransportError, swarm::DialError};
    use TransportFailureKind as Kind;
    Some(match error {
        DialError::WrongPeerId { .. } | DialError::LocalPeerId { .. } => Kind::PeerMismatch,
        DialError::NoAddresses => Kind::EndpointMissing,
        DialError::Aborted => Kind::Cancelled,
        DialError::Denied { .. } => Kind::PolicyDenied,
        // The existing coordinator routinely avoids duplicate pending dials.
        DialError::DialPeerConditionFalse(_) => return None,
        DialError::Transport(errors) => match errors.last() {
            Some((_, TransportError::Other(error))) => classify_transport_error(error),
            Some((_, TransportError::MultiaddrNotSupported(_))) => Kind::PolicyDenied,
            None => Kind::IngressUnavailable,
        },
    })
}

#[cfg(feature = "https-transport")]
pub(crate) fn timeout_error<E: Error + Send + Sync + 'static>(
    error: libp2p::core::transport::timeout::TransportTimeoutError<E>,
) -> io::Error {
    use libp2p::core::transport::timeout::TransportTimeoutError as Timeout;
    let kind = match &error {
        Timeout::Timeout | Timeout::TimerError(_) => TransportFailureKind::IngressUnavailable,
        Timeout::Other(inner) => classify_transport_error(inner),
    };
    failure_io(kind, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_failure_survives_nested_io_without_display_matching() {
        let error = failure_io(TransportFailureKind::PolicyDenied, "arbitrary diagnostic");
        let error = io::Error::new(
            io::ErrorKind::Other,
            io::Error::new(io::ErrorKind::Other, error),
        );
        assert_eq!(
            classify_transport_error(&error),
            TransportFailureKind::PolicyDenied
        );
        assert_eq!(
            classify_transport_error(&libp2p::noise::Error::AuthenticationFailed),
            TransportFailureKind::NoiseFailed
        );
        assert_eq!(
            classify_dial_error(&libp2p::swarm::DialError::Aborted),
            Some(TransportFailureKind::Cancelled)
        );
        assert_eq!(
            classify_dial_error(&libp2p::swarm::DialError::NoAddresses),
            Some(TransportFailureKind::EndpointMissing)
        );
        assert_eq!(
            serde_json::to_string(&TransportFailureKind::TlsCertificateInvalid).unwrap(),
            "\"tls_certificate_invalid\""
        );
    }
}
