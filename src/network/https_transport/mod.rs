//! HTTPS camouflage transport helpers (feature `https-transport`).
//!
//! Outer hop: TCP/443 → TLS 1.3 → HTTP/1.1 WebSocket (RFC6455).
//! Inner: existing libp2p Noise XX → Yamux → ME55 (unchanged).
//!
//! This module is the HC02 foundation: typed policy, endpoint grammar, and a
//! WSS(DNS(TCP)) builder with enforced 1 MiB frame cap and zero redirects.

#![cfg(feature = "https-transport")]

mod authority;
mod endpoint;
mod guard;
mod negotiation;
mod system_dns;

pub use authority::HttpsAuthority;
pub use guard::GuardedTransport;

pub use crate::network::transport_policy::{TransportPolicy, TransportPolicyError};
pub use endpoint::{
    build_wss_multiaddr, validate_https_endpoint, HttpsEndpoint, HttpsEndpointError,
    DEFAULT_WSS_PATH, MAX_ENDPOINT_BYTES, MAX_HOST_BYTES, MAX_PATH_BYTES, WS_MAX_DATA_BYTES,
};

use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::Boxed;
use libp2p::core::upgrade::Version;
use libp2p::core::Transport;
use libp2p::identity::Keypair;
use libp2p::noise;
use libp2p::websocket;
use libp2p::yamux;
use libp2p::{tcp, PeerId};
use std::time::Duration;

/// Default dial-related budgets from HC design (seconds).
pub const DIAL_DEADLINE_SECS: u64 = 30;

/// Build a Noise-authenticated Yamux multiplexed transport over WSS(DNS(TCP)).
///
/// `tls` must include a server config when listening on `/wss`, and may add
/// test trust anchors for isolated spikes. Production clients use
/// [`websocket::tls::Config::client`] (webpki roots) unless overridden.
pub fn build_wss_noise_yamux(
    keypair: &Keypair,
    tls: websocket::tls::Config,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, Box<dyn std::error::Error + Send + Sync>> {
    build_wss_with_budget(keypair, tls, negotiation::Budget::default())
}

fn build_wss_with_budget(
    keypair: &Keypair,
    tls: websocket::tls::Config,
    budget: negotiation::Budget,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>, Box<dyn std::error::Error + Send + Sync>> {
    let tcp = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    // CRITICAL: DNS must wrap TCP *inside* WsConfig so SNI hostname survives.
    let dns = system_dns::SystemDns::new(tcp);

    let mut ws = websocket::WsConfig::new(dns);
    ws.set_tls_config(tls);
    ws.set_max_data_size(WS_MAX_DATA_BYTES);
    ws.set_max_redirects(0);

    let noise = noise::Config::new(keypair)?;
    let transport = ws
        // libp2p's builder names WsConfig's concrete output type. Keep that API
        // intact and bound writes here, before rw-stream-sink copies the input.
        .map(|stream, _| websocket::byte_stream::ByteStream::new(stream))
        // AndThen/Either upgrades forward source() and can elide the WS enum.
        // Preserve its typed layer before entering Noise and Yamux upgrades.
        .map_err(|error| {
            crate::network::transport_failure::failure_io(
                crate::network::transport_failure::classify_transport_error(&error),
                error,
            )
        })
        .upgrade(Version::V1Lazy)
        .authenticate(noise)
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(DIAL_DEADLINE_SECS))
        .map_err(crate::network::transport_failure::timeout_error)
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed();
    // Standalone helper is also used by isolated high-port TLS spike listeners.
    // Production swarms apply their explicit options around the complete stack below.
    let transport =
        negotiation::BoundedTransport::new(transport, budget, negotiation::Branch::Carrier).boxed();
    Ok(GuardedTransport::new(
        transport,
        TransportPolicy::HttpsOnly,
        crate::network::admission::AdmitOpts {
            allow_non_443: true,
            privileged_ingress: true,
        },
    )
    .boxed())
}

/// Construct a carrier-policy-guarded relay pair for isolated transport tests.
/// Runtime nodes must use the authorized variant below for origin enforcement.
pub fn build_wss_relay_noise_yamux(
    keypair: &Keypair,
    tls: websocket::tls::Config,
    opts: crate::network::admission::AdmitOpts,
) -> Result<
    (
        Boxed<(PeerId, StreamMuxerBox)>,
        libp2p::relay::client::Behaviour,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let budget = negotiation::Budget::default();
    let wss = build_wss_with_budget(keypair, tls, budget.clone())?;
    let (relay, behaviour) = libp2p::relay::client::new(keypair.public().to_peer_id());
    let relay = relay
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(keypair)?)
        .multiplex(yamux::Config::default())
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .map_err(|error| {
            crate::network::transport_failure::failure_io(
                crate::network::transport_failure::classify_transport_error(&error),
                error,
            )
        })
        .boxed();
    let relay = negotiation::BoundedTransport::new(relay, budget, negotiation::Branch::Circuit);
    let combined = relay.or_transport(wss).map(|either, _| either.into_inner());
    let combined = libp2p::core::transport::timeout::TransportTimeout::new(
        combined,
        Duration::from_secs(DIAL_DEADLINE_SECS),
    )
    .map_err(crate::network::transport_failure::timeout_error)
    .boxed();
    Ok((
        GuardedTransport::new(combined, TransportPolicy::HttpsOnly, opts).boxed(),
        behaviour,
    ))
}

/// Build the complete runtime stack with signed/explicit origin authority outside
/// both relay and WSS transports, including behaviour-generated dials.
pub fn build_authorized_wss_relay_noise_yamux(
    keypair: &Keypair,
    tls: websocket::tls::Config,
    opts: crate::network::admission::AdmitOpts,
    authority: HttpsAuthority,
) -> Result<
    (
        Boxed<(PeerId, StreamMuxerBox)>,
        libp2p::relay::client::Behaviour,
    ),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let (transport, behaviour) = build_wss_relay_noise_yamux(keypair, tls, opts)?;
    Ok((
        GuardedTransport::new(transport, TransportPolicy::HttpsOnly, opts)
            .with_authority(authority)
            .boxed(),
        behaviour,
    ))
}

/// Client-only TLS config with an extra trust anchor (HC02 temp CA).
pub fn tls_client_with_anchor(
    trust: &websocket::tls::Certificate,
) -> Result<websocket::tls::Config, websocket::tls::Error> {
    let mut b = websocket::tls::Config::builder();
    b.add_trust(trust)?;
    Ok(b.finish())
}

/// Client TLS: WebPKI roots plus optional lab trust anchors (DER).
pub fn tls_client_with_lab_trust(
    extra_ders: &[Vec<u8>],
) -> Result<websocket::tls::Config, websocket::tls::Error> {
    if extra_ders.is_empty() {
        return Ok(websocket::tls::Config::client());
    }
    let mut b = websocket::tls::Config::builder();
    for der in extra_ders {
        b.add_trust(&websocket::tls::Certificate::new(der.clone()))?;
    }
    Ok(b.finish())
}

/// Server+client TLS config from a leaf key/cert chain (local ingress / spike).
pub fn tls_server(
    key: websocket::tls::PrivateKey,
    certs: Vec<websocket::tls::Certificate>,
) -> Result<websocket::tls::Config, websocket::tls::Error> {
    websocket::tls::Config::new(key, certs)
}

/// Build TLS for a node: lab server cert if present, else client(+lab trust).
pub fn tls_for_node(
    lab_trust_ders: &[Vec<u8>],
    lab_server: &Option<(Vec<u8>, Vec<u8>)>,
) -> Result<websocket::tls::Config, websocket::tls::Error> {
    if let Some((cert_der, key_der)) = lab_server {
        let mut b = websocket::tls::Config::builder();
        for der in lab_trust_ders {
            b.add_trust(&websocket::tls::Certificate::new(der.clone()))?;
        }
        b.server(
            websocket::tls::PrivateKey::new(key_der.clone()),
            vec![websocket::tls::Certificate::new(cert_der.clone())],
        )?;
        return Ok(b.finish());
    }
    tls_client_with_lab_trust(lab_trust_ders)
}

/// Deadline for a whole discovery download, DNS and TLS included.
pub const FETCH_DEADLINE_SECS: u64 = 10;

/// Download small documents from one HTTPS origin through the *same* TLS client
/// as the WSS carrier, so discovery and carrier show one fingerprint.
///
/// `documents` lists `(absolute path, maximum body size)`; the bodies come back in
/// that order. One connection is reused while the server allows it. Only status
/// 200 is accepted: redirects are errors, never followed. The connection is always
/// direct, like the carrier itself; proxy settings are not consulted. Content is
/// NOT authenticated here beyond TLS: callers still verify signatures.
pub async fn fetch_https_documents(
    host: &str,
    port: u16,
    documents: &[(&str, usize)],
    extra_trust_ders: &[Vec<u8>],
) -> std::io::Result<Vec<Vec<u8>>> {
    tokio::time::timeout(
        Duration::from_secs(FETCH_DEADLINE_SECS),
        fetch_documents(host, port, documents, extra_trust_ders),
    )
    .await
    .map_err(|elapsed| unavailable(elapsed))?
}

fn unavailable(
    error: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> std::io::Error {
    use crate::network::transport_failure::{failure_io, TransportFailureKind};
    failure_io(TransportFailureKind::IngressUnavailable, error)
}

type Sender = hyper::client::conn::http1::SendRequest<http_body_util::Empty<hyper::body::Bytes>>;

async fn fetch_documents(
    host: &str,
    port: u16,
    documents: &[(&str, usize)],
    extra_trust_ders: &[Vec<u8>],
) -> std::io::Result<Vec<Vec<u8>>> {
    use http_body_util::BodyExt;
    use hyper::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};

    let denied = |reason: &'static str| {
        crate::network::transport_failure::failure_io(
            crate::network::transport_failure::TransportFailureKind::PolicyDenied,
            reason,
        )
    };
    if !crate::network::admission::valid_dns_host(host) || port == 0 {
        return Err(denied("invalid HTTPS discovery host"));
    }
    let tls = tls_client_with_lab_trust(extra_trust_ders).map_err(tls_failure)?;
    let authority = match port {
        443 => host.to_owned(),
        port => format!("{host}:{port}"),
    };
    // Dropping the set aborts the connection driver, also on timeout or error.
    let mut drivers = tokio::task::JoinSet::new();
    let mut sender: Option<Sender> = None;
    let mut bodies = Vec::with_capacity(documents.len());
    for (path, limit) in documents {
        if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(denied("invalid HTTPS discovery path"));
        }
        // `ready` fails when the server closed the connection after a response.
        let reusable = match sender.as_mut() {
            Some(sender) => sender.ready().await.is_ok(),
            None => false,
        };
        if !reusable {
            sender = Some(open_https(host, port, &tls, &mut drivers).await?);
        }
        let Some(connection) = sender.as_mut() else {
            return Err(unavailable("no HTTPS connection"));
        };
        let mut request = hyper::Request::get(*path)
            .header(HOST, &authority)
            .header(CONNECTION, "keep-alive");
        if let Some(agent) = websocket::tls::client_user_agent() {
            request = request.header(USER_AGENT, agent);
        }
        let request = request
            .header(ACCEPT, "*/*")
            .body(http_body_util::Empty::new())
            .map_err(unavailable)?;
        let mut response = connection.send_request(request).await.map_err(unavailable)?;
        if response.status() != hyper::StatusCode::OK {
            return Err(unavailable(format!("HTTP status {}", response.status())));
        }
        let mut body = Vec::new();
        while let Some(frame) = response.frame().await {
            if let Ok(data) = frame.map_err(unavailable)?.into_data() {
                if data.len() > limit.saturating_sub(body.len()) {
                    return Err(unavailable("HTTPS response too large"));
                }
                body.extend_from_slice(&data);
            }
        }
        bodies.push(body);
    }
    Ok(bodies)
}

fn tls_failure(error: websocket::tls::Error) -> std::io::Error {
    crate::network::transport_failure::failure_io(
        crate::network::transport_failure::classify_transport_error(&error),
        error,
    )
}

async fn open_https(
    host: &str,
    port: u16,
    tls: &websocket::tls::Config,
    drivers: &mut tokio::task::JoinSet<()>,
) -> std::io::Result<Sender> {
    use libp2p::multiaddr::{Multiaddr, Protocol};
    use tokio_util::compat::FuturesAsyncReadCompatExt;

    // Same bounded system resolver and TCP settings as the carrier.
    let tcp = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    let address = Multiaddr::empty()
        .with(Protocol::Dns(host.to_owned().into()))
        .with(Protocol::Tcp(port));
    let stream = system_dns::SystemDns::new(tcp)
        .dial(address)
        .map_err(unavailable)?
        .await?;
    let stream = tls.connect(host, stream).await.map_err(tls_failure)?;
    let io = hyper_util::rt::TokioIo::new(stream.compat());
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .title_case_headers(true)
        .max_buf_size(16 * 1024)
        .handshake(io)
        .await
        .map_err(unavailable)?;
    drivers.spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}
