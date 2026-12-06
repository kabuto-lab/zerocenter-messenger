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
