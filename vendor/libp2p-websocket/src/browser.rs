//! Browser-profile TLS client (feature `browser-tls`).
//!
//! THE ONLY PLACE that defines the outer fingerprint: TLS ClientHello and the
//! header layout of the WebSocket Upgrade. Every constant below is copied from
//! **Chromium 160.0.8195.19** (Windows stable, December 2026):
//!   net/socket/ssl_client_socket_impl.cc, net/ssl/ssl_config_service.cc,
//!   net/ssl/cert_compression.cc, net/socket/client_socket_pool.cc (WebSocket
//!   sockets use AlpnMode::kHttp11Only), net/websockets/websocket_stream.cc,
//!   net/data/ssl/chrome_root_store/root_store.textproto.
//! How to refresh it: `README.ME55.md`, section "Updating the browser profile".
//!
//! BoringSSL performs the handshake. Trust decisions are NOT delegated to it:
//! chain, hostname and validity time go through the same rustls/webpki verifier
//! and the same roots as the default build. TLS 1.2 is *offered*, because the
//! reference offers it, but never *accepted*.

use crate::tls::Error;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ErrorCode, Ssl, SslAlert, SslContext,
    SslMethod, SslMode, SslRef, SslSessionCacheMode, SslVerifyError, SslVerifyMode, SslVersion,
};
use boring_sys as ffi;
use foreign_types::ForeignTypeRef;
use futures::{AsyncRead, AsyncWrite};
use futures_rustls::rustls::{
    self,
    client::{danger::ServerCertVerifier, WebPkiServerVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{
    io,
    sync::{Arc, Mutex},
};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

/// Encrypted client stream of this build.
pub type ClientStream<T> = Compat<tokio_boring::SslStream<Compat<T>>>;

const CIPHERS: &str = "ALL:!aPSK:!ECDSA+SHA1:!3DES";
const ALPN: &[u8] = b"\x08http/1.1";
/// X25519MLKEM768, X25519, P-256, P-384; only the first two carry key shares.
const GROUPS: [u16; 4] = [0x11ec, 0x001d, 0x0017, 0x0018];
const KEY_SHARES: [u16; 2] = [0x11ec, 0x001d];
/// ML-DSA-44/65/87, then the classical list; order is part of JA4.
const SIGNATURE_ALGORITHMS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
/// Trust Anchor IDs compiled into the Chrome Root Store, sorted like Chromium does.
/// Only a hint to the server: what we accept is decided by `Connector::verifier`.
const TRUST_ANCHOR_IDS: &[&[u8]] = &[
    &[0x82, 0xdf, 0x13, 0x02, 0x01], // 44947.2.1
    &[0x82, 0xdf, 0x13, 0x02, 0x06], // 44947.2.6
    &[0x82, 0xdf, 0x13, 0x02, 0x0d], // 44947.2.13
    &[0x82, 0xdf, 0x13, 0x02, 0x0e], // 44947.2.14
    &[0x82, 0xdf, 0x13, 0x02, 0x0f], // 44947.2.15
    &[0x82, 0xdf, 0x13, 0x02, 0x12], // 44947.2.18
    &[0x82, 0xdf, 0x13, 0x02, 0x13], // 44947.2.19
    &[0x82, 0xdf, 0x13, 0x02, 0x14], // 44947.2.20
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07], // 52580.200109.1.7
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08], // 52580.200109.1.8
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09], // 52580.200109.1.9
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a], // 52580.200109.1.10
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b], // 52580.200109.1.11
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c], // 52580.200109.1.12
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d], // 52580.200109.1.13
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12], // 52580.200109.1.18
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13], // 52580.200109.1.19
    &[0xd6, 0x79, 0x09, 0x01], // 11129.9.1
    &[0xd6, 0x79, 0x09, 0x04], // 11129.9.4
    &[0xd6, 0x79, 0x09, 0x05], // 11129.9.5
    &[0xd6, 0x79, 0x09, 0x06], // 11129.9.6
    &[0xd6, 0x79, 0x09, 0x07], // 11129.9.7
    &[0xd6, 0x79, 0x09, 0x08], // 11129.9.8
    &[0xd6, 0x79, 0x09, 0x0a], // 11129.9.10
    &[0xd6, 0x79, 0x09, 0x0b], // 11129.9.11
    &[0xd6, 0x79, 0x09, 0x0c], // 11129.9.12
    &[0xd6, 0x79, 0x09, 0x0d], // 11129.9.13
    &[0xd6, 0x79, 0x09, 0x0f], // 11129.9.15
];

#[cfg(target_os = "android")]
const USER_AGENT: &str = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Mobile Safari/537.36";
#[cfg(target_os = "macos")]
const USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";
#[cfg(target_os = "windows")]
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";
#[cfg(not(any(target_os = "android", target_os = "macos", target_os = "windows")))]
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36";

/// Fixed per-platform product string (Chromium's *reduced* User-Agent carries no
/// device, build or user detail).
pub(crate) fn user_agent() -> &'static str {
    USER_AGENT
}

/// Upgrade headers in the reference order. `Accept-Language` is deliberately
/// absent: it would be an invented statement about the user's locale.
pub(crate) fn upgrade_headers(authority: &str) -> Vec<(&'static str, String)> {
    vec![
        ("Host", authority.into()),
        ("Connection", "Upgrade".into()),
        ("Pragma", "no-cache".into()),
        ("Cache-Control", "no-cache".into()),
        ("User-Agent", USER_AGENT.into()),
        ("Upgrade", "websocket".into()),
        ("Origin", format!("https://{authority}")),
        ("Sec-WebSocket-Version", "13".into()),
        ("Accept-Encoding", "gzip, deflate, br, zstd".into()),
        // Filled with the per-connection nonce by soketto.
        ("Sec-WebSocket-Key", String::new()),
        (
            "Sec-WebSocket-Extensions",
            "permessage-deflate; client_max_window_bits".into(),
        ),
    ]
}

struct Brotli;
impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;
    fn decompress<W: io::Write>(&self, mut input: &[u8], output: &mut W) -> io::Result<()> {
        // BoringSSL bounds the declared size; `output` refuses anything longer.
        brotli_decompressor::BrotliDecompress(&mut input, output)
    }
}

/// Reusable client configuration. Construction errors surface on connect, so the
/// infallible `tls::Config::client()` API keeps its shape and nothing panics.
#[derive(Clone)]
pub(crate) struct Connector(Result<Arc<Inner>, Arc<str>>);

struct Inner {
    context: SslContext,
    verifier: Arc<WebPkiServerVerifier>,
}

impl Connector {
    pub(crate) fn new(roots: rustls::RootCertStore) -> Self {
        Self(Inner::new(roots).map(Arc::new).map_err(|e| e.to_string().into()))
    }

    pub(crate) async fn connect<T>(
        &self,
        name: ServerName<'static>,
        io: T,
    ) -> Result<ClientStream<T>, Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let inner = self.0.as_ref().map_err(|e| Error::Tls((&**e).into()))?;
        let outcome = Arc::new(Mutex::new(None));
        let ssl = inner.session(name, outcome.clone())?;
        match tokio_boring::SslStreamBuilder::new(ssl, io.compat())
            .connect()
            .await
        {
            Ok(stream) => {
                // Defence in depth: the verify callback already refused < 1.3.
                require_tls13(stream.ssl())?;
                if stream.ssl().selected_alpn_protocol() != Some(b"http/1.1".as_slice()) {
                    return Err(Error::PolicyMismatch("TLS requires negotiated ALPN http/1.1"));
                }
                Ok(stream.compat())
            }
            Err(error) => {
                // Our own typed reason wins over BoringSSL's generic alert.
                if let Some(reason) = outcome.lock().ok().and_then(|mut slot| slot.take()) {
                    return Err(reason);
                }
                if let Some(io_error) = error.as_io_error() {
                    return Err(Error::Io(io::Error::new(io_error.kind(), io_error.to_string())));
                }
                if error.code() == Some(ErrorCode::SYSCALL) {
                    return Err(Error::Io(io::ErrorKind::UnexpectedEof.into()));
                }
                Err(Error::Tls(Box::new(ProtocolError(error.to_string()))))
            }
        }
    }
}

impl Inner {
    fn new(roots: rustls::RootCertStore) -> Result<Self, Box<dyn std::error::Error>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
        let mut context = SslContext::builder(SslMethod::tls())?;
        context.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        context.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        context.set_strict_cipher_list(CIPHERS)?;
        context.set_alpn_protos(ALPN)?;
        context.set_grease_enabled(true);
        context.set_permute_extensions(true);
        context.enable_signed_cert_timestamps();
        context.enable_ocsp_stapling();
        context.add_certificate_compression_algorithm(Brotli)?;
        // No resumption: no PSK, hence no 0-RTT and one stable hello shape.
        context.set_session_cache_mode(SslSessionCacheMode::OFF);
        // Async writers may retry with another buffer after Pending.
        context.set_mode(
            SslMode::ENABLE_PARTIAL_WRITE
                | SslMode::ACCEPT_MOVING_WRITE_BUFFER
                | SslMode::RELEASE_BUFFERS,
        );
        Ok(Self {
            context: context.build(),
            verifier,
        })
    }

    fn session(
        &self,
        name: ServerName<'static>,
        outcome: Arc<Mutex<Option<Error>>>,
    ) -> Result<Ssl, Error> {
        let setup = |e: boring::error::ErrorStack| Error::Tls(Box::new(ProtocolError(e.to_string())));
        let ServerName::DnsName(host) = &name else {
            return Err(Error::InvalidDnsName(name.to_str().into_owned()));
        };
        let mut ssl = Ssl::new(&self.context).map_err(setup)?;
        ssl.set_hostname(host.as_ref()).map_err(setup)?;
        ssl.set_enable_ech_grease(true);
        let mut anchors = Vec::new();
        for id in TRUST_ANCHOR_IDS {
            anchors.push(id.len() as u8);
            anchors.extend_from_slice(id);
        }
        // SAFETY: `ssl` is a live, uniquely owned SSL; every pointer/length pair
        // describes a live slice and BoringSSL copies the data before returning.
        let configured = unsafe {
            let raw = ssl.as_ptr();
            ffi::SSL_set1_group_ids(raw, GROUPS.as_ptr(), GROUPS.len()) == 1
                && ffi::SSL_set1_client_key_shares(raw, KEY_SHARES.as_ptr(), KEY_SHARES.len()) == 1
                && ffi::SSL_set_verify_algorithm_prefs(
                    raw,
                    SIGNATURE_ALGORITHMS.as_ptr(),
                    SIGNATURE_ALGORITHMS.len(),
                ) == 1
                && ffi::SSL_set1_requested_trust_anchors(raw, anchors.as_ptr(), anchors.len()) == 1
        };
        if !configured {
            return Err(setup(boring::error::ErrorStack::get()));
        }
        let verifier = self.verifier.clone();
        ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            verify(ssl, &verifier, &name).map_err(|(reason, alert)| {
                if let Ok(mut slot) = outcome.lock() {
                    *slot = Some(reason);
                }
                SslVerifyError::Invalid(alert)
            })
        });
        Ok(ssl)
    }
}

fn require_tls13(ssl: &SslRef) -> Result<(), Error> {
    if ssl.version2() == Some(SslVersion::TLS1_3) {
        Ok(())
    } else {
        Err(Error::PolicyMismatch("TLS 1.3 is required"))
    }
}

fn verify(
    ssl: &SslRef,
    verifier: &WebPkiServerVerifier,
    name: &ServerName<'static>,
) -> Result<(), (Error, SslAlert)> {
    require_tls13(ssl).map_err(|e| (e, SslAlert::PROTOCOL_VERSION))?;
    let refuse = |e: rustls::Error| (Error::Tls(Box::new(e)), SslAlert::BAD_CERTIFICATE);
    let mut chain = Vec::new();
    for certificate in ssl.peer_cert_chain().into_iter().flatten() {
        let der = certificate.to_der().map_err(|_| {
            refuse(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ))
        })?;
        chain.push(CertificateDer::from(der));
    }
    let Some((leaf, intermediates)) = chain.split_first() else {
        return Err(refuse(rustls::Error::NoCertificatesPresented));
    };
    // CertificateVerify/Finished remain BoringSSL's job; this is the WebPKI part.
    verifier
        .verify_server_cert(leaf, intermediates, name, &[], UnixTime::now())
        .map(|_| ())
        .map_err(refuse)
}

/// Handshake failure that is neither I/O nor certificate trust.
#[derive(Debug)]
pub(crate) struct ProtocolError(String);
impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProtocolError {}
