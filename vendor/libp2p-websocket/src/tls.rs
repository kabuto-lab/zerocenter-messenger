// Copyright 2019 Parity Technologies (UK) Ltd.
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction, including without limitation
// the rights to use, copy, modify, merge, publish, distribute, sublicense,
// and/or sell copies of the Software, and to permit persons to whom the
// Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
// OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.

use futures::{AsyncRead, AsyncWrite};
use futures_rustls::{rustls, TlsAcceptor};
use std::{fmt, io, sync::Arc};

#[cfg(feature = "browser-tls")]
use crate::browser::Connector;
#[cfg(feature = "browser-tls")]
pub use crate::browser::ClientStream;
/// Encrypted client stream of this build.
#[cfg(not(feature = "browser-tls"))]
pub type ClientStream<T> = futures_rustls::client::TlsStream<T>;

/// TLS configuration.
#[derive(Clone)]
pub struct Config {
    client: Connector,
    pub(crate) server: Option<TlsAcceptor>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Config")
    }
}

/// Private key, DER-encoded ASN.1 in either PKCS#8 or PKCS#1 format.
pub struct PrivateKey(rustls::pki_types::PrivateKeyDer<'static>);

impl PrivateKey {
    /// Assert the given bytes are DER-encoded ASN.1 in either PKCS#8 or PKCS#1 format.
    pub fn new(bytes: Vec<u8>) -> Self {
        PrivateKey(
            rustls::pki_types::PrivateKeyDer::try_from(bytes)
                .expect("unknown or invalid key format"),
        )
    }
}

impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        Self(self.0.clone_key())
    }
}

/// Certificate, DER-encoded X.509 format.
#[derive(Debug, Clone)]
pub struct Certificate(rustls::pki_types::CertificateDer<'static>);

impl Certificate {
    /// Assert the given bytes are in DER-encoded X.509 format.
    pub fn new(bytes: Vec<u8>) -> Self {
        Certificate(rustls::pki_types::CertificateDer::from(bytes))
    }
}

impl Config {
    /// Create a new TLS configuration with the given server key and certificate chain.
    pub fn new<I>(key: PrivateKey, certs: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = Certificate>,
    {
        let mut builder = Config::builder();
        builder.server(key, certs)?;
        Ok(builder.finish())
    }

    /// Create a client-only configuration.
    pub fn client() -> Self {
        Config {
            client: Connector::new(client_root_store()),
            server: None,
        }
    }

    /// TLS client handshake shared by the WSS carrier and HTTPS discovery, so both
    /// show one fingerprint. Chain, hostname and time are verified; anything but
    /// TLS 1.3 with ALPN `http/1.1` is refused before application bytes.
    pub async fn connect<T>(&self, host: &str, io: T) -> Result<ClientStream<T>, Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.client.connect(dns_name_ref(host)?, io).await
    }

    pub(crate) async fn connect_name<T>(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        io: T,
    ) -> Result<ClientStream<T>, Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        self.client.connect(name, io).await
    }

    /// Create a new TLS configuration builder.
    pub fn builder() -> Builder {
        Builder {
            client_root_store: client_root_store(),
            server: None,
        }
    }
}

/// Default client: rustls, TLS 1.3 only.
#[cfg(not(feature = "browser-tls"))]
#[derive(Clone)]
struct Connector(futures_rustls::TlsConnector);

#[cfg(not(feature = "browser-tls"))]
impl Connector {
    fn new(roots: rustls::RootCertStore) -> Self {
        let provider = rustls::crypto::ring::default_provider();
        let mut client = rustls::ClientConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        client.enable_early_data = false;
        Self(Arc::new(client).into())
    }

    async fn connect<T>(
        &self,
        name: rustls::pki_types::ServerName<'static>,
        io: T,
    ) -> Result<ClientStream<T>, Error>
    where
        T: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = self.0.connect(name, io).await?;
        if stream.get_ref().1.alpn_protocol() != Some(b"http/1.1".as_slice()) {
            return Err(Error::PolicyMismatch("TLS requires negotiated ALPN http/1.1"));
        }
        Ok(stream)
    }
}

/// `User-Agent` matching the client fingerprint, if this build has a profile.
pub fn client_user_agent() -> Option<&'static str> {
    #[cfg(feature = "browser-tls")]
    return Some(crate::browser::user_agent());
    #[cfg(not(feature = "browser-tls"))]
    None
}

/// Setup the rustls client configuration.
fn client_root_store() -> rustls::RootCertStore {
    let mut client_root_store = rustls::RootCertStore::empty();
    client_root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    client_root_store
}

/// TLS configuration builder.
pub struct Builder {
    client_root_store: rustls::RootCertStore,
    server: Option<rustls::ServerConfig>,
}

impl Builder {
    /// Set server key and certificate chain.
    pub fn server<I>(&mut self, key: PrivateKey, certs: I) -> Result<&mut Self, Error>
    where
        I: IntoIterator<Item = Certificate>,
    {
        let certs = certs.into_iter().map(|c| c.0).collect();
        let provider = rustls::crypto::ring::default_provider();
        let mut server = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key.0)
            .map_err(|e| Error::Tls(Box::new(e)))?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        server.max_early_data_size = 0;
        self.server = Some(server);
        Ok(self)
    }

    /// Add an additional trust anchor.
    pub fn add_trust(&mut self, cert: &Certificate) -> Result<&mut Self, Error> {
        self.client_root_store
            .add(cert.0.to_owned())
            .map_err(|e| Error::Tls(Box::new(e)))?;
        Ok(self)
    }

    /// Finish configuration.
    pub fn finish(self) -> Config {
        Config {
            client: Connector::new(self.client_root_store),
            server: self.server.map(|s| Arc::new(s).into()),
        }
    }
}

pub(crate) fn dns_name_ref(name: &str) -> Result<rustls::pki_types::ServerName<'static>, Error> {
    rustls::pki_types::ServerName::try_from(String::from(name))
        .map_err(|_| Error::InvalidDnsName(name.into()))
}

// Error //////////////////////////////////////////////////////////////////////////////////////////

/// Stable handshake failure categories without depending on display messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureKind {
    CertificateInvalid,
    PolicyMismatch,
    Unavailable,
}

/// TLS related errors.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An underlying I/O error.
    Io(io::Error),
    /// Actual TLS error.
    Tls(Box<dyn std::error::Error + Send + Sync>),
    /// The DNS name was invalid.
    InvalidDnsName(String),
    /// A required local TLS policy was not negotiated.
    PolicyMismatch(&'static str),
}

impl Error {
    pub fn failure_kind(&self) -> FailureKind {
        if matches!(self, Self::InvalidDnsName(_) | Self::PolicyMismatch(_)) {
            return FailureKind::PolicyMismatch;
        }
        let mut error: &(dyn std::error::Error + 'static) = match self {
            Self::Io(error) => error,
            Self::Tls(error) => error.as_ref(),
            _ => return FailureKind::PolicyMismatch,
        };
        for _ in 0..16 {
            if let Some(error) = error.downcast_ref::<rustls::Error>() {
                return match error {
                    rustls::Error::InvalidCertificate(_)
                    | rustls::Error::NoCertificatesPresented => FailureKind::CertificateInvalid,
                    _ => FailureKind::PolicyMismatch,
                };
            }
            #[cfg(feature = "browser-tls")]
            if error.is::<crate::browser::ProtocolError>() {
                return FailureKind::PolicyMismatch;
            }
            let next = if let Some(io_error) = error.downcast_ref::<io::Error>() {
                io_error
                    .get_ref()
                    .map(|inner| inner as &(dyn std::error::Error + 'static))
            } else {
                error.source()
            };
            match next {
                Some(source) => error = source,
                None => break,
            }
        }
        FailureKind::Unavailable
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::Tls(e) => write!(f, "tls error: {e}"),
            Error::InvalidDnsName(n) => write!(f, "invalid DNS name: {n}"),
            Error::PolicyMismatch(reason) => write!(f, "TLS policy mismatch: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Tls(e) => Some(&**e),
            Error::InvalidDnsName(_) | Error::PolicyMismatch(_) => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}
