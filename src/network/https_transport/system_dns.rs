//! System resolver for the strict carrier. Keep this *inside* WsConfig: only
//! TCP receives resolved IPs; TLS SNI, HTTP Host and origin authority keep DNS.
//!
//! `ToSocketAddrs` calls the OS resolver (including Android's network resolver),
//! without reading resolv.conf or installing an application DNS server/cache.
//! A running OS lookup cannot be forcibly cancelled. Its process-wide permit is
//! retained by the blocking job, even after timeout, node stop or reconstruction.
//! Thus abandoned lookups remain bounded and can never initiate a late TCP dial.
//!
//! A censor, captive portal or local proxy may answer with an address of its own.
//! The answer alone proves nothing: "fake IP" VPN clients hand out 198.18.0.0/15
//! for every name and then forward correctly, so such an address is still tried.
//! Only if it fails is the failure reported as DNS instead of "server down". A
//! wrong but ordinary public address cannot be told apart here; it is caught by
//! certificate validation and reported as such. TLS checks are never relaxed.
//!
//! When the resolver gives no answer, or one that does not work, the addresses
//! the owner signed for this host are tried as well. They take the place of the
//! resolver's answer and nothing else.

use crate::network::bootstrap::fallback::{self, is_special_use};
use crate::network::transport_failure::{failure_io, TransportFailureKind as Kind};
use futures::{future::BoxFuture, FutureExt, TryFutureExt};
use libp2p::core::{
    connection::Endpoint,
    transport::{ListenerId, TransportError, TransportEvent},
    Transport,
};
use libp2p::{multiaddr::Protocol, Multiaddr};
use std::{
    error::Error,
    io,
    net::{IpAddr, ToSocketAddrs},
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::Semaphore;

const DNS_DEADLINE: Duration = Duration::from_secs(5);
const MAX_LOOKUPS: usize = 8;
const MAX_IP_ANSWERS: usize = 8;
/// A silently dropped SYN must leave time for the next answer and for TLS within
/// the 30 s dial budget, and must not be reported as an overall timeout.
const TCP_ATTEMPT_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
enum Family {
    Either,
    V4,
    V6,
}

fn bounded_addresses(addresses: impl IntoIterator<Item = IpAddr>, family: Family) -> Vec<IpAddr> {
    let mut result = Vec::with_capacity(MAX_IP_ANSWERS);
    for ip in addresses {
        if matches!(
            (family, ip),
            (Family::V4, IpAddr::V6(_)) | (Family::V6, IpAddr::V4(_))
        ) || result.contains(&ip)
        {
            continue;
        }
        result.push(ip);
        if result.len() == MAX_IP_ANSWERS {
            break;
        }
    }
    result
}

/// `localhost` is the only name for which a loopback answer is the right one.
fn names_this_machine(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

type Resolve = dyn Fn(&str, u16, Family) -> io::Result<Vec<IpAddr>> + Send + Sync;

#[derive(Clone)]
struct Lookup {
    slots: Arc<Semaphore>,
    resolve: Arc<Resolve>,
    deadline: Duration,
}

impl Lookup {
    fn system() -> Self {
        static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
        Self {
            slots: SLOTS
                .get_or_init(|| Arc::new(Semaphore::new(MAX_LOOKUPS)))
                .clone(),
            resolve: Arc::new(|host, port, family| {
                let answers = (host, port).to_socket_addrs()?;
                Ok(bounded_addresses(answers.map(|answer| answer.ip()), family))
            }),
            deadline: DNS_DEADLINE,
        }
    }

    async fn run(self, host: String, port: u16, family: Family) -> io::Result<Vec<IpAddr>> {
        // One deadline includes both waiting for a worker and the OS lookup.
        tokio::time::timeout(self.deadline, async move {
            let permit = self
                .slots
                .acquire_owned()
                .await
                .map_err(|error| failure_io(Kind::DnsFailed, error))?;
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let answers = (self.resolve)(&host, port, family)
                    .map_err(|error| failure_io(Kind::DnsFailed, error))?;
                let answers = bounded_addresses(answers, family);
                if answers.is_empty() {
                    return Err(failure_io(
                        Kind::DnsFailed,
                        "system resolver returned no matching addresses",
                    ));
                }
                Ok(answers)
            })
            .await
            .map_err(|error| failure_io(Kind::DnsFailed, error))?
        })
        .await
        .map_err(|error| failure_io(Kind::DnsFailed, error))?
    }
}

pub(super) struct SystemDns<T> {
    inner: Arc<Mutex<T>>,
    lookup: Lookup,
}

impl<T> SystemDns<T> {
    pub(super) fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            lookup: Lookup::system(),
        }
    }
}

fn tcp_failure<E: Error + Send + Sync + 'static>(error: E) -> io::Error {
    failure_io(Kind::TcpFailed, error)
}

impl<T> Transport for SystemDns<T>
where
    T: Transport + Send + Unpin + 'static,
    T::Output: Send,
    T::Error: Error + Send + Sync + 'static,
    T::Dial: Send + 'static,
{
    type Output = T::Output;
    type Error = io::Error;
    type ListenerUpgrade = futures::future::MapErr<T::ListenerUpgrade, fn(T::Error) -> io::Error>;
    type Dial = BoxFuture<'static, io::Result<T::Output>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner
            .lock()
            .expect("TCP transport lock poisoned")
            .listen_on(id, addr)
            .map_err(|error| error.map(tcp_failure))
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner
            .lock()
            .expect("TCP transport lock poisoned")
            .remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.do_dial(addr, Endpoint::Dialer)
    }

    fn dial_as_listener(
        &mut self,
        addr: Multiaddr,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.do_dial(addr, Endpoint::Listener)
    }

    fn address_translation(&self, server: &Multiaddr, observed: &Multiaddr) -> Option<Multiaddr> {
        self.inner
            .lock()
            .expect("TCP transport lock poisoned")
            .address_translation(server, observed)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let mut inner = self.inner.lock().expect("TCP transport lock poisoned");
        Pin::new(&mut *inner).poll(cx).map(|event| {
            event
                .map_upgrade(|upgrade| upgrade.map_err(tcp_failure::<T::Error> as fn(_) -> _))
                .map_err(tcp_failure)
        })
    }
}

impl<T> SystemDns<T>
where
    T: Transport + Send + Unpin + 'static,
    T::Output: Send,
    T::Error: Error + Send + Sync + 'static,
    T::Dial: Send + 'static,
{
    fn do_dial(
        &mut self,
        addr: Multiaddr,
        role: Endpoint,
    ) -> Result<BoxFuture<'static, io::Result<T::Output>>, TransportError<io::Error>> {
        let mut protocols = addr.iter();
        let (host, family) = match protocols.next() {
            Some(Protocol::Dns(host)) => (host.into_owned(), Family::Either),
            Some(Protocol::Dns4(host)) => (host.into_owned(), Family::V4),
            Some(Protocol::Dns6(host)) => (host.into_owned(), Family::V6),
            Some(Protocol::Ip4(_) | Protocol::Ip6(_)) => {
                // Explicit loopback WS listeners/dials still use ordinary TCP.
                let dial = dial_inner(&self.inner, addr, role)?;
                return Ok(dial.map_err(tcp_failure).boxed());
            }
            _ => return Err(TransportError::MultiaddrNotSupported(addr)),
        };
        let Some(Protocol::Tcp(port)) = protocols.next() else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        if !crate::network::admission::valid_dns_host(&host)
            || port == 0
            || !matches!(protocols.next(), None | Some(Protocol::P2p(_)))
            || protocols.next().is_some()
        {
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        let lookup = self.lookup.clone();
        let inner = self.inner.clone();
        let local = names_this_machine(&host);
        Ok(async move {
            let mut signed = bounded_addresses(fallback::signed_addresses(&host, port), family);
            let answers = match lookup.run(host.clone(), port, family).await {
                Ok(answers) => answers,
                Err(error) if signed.is_empty() => return Err(error),
                Err(error) => {
                    tracing::info!("DNS gave no server address; trying the owner-signed one");
                    return dial_in_turn(&inner, &addr, role, signed).await.map_err(|last| {
                        failure_io(
                            Kind::DnsFailed,
                            format!("{error}; the owner-signed address did not work either: {last}"),
                        )
                    });
                }
            };
            signed.retain(|ip| !answers.contains(ip));
            let substituted = !local && answers.iter().all(|ip| is_special_use(*ip));
            let result = if signed.is_empty() {
                dial_in_turn(&inner, &addr, role, answers).await
            } else {
                let from_dns = async {
                    // However many false answers there are, keep time for the rest.
                    let attempts = dial_in_turn(&inner, &addr, role, answers);
                    let output = tokio::time::timeout(TCP_ATTEMPT_DEADLINE, attempts)
                        .await
                        .unwrap_or_else(|elapsed| Err(tcp_failure(elapsed)))?;
                    fallback::doubt_resolver(&host, port);
                    Ok(output)
                };
                let from_list = dial_in_turn(&inner, &addr, role, signed);
                if fallback::resolver_doubted(&host, port) {
                    tracing::info!("The address from DNS did not serve; trying the owner-signed one");
                    match from_list.await {
                        Ok(output) => Ok(output),
                        Err(_) => from_dns.await,
                    }
                } else {
                    match from_dns.await {
                        Ok(output) => Ok(output),
                        Err(error) => {
                            tracing::info!("The address from DNS did not answer; trying the owner-signed one");
                            from_list.await.map_err(|_| error)
                        }
                    }
                }
            };
            result.map_err(|last: io::Error| {
                if !substituted {
                    return last;
                }
                tracing::warn!("DNS answered with a non-public address for a server name; the reply is probably substituted");
                failure_io(
                    Kind::DnsFailed,
                    format!("DNS answered with a non-public address, which did not work: {last}"),
                )
            })
        }
        .boxed())
    }
}

/// Try each address over plain TCP, keeping the rest of `addr` unchanged.
async fn dial_in_turn<T>(
    inner: &Mutex<T>,
    addr: &Multiaddr,
    role: Endpoint,
    addresses: Vec<IpAddr>,
) -> io::Result<T::Output>
where
    T: Transport,
    T::Error: Error + Send + Sync + 'static,
{
    let mut last = None;
    for ip in addresses {
        let mut resolved = Multiaddr::empty().with(match ip {
            IpAddr::V4(ip) => Protocol::Ip4(ip),
            IpAddr::V6(ip) => Protocol::Ip6(ip),
        });
        for protocol in addr.iter().skip(1) {
            resolved.push(protocol);
        }
        match dial_inner(inner, resolved, role) {
            Ok(dial) => match tokio::time::timeout(TCP_ATTEMPT_DEADLINE, dial).await {
                Ok(Ok(output)) => return Ok(output),
                Ok(Err(error)) => last = Some(tcp_failure(error)),
                Err(elapsed) => last = Some(tcp_failure(elapsed)),
            },
            Err(TransportError::Other(error)) => last = Some(error),
            Err(TransportError::MultiaddrNotSupported(_)) => {
                last = Some(failure_io(
                    Kind::PolicyDenied,
                    "resolved address unsupported by TCP transport",
                ));
            }
        }
    }
    Err(last.unwrap_or_else(|| {
        failure_io(Kind::DnsFailed, "system resolver returned no addresses")
    }))
}

fn dial_inner<T>(
    inner: &Mutex<T>,
    addr: Multiaddr,
    role: Endpoint,
) -> Result<T::Dial, TransportError<io::Error>>
where
    T: Transport,
    T::Error: Error + Send + Sync + 'static,
{
    let mut inner = inner.lock().expect("TCP transport lock poisoned");
    match role {
        Endpoint::Dialer => inner.dial(addr),
        Endpoint::Listener => inner.dial_as_listener(addr),
    }
    .map_err(|error| error.map(tcp_failure))
}

#[cfg(test)]
#[path = "system_dns_tests.rs"]
mod tests;
