//! System resolver for the strict carrier. Keep this *inside* WsConfig: only
//! TCP receives resolved IPs; TLS SNI, HTTP Host and origin authority keep DNS.
//!
//! `ToSocketAddrs` calls the OS resolver (including Android's network resolver),
//! without reading resolv.conf or installing an application DNS server/cache.
//! A running OS lookup cannot be forcibly cancelled. Its process-wide permit is
//! retained by the blocking job, even after timeout, node stop or reconstruction.
//! Thus abandoned lookups remain bounded and can never initiate a late TCP dial.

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
        Ok(async move {
            let answers = lookup.run(host, port, family).await?;
            let mut last = None;
            for ip in answers {
                let mut resolved = Multiaddr::empty().with(match ip {
                    IpAddr::V4(ip) => Protocol::Ip4(ip),
                    IpAddr::V6(ip) => Protocol::Ip6(ip),
                });
                for protocol in addr.iter().skip(1) {
                    resolved.push(protocol);
                }
                let dial = dial_inner(&inner, resolved, role);
                match dial {
                    Ok(dial) => match dial.await {
                        Ok(output) => return Ok(output),
                        Err(error) => last = Some(tcp_failure(error)),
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
        .boxed())
    }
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
