//! Final transport boundary: covers explicit and behaviour-generated operations.
use super::HttpsAuthority;
use crate::network::admission::{admit_dial, admit_listen, classify, AddrClass, AdmitOpts};
use crate::network::transport_failure::failure_io;
use crate::network::transport_policy::TransportPolicy;
use crate::network::TransportFailureKind;
use futures::future::BoxFuture;
use libp2p::core::transport::{Boxed, ListenerId, TransportError, TransportEvent};
use libp2p::{Multiaddr, Transport};
use std::{
    collections::HashSet,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::SystemTime,
};

pub struct GuardedTransport<O> {
    inner: Boxed<O>,
    policy: TransportPolicy,
    opts: AdmitOpts,
    authority: Option<HttpsAuthority>,
    published: HashSet<(ListenerId, Multiaddr)>,
}

impl<O> GuardedTransport<O> {
    pub fn new(inner: Boxed<O>, policy: TransportPolicy, opts: AdmitOpts) -> Self {
        Self {
            inner,
            policy,
            opts,
            authority: None,
            published: HashSet::new(),
        }
    }

    /// Runtime strict swarms must install verified/explicit origin authority.
    pub fn with_authority(mut self, authority: HttpsAuthority) -> Self {
        self.authority = Some(authority);
        self
    }

    fn dial_admission(&self, addr: &Multiaddr) -> Result<(), TransportError<io::Error>> {
        admit_dial(self.policy, addr, self.opts).map_err(|e| {
            TransportError::Other(failure_io(TransportFailureKind::PolicyDenied, e))
        })?;
        if let Some(authority) = &self.authority {
            authority.permit(addr).map_err(TransportError::Other)?;
        }
        Ok(())
    }

    fn listen_admission(&self, addr: &Multiaddr) -> Result<(), TransportError<io::Error>> {
        admit_listen(self.policy, addr, self.opts).map_err(|error| {
            TransportError::Other(failure_io(TransportFailureKind::PolicyDenied, error))
        })?;
        if let Some(authority) = &self.authority {
            match classify(addr) {
                AddrClass::Circuit { .. } => {
                    authority.permit(addr).map_err(TransportError::Other)?;
                }
                AddrClass::PlainWs { .. } | AddrClass::WssIpLiteral { .. }
                    if self.opts.privileged_ingress => {}
                _ => {
                    return Err(TransportError::Other(failure_io(
                        TransportFailureKind::PolicyDenied,
                        "strict direct listening requires the privileged loopback ingress",
                    )))
                }
            }
        }
        Ok(())
    }

    fn guard_future(
        &self,
        address: Multiaddr,
        dial: <Boxed<O> as Transport>::Dial,
    ) -> BoxFuture<'static, io::Result<O>>
    where
        O: 'static,
    {
        let authority = self.authority.clone();
        Box::pin(async move {
            let Some(authority) = authority else {
                return dial.await;
            };
            let mut changes = authority.subscribe();
            let mut dial = dial;
            loop {
                // Recheck before the first poll and after every authority change.
                // Dropping this wrapper also drops the whole underlying handshake.
                let permit = authority.permit(&address)?;
                let expiry = async {
                    match permit.expires_at {
                        Some(deadline) => {
                            let remaining = deadline
                                .duration_since(SystemTime::now())
                                .unwrap_or_default();
                            tokio::time::sleep(remaining).await;
                        }
                        None => futures::future::pending::<()>().await,
                    }
                };
                tokio::select! {
                    biased;
                    _ = expiry => return Err(failure_io(TransportFailureKind::PolicyDenied, "signed HTTPS authority expired during handshake")),
                    change = changes.changed() => {
                        if change.is_err() { return Err(failure_io(TransportFailureKind::PolicyDenied, "HTTPS authority unavailable")); }
                    }
                    result = &mut dial => {
                        authority.permit(&address)?;
                        return result;
                    }
                }
            }
        })
    }
}

impl<O: 'static> Transport for GuardedTransport<O> {
    type Output = O;
    type Error = io::Error;
    type ListenerUpgrade = <Boxed<O> as Transport>::ListenerUpgrade;
    type Dial = BoxFuture<'static, io::Result<O>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.listen_admission(&addr)?;
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.dial_admission(&addr)?;
        let dial = self.inner.dial(addr.clone())?;
        Ok(self.guard_future(addr, dial))
    }

    fn dial_as_listener(
        &mut self,
        addr: Multiaddr,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.dial_admission(&addr)?;
        let dial = self.inner.dial_as_listener(addr.clone())?;
        Ok(self.guard_future(addr, dial))
    }

    fn address_translation(&self, listen: &Multiaddr, observed: &Multiaddr) -> Option<Multiaddr> {
        let candidate = self.inner.address_translation(listen, observed)?;
        self.dial_admission(&candidate).ok().map(|_| candidate)
    }

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        // A relay can return mixed Legacy/WSS routes in one reservation. Never
        // promote denied raw or unauthorized routes into our own listener set.
        for _ in 0..32 {
            let event = match Pin::new(&mut this.inner).poll(cx) {
                Poll::Ready(event) => event,
                Poll::Pending => return Poll::Pending,
            };
            match &event {
                TransportEvent::NewAddress {
                    listener_id,
                    listen_addr,
                } => {
                    if this.listen_admission(listen_addr).is_err() {
                        continue;
                    }
                    let key = (*listener_id, listen_addr.clone());
                    if !this.published.contains(&key) && this.published.len() >= 256 {
                        continue;
                    }
                    this.published.insert(key);
                }
                TransportEvent::AddressExpired {
                    listener_id,
                    listen_addr,
                } => {
                    // Forward an expiry for an address previously emitted even if
                    // its signed authority has expired; stale routes must be removed.
                    if !this.published.remove(&(*listener_id, listen_addr.clone())) {
                        continue;
                    }
                }
                TransportEvent::ListenerClosed { listener_id, .. } => {
                    this.published.retain(|(id, _)| id != listener_id);
                }
                _ => {}
            }
            return Poll::Ready(event);
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}
