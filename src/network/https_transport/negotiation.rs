//! Per-stack handshake bound. Inner circuits share the outer carrier budget,
//! but cannot occupy its last slot: relay establishment must remain possible.
use crate::network::transport_failure::{failure_io, TransportFailureKind};
use futures::{future::BoxFuture, FutureExt};
use libp2p::{
    core::transport::{Boxed, ListenerId, TransportError, TransportEvent},
    multiaddr::Protocol,
    Multiaddr, Transport,
};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

const MAX_NEGOTIATING: usize = 8;
const MAX_CIRCUITS: usize = MAX_NEGOTIATING - 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Branch {
    Carrier,
    Circuit,
}

#[derive(Default)]
struct Counts {
    total: usize,
    circuits: usize,
}

#[derive(Clone, Default)]
pub(super) struct Budget(Arc<Mutex<Counts>>);

struct Permit {
    budget: Budget,
    branch: Branch,
}

impl Budget {
    fn acquire(&self, branch: Branch) -> io::Result<Permit> {
        let mut counts = self.0.lock().expect("negotiation budget lock poisoned");
        if counts.total >= MAX_NEGOTIATING
            || (branch == Branch::Circuit && counts.circuits >= MAX_CIRCUITS)
        {
            return Err(failure_io(
                TransportFailureKind::IngressUnavailable,
                "HTTPS negotiation capacity exhausted",
            ));
        }
        counts.total += 1;
        if branch == Branch::Circuit {
            counts.circuits += 1;
        }
        Ok(Permit {
            budget: self.clone(),
            branch,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut counts = self
            .budget
            .0
            .lock()
            .expect("negotiation budget lock poisoned");
        counts.total -= 1;
        if self.branch == Branch::Circuit {
            counts.circuits -= 1;
        }
    }
}

pub(super) struct BoundedTransport<O> {
    inner: Boxed<O>,
    budget: Budget,
    branch: Branch,
}

impl<O: Send + 'static> BoundedTransport<O> {
    pub(super) fn new(inner: Boxed<O>, budget: Budget, branch: Branch) -> Self {
        Self {
            inner,
            budget,
            branch,
        }
    }

    fn admit_branch(&self, address: &Multiaddr) -> Result<(), TransportError<io::Error>> {
        let circuit = address
            .iter()
            .any(|protocol| protocol == Protocol::P2pCircuit);
        if circuit != (self.branch == Branch::Circuit) {
            // OrTransport must try the other branch before a capacity check.
            return Err(TransportError::MultiaddrNotSupported(address.clone()));
        }
        Ok(())
    }

    fn hold(
        permit: Permit,
        upgrade: BoxFuture<'static, io::Result<O>>,
    ) -> BoxFuture<'static, io::Result<O>> {
        async move {
            let _permit = permit;
            upgrade.await
        }
        .boxed()
    }
}

impl<O: Send + 'static> Transport for BoundedTransport<O> {
    type Output = O;
    type Error = io::Error;
    type Dial = BoxFuture<'static, io::Result<O>>;
    type ListenerUpgrade = BoxFuture<'static, io::Result<O>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<Self::Error>> {
        self.inner.listen_on(id, addr)
    }
    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }
    fn dial(&mut self, addr: Multiaddr) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.admit_branch(&addr)?;
        let permit = self
            .budget
            .acquire(self.branch)
            .map_err(TransportError::Other)?;
        let dial = self.inner.dial(addr)?;
        Ok(Self::hold(permit, dial))
    }
    fn dial_as_listener(
        &mut self,
        addr: Multiaddr,
    ) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.admit_branch(&addr)?;
        let permit = self
            .budget
            .acquire(self.branch)
            .map_err(TransportError::Other)?;
        let dial = self.inner.dial_as_listener(addr)?;
        Ok(Self::hold(permit, dial))
    }
    fn address_translation(&self, listen: &Multiaddr, observed: &Multiaddr) -> Option<Multiaddr> {
        self.inner.address_translation(listen, observed)
    }
    fn poll(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll(cx).map(|event| {
            event.map_upgrade(|upgrade| {
                match this.budget.acquire(this.branch) {
                    Ok(permit) => Self::hold(permit, upgrade),
                    Err(error) => {
                        // TCP accept has occurred, but no TLS/HTTP/Noise payload has
                        // been polled or allocated. Close this socket immediately.
                        drop(upgrade);
                        futures::future::ready(Err(error)).boxed()
                    }
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inner_circuits_leave_outer_slot_and_cancellation_returns_capacity() {
        let budget = Budget::default();
        let mut circuits = Vec::new();
        for _ in 0..7 {
            circuits.push(budget.acquire(Branch::Circuit).unwrap());
        }
        assert!(budget.acquire(Branch::Circuit).is_err());
        let outer = budget.acquire(Branch::Carrier).unwrap();
        assert!(budget.acquire(Branch::Carrier).is_err());
        assert_eq!(budget.0.lock().unwrap().total, 8);
        drop(outer);
        drop(circuits.pop());
        let replacement = budget.acquire(Branch::Circuit).unwrap();
        let outer = budget.acquire(Branch::Carrier).unwrap();
        drop((circuits, replacement, outer));
        assert_eq!(budget.0.lock().unwrap().total, 0);
    }
}
