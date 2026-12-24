//! `request_response` whose incoming streams share a bounded number of places,
//! with a part of them for every peer. One peer cannot take all of them.
use libp2p::{
    core::Endpoint,
    request_response,
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm,
    },
    Multiaddr, PeerId,
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

type Next = Arc<Mutex<Arc<Semaphore>>>;

/// Places for reading. A codec is not told whose stream it reads, but libp2p
/// clones the codec of the behaviour for every new connection. [`PerPeer`]
/// names the peer before that, and the clone keeps the places of this peer.
pub(super) struct Places {
    pub(super) all: Arc<Semaphore>,
    pub(super) own: Arc<Semaphore>,
    /// Only in the codec of the behaviour itself.
    next: Option<Next>,
}

impl Clone for Places {
    fn clone(&self) -> Self {
        let own = match &self.next {
            Some(next) => next.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            None => self.own.clone(),
        };
        Self {
            all: self.all.clone(),
            own,
            next: None,
        }
    }
}

impl Places {
    pub(super) fn new(all: usize, per_peer: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(all)),
            own: Arc::new(Semaphore::new(per_peer)),
            next: None,
        }
    }

    /// Held until the frame has been read. Never waits.
    pub(super) fn enter(&self) -> io::Result<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let busy = |_| io::Error::new(io::ErrorKind::WouldBlock, "read capacity exhausted");
        let own = self.own.clone().try_acquire_owned().map_err(busy)?;
        let all = self.all.clone().try_acquire_owned().map_err(busy)?;
        Ok((own, all))
    }
}

/// `request_response` with a share of the readers for every peer.
pub struct PerPeer<C: request_response::Codec + Clone + Send + 'static> {
    inner: request_response::Behaviour<C>,
    next: Next,
    peers: HashMap<PeerId, Weak<Semaphore>>,
    per_peer: usize,
}

impl<C: request_response::Codec + Clone + Send + 'static> PerPeer<C> {
    /// `build` makes the behaviour around a codec that holds the given places.
    pub(super) fn new(
        all: usize,
        per_peer: usize,
        build: impl FnOnce(Places) -> request_response::Behaviour<C>,
    ) -> Self {
        let next: Next = Arc::new(Mutex::new(Arc::new(Semaphore::new(per_peer))));
        let places = Places {
            next: Some(next.clone()),
            ..Places::new(all, per_peer)
        };
        Self {
            inner: build(places),
            next,
            peers: HashMap::new(),
            per_peer,
        }
    }

    /// The connection established next belongs to `peer`.
    fn expect(&mut self, peer: PeerId) {
        let known = self.peers.get(&peer).and_then(Weak::upgrade);
        let places = known.unwrap_or_else(|| {
            self.peers.retain(|_, places| places.strong_count() > 0);
            let places = Arc::new(Semaphore::new(self.per_peer));
            self.peers.insert(peer, Arc::downgrade(&places));
            places
        });
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = places;
    }
}

impl<C: request_response::Codec + Clone + Send + 'static> std::ops::Deref for PerPeer<C> {
    type Target = request_response::Behaviour<C>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl<C: request_response::Codec + Clone + Send + 'static> std::ops::DerefMut for PerPeer<C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<C: request_response::Codec + Clone + Send + 'static> NetworkBehaviour for PerPeer<C> {
    type ConnectionHandler =
        <request_response::Behaviour<C> as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <request_response::Behaviour<C> as NetworkBehaviour>::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.expect(peer);
        self.inner
            .handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.expect(peer);
        self.inner
            .handle_established_outbound_connection(id, peer, address, role)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}
