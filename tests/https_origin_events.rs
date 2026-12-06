//! F03: denied reservation routes never become the strict node's advertisements.
#![cfg(feature = "https-transport")]

use futures::future::{poll_fn, Ready};
use libp2p::{
    core::transport::{ListenerId, TransportError, TransportEvent},
    multiaddr::Protocol,
    Multiaddr, PeerId, Transport,
};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ME55_messenger::network::{
    admission::AdmitOpts,
    https_transport::{GuardedTransport, HttpsAuthority},
    TransportPolicy,
};

type Event = TransportEvent<Ready<io::Result<()>>, io::Error>;
struct Events(Arc<Mutex<VecDeque<Event>>>);
impl Transport for Events {
    type Output = ();
    type Error = io::Error;
    type Dial = Ready<io::Result<()>>;
    type ListenerUpgrade = Ready<io::Result<()>>;
    fn listen_on(&mut self, _: ListenerId, _: Multiaddr) -> Result<(), TransportError<io::Error>> {
        Ok(())
    }
    fn remove_listener(&mut self, _: ListenerId) -> bool {
        true
    }
    fn dial(&mut self, address: Multiaddr) -> Result<Self::Dial, TransportError<io::Error>> {
        Err(TransportError::MultiaddrNotSupported(address))
    }
    fn dial_as_listener(
        &mut self,
        address: Multiaddr,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        self.dial(address)
    }
    fn address_translation(&self, _: &Multiaddr, _: &Multiaddr) -> Option<Multiaddr> {
        None
    }
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Event> {
        self.0
            .lock()
            .unwrap()
            .pop_front()
            .map(Poll::Ready)
            .unwrap_or(Poll::Pending)
    }
}

#[tokio::test]
async fn strict_guard_filters_mixed_reservation_routes_and_forwards_only_published_expiry() {
    let relay = PeerId::random();
    let receiver = PeerId::random();
    let public = Multiaddr::empty()
        .with(Protocol::Dns4("relay.example.test".into()))
        .with(Protocol::Tcp(443))
        .with(Protocol::Wss("/me55/transport/v1".into()))
        .with(Protocol::P2p(relay));
    let admitted = public
        .clone()
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(receiver));
    let raw: Multiaddr = format!("/ip4/45.9.40.37/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{receiver}")
        .parse()
        .unwrap();
    let foreign = Multiaddr::empty()
        .with(Protocol::Dns4("other.example.test".into()))
        .with(Protocol::Tcp(443))
        .with(Protocol::Wss("/me55/transport/v1".into()))
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(receiver));
    let authority = HttpsAuthority::new(AdmitOpts::default());
    let expiry = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 60;
    authority.replace_signed(&[public], expiry).unwrap();
    let id = ListenerId::next();
    let events = Arc::new(Mutex::new(VecDeque::from([
        TransportEvent::NewAddress {
            listener_id: id,
            listen_addr: raw.clone(),
        },
        TransportEvent::NewAddress {
            listener_id: id,
            listen_addr: foreign.clone(),
        },
        TransportEvent::NewAddress {
            listener_id: id,
            listen_addr: admitted.clone(),
        },
    ])));
    let mut guard = GuardedTransport::new(
        Events(events.clone()).boxed(),
        TransportPolicy::HttpsOnly,
        AdmitOpts::default(),
    )
    .with_authority(authority.clone());
    let event = poll_fn(|cx| Pin::new(&mut guard).poll(cx)).await;
    assert!(
        matches!(event, TransportEvent::NewAddress { listen_addr, .. } if listen_addr == admitted)
    );

    // Once removed from authority, a previously published route must still be
    // withdrawn. Suppressing its expiry would leave stale Identify addresses.
    authority.replace_signed(&[], expiry).unwrap();
    events.lock().unwrap().extend([
        TransportEvent::AddressExpired {
            listener_id: id,
            listen_addr: raw,
        },
        TransportEvent::AddressExpired {
            listener_id: id,
            listen_addr: foreign,
        },
        TransportEvent::AddressExpired {
            listener_id: id,
            listen_addr: admitted.clone(),
        },
    ]);
    let event = poll_fn(|cx| Pin::new(&mut guard).poll(cx)).await;
    assert!(
        matches!(event, TransportEvent::AddressExpired { listen_addr, .. } if listen_addr == admitted)
    );
    assert!(tokio::time::timeout(
        Duration::from_millis(20),
        poll_fn(|cx| Pin::new(&mut guard).poll(cx))
    )
    .await
    .is_err());
}
