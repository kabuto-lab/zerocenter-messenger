//! What one stranger may hold: connections of a node and circuits of a relay.
//! Identities cost nothing, so the shares are counted by address.
use super::behaviour::LoopbackIngress;
use libp2p::{
    core::Endpoint,
    multiaddr::Protocol,
    relay,
    swarm::{
        dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
        THandlerInEvent, THandlerOutEvent, ToSwarm,
    },
    Multiaddr, PeerId,
};
use std::{
    collections::HashMap,
    fmt,
    net::IpAddr,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

/// Incoming connections of one address, the same number as in our nginx.
/// Behind one address there may be a whole mobile operator.
const PER_ADDRESS: usize = 64;
/// Incoming connections of one IPv6 /48. One customer often gets a /56 or a /48,
/// so without this a few of them would be enough for the whole server.
const PER_SITE: usize = 256;
/// Incoming connections of one identity: both sides dial, a circuit, a direct
/// upgrade, and what is left of a network that has just changed.
const PER_PEER: usize = 16;
/// Incoming connections of a public server and of an ordinary client.
const SERVER_TOTAL: usize = 1024;
const CLIENT_TOTAL: usize = 256;
/// Circuits opened from one address at the same time.
pub(super) const CIRCUITS_PER_ADDRESS: usize = 32;
/// A circuit that is neither accepted nor refused by now does not count.
const CIRCUIT_ANSWER: Duration = Duration::from_secs(60);

/// The address the other side comes from; one IPv6 client owns a whole /64.
/// `None`: a circuit, or our own HTTPS proxy, which counts addresses itself.
fn source(remote: &Multiaddr, ingress: Option<&LoopbackIngress>) -> Option<IpAddr> {
    if ingress.is_some_and(|ingress| ingress.matches(remote))
        || remote.iter().any(|part| part == Protocol::P2pCircuit)
    {
        return None;
    }
    match remote.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(match ip.to_ipv4_mapped() {
            Some(ip) => ip.into(),
            None => std::net::Ipv6Addr::from(u128::from(ip) >> 64 << 64).into(),
        }),
        _ => None,
    }
}

/// The /48 of an address that `source` returned.
fn site(from: IpAddr) -> Option<u128> {
    match from {
        IpAddr::V4(_) => None,
        IpAddr::V6(ip) => Some(u128::from(ip) >> 80),
    }
}

#[derive(Debug)]
struct TooMany(&'static str);
impl fmt::Display for TooMany {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "too many incoming connections {}", self.0)
    }
}
impl std::error::Error for TooMany {}

struct Incoming {
    from: Option<IpAddr>,
    peer: Option<PeerId>,
}

/// Refuses incoming connections above the shares. Never closes an open one and
/// never touches the connections we make.
pub struct ConnectionLimits {
    open: HashMap<ConnectionId, Incoming>,
    total: usize,
    ingress: Option<LoopbackIngress>,
}

impl ConnectionLimits {
    pub(super) fn new(server: bool, ingress: Option<LoopbackIngress>) -> Self {
        Self {
            open: HashMap::new(),
            total: if server { SERVER_TOTAL } else { CLIENT_TOTAL },
            ingress,
        }
    }
    fn check(&self, fits: bool, whose: &'static str) -> Result<(), ConnectionDenied> {
        if fits {
            Ok(())
        } else {
            Err(ConnectionDenied::new(TooMany(whose)))
        }
    }
}

impl NetworkBehaviour for ConnectionLimits {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    /// Before any handshake: a refused connection costs us almost nothing.
    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        _: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let from = source(remote, self.ingress.as_ref());
        self.check(self.open.len() < self.total, "in total")?;
        if let Some(ip) = from {
            let same = self.open.values().filter(|c| c.from == from).count();
            self.check(same < PER_ADDRESS, "from one address")?;
            if let Some(net) = site(ip) {
                let near = |c: &&Incoming| c.from.and_then(site) == Some(net);
                let near = self.open.values().filter(near).count();
                self.check(near < PER_SITE, "from one network")?;
            }
        }
        self.open.insert(id, Incoming { from, peer: None });
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let same = self.open.values().filter(|c| c.peer == Some(peer)).count();
        self.check(same < PER_PEER, "of one peer")?;
        if let Some(incoming) = self.open.get_mut(&id) {
            incoming.peer = Some(peer);
        }
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionClosed(closed) => {
                self.open.remove(&closed.connection_id);
            }
            // Also after a refusal by us or by another behaviour.
            FromSwarm::ListenFailure(failed) => {
                self.open.remove(&failed.connection_id);
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

struct Circuit {
    source: PeerId,
    from: IpAddr,
    /// Until then it is only asked for.
    accepted: bool,
    since: Instant,
}

#[derive(Default)]
struct Shares {
    circuits: Vec<Circuit>,
    /// Refusals still to be reported that do not end a circuit counted here:
    /// ours, and those that follow another report about the same attempt.
    expected: HashMap<PeerId, usize>,
    /// Where a peer asked from last.
    seen: HashMap<PeerId, IpAddr>,
}

/// Circuits by the address of the side that opened them. The relay of libp2p
/// limits only their rate and the total.
#[derive(Clone, Default)]
struct Circuits(Arc<Mutex<Shares>>);

impl Circuits {
    fn with<T>(&self, change: impl FnOnce(&mut Shares) -> T) -> T {
        change(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The last of the rate limiters. After a yes the relay may still refuse,
    /// because nobody has reserved the place that is asked for.
    fn ask(&self, source: PeerId, from: IpAddr, now: Instant) -> bool {
        self.with(|all| {
            all.circuits.retain(|c| {
                let lifetime = if c.accepted {
                    super::behaviour::MAX_CIRCUIT_DURATION + CIRCUIT_ANSWER
                } else {
                    CIRCUIT_ANSWER
                };
                now.saturating_duration_since(c.since) < lifetime
            });
            all.seen.insert(source, from);
            let same = all.circuits.iter().filter(|c| c.from == from).count();
            if same >= CIRCUITS_PER_ADDRESS {
                *all.expected.entry(source).or_default() += 1;
                return false;
            }
            all.circuits.push(Circuit {
                source,
                from,
                accepted: false,
                since: now,
            });
            true
        })
    }

    fn accepted(&self, source: PeerId) {
        self.with(|all| {
            let asked = |c: &&mut Circuit| c.source == source && !c.accepted;
            if let Some(circuit) = all.circuits.iter_mut().find(asked) {
                circuit.accepted = true;
                circuit.since = Instant::now();
            } else if let Some(from) = all.seen.get(&source) {
                // Given back too early: an open circuit always counts.
                all.circuits.push(Circuit {
                    source,
                    from: *from,
                    accepted: true,
                    since: Instant::now(),
                });
            }
        });
    }

    fn ended(&self, source: PeerId, accepted: bool) {
        self.with(|all| all.end(source, accepted));
    }

    /// The other side did not answer. The relay reports the refusal as well.
    fn unanswered(&self, source: PeerId) {
        self.with(|all| {
            all.end(source, false);
            if all.seen.contains_key(&source) {
                *all.expected.entry(source).or_default() += 1;
            }
        });
    }

    fn refused(&self, source: PeerId) {
        self.with(|all| match all.expected.get_mut(&source) {
            Some(left) if *left > 0 => *left -= 1,
            _ => all.end(source, false),
        });
    }

    fn gone(&self, source: PeerId) {
        self.with(|all| {
            all.circuits.retain(|c| c.source != source);
            all.expected.remove(&source);
            all.seen.remove(&source);
        });
    }
}

impl Shares {
    fn end(&mut self, source: PeerId, accepted: bool) {
        let same = |c: &Circuit| c.source == source && c.accepted == accepted;
        if let Some(at) = self.circuits.iter().position(same) {
            self.circuits.swap_remove(at);
        }
    }
}

/// The relay of libp2p with a share of the circuits for every address.
pub struct RelayServer {
    inner: relay::Behaviour,
    circuits: Circuits,
}

impl RelayServer {
    pub(super) fn new(
        local: PeerId,
        mut config: relay::Config,
        ingress: Option<LoopbackIngress>,
    ) -> Self {
        let circuits = Circuits::default();
        let shares = circuits.clone();
        config.circuit_src_rate_limiters.push(Box::new(
            move |peer: PeerId, addr: &Multiaddr, now: Instant| {
                source(addr, ingress.as_ref()).is_none_or(|from| shares.ask(peer, from, now))
            },
        ));
        Self {
            inner: relay::Behaviour::new(local, config),
            circuits,
        }
    }

    fn note(&self, event: &relay::Event) {
        use relay::Event as E;
        #[allow(deprecated)]
        match event {
            E::CircuitReqAccepted { src_peer_id, .. } => self.circuits.accepted(*src_peer_id),
            E::CircuitClosed { src_peer_id, .. } => self.circuits.ended(*src_peer_id, true),
            E::CircuitReqAcceptFailed { src_peer_id, .. } => {
                self.circuits.ended(*src_peer_id, false)
            }
            E::CircuitReqOutboundConnectFailed { src_peer_id, .. } => {
                self.circuits.unanswered(*src_peer_id)
            }
            // Mostly: the person called is not at this relay.
            E::CircuitReqDenied { src_peer_id, .. }
            | E::CircuitReqDenyFailed { src_peer_id, .. } => self.circuits.refused(*src_peer_id),
            _ => {}
        }
    }
}

impl NetworkBehaviour for RelayServer {
    type ConnectionHandler = <relay::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = relay::Event;

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_outbound_connection(id, peer, address, role)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        // Circuits that end with the connection are dropped without an event.
        if let FromSwarm::ConnectionClosed(closed) = &event {
            if closed.remaining_established == 0 {
                self.circuits.gone(closed.peer_id);
            }
        }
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
        let polled = self.inner.poll(cx);
        if let Poll::Ready(ToSwarm::GenerateEvent(event)) = &polled {
            self.note(event);
        }
        polled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }
    fn offer(limits: &mut ConnectionLimits, id: usize, from: &str) -> bool {
        let id = ConnectionId::new_unchecked(id);
        let local = addr("/ip4/127.0.0.1/tcp/4001");
        let taken = limits
            .handle_pending_inbound_connection(id, &local, &addr(from))
            .is_ok();
        taken
            && limits
                .handle_established_inbound_connection(id, PeerId::random(), &local, &addr(from))
                .is_ok()
    }

    #[test]
    fn one_address_cannot_use_up_the_connections_of_a_node() {
        let mut limits = ConnectionLimits::new(true, None);
        let taken = (0..200)
            .filter(|id| offer(&mut limits, *id, "/ip4/192.0.2.1/tcp/5"))
            .count();
        assert_eq!(taken, PER_ADDRESS);
        assert!(offer(&mut limits, 1000, "/ip4/192.0.2.2/tcp/5"));
        // Hosts of one /64 are one source, the next network is another.
        let taken = (0..100)
            .filter(|n| {
                offer(
                    &mut limits,
                    2000 + n,
                    &format!("/ip6/2001:db8::{n:x}/tcp/5"),
                )
            })
            .count();
        assert_eq!(taken, PER_ADDRESS);
        assert!(offer(&mut limits, 3000, "/ip6/2001:db8:0:1::1/tcp/5"));
        // Many networks of one customer together do not get the whole server.
        let taken = (0..400)
            .filter(|n| {
                offer(
                    &mut limits,
                    10_000 + n,
                    &format!("/ip6/2001:db8:7:{n:x}::1/tcp/5"),
                )
            })
            .count();
        assert_eq!(taken, PER_SITE);
        assert!(offer(&mut limits, 20_000, "/ip6/2001:db8:8::1/tcp/5"));
        // The other side of a circuit has no address of its own.
        let circuit = format!("/p2p/{}", PeerId::random());
        assert!((0..100).all(|n| offer(&mut limits, 4000 + n, &circuit)));
        // A closed connection and a failed handshake give the place back.
        limits.open.remove(&ConnectionId::new_unchecked(0));
        assert!(offer(&mut limits, 5000, "/ip4/192.0.2.1/tcp/5"));
        assert!(!offer(&mut limits, 5001, "/ip4/192.0.2.1/tcp/5"));
    }

    #[test]
    fn one_peer_and_the_total_are_bounded_and_the_proxy_is_not_one_address() {
        let ingress =
            addr("/ip4/127.0.0.1/tcp/4101").with(Protocol::Ws("/me55/transport/v1".into()));
        let mut limits =
            ConnectionLimits::new(true, Some(LoopbackIngress::parse(&ingress).unwrap()));
        let through_proxy = ingress.to_string();
        let taken = (0..SERVER_TOTAL + 50)
            .filter(|id| offer(&mut limits, *id, &through_proxy))
            .count();
        assert_eq!(taken, SERVER_TOTAL);

        let mut limits = ConnectionLimits::new(false, None);
        let (peer, local) = (PeerId::random(), addr("/ip4/127.0.0.1/tcp/4001"));
        let taken = (0..40)
            .filter(|n| {
                let id = ConnectionId::new_unchecked(*n);
                let from = addr(&format!("/ip4/192.0.2.{n}/tcp/5"));
                limits
                    .handle_pending_inbound_connection(id, &local, &from)
                    .unwrap();
                limits
                    .handle_established_inbound_connection(id, peer, &local, &from)
                    .is_ok()
            })
            .count();
        assert_eq!(taken, PER_PEER);
    }

    #[test]
    fn circuits_of_one_address_are_bounded_and_always_given_back() {
        let circuits = Circuits::default();
        let now = Instant::now();
        let (one, two): (IpAddr, IpAddr) =
            ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let peers: Vec<_> = (0..40).map(|_| PeerId::random()).collect();
        let taken = peers.iter().filter(|p| circuits.ask(**p, one, now));
        assert_eq!(taken.count(), CIRCUITS_PER_ADDRESS);
        assert!(circuits.ask(PeerId::random(), two, now));
        circuits.accepted(peers[0]);
        circuits.ended(peers[0], true);
        circuits.ended(peers[1], false);
        circuits.gone(peers[2]);
        // An event about a circuit that is not counted changes nothing.
        circuits.ended(peers[0], true);
        let again = (0..5).filter(|_| circuits.ask(PeerId::random(), one, now));
        assert_eq!(again.count(), 3);
        // Without an answer the place does not stay taken.
        assert!(circuits.ask(PeerId::random(), one, now + CIRCUIT_ANSWER));
    }

    #[test]
    fn a_refused_circuit_gives_its_place_back_but_not_that_of_another() {
        let circuits = Circuits::default();
        let now = Instant::now();
        let from: IpAddr = "192.0.2.1".parse().unwrap();
        let held = || circuits.with(|all| all.circuits.len());
        let me = PeerId::random();
        // Nobody is at home, a hundred times in one minute.
        for _ in 0..100 {
            assert!(circuits.ask(me, from, now));
            circuits.refused(me);
        }
        assert_eq!(held(), 0);
        // Our own refusal does not end what is still being opened.
        for _ in 0..CIRCUITS_PER_ADDRESS {
            assert!(circuits.ask(me, from, now));
        }
        assert!(!circuits.ask(me, from, now));
        circuits.refused(me);
        assert_eq!(held(), CIRCUITS_PER_ADDRESS);
        // "No answer" and "refused" are two reports about one attempt.
        circuits.unanswered(me);
        circuits.refused(me);
        assert_eq!(held(), CIRCUITS_PER_ADDRESS - 1);
        // A limit of libp2p refuses without asking us. Whatever gets opened
        // after that is counted all the same.
        for _ in 0..CIRCUITS_PER_ADDRESS {
            circuits.refused(me);
        }
        assert_eq!(held(), 0);
        circuits.accepted(me);
        assert_eq!(held(), 1);
        circuits.gone(me);
        circuits.with(|all| {
            assert!(all.circuits.is_empty() && all.expected.is_empty() && all.seen.is_empty())
        });
    }
}
