//! Relay listeners and recipient dials have independent, bounded retry state.
use super::*;
use libp2p::core::transport::ListenerId;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use rand::Rng;
use std::time::Instant;

const MAX_RELAY_ROUTES: usize = 16;
const MAX_RELAY_PEERS: usize = 8;
const MAX_DIAL_STATES: usize = 1024;
/// Two live reservations survive the loss of either ingress without a gap.
const PACED_RELAYS: usize = 2;
const RESERVATION_TIMEOUT: Duration = Duration::from_secs(25);
const DIAL_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone)]
struct Retry {
    failures: u8,
    next: Instant,
}

impl Retry {
    fn new(now: Instant) -> Self {
        Self {
            failures: 0,
            next: now,
        }
    }

    fn failed(&mut self, now: Instant) {
        let seconds = 1_u64 << self.failures.min(6);
        self.failures = self.failures.saturating_add(1);
        let millis = (seconds * 1000).min(60_000);
        // Positive jitter prevents synchronised reconnects and a zero-delay loop.
        self.next =
            now + Duration::from_millis(rand::thread_rng().gen_range(millis..=millis + millis / 4));
    }
}

struct Relay {
    peer: PeerId,
    address: Multiaddr,
    listener: Option<ListenerId>,
    started: Instant,
    ready: bool,
    reservation: bool,
    retry: Retry,
}

struct RecipientDial {
    retry: Retry,
    started: Option<Instant>,
    admitted: Instant,
}

struct DirectListener {
    address: Multiaddr,
    listener: Option<ListenerId>,
    retry: Retry,
}

pub(super) struct RelayRecovery {
    relays: Vec<Relay>,
    direct: Vec<DirectListener>,
    recipients: HashMap<PeerId, RecipientDial>,
    scan_offset: usize,
    paced: bool,
}

impl RelayRecovery {
    pub(super) fn new(addresses: Vec<String>) -> Result<Self> {
        anyhow::ensure!(
            addresses.len() <= MAX_RELAY_ROUTES,
            "at most {MAX_RELAY_ROUTES} relay endpoint addresses are supported"
        );
        let now = Instant::now();
        let mut relays = Vec::new();
        let mut peers = HashSet::new();
        for address in addresses {
            let address: Multiaddr = address.parse()?;
            let mut prefix = address.clone();
            let Some(Protocol::P2p(peer)) = prefix.pop() else {
                anyhow::bail!("relay address must end in /p2p/<PeerId>");
            };
            anyhow::ensure!(
                !prefix.is_empty()
                    && !prefix
                        .iter()
                        .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit)),
                "invalid relay transport address"
            );
            peers.insert(peer);
            anyhow::ensure!(
                peers.len() <= MAX_RELAY_PEERS,
                "at most {MAX_RELAY_PEERS} distinct relay peers are supported"
            );
            if relays.iter().any(|r: &Relay| r.address == address) {
                continue;
            }
            relays.push(Relay {
                peer,
                address,
                listener: None,
                started: now,
                ready: false,
                reservation: false,
                retry: Retry::new(now),
            });
        }
        Ok(Self {
            relays,
            direct: Vec::new(),
            recipients: HashMap::new(),
            scan_offset: 0,
            paced: false,
        })
    }

    /// Relays of the signed list first, compiled-in ones after them. The spares
    /// always keep their place: a long list must not push them over the limit.
    pub(super) fn signed_then_spare(signed: Vec<String>, spare: Vec<String>) -> Vec<String> {
        let peer = |value: &str| {
            crate::network::bootstrap::seed_address(value).ok()?.iter().last().and_then(
                |part| match part {
                    Protocol::P2p(peer) => Some(peer),
                    _ => None,
                },
            )
        };
        let spare: Vec<_> = spare.into_iter().filter(|value| peer(value).is_some()).collect();
        let mut peers: HashSet<_> = spare.iter().filter_map(|value| peer(value)).collect();
        let mut room = MAX_RELAY_ROUTES.saturating_sub(spare.len());
        let mut result: Vec<String> = Vec::new();
        for value in signed {
            let Some(peer) = peer(&value) else { continue };
            if result.contains(&value) {
                continue;
            }
            // A server on both lists has its place already, and keeps the signed rank.
            if !spare.contains(&value) {
                if room == 0 || (!peers.contains(&peer) && peers.len() >= MAX_RELAY_PEERS) {
                    warn!("Signed server list names more relays than this client uses");
                    continue;
                }
                room -= 1;
                peers.insert(peer);
            }
            result.push(value);
        }
        for value in spare {
            if !result.contains(&value) {
                result.push(value);
            }
        }
        result
    }

    /// HttpsOnly: hold reservations on at most [`PACED_RELAYS`] ingresses and
    /// begin one attempt per tick. The others stay in reserve for failover, so a
    /// longer list adds survivability without adding simultaneous connections.
    pub(super) fn paced(mut self) -> Self {
        self.paced = true;
        self
    }

    /// Adopt a refreshed route list. Routes that remain keep their listener and
    /// backoff; reservations through dropped routes are closed.
    pub(super) fn replace_routes(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        addresses: Vec<String>,
    ) -> Result<()> {
        let mut relays = Self::new(addresses)?.relays;
        let mut old = std::mem::take(&mut self.relays);
        for relay in &mut relays {
            if let Some(index) = old.iter().position(|old| old.address == relay.address) {
                *relay = old.swap_remove(index);
            }
        }
        for dropped in old {
            if let Some(id) = dropped.listener {
                swarm.remove_listener(id);
                // libp2p does not wake a listener closed from outside: it would
                // keep its place and go on offering the dropped address to others.
                // Closing the connection ends both, and messages retry elsewhere.
                let _ = swarm.disconnect_peer_id(dropped.peer);
            }
        }
        self.relays = relays;
        Ok(())
    }

    pub(super) fn is_relay(&self, peer: PeerId) -> bool {
        self.relays.iter().any(|r| r.peer == peer)
    }

    pub(super) fn register_direct(&mut self, id: ListenerId, address: Multiaddr) {
        self.direct.push(DirectListener {
            address,
            listener: Some(id),
            retry: Retry::new(Instant::now()),
        });
    }

    pub(super) fn is_direct_listener_for(&self, id: ListenerId, address: &Multiaddr) -> bool {
        self.direct
            .iter()
            .any(|entry| entry.listener == Some(id) && entry.address == *address)
    }

    pub(super) fn is_relay_listener(&self, id: ListenerId) -> bool {
        self.relays.iter().any(|r| r.listener == Some(id))
    }

    pub(super) fn reservation_count(&self) -> usize {
        self.relays
            .iter()
            .filter(|r| r.ready && r.reservation)
            .map(|r| r.peer)
            .collect::<HashSet<_>>()
            .len()
    }

    pub(super) fn maintain(&mut self, swarm: &mut Swarm<Behaviour>, now: Instant) {
        for direct in &mut self.direct {
            if direct.listener.is_none() && now >= direct.retry.next {
                match swarm.listen_on(direct.address.clone()) {
                    Ok(id) => {
                        direct.listener = Some(id);
                        direct.retry = Retry::new(now);
                    }
                    Err(e) => {
                        direct.retry.failed(now);
                        warn!("Direct listener recovery failed: {}", e);
                    }
                }
            }
        }
        for relay in &mut self.relays {
            if relay.listener.is_some()
                && !relay.ready
                && now.duration_since(relay.started) >= RESERVATION_TIMEOUT
            {
                swarm.remove_listener(relay.listener.take().expect("checked"));
                relay.reservation = false;
                relay.retry.failed(now);
                warn!("Relay reservation timed out: {}", relay.peer);
            }
        }
        // libp2p's relay client deduplicates concurrent direct dials by PeerId.
        // Starting every endpoint at once lets the first failing address cancel
        // its healthy sibling on every tick. Keep one reservation attempt per
        // identity, selecting the oldest eligible route after a failure.
        let active: HashSet<_> = self
            .relays
            .iter()
            .filter(|relay| relay.listener.is_some())
            .map(|relay| relay.peer)
            .collect();
        let mut candidates: HashMap<PeerId, usize> = HashMap::new();
        for (index, relay) in self.relays.iter().enumerate() {
            if active.contains(&relay.peer) || now < relay.retry.next {
                continue;
            }
            candidates
                .entry(relay.peer)
                .and_modify(|selected| {
                    if relay.retry.next < self.relays[*selected].retry.next {
                        *selected = index;
                    }
                })
                .or_insert(index);
        }
        // Preserve configured order between independent peers, too.
        let mut candidates: Vec<_> = candidates.into_values().collect();
        candidates.sort_unstable();
        if self.paced {
            // Longest-waiting first: a dead ingress whose backoff keeps expiring
            // must not hold back one that was never tried.
            candidates.sort_by_key(|index| self.relays[*index].retry.next);
            candidates.truncate(PACED_RELAYS.saturating_sub(active.len()).min(1));
        }
        for index in candidates {
            let relay = &mut self.relays[index];
            let circuit = relay.address.clone().with(Protocol::P2pCircuit);
            // relay-client's listen transport drives its own dial. A separate
            // swarm.dial here would race the same reservation connection.
            match swarm.listen_on(circuit) {
                Ok(id) => {
                    relay.listener = Some(id);
                    relay.started = now;
                    relay.ready = false;
                    info!("Reserving relay circuit via {}", relay.peer);
                }
                Err(e) => {
                    relay.retry.failed(now);
                    warn!("Relay listener failed for {}: {}", relay.peer, e);
                }
            }
        }
    }

    pub(super) fn listener_ready(&mut self, id: ListenerId, now: Instant) {
        if let Some(relay) = self.relays.iter_mut().find(|r| r.listener == Some(id)) {
            relay.ready = true;
            relay.retry = Retry::new(now);
            info!("Relay circuit listener active via {}", relay.peer);
        }
    }

    pub(super) fn reservation_accepted(&mut self, peer: PeerId) {
        for relay in self
            .relays
            .iter_mut()
            .filter(|r| r.peer == peer && r.listener.is_some())
        {
            relay.reservation = true;
        }
    }

    pub(super) fn listener_failed(&mut self, id: ListenerId, now: Instant) {
        if let Some(direct) = self.direct.iter_mut().find(|d| d.listener == Some(id)) {
            direct.listener = None;
            direct.retry.failed(now);
        }
        if let Some(relay) = self.relays.iter_mut().find(|r| r.listener == Some(id)) {
            relay.listener = None;
            relay.ready = false;
            relay.reservation = false;
            relay.retry.failed(now);
        }
        // Events from a removed/older listener cannot invalidate its replacement.
    }

    pub(super) fn peer_disconnected(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        now: Instant,
    ) {
        for relay in self.relays.iter_mut().filter(|r| r.peer == peer) {
            if let Some(id) = relay.listener.take() {
                swarm.remove_listener(id);
            }
            relay.ready = false;
            relay.reservation = false;
            relay.retry.failed(now);
        }
        self.dial_failed(peer);
    }

    pub(super) fn dial_failed(&mut self, peer: PeerId) {
        if let Some(state) = self.recipients.get_mut(&peer) {
            state.started = None;
        }
    }

    pub(super) fn connected(&mut self, peer: PeerId) {
        self.recipients.remove(&peer);
    }

    pub(super) fn dial_recipient(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        now: Instant,
    ) {
        if swarm.is_connected(&peer) || self.is_relay(peer) || self.relays.is_empty() {
            return;
        }
        if self.recipients.len() >= MAX_DIAL_STATES && !self.recipients.contains_key(&peer) {
            // Pending contacts are scanned cyclically. Old cooldown entries age
            // out below, allowing later contacts access without unbounded RAM.
            debug!("Recipient reconnect state limit reached; deferring dial");
            return;
        }
        let state = self
            .recipients
            .entry(peer)
            .or_insert_with(|| RecipientDial {
                retry: Retry::new(now),
                started: None,
                admitted: now,
            });
        if state
            .started
            .is_some_and(|started| now.duration_since(started) < DIAL_TIMEOUT)
            || now < state.retry.next
        {
            return;
        }
        // Live reservations first, then the routes that failed longest ago.
        let mut relays: Vec<_> = self.relays.iter().filter(|r| r.peer != peer).collect();
        relays.sort_by_key(|r| (!(r.ready && r.reservation), r.retry.next));
        let addresses = relays
            .into_iter()
            .map(|r| {
                r.address
                    .clone()
                    .with(Protocol::P2pCircuit)
                    .with(Protocol::P2p(peer))
            })
            .collect();
        let opts = DialOpts::peer_id(peer)
            .addresses(addresses)
            .override_dial_concurrency_factor(super::seed_recovery::DIAL_CONCURRENCY)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .build();
        state.retry.failed(now);
        match swarm.dial(opts) {
            Ok(()) => {
                state.started = Some(now);
                info!("Dialing recipient {} through relay candidates", peer);
            }
            Err(e) => debug!("Recipient relay dial deferred for {}: {}", peer, e),
        }
    }

    pub(super) fn pending_batch(&mut self, pending: &[PeerId], now: Instant) -> Vec<PeerId> {
        let live: HashSet<_> = pending.iter().copied().collect();
        self.recipients.retain(|peer, state| {
            live.contains(peer) && now.duration_since(state.admitted) < Duration::from_secs(300)
        });
        if pending.is_empty() {
            self.scan_offset = 0;
            return Vec::new();
        }
        let start = self.scan_offset % pending.len();
        let count = pending.len().min(32);
        self.scan_offset = (start + count) % pending.len();
        (0..count)
            .map(|i| pending[(start + i) % pending.len()])
            .collect()
    }
}

impl P2PNode {
    pub(super) fn record_connection_open(
        &mut self,
        id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        addr: Multiaddr,
        relayed: bool,
    ) {
        self.connected_peers.insert(peer, addr.clone());
        self.connections.insert(id, (peer, addr, relayed));
        self.voice.connection_open(id, peer, relayed);
    }

    pub(super) fn record_connection_closed(
        &mut self,
        id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        remaining: u32,
    ) {
        self.connections.remove(&id);
        self.voice.connection_closed(id);
        if remaining == 0 {
            self.connected_peers.remove(&peer);
        } else if let Some((_, address, _)) =
            self.connections.values().find(|(pid, _, _)| *pid == peer)
        {
            self.connected_peers.insert(peer, address.clone());
        }
    }

    /// Sending drains the queue once, and stops at a message that is in a retry
    /// pause. Come back for the ones behind it: until they are encrypted, no
    /// keeper can take them, and the contact may stay offline for days. Skipped
    /// while keys are missing, because only the contact can supply those.
    fn prepare_offline_outbox(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if self.restore_session_if_persisted(&peer) && self.reply_prekey(&peer).is_some() {
            self.drain_outbox_for(swarm, peer);
        }
    }

    pub(super) fn retry_pending_connections(&mut self, swarm: &mut Swarm<Behaviour>) {
        let now = Instant::now();
        self.relay_recovery.maintain(swarm, now);
        let pending = self
            .message_store
            .as_ref()
            .map(|store| -> Result<Vec<PeerId>> {
                let mut pending = Vec::new();
                for (bytes, _, _) in store.get_contacts()? {
                    if store.needs_connection(&bytes)? {
                        if let Ok(peer) = PeerId::from_bytes(&bytes) {
                            pending.push(peer);
                        }
                    }
                }
                Ok(pending)
            });
        let pending = match pending {
            Some(Ok(peers)) => peers,
            Some(Err(e)) => {
                warn!("Cannot read reconnect intents: {}", e);
                return;
            }
            None => return,
        };
        for peer in self.relay_recovery.pending_batch(&pending, now) {
            if peer != self.peer_id() && !swarm.is_connected(&peer) {
                self.prepare_offline_outbox(swarm, peer);
                self.dial_via_relay(swarm, peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_endpoint_budget_is_separate_from_peer_identity_budget() {
        let peers: Vec<_> = (0..8).map(|_| PeerId::random()).collect();
        let addresses: Vec<_> = peers
            .iter()
            .flat_map(|peer| {
                ["primary.example.test", "standby.example.test"].map(|host| {
                    Multiaddr::empty()
                        .with(Protocol::Dns4(host.into()))
                        .with(Protocol::Tcp(443))
                        .with(Protocol::Wss("/me55/transport/v1".into()))
                        .with(Protocol::P2p(*peer))
                        .to_string()
                })
            })
            .collect();
        let recovery = RelayRecovery::new(addresses.clone()).unwrap();
        assert_eq!(recovery.relays.len(), 16);
        assert_eq!(
            recovery
                .relays
                .iter()
                .map(|relay| relay.peer)
                .collect::<HashSet<_>>()
                .len(),
            8
        );
        for (actual, expected) in recovery.relays.iter().zip(&addresses) {
            assert_eq!(actual.address.to_string(), *expected);
        }
        let mut too_many_routes = addresses.clone();
        too_many_routes.push(addresses[0].clone());
        assert!(RelayRecovery::new(too_many_routes).is_err());
        let nine_peers = (0..9)
            .map(|_| format!("/ip4/127.0.0.1/tcp/443/p2p/{}", PeerId::random()))
            .collect();
        assert!(RelayRecovery::new(nine_peers).is_err());
        let duplicate =
            RelayRecovery::new(vec![addresses[0].clone(), addresses[0].clone()]).unwrap();
        assert_eq!(duplicate.relays.len(), 1);
    }

    #[test]
    fn stale_listener_events_do_not_cancel_replacement_and_failed_reservation_retries() {
        let peer = PeerId::random();
        let mut recovery =
            RelayRecovery::new(vec![format!("/ip4/127.0.0.1/tcp/1234/p2p/{peer}")]).unwrap();
        let now = Instant::now();
        let old = ListenerId::next();
        let current = ListenerId::next();
        recovery.reservation_accepted(peer);
        assert_eq!(recovery.reservation_count(), 0);
        recovery.relays[0].listener = Some(current);
        recovery.reservation_accepted(peer);
        assert_eq!(
            recovery.reservation_count(),
            0,
            "reservation is not a live listener"
        );
        recovery.listener_ready(current, now);
        assert_eq!(recovery.reservation_count(), 1);
        recovery.listener_failed(old, now);
        assert_eq!(recovery.reservation_count(), 1);
        recovery.listener_failed(current, now);
        assert_eq!(recovery.reservation_count(), 0);
        assert!(recovery.relays[0].listener.is_none());
        assert!(recovery.relays[0].retry.next > now);
    }

    async fn isolated_node() -> (tempfile::TempDir, P2PNode) {
        use crate::crypto::keyring::DekSource;
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            use_default_bootstraps: false,
            disable_mdns: true,
            ..Config::default()
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let mut node = P2PNode::new(
            config,
            Identity::generate(),
            [0; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        (dir, node)
    }

    #[tokio::test]
    async fn same_peer_routes_rotate_without_competing_reservations() {
        let (_directory, mut node) = isolated_node().await;
        let mut swarm = node.swarm.take().unwrap();
        let peer = PeerId::random();
        let other = PeerId::random();
        let mut recovery = RelayRecovery::new(vec![
            format!("/ip4/127.0.0.1/tcp/1234/p2p/{peer}"),
            format!("/ip4/127.0.0.1/tcp/2345/p2p/{peer}"),
            format!("/ip4/127.0.0.1/tcp/3456/p2p/{other}"),
        ])
        .unwrap();
        let now = Instant::now();
        recovery.maintain(&mut swarm, now);
        let first = recovery.relays[0].listener.unwrap();
        let independent = recovery.relays[2].listener.unwrap();
        assert!(recovery.relays[1].listener.is_none());
        // A polling interval may outlast the first route's initial cooldown;
        // it still must not starve the never-tried secondary endpoint.
        recovery.listener_failed(first, now);
        swarm.remove_listener(first);
        recovery.maintain(&mut swarm, now + Duration::from_secs(5));
        let second = recovery.relays[1].listener.unwrap();
        assert!(recovery.relays[0].listener.is_none());
        assert_eq!(recovery.relays[2].listener, Some(independent));
        recovery.listener_ready(second, now + Duration::from_secs(5));
        recovery.reservation_accepted(peer);
        recovery.listener_failed(first, now + Duration::from_secs(6));
        recovery.maintain(&mut swarm, now + Duration::from_secs(10));
        assert_eq!(recovery.reservation_count(), 1);
        assert!(recovery.relays[0].listener.is_none());
        assert_eq!(recovery.relays[1].listener, Some(second));
    }

    #[tokio::test]
    async fn paced_ingresses_start_one_by_one_hold_two_and_fail_over_to_the_reserve() {
        let (_directory, mut node) = isolated_node().await;
        let mut swarm = node.swarm.take().unwrap();
        let route = |port: u16| format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", PeerId::random());
        let routes = vec![route(1234), route(2345), route(3456), route(4567)];
        let mut recovery = RelayRecovery::new(routes.clone()).unwrap().paced();
        let active = |recovery: &RelayRecovery| -> Vec<bool> {
            recovery.relays.iter().map(|relay| relay.listener.is_some()).collect()
        };
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        recovery.maintain(&mut swarm, at(0));
        assert_eq!(active(&recovery), [true, false, false, false], "burst at start");
        recovery.maintain(&mut swarm, at(5));
        recovery.maintain(&mut swarm, at(10));
        assert_eq!(active(&recovery), [true, true, false, false], "more than two");
        // Losing one ingress moves to a route never tried, not back to the dead one.
        let dead = recovery.relays[0].peer;
        recovery.peer_disconnected(&mut swarm, dead, at(11));
        recovery.maintain(&mut swarm, at(12));
        assert_eq!(active(&recovery), [false, true, true, false]);
        // A refreshed list keeps the live listener and drops the removed routes.
        let kept = recovery.relays[1].listener;
        recovery
            .replace_routes(&mut swarm, vec![route(5678), routes[1].clone()])
            .unwrap();
        assert_eq!(recovery.relays.len(), 2);
        assert_eq!(recovery.relays[1].listener, kept);
        assert!(recovery.relays[0].listener.is_none());
        assert!(recovery.paced);
    }

    #[tokio::test]
    async fn reservation_timeout_replaces_listener_and_recipient_admission_is_bounded() {
        let (_dir, mut node) = isolated_node().await;
        let mut swarm = node.swarm.take().unwrap();
        let relay = PeerId::random();
        let mut recovery =
            RelayRecovery::new(vec![format!("/ip4/127.0.0.1/tcp/1234/p2p/{relay}")]).unwrap();
        let now = Instant::now();
        recovery.maintain(&mut swarm, now);
        let old = recovery.relays[0].listener.unwrap();
        recovery.maintain(
            &mut swarm,
            now + RESERVATION_TIMEOUT + Duration::from_secs(1),
        );
        assert!(recovery.relays[0].listener.is_none());
        recovery.maintain(&mut swarm, now + Duration::from_secs(100));
        assert_ne!(recovery.relays[0].listener.unwrap(), old);
        recovery.listener_failed(old, now + Duration::from_secs(100));
        assert!(recovery.relays[0].listener.is_some());
        for _ in 0..MAX_DIAL_STATES {
            recovery.recipients.insert(
                PeerId::random(),
                RecipientDial {
                    retry: Retry::new(now),
                    started: None,
                    admitted: now,
                },
            );
        }
        let later = PeerId::random();
        recovery.dial_recipient(&mut swarm, later, now);
        assert_eq!(recovery.recipients.len(), MAX_DIAL_STATES);
        assert!(!recovery.recipients.contains_key(&later));
        let mut pending: Vec<_> = recovery.recipients.keys().copied().collect();
        pending.push(later);
        recovery.pending_batch(&pending, now + Duration::from_secs(301));
        recovery.dial_recipient(&mut swarm, later, now + Duration::from_secs(301));
        assert!(recovery.recipients.contains_key(&later));
    }

    #[tokio::test]
    async fn mdns_is_not_presence_and_expiry_does_not_disconnect_live_peer() {
        use libp2p::swarm::ConnectionId;
        let (_dir, mut node) = isolated_node().await;
        let mut swarm = node.swarm.take().unwrap();
        let peer = PeerId::random();
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/12345".parse().unwrap();
        node.handle_behaviour_event(
            &mut swarm,
            crate::network::BehaviourEvent::Mdns(libp2p::mdns::Event::Discovered(vec![(
                peer,
                addr.clone(),
            )])),
        )
        .unwrap();
        assert!(node.get_connected_peers().is_empty());
        let first = ConnectionId::new_unchecked(1);
        let second = ConnectionId::new_unchecked(2);
        node.record_connection_open(first, peer, addr.clone(), false);
        node.record_connection_open(
            second,
            peer,
            "/ip4/127.0.0.1/tcp/23456".parse().unwrap(),
            false,
        );
        node.handle_behaviour_event(
            &mut swarm,
            crate::network::BehaviourEvent::Mdns(libp2p::mdns::Event::Expired(vec![(
                peer,
                addr.clone(),
            )])),
        )
        .unwrap();
        assert_eq!(node.get_connected_peers().len(), 1);
        node.record_connection_closed(second, peer, 1);
        assert_eq!(node.get_connected_peers(), vec![(peer, addr)]);
        node.record_connection_closed(first, peer, 0);
        assert!(node.get_connected_peers().is_empty());
    }

    #[test]
    fn retry_is_positive_capped_and_resets_after_success() {
        let now = Instant::now();
        let mut retry = Retry::new(now);
        for _ in 0..1000 {
            retry.failed(now);
            let delay = retry.next.duration_since(now);
            assert!((Duration::from_secs(1)..=Duration::from_secs(75)).contains(&delay));
        }
        let mut retry = Retry::new(now);
        retry.failed(now);
        assert!(retry.next <= now + Duration::from_millis(1250));
    }

    #[test]
    fn pending_scan_is_fair_and_reconnect_memory_is_bounded() {
        let mut recovery = RelayRecovery::new(Vec::new()).unwrap();
        let peers: Vec<_> = (0..100).map(|_| PeerId::random()).collect();
        let now = Instant::now();
        let visited: HashSet<_> = (0..4)
            .flat_map(|_| recovery.pending_batch(&peers, now))
            .collect();
        assert_eq!(visited.len(), peers.len());
        recovery.recipients.insert(
            peers[0],
            RecipientDial {
                retry: Retry::new(now),
                started: None,
                admitted: now,
            },
        );
        recovery.pending_batch(&[], now);
        assert!(recovery.recipients.is_empty());
        recovery.recipients.insert(
            peers[0],
            RecipientDial {
                retry: Retry::new(now),
                started: None,
                admitted: now,
            },
        );
        recovery.pending_batch(&peers, now + Duration::from_secs(301));
        assert!(
            recovery.recipients.is_empty(),
            "full cooldown map must eventually admit later peers"
        );
    }

    #[test]
    fn defaults_are_shared_and_isolated_configs_never_use_public_relays() {
        let mut config = Config::default();
        assert!(!config.effective_relays().is_empty());
        assert!(RelayRecovery::new(config.effective_relays()).is_ok());
        config.use_default_bootstraps = false;
        assert!(config.effective_relays().is_empty());
        config.relay_addrs = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", PeerId::random())];
        assert_eq!(config.effective_relays(), config.relay_addrs);
        assert!(RelayRecovery::new(vec!["/ip4/127.0.0.1/tcp/4001".into()]).is_err());
    }
}
