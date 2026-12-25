//! Ranked seed admission and retry after real dial failures, not list emptiness.
use super::*;
use crate::network::bootstrap;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use rand::{seq::SliceRandom, Rng};
use std::num::NonZeroU8;
use std::time::Instant;

/// Routes tried in parallel for one peer. Enough to step over a silent address
/// without opening every alternative at once.
pub(super) const DIAL_CONCURRENCY: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SeedTier {
    Cli,
    Signed,
    Hardcoded,
    Pex,
    Dns,
}

struct Seed {
    peer: PeerId,
    addresses: Vec<(SeedTier, Multiaddr)>,
    rank: SeedTier,
    next: Instant,
    started: Option<Instant>,
    connected_since: Option<Instant>,
    supports_kad: bool,
    failed_once: bool,
    failures: u8,
}

impl Seed {
    fn failed(&mut self, now: Instant) {
        self.started = None;
        self.failed_once = true;
        let delay = (1_u64 << self.failures.min(6)).min(60) * 1000;
        self.failures = self.failures.saturating_add(1);
        self.next =
            now + Duration::from_millis(rand::thread_rng().gen_range(delay..=delay + delay / 4));
    }
}

pub(super) struct SeedRecovery {
    seeds: Vec<Seed>,
    max_active: usize,
    max_started_per_tick: usize,
}

impl SeedRecovery {
    pub(super) fn new(mut candidates: Vec<(SeedTier, String)>) -> Self {
        candidates.sort_by_key(|(tier, _)| *tier);
        let now = Instant::now();
        let mut seeds: Vec<Seed> = Vec::new();
        let mut seen = HashSet::new();
        for (tier, value) in candidates {
            if !seen.insert(value.clone()) {
                continue;
            }
            let address = match bootstrap::seed_address(&value) {
                Ok(addr) => addr,
                Err(e) => {
                    warn!("Skipping invalid {:?} seed: {}", tier, e);
                    continue;
                }
            };
            let mut transport = address.clone();
            let Some(libp2p::multiaddr::Protocol::P2p(peer)) = transport.pop() else {
                continue;
            };
            if let Some(seed) = seeds.iter_mut().find(|seed| seed.peer == peer) {
                if seed.addresses.len() < 8 {
                    seed.addresses.push((tier, address));
                } else {
                    warn!("Seed address-per-peer limit reached");
                }
            } else if seeds.len() < 128 {
                seeds.push(Seed {
                    peer,
                    addresses: vec![(tier, address)],
                    rank: tier,
                    next: now,
                    started: None,
                    connected_since: None,
                    supports_kad: false,
                    failed_once: false,
                    failures: 0,
                });
            } else {
                warn!("Seed peer limit reached; lower-ranked candidate deferred until next discovery refresh");
            }
        }
        Self { seeds, max_active: 4, max_started_per_tick: 4 }
    }

    /// HttpsOnly: one new TLS connection per tick and two attempts in flight, so
    /// a list of several ingresses never turns into a burst of handshakes.
    pub(super) fn paced(mut self) -> Self {
        self.max_active = 2;
        self.max_started_per_tick = 1;
        self
    }

    /// Adopt a refreshed candidate list, keeping what is already known about
    /// peers that stay in it (backoff, health, dials in progress).
    pub(super) fn replace(&mut self, mut fresh: Self) {
        for seed in &mut fresh.seeds {
            if let Some(old) = self.seeds.iter().find(|old| old.peer == seed.peer) {
                seed.next = old.next;
                seed.started = old.started;
                seed.connected_since = old.connected_since;
                seed.supports_kad = old.supports_kad;
                seed.failed_once = old.failed_once;
                seed.failures = old.failures;
            }
        }
        *self = fresh;
    }

    /// Looked up once at start; a refreshed signed list does not make them stale.
    fn dns_candidates(&self) -> Vec<(SeedTier, String)> {
        self.seeds
            .iter()
            .flat_map(|seed| &seed.addresses)
            .filter(|(tier, _)| *tier == SeedTier::Dns)
            .map(|(tier, address)| (*tier, address.to_string()))
            .collect()
    }

    pub(super) fn is_seed(&self, peer: PeerId) -> bool {
        self.seeds.iter().any(|seed| seed.peer == peer)
    }

    pub(super) fn connected(&mut self, peer: PeerId, now: Instant) {
        if let Some(seed) = self.seeds.iter_mut().find(|s| s.peer == peer) {
            seed.started = None;
            seed.connected_since = Some(now);
        }
    }

    pub(super) fn identified(&mut self, peer: PeerId, supports_kad: bool) {
        if let Some(seed) = self.seeds.iter_mut().find(|s| s.peer == peer) {
            seed.supports_kad = supports_kad;
            if supports_kad {
                seed.failures = 0;
                seed.failed_once = false;
            } else {
                seed.failed_once = true;
            }
        }
    }

    pub(super) fn failed(&mut self, peer: PeerId, now: Instant) {
        if let Some(seed) = self.seeds.iter_mut().find(|s| s.peer == peer) {
            seed.supports_kad = false;
            seed.connected_since = None;
            seed.failed(now);
        }
    }

    pub(super) fn maintain(&mut self, swarm: &mut Swarm<Behaviour>, now: Instant) {
        for seed in &mut self.seeds {
            if !swarm.is_connected(&seed.peer)
                && seed
                    .started
                    .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(35))
            {
                seed.failed(now);
            }
            if swarm.is_connected(&seed.peer)
                && !seed.supports_kad
                && seed
                    .connected_since
                    .is_some_and(|t| now.duration_since(t) >= Duration::from_secs(15))
            {
                seed.failed_once = true;
            }
        }
        let healthy = self
            .seeds
            .iter()
            .filter(|s| s.supports_kad && swarm.is_connected(&s.peer))
            .count();
        if healthy >= 2 {
            return;
        }
        let dns_allowed = self
            .seeds
            .iter()
            .filter(|s| s.rank < SeedTier::Dns)
            .all(|s| {
                s.failed_once
                    && s.started.is_none()
                    && !(s.supports_kad && swarm.is_connected(&s.peer))
            });
        let mut active = self.seeds.iter().filter(|s| s.started.is_some()).count();
        let mut started = 0;
        for seed in &mut self.seeds {
            if active >= self.max_active || started >= self.max_started_per_tick {
                break;
            }
            if swarm.is_connected(&seed.peer) || seed.started.is_some() || now < seed.next {
                continue;
            }
            let addresses: Vec<_> = seed
                .addresses
                .iter()
                .filter(|(tier, _)| *tier < SeedTier::Dns || dns_allowed)
                .map(|(_, address)| address.clone())
                .collect();
            if addresses.is_empty() {
                continue;
            }
            for address in &addresses {
                swarm
                    .behaviour_mut()
                    .kademlia
                    .add_address(&seed.peer, address.clone());
            }
            let options = DialOpts::peer_id(seed.peer)
                .addresses(addresses)
                .override_dial_concurrency_factor(DIAL_CONCURRENCY)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .build();
            match swarm.dial(options) {
                Ok(()) => {
                    seed.started = Some(now);
                    active += 1;
                    started += 1;
                    info!("Dialing {:?} bootstrap seed {}", seed.rank, seed.peer);
                }
                Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => {
                    // A relay reservation may already be dialing this peer.
                    // This is not an observed network failure.
                    seed.next = now + Duration::from_secs(1);
                }
                Err(e) => {
                    seed.failed(now);
                    debug!("Bootstrap dial deferred: {}", e);
                }
            }
        }
    }
}

/// Where the servers in use came from. A stored or built-in list works, but may
/// miss servers the owner has added since.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerListSource {
    /// No list applies: default discovery disabled, or nothing found.
    #[default]
    None,
    /// Signed list downloaded by this run.
    Signed,
    /// Signed list from the local copy or a manual import; still in date.
    Stored,
    /// Compiled-in servers, because no valid signed list offered any.
    BuiltIn,
}

/// Discovery is prepared before any listener, relay reservation or dial exists.
/// Keep explicit and signed grants separate so a later startup cannot promote
/// expired manifest routes to permanent operator authority.
pub(super) struct PreparedStartup {
    pub(super) seeds: SeedRecovery,
    pub(super) relays: Vec<String>,
    pub(super) keepers: Vec<String>,
    pub(super) explicit: Vec<Multiaddr>,
    pub(super) signed: Vec<Multiaddr>,
    #[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
    pub(super) signed_expires_at: Option<i64>,
    pub(super) discovery: Option<Discovery>,
}

type Discovered = (bootstrap::BootstrapManifest, bootstrap::ManifestOrigin);

fn has_built_in_raw(source: &bootstrap::ManifestSource) -> bool {
    !source.built_in_raw(crate::core::config::DEFAULT_RELAYS).is_empty()
}

/// Revoked entries are dropped from a valid list, possibly all of them.
fn offers_raw_servers((manifest, _): &Discovered) -> bool {
    !manifest.bootstraps.is_empty() || !manifest.roles.is_empty()
}

const DISCOVERY_RETRY: Duration = Duration::from_secs(15 * 60);
const DISCOVERY_RETRY_OFFLINE: Duration = Duration::from_secs(2 * 60);
const DISCOVERY_RETRY_MAX: Duration = Duration::from_secs(6 * 3600);
const UNUSABLE_GRACE: Duration = Duration::from_secs(120);
const MAX_RENEWAL_MARGIN_SECS: i64 = 3 * 24 * 3600;

/// Keeps a long-running node supplied with routes: a list signed for
/// a limited time runs out, and every server in it may be replaced, while the
/// node stays up. Healthy nodes do not refetch, so this adds no regular traffic.
pub(super) struct Discovery {
    source: bootstrap::ManifestSource,
    pub(super) list: ServerListSource,
    pub(super) issued_at: i64,
    pub(super) expires_at: Option<i64>,
    next: Instant,
    attempts: u8,
    unusable_since: Option<Instant>,
    task: Option<tokio::task::JoinHandle<Result<Discovered>>>,
}

impl Drop for Discovery {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Discovery {
    fn new(source: bootstrap::ManifestSource) -> Self {
        let mut discovery = Self {
            source,
            list: ServerListSource::None,
            issued_at: 0,
            expires_at: None,
            next: Instant::now(),
            attempts: 0,
            unusable_since: None,
            task: None,
        };
        discovery.schedule(Instant::now());
        discovery
    }

    fn adopt(&mut self, found: Option<&Discovered>, has_signed_routes: bool, has_built_in: bool) {
        match found {
            Some((manifest, origin)) if has_signed_routes => {
                self.list = match origin {
                    bootstrap::ManifestOrigin::Mirror => ServerListSource::Signed,
                    bootstrap::ManifestOrigin::Cache => ServerListSource::Stored,
                };
                bootstrap::fallback::publish(manifest);
                self.issued_at = manifest.issued_at;
                self.expires_at = Some(manifest.expires_at);
            }
            _ => {
                self.list = if has_built_in {
                    ServerListSource::BuiltIn
                } else {
                    ServerListSource::None
                };
                self.issued_at = 0;
                self.expires_at = None;
            }
        }
    }

    fn schedule(&mut self, now: Instant) {
        let base = if self.unusable_since.is_some() {
            DISCOVERY_RETRY_OFFLINE
        } else {
            DISCOVERY_RETRY
        };
        let delay = (base * (1 << self.attempts.min(8))).min(DISCOVERY_RETRY_MAX);
        self.attempts = self.attempts.saturating_add(1);
        self.next = now + delay.mul_f64(rand::thread_rng().gen_range(1.0..=1.25));
    }

    /// Track route health and decide whether to ask the mirrors now.
    fn due(&mut self, now: Instant, unix: i64, usable: bool) -> bool {
        if usable {
            self.unusable_since = None;
        } else if self.unusable_since.is_none() {
            // Losing every route is a new situation: do not sit out a long delay
            // left over from an earlier one, but do not ask immediately either.
            self.unusable_since = Some(now);
            self.attempts = 0;
            self.next = self.next.min(now + self.source.unusable_grace(UNUSABLE_GRACE));
        }
        let expiring = self.expires_at.map_or(true, |expiry| {
            let margin = (expiry.saturating_sub(self.issued_at) / 10).min(MAX_RENEWAL_MARGIN_SECS);
            expiry.saturating_sub(unix) <= margin
        });
        let stranded = self
            .unusable_since
            .is_some_and(|since| now.duration_since(since) >= self.source.unusable_grace(UNUSABLE_GRACE));
        if !expiring && !stranded {
            self.attempts = 0;
            return false;
        }
        self.task.is_none() && now >= self.next
    }
}

/// Ordinary mode: servers by role, from explicit configuration plus one list.
struct RawRoutes {
    candidates: Vec<(SeedTier, String)>,
    relays: Vec<String>,
    keepers: Vec<String>,
}

/// HttpsOnly routes by role, from explicit configuration plus one list.
struct StrictRoutes {
    candidates: Vec<(SeedTier, String)>,
    relays: Vec<String>,
    keepers: Vec<String>,
    explicit: Vec<Multiaddr>,
    signed: Vec<Multiaddr>,
    signed_expires_at: Option<i64>,
}

impl P2PNode {
    /// The signed list if it names any HTTPS endpoint, otherwise the compiled-in
    /// ingress. Both are WSS only: no outcome of discovery opens a raw route.
    fn strict_routes(
        &self,
        manifest: Option<&bootstrap::BootstrapManifest>,
        source: &bootstrap::ManifestSource,
    ) -> Result<StrictRoutes> {
        let policy = self.config.transport_policy;
        let opts = crate::network::admission::AdmitOpts {
            allow_non_443: self.config.https_lab_ports,
            privileged_ingress: false,
        };
        let mut routes = StrictRoutes {
            candidates: self.config.bootstrap_nodes.iter()
                .map(|value| (SeedTier::Cli, value.clone())).collect(),
            relays: self.config.effective_relays(),
            keepers: self.config.effective_mailbox_keepers(),
            explicit: Vec::new(),
            signed: Vec::new(),
            signed_expires_at: None,
        };
        for value in self.config.bootstrap_nodes.iter()
            .chain(&self.config.relay_addrs).chain(&self.config.mailbox_keepers) {
            let address = bootstrap::seed_address(value)?;
            crate::network::admission::admit_dial(policy, &address, opts)?;
            if !routes.explicit.contains(&address) {
                routes.explicit.push(address);
            }
        }
        if !self.config.use_default_bootstraps {
            return Ok(routes);
        }
        let signed = manifest.filter(|manifest| !manifest.https_endpoints.is_empty());
        let (mut endpoints, tier) = match signed {
            Some(manifest) => {
                routes.signed_expires_at = Some(manifest.expires_at);
                (manifest.https_endpoints.clone(), SeedTier::Signed)
            }
            None => {
                info!("HttpsOnly: no signed HTTPS endpoint; using built-in owner ingress");
                (source.built_in_endpoints(), SeedTier::Hardcoded)
            }
        };
        // Spread clients over the ingresses instead of sending all to the first.
        endpoints.shuffle(&mut rand::thread_rng());
        for endpoint in endpoints {
            let address = endpoint.multiaddr()?;
            crate::network::admission::admit_dial(policy, &address, opts)?;
            let value = address.to_string();
            if endpoint.has_role("bootstrap") {
                routes.candidates.push((tier, value.clone()));
            }
            if !self.config.enable_relay_server {
                if self.config.relay_addrs.is_empty() && endpoint.has_role("relay")
                    && !routes.relays.contains(&value) {
                    routes.relays.push(value.clone());
                }
                if self.config.mailbox_keepers.is_empty() && endpoint.has_role("mailbox")
                    && !routes.keepers.contains(&value) {
                    routes.keepers.push(value);
                }
            }
            if signed.is_some() {
                routes.signed.push(address);
            } else if !routes.explicit.contains(&address) {
                routes.explicit.push(address);
            }
        }
        Ok(routes)
    }

    /// Everything the ordinary mode knows without asking the network. Relays and
    /// keepers come only from the command line or settings, the owner's signed
    /// list and the compiled-in one; PEX and DNS supply nothing but seeds.
    fn raw_routes(
        &self,
        manifest: Option<&bootstrap::BootstrapManifest>,
        source: &bootstrap::ManifestSource,
    ) -> RawRoutes {
        let config = &self.config;
        // A server is told its routes explicitly.
        let automatic = config.use_default_bootstraps && !config.enable_relay_server;
        let relays = if !config.relay_addrs.is_empty() {
            config.relay_addrs.clone()
        } else if automatic {
            relay_recovery::RelayRecovery::signed_then_spare(
                manifest.map(|manifest| manifest.raw_relays()).unwrap_or_default(),
                source.built_in_raw(crate::core::config::DEFAULT_RELAYS),
            )
        } else {
            Vec::new()
        };
        let keepers = if !config.mailbox_keepers.is_empty() {
            config.mailbox_keepers.clone()
        } else if !automatic {
            Vec::new()
        } else {
            match manifest {
                Some(manifest) if !manifest.roles.is_empty() =>
                    manifest.roles.iter().map(|role| role.multiaddr.clone()).collect(),
                _ => source.built_in_raw(crate::core::config::DEFAULT_RELAYS),
            }
        };
        let mut candidates: Vec<_> = config.bootstrap_nodes.iter()
            .map(|value| (SeedTier::Cli, value.clone())).collect();
        if let Some(manifest) = manifest {
            candidates.extend(manifest.bootstraps.iter()
                .map(|entry| (SeedTier::Signed, entry.multiaddr.clone())));
        }
        if config.use_default_bootstraps {
            candidates.extend(source.built_in_raw(bootstrap::DEFAULT_BOOTSTRAPS).into_iter()
                .map(|value| (SeedTier::Hardcoded, value)));
        }
        if let Some(store) = &self.message_store {
            match store.peer_cache_recent_good(50) {
                Ok(rows) => {
                    for (pid, address) in rows {
                        match (PeerId::from_bytes(&pid), address.parse()) {
                            (Ok(peer), Ok(address)) => candidates.push((
                                SeedTier::Pex,
                                bootstrap::with_peer_suffix(address, peer).to_string(),
                            )),
                            _ => warn!("Skipping malformed cached bootstrap address"),
                        }
                    }
                }
                Err(e) => warn!("Cannot read bootstrap PEX cache: {}", e),
            }
        }
        RawRoutes { candidates, relays, keepers }
    }

    fn check_manifest_version(&self, manifest: &bootstrap::BootstrapManifest) -> Result<()> {
        if bootstrap::check_minimum_version(
            env!("CARGO_PKG_VERSION"),
            &manifest.min_client_version,
            self.config.enforce_min_version,
        )? {
            warn!("Client is below signed network minimum (warn-only policy)");
        }
        Ok(())
    }

    /// Signed list from a mirror or the local copy. `Err` only for an enforced
    /// minimum version, which must stop the network start, not skip one source.
    /// `&mut self` keeps the future `Send`: a node is not `Sync`.
    async fn discover_manifest(
        &mut self,
        source: &bootstrap::ManifestSource,
    ) -> Result<Option<Discovered>> {
        if !self.config.use_default_bootstraps {
            return Ok(None);
        }
        match bootstrap::discover(source, &self.config.data_dir).await {
            Ok(found) => {
                self.check_manifest_version(&found.0)?;
                Ok(Some(found))
            }
            Err(e) => {
                info!("Signed bootstrap manifest unavailable: {:#}", e);
                Ok(None)
            }
        }
    }

    pub(super) async fn load_bootstrap_seeds(
        &mut self,
        source: &bootstrap::ManifestSource,
    ) -> Result<PreparedStartup> {
        let found = self.discover_manifest(source).await?;
        if self.config.transport_policy.rejects_raw_p2p() {
            let routes = self.strict_routes(found.as_ref().map(|(manifest, _)| manifest), source)?;
            let discovery = self.config.use_default_bootstraps.then(|| {
                let mut discovery = Discovery::new(source.clone());
                discovery.adopt(
                    found.as_ref(), !routes.signed.is_empty(), !source.built_in_endpoints().is_empty());
                discovery
            });
            return Ok(PreparedStartup {
                seeds: SeedRecovery::new(routes.candidates).paced(),
                relays: routes.relays,
                keepers: routes.keepers,
                explicit: routes.explicit,
                signed: routes.signed,
                signed_expires_at: routes.signed_expires_at,
                discovery,
            });
        }

        let mut routes = self.raw_routes(found.as_ref().map(|(manifest, _)| manifest), source);
        if let Some(domain) = source.dnsaddr_domain().filter(|_| self.config.use_default_bootstraps) {
            // Resolve now with a 3s bound, but admit DNS only after higher-tier
            // peers actually fail. A nonempty dead seed list is not success.
            routes.candidates.extend(
                bootstrap::dnsaddr_lookup(domain)
                    .await
                    .into_iter()
                    .map(|address| (SeedTier::Dns, address.to_string())),
            );
        }
        // A server holds no reservations, so it would look stranded forever.
        let refresh = self.config.use_default_bootstraps && !self.config.enable_relay_server;
        let discovery = refresh.then(|| {
            let mut discovery = Discovery::new(source.clone());
            discovery.adopt(
                found.as_ref(), found.as_ref().is_some_and(offers_raw_servers), has_built_in_raw(source));
            discovery
        });
        Ok(PreparedStartup {
            seeds: SeedRecovery::new(routes.candidates), relays: routes.relays, keepers: routes.keepers,
            explicit: Vec::new(), signed: Vec::new(), signed_expires_at: None,
            discovery,
        })
    }

    /// Runs on the regular retry tick; never blocks the event loop on the network.
    pub(super) fn maintain_discovery(&mut self, swarm: &mut Swarm<Behaviour>) {
        use futures::FutureExt;
        let Some(mut discovery) = self.discovery.take() else {
            return;
        };
        if let Some(mut task) = discovery.task.take() {
            match (&mut task).now_or_never() {
                None => discovery.task = Some(task),
                Some(Ok(Ok(found))) => {
                    let same = discovery.expires_at == Some(found.0.expires_at)
                        && discovery.issued_at == found.0.issued_at;
                    // Without a stored copy a mirror could replay an older list.
                    let older = discovery.expires_at.is_some() && found.0.issued_at < discovery.issued_at;
                    if older {
                        warn!("Mirror served an older server list; keeping the current one");
                    } else if !same {
                        self.adopt_discovery(swarm, &mut discovery, Some(found));
                    }
                }
                Some(Ok(Err(e))) => info!("Server list refresh failed: {:#}", e),
                Some(Err(e)) => warn!("Server list refresh stopped: {}", e),
            }
        }
        let unix = bootstrap::unix_now();
        if discovery.expires_at.is_some_and(|expiry| expiry <= unix) {
            warn!("Signed server list expired while running");
            self.adopt_discovery(swarm, &mut discovery, None);
        }
        let now = Instant::now();
        if discovery.due(now, unix, self.transport_route_usable()) {
            discovery.schedule(now);
            let source = discovery.source.clone();
            let directory = self.config.data_dir.clone();
            discovery.task = Some(tokio::spawn(async move {
                bootstrap::discover(&source, &directory).await
            }));
        }
        self.discovery = Some(discovery);
    }

    fn adopt_discovery(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        discovery: &mut Discovery,
        found: Option<Discovered>,
    ) {
        let result = (|| -> Result<bool> {
            if let Some((manifest, _)) = &found {
                self.check_manifest_version(manifest)?;
            }
            let manifest = found.as_ref().map(|(manifest, _)| manifest);
            if !self.config.transport_policy.rejects_raw_p2p() {
                let mut routes = self.raw_routes(manifest, &discovery.source);
                routes.candidates.extend(self.seed_recovery.dns_candidates());
                self.relay_recovery.replace_routes(swarm, routes.relays)?;
                self.seed_recovery.replace(SeedRecovery::new(routes.candidates));
                self.mailbox_routes = routes.keepers;
                self.register_mailbox_routes(swarm)?;
                return Ok(found.as_ref().is_some_and(offers_raw_servers));
            }
            let routes = self.strict_routes(manifest, &discovery.source)?;
            #[cfg(feature = "https-transport")]
            {
                let expiry = routes.signed_expires_at.unwrap_or(bootstrap::unix_now() + 60);
                self.https_authority.replace_signed(&routes.signed, expiry)?;
                for address in &routes.explicit {
                    self.https_authority.authorize_explicit(address)?;
                }
            }
            self.relay_recovery.replace_routes(swarm, routes.relays)?;
            self.seed_recovery.replace(SeedRecovery::new(routes.candidates).paced());
            self.mailbox_routes = routes.keepers;
            self.register_mailbox_routes(swarm)?;
            Ok(!routes.signed.is_empty())
        })();
        match result {
            Ok(signed) => {
                let has_built_in = if self.config.transport_policy.rejects_raw_p2p() {
                    !discovery.source.built_in_endpoints().is_empty()
                } else {
                    has_built_in_raw(&discovery.source)
                };
                discovery.adopt(found.as_ref(), signed, has_built_in);
                info!("Server list updated while running: {:?}", discovery.list);
                self.bump_ui_revision();
            }
            Err(e) => {
                warn!("Cannot apply refreshed server list: {:#}", e);
                if found.is_none() {
                    // The expired grants are already void; do not retry every tick.
                    discovery.expires_at = None;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "relay_list_tests.rs"]
mod relay_list_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nonempty_failed_seed_list_releases_dns_fallback_and_dials_are_bounded() {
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
            crate::crypto::keyring::DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let mut swarm = node.swarm.take().unwrap();
        let first = PeerId::random();
        let fallback = PeerId::random();
        let mut recovery = SeedRecovery::new(vec![
            (SeedTier::Cli, format!("/ip4/127.0.0.1/tcp/1/p2p/{first}")),
            (
                SeedTier::Dns,
                format!("/ip4/127.0.0.1/tcp/2/p2p/{fallback}"),
            ),
        ]);
        let now = Instant::now();
        recovery.maintain(&mut swarm, now);
        assert!(recovery.seeds[0].started.is_some());
        assert!(
            recovery.seeds[1].started.is_none(),
            "DNS must await an observed failure"
        );
        recovery.failed(first, now);
        recovery.maintain(&mut swarm, now);
        assert!(
            recovery.seeds[1].started.is_some(),
            "nonempty dead seeds cannot suppress fallback"
        );
        assert!(recovery.seeds[0].next > now, "no immediate repeated dial");
        let mut many = SeedRecovery::new(
            (0..20)
                .map(|_| {
                    (
                        SeedTier::Cli,
                        format!("/ip4/127.0.0.1/tcp/3/p2p/{}", PeerId::random()),
                    )
                })
                .collect(),
        );
        let batch_now = Instant::now();
        many.maintain(&mut swarm, batch_now);
        assert_eq!(many.seeds.iter().filter(|s| s.started.is_some()).count(), 4);
        many.maintain(&mut swarm, batch_now + Duration::from_secs(36));
        assert!(many
            .seeds
            .iter()
            .take(4)
            .all(|s| s.started.is_none() && s.failed_once));
        assert_eq!(many.seeds.iter().filter(|s| s.started.is_some()).count(), 4);
    }

    async fn isolated_node(config: Config) -> (tempfile::TempDir, P2PNode) {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().into(),
            disable_mdns: true,
            ..config
        };
        let lock = ProfileLock::acquire(&config.data_dir).unwrap();
        let node = P2PNode::new(
            config,
            Identity::generate(),
            [0; 32],
            crate::crypto::keyring::DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        (dir, node)
    }

    #[tokio::test]
    async fn paced_seeds_never_burst_and_a_refreshed_list_keeps_backoff() {
        let (_dir, mut node) = isolated_node(Config {
            use_default_bootstraps: false,
            ..Config::default()
        })
        .await;
        node.start().await.unwrap();
        let mut swarm = node.swarm.take().unwrap();
        let routes: Vec<_> = (0..5)
            .map(|_| {
                (SeedTier::Signed, format!("/ip4/127.0.0.1/tcp/3/p2p/{}", PeerId::random()))
            })
            .collect();
        let mut recovery = SeedRecovery::new(routes.clone()).paced();
        let started =
            |recovery: &SeedRecovery| recovery.seeds.iter().filter(|s| s.started.is_some()).count();
        let now = Instant::now();
        recovery.maintain(&mut swarm, now);
        assert_eq!(started(&recovery), 1);
        recovery.maintain(&mut swarm, now + Duration::from_secs(5));
        recovery.maintain(&mut swarm, now + Duration::from_secs(10));
        assert_eq!(started(&recovery), 2);
        let first = recovery.seeds[0].peer;
        recovery.failed(first, now);
        let retry = recovery.seeds[0].next;
        assert!(retry > now);
        recovery.replace(SeedRecovery::new(vec![routes[4].clone(), routes[0].clone()]).paced());
        assert_eq!(recovery.seeds.len(), 2);
        let kept = recovery.seeds.iter().find(|s| s.peer == first).unwrap();
        assert_eq!(kept.next, retry, "refresh reset the backoff");
        assert_eq!(recovery.max_active, 2);
    }

    #[test]
    fn server_list_is_refetched_only_when_expiring_or_without_any_route() {
        let now = Instant::now();
        let after = |seconds| now + Duration::from_secs(seconds);
        let mut discovery = Discovery::new(bootstrap::ManifestSource::Production);
        discovery.list = ServerListSource::Signed;
        discovery.issued_at = 0;
        discovery.expires_at = Some(1_000_000);
        // Valid and working: silent however long it runs.
        assert!(!discovery.due(after(86_400), 500_000, true));
        // The last tenth of the term: renew in time.
        assert!(discovery.due(after(86_400), 950_000, true));
        // Routes lost: wait out a grace period, then ask with growing pauses.
        let mut discovery = Discovery::new(bootstrap::ManifestSource::Production);
        discovery.expires_at = Some(1_000_000);
        assert!(!discovery.due(after(0), 1, false));
        assert!(!discovery.due(after(60), 1, false));
        assert!(discovery.due(after(125), 1, false));
        discovery.schedule(after(125));
        assert!(!discovery.due(after(125 + 119), 1, false));
        let first = discovery.next - after(125);
        discovery.schedule(discovery.next);
        let before = discovery.next;
        discovery.schedule(before);
        assert!(discovery.next - before > first, "no backoff");
        for _ in 0..20 {
            discovery.schedule(after(0));
        }
        assert!(discovery.next <= after(0) + DISCOVERY_RETRY_MAX.mul_f64(1.25));
        assert!(!discovery.due(after(1), 1, true), "recovered routes stop refetching");
    }

    #[tokio::test]
    async fn revoked_peer_is_dropped_from_configuration_and_cached_peers() {
        let old = bootstrap::revocation::REVOKED_PEERS[0];
        let address = format!("/ip4/45.9.40.37/tcp/4001/p2p/{old}");
        let good = format!("/ip4/127.0.0.1/tcp/9/p2p/{}", PeerId::random());
        let (_dir, mut node) = isolated_node(Config {
            use_default_bootstraps: false,
            bootstrap_nodes: vec![address.clone(), good.clone()],
            relay_addrs: vec![address.clone()],
            mailbox_keepers: vec![address.clone()],
            ..Config::default()
        })
        .await;
        assert_eq!(node.config.bootstrap_nodes, [good]);
        assert!(node.config.relay_addrs.is_empty());
        assert!(node.config.mailbox_keepers.is_empty());
        let old: PeerId = old.parse().unwrap();
        node.message_store
            .as_ref()
            .unwrap()
            .peer_cache_upsert(
                &old.to_bytes(),
                "/ip4/45.9.40.37/tcp/4001",
                "pex",
                "outbound",
                bootstrap::unix_now(),
            )
            .unwrap();
        node.start().await.unwrap();
        assert!(!node.seed_recovery.is_seed(old));
        assert_eq!(node.seed_recovery.seeds.len(), 1);
        assert!(node.trusted_mailbox_peers().unwrap().is_empty());
        let mut swarm = node.swarm.take().unwrap();
        let error = node
            .dial_manual_route(&mut swarm, address.parse().unwrap())
            .unwrap_err();
        assert!(error.to_string().contains("revoked"), "{error}");
    }

    #[test]
    fn signed_seeds_rank_above_pex_flood_and_candidates_are_bounded() {
        let signed = PeerId::random();
        let address = format!("/ip4/127.0.0.1/tcp/1234/p2p/{signed}");
        let mut candidates: Vec<_> = (0..200)
            .map(|_| {
                (
                    SeedTier::Pex,
                    format!("/ip4/127.0.0.1/tcp/4321/p2p/{}", PeerId::random()),
                )
            })
            .collect();
        candidates.push((SeedTier::Signed, address.clone()));
        candidates.push((SeedTier::Pex, address));
        let recovery = SeedRecovery::new(candidates);
        assert_eq!(recovery.seeds.len(), 128);
        assert_eq!(recovery.seeds[0].peer, signed);
        assert_eq!(recovery.seeds[0].rank, SeedTier::Signed);
        assert_eq!(recovery.seeds[0].addresses.len(), 1);
    }
}
