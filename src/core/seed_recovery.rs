//! Ranked seed admission and retry after real dial failures, not list emptiness.
use super::*;
use crate::network::bootstrap;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use rand::Rng;
use std::time::Instant;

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
        Self { seeds }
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
        for seed in &mut self.seeds {
            if active >= 4 {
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
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .build();
            match swarm.dial(options) {
                Ok(()) => {
                    seed.started = Some(now);
                    active += 1;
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

/// Discovery is prepared before any listener, relay reservation or dial exists.
/// Keep explicit and signed grants separate so a later startup cannot promote
/// expired manifest routes to permanent operator authority.
pub(super) struct PreparedStartup {
    pub(super) seeds: SeedRecovery,
    pub(super) relays: Vec<String>,
    pub(super) keepers: Vec<String>,
    pub(super) explicit: Vec<Multiaddr>,
    pub(super) signed: Vec<Multiaddr>,
    pub(super) signed_expires_at: Option<i64>,
}

impl P2PNode {
    pub(super) async fn load_bootstrap_seeds(
        &mut self,
        source: &bootstrap::ManifestSource,
    ) -> Result<PreparedStartup> {
        let strict = self.config.transport_policy.rejects_raw_p2p();
        let mut explicit = Vec::new();
        if strict {
            for value in self.config.bootstrap_nodes.iter()
                .chain(&self.config.relay_addrs).chain(&self.config.mailbox_keepers) {
                let address = bootstrap::seed_address(value)?;
                crate::network::admission::admit_dial(
                    self.config.transport_policy, &address,
                    crate::network::admission::AdmitOpts {
                        allow_non_443: self.config.https_lab_ports,
                        privileged_ingress: false,
                    },
                )?;
                if !explicit.contains(&address) {
                    explicit.push(address);
                }
            }
        }
        let mut relays = self.config.effective_relays();
        let mut keepers = self.config.effective_mailbox_keepers();
        let mut signed = Vec::new();
        let mut signed_expires_at = None;
        let mut candidates: Vec<_> = self
            .config
            .bootstrap_nodes
            .iter()
            .map(|s| (SeedTier::Cli, s.clone()))
            .collect();
        if self.config.use_default_bootstraps {
            match bootstrap::fetch_for_source(source).await {
                Ok(manifest) => {
                    let below = bootstrap::check_minimum_version(
                        env!("CARGO_PKG_VERSION"),
                        &manifest.min_client_version,
                        self.config.enforce_min_version,
                    )?;
                    if below {
                        warn!("Client is below signed network minimum (warn-only policy)");
                    }
                    if strict {
                        signed_expires_at = Some(manifest.expires_at);
                        for endpoint in &manifest.https_endpoints {
                            let address = endpoint.multiaddr()?;
                            let value = address.to_string();
                            if endpoint.roles.iter().any(|role| role == "bootstrap") {
                                candidates.push((SeedTier::Signed, value.clone()));
                            }
                            if !self.config.enable_relay_server {
                                if self.config.relay_addrs.is_empty()
                                    && endpoint.roles.iter().any(|role| role == "relay") {
                                    relays.push(value.clone());
                                }
                                if self.config.mailbox_keepers.is_empty()
                                    && endpoint.roles.iter().any(|role| role == "mailbox") {
                                    keepers.push(value);
                                }
                            }
                            signed.push(address);
                        }
                    } else {
                        if self.config.mailbox_keepers.is_empty()
                            && !self.config.enable_relay_server
                            && !manifest.roles.is_empty() {
                            keepers = manifest.roles.into_iter().map(|role| role.multiaddr).collect();
                        }
                        candidates.extend(manifest.bootstraps.into_iter()
                            .map(|entry| (SeedTier::Signed, entry.multiaddr)));
                    }
                }
                Err(e) => info!("Signed bootstrap manifest unavailable: {}", e),
            }
            if strict && signed.is_empty()
                && matches!(source, bootstrap::ManifestSource::Production) {
                // No signed HTTPS route (manifest unreachable/expired or
                // without https_endpoints): fall back to the compiled-in owner
                // ingress instead of leaving HttpsOnly with zero routes. Still
                // WSS/443 only; admission is re-checked before any dial. Lab
                // discovery fixtures never reach the production ingress.
                for (address, roles) in bootstrap::default_https_endpoints()? {
                    crate::network::admission::admit_dial(
                        self.config.transport_policy, &address,
                        crate::network::admission::AdmitOpts {
                            allow_non_443: false,
                            privileged_ingress: false,
                        },
                    )?;
                    let value = address.to_string();
                    if roles.contains(&"bootstrap") {
                        candidates.push((SeedTier::Hardcoded, value.clone()));
                    }
                    if !self.config.enable_relay_server {
                        if self.config.relay_addrs.is_empty() && roles.contains(&"relay")
                            && !relays.contains(&value) {
                            relays.push(value.clone());
                        }
                        if self.config.mailbox_keepers.is_empty() && roles.contains(&"mailbox")
                            && !keepers.contains(&value) {
                            keepers.push(value);
                        }
                    }
                    if !explicit.contains(&address) {
                        explicit.push(address);
                    }
                }
                info!("HttpsOnly: no signed HTTPS endpoint; using built-in owner ingress");
            }
            if !strict { candidates.extend(
                bootstrap::DEFAULT_BOOTSTRAPS
                    .iter()
                    .map(|s| (SeedTier::Hardcoded, (*s).to_owned())),
            ); }
        }
        if !strict { if let Some(store) = &self.message_store {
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
        } }
        if self.config.use_default_bootstraps && !strict {
            // Resolve now with a 3s bound, but admit DNS only after higher-tier
            // peers actually fail. A nonempty dead seed list is not success.
            candidates.extend(
                bootstrap::dnsaddr_lookup(bootstrap::DEFAULT_DNSADDR_DOMAIN)
                    .await
                    .into_iter()
                    .map(|address| (SeedTier::Dns, address.to_string())),
            );
        }
        Ok(PreparedStartup {
            seeds: SeedRecovery::new(candidates), relays, keepers,
            explicit, signed, signed_expires_at,
        })
    }
}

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
