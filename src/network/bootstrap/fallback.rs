//! Owner-signed server addresses for the case when DNS does not give a usable one.
//!
//! A false answer often does accept TCP: a block page, or a local proxy that
//! answers for every name. The connection then dies in TLS, above the resolver.
//! So an unsigned address that connected is remembered, and if the same host has
//! to be dialed again shortly after, the signed address goes first.
//!
//! They only replace the answer of the resolver. TLS still checks the certificate
//! for the original host name and Noise still checks the PeerId, so an address
//! that belongs to somebody else cannot be used to impersonate the server.
//!
//! The table is process-wide, like the resolver itself: every entry comes from a
//! list verified against the pinned owner key and is void once that list expires.

use super::{unix_now, BootstrapManifest, HttpsEndpointEntry};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Mutex, MutexGuard, OnceLock, PoisonError},
    time::{Duration, Instant},
};

/// More would not fit into one dial attempt when packets are silently dropped.
pub(super) const MAX_PER_ENDPOINT: usize = 2;

/// Longer than a failed TLS handshake plus the longest pause between redials.
const DOUBT_WINDOW: Duration = Duration::from_secs(120);

struct Entry {
    addresses: Vec<Ipv4Addr>,
    expires_at: i64,
    /// When an address that is not in `addresses` last accepted TCP.
    doubted_at: Option<Instant>,
}

type Table = HashMap<(String, u16), Entry>;

fn table() -> MutexGuard<'static, Table> {
    static TABLE: OnceLock<Mutex<Table>> = OnceLock::new();
    TABLE
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

pub(super) fn validate(endpoint: &HttpsEndpointEntry, allow_lab: bool) -> anyhow::Result<()> {
    let addresses = &endpoint.fallback_ipv4;
    anyhow::ensure!(
        addresses.len() <= MAX_PER_ENDPOINT,
        "too many fallback_ipv4 addresses (max {MAX_PER_ENDPOINT})"
    );
    for (index, ip) in addresses.iter().enumerate() {
        anyhow::ensure!(!addresses[..index].contains(ip), "duplicate fallback_ipv4 address");
        anyhow::ensure!(
            allow_lab || !is_special_use(IpAddr::V4(*ip)),
            "fallback_ipv4 must be a public address"
        );
    }
    Ok(())
}

/// Make the addresses of an adopted list available to the resolver. A host named
/// without addresses loses the ones an earlier list gave it.
pub(crate) fn publish(manifest: &BootstrapManifest) {
    let mut fresh = Table::new();
    for endpoint in &manifest.https_endpoints {
        let entry = fresh
            .entry((endpoint.host.to_ascii_lowercase(), endpoint.port))
            .or_insert_with(|| Entry {
                addresses: Vec::new(),
                expires_at: manifest.expires_at,
                doubted_at: None,
            });
        for ip in &endpoint.fallback_ipv4 {
            if !entry.addresses.contains(ip) {
                entry.addresses.push(*ip);
            }
        }
    }
    let now = unix_now();
    let mut table = table();
    table.extend(fresh);
    table.retain(|_, entry| !entry.addresses.is_empty() && entry.expires_at > now);
}

#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub(crate) fn signed_addresses(host: &str, port: u16) -> Vec<IpAddr> {
    table()
        .get(&(host.to_ascii_lowercase(), port))
        .filter(|entry| entry.expires_at > unix_now())
        .map(|entry| entry.addresses.iter().copied().map(IpAddr::V4).collect())
        .unwrap_or_default()
}

#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub(crate) fn doubt_resolver(host: &str, port: u16) {
    if let Some(entry) = table().get_mut(&(host.to_ascii_lowercase(), port)) {
        entry.doubted_at = Some(Instant::now());
    }
}

/// Not cleared by asking: several dials to one host may run at the same time. It
/// wears off, because it may also be the signed address that is out of date.
#[cfg_attr(not(feature = "https-transport"), allow(dead_code))]
pub(crate) fn resolver_doubted(host: &str, port: u16) -> bool {
    table()
        .get(&(host.to_ascii_lowercase(), port))
        .and_then(|entry| entry.doubted_at)
        .is_some_and(|since| since.elapsed() < DOUBT_WINDOW)
}

#[cfg(test)]
pub(crate) fn age_doubt(host: &str, port: u16) {
    if let Some(entry) = table().get_mut(&(host.to_owned(), port)) {
        entry.doubted_at = entry.doubted_at.and_then(|since| since.checked_sub(DOUBT_WINDOW));
    }
}

/// Addresses that cannot belong to a public server.
pub(crate) fn is_special_use(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            matches!(a, 0 | 10 | 127 | 224..=255)
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && matches!(c, 0 | 2))
                || (a == 198 && matches!(b, 18 | 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => is_special_use(IpAddr::V4(ip)),
            // Everything outside global unicast, plus the documentation prefix.
            None => {
                let words = ip.segments();
                words[0] & 0xe000 != 0x2000 || (words[0] == 0x2001 && words[1] == 0x0db8)
            }
        },
    }
}
