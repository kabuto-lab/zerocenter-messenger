//! Default bootstrap discovery.
//!
//! Without any `--bootstrap` or `--relay` flags, a fresh ME55 install
//! needs a way to find SOME peer in order to join the network. This
//! module hands the node a list of dial-able multiaddrs at startup.
//!
//! Admission priority: CLI, signed HTTPS manifest, hardcoded seeds, local
//! PEX cache, then unsigned DNSADDR. The bounded coordinator in core admits
//! DNS only after observed failures of every higher-tier candidate. A
//! nonempty dead seed list does not suppress fallback. Each source is
//! bounded and deduplicated. Manifest network/validation failures fall
//! through; an enforced minimum version on a valid manifest fails startup.

use anyhow::{anyhow, Result};
use libp2p::Multiaddr;
use serde::Deserialize;

/// Hardcoded fallback bootstrap+relay multiaddrs with persistent PeerIds.
///
/// Each entry must include the `/p2p/<PeerId>` suffix so it can be
/// added to the Kademlia routing table without an extra resolution
/// round-trip.
pub const DEFAULT_BOOTSTRAPS: &[&str] = &[
    // bootstrap-1 — VPS (RU), provisioned 2026-05-24. IP-pinned for
    // now; will move behind /dns4/bootstrap-1.me55.network once DNS
    // is set up so the node can be moved without rebuilding clients.
    "/ip4/45.9.40.37/tcp/4001/p2p/12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9",
    // Standby — Zomro, separate persistent identity, provisioned 2026-10-27.
    "/ip4/46.21.250.147/tcp/4001/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1",
];

/// Owner-operated HTTPS (WSS on TCP/443) ingress compiled into the client:
/// the HttpsOnly counterpart of [`DEFAULT_BOOTSTRAPS`]. Format:
/// `(host, path, peer_id, roles)`; port is always 443.
///
/// Used only when signed discovery yields no `https_endpoints` (manifest
/// unreachable, blocked or expired). Without it an expired manifest left
/// HttpsOnly with zero routes (observed 06.12.2026 after the 26.11 expiry).
/// The route is authenticated exactly like a hardcoded legacy seed: real
/// TLS certificate validation for the host plus the Noise PeerId pin. It
/// is an explicit owner grant (D04) and never enables a raw TCP fallback;
/// the manifest expiry itself is not relaxed (D08).
pub const DEFAULT_HTTPS_ENDPOINTS: &[(&str, &str, &str, &[&str])] = &[(
    // этоии.рф → Zomro 46.21.250.147, nginx /me55/transport/v1 → standby relay.
    "xn--h1aaqp8c.xn--p1ai",
    "/me55/transport/v1",
    "12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1",
    &["bootstrap", "relay", "mailbox"],
)];

/// Canonical multiaddrs + roles of [`DEFAULT_HTTPS_ENDPOINTS`], built the
/// same way as a signed [`HttpsEndpointEntry::multiaddr`].
pub fn default_https_endpoints() -> Result<Vec<(Multiaddr, &'static [&'static str])>> {
    use libp2p::multiaddr::Protocol;
    DEFAULT_HTTPS_ENDPOINTS
        .iter()
        .map(|(host, path, peer, roles)| {
            let address = Multiaddr::empty()
                .with(Protocol::Dns4((*host).into()))
                .with(Protocol::Tcp(443))
                .with(Protocol::Wss((*path).into()))
                .with(Protocol::P2p(peer.parse()?));
            Ok((address, *roles))
        })
        .collect()
}

/// Pinned Ed25519 public key of the project maintainer. Used to verify
/// the detached signature on the fetched bootstrap manifest. Generated with
/// me55-tools on 2026-10-27 at the owner's explicit request; provenance and
/// public signing proof live in ops/bootstrap/. Private material is outside
/// this repository and is never shipped with clients.
pub const MAINTAINER_PUBKEY: [u8; 32] = [
    0xbb, 0x3a, 0x2b, 0xf7, 0x7a, 0xc4, 0xb9, 0xc7, 0x97, 0xca, 0x0d, 0x1d, 0xb5, 0xd1, 0x7c, 0x8d,
    0xea, 0xcb, 0x47, 0x9a, 0x0d, 0xe5, 0xb3, 0xe4, 0x67, 0xff, 0x94, 0xf5, 0x09, 0x63, 0x97, 0x7b,
];

/// Default DNSADDR TXT domain. Queried via the system DNS resolver
/// (`hickory-resolver`). Resolution failure is treated as "no entries"
/// — fine on hostile / DNS-blocked networks.
pub const DEFAULT_DNSADDR_DOMAIN: &str = "_dnsaddr.xn--h1aaqp8c.xn--p1ai";

/// Default URL for the signed HTTPS manifest.
pub const DEFAULT_MANIFEST_URL: &str = "https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json";

/// One entry in the bootstrap manifest.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BootstrapEntry {
    /// Full multiaddr including `/p2p/<PeerId>` suffix.
    pub multiaddr: String,
    /// ISO 3166 region code(s) for transparency about jurisdiction.
    /// Not load-bearing; informational for users in adversarial nets.
    #[serde(default)]
    pub regions: Vec<String>,
    /// Unix timestamp when this entry was first added to the manifest.
    /// Surface for monitoring / staleness checks.
    #[serde(default)]
    pub added_at: i64,
}

/// Canonical signed bootstrap manifest. Wire shape is JSON; signature
/// is detached and verified against the pinned [`MAINTAINER_PUBKEY`].
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BootstrapManifest {
    /// Schema version. Bump when the JSON shape changes incompatibly.
    pub version: u32,
    /// When the maintainer signed this manifest. Manifests older than
    /// some sanity bound (~30 days) get rejected to bound the damage
    /// of an old captured manifest being replayed.
    pub issued_at: i64,
    /// Drop-dead expiry — clients that fetch a manifest past this time
    /// fall back to the hardcoded list with a warn log.
    pub expires_at: i64,
    /// Effective bootstrap list.
    pub bootstraps: Vec<BootstrapEntry>,
    /// Minimum client version the maintainer asserts is safe to run
    /// against this network. Clients older than this should print a
    /// loud upgrade-recommended warning. Empty = no minimum.
    #[serde(default)]
    pub min_client_version: String,
    #[serde(default)]
    pub roles:Vec<MailboxRole>,
    /// Additive HTTPS camouflage endpoints (HC06 / D08). Legacy parsers ignore.
    #[serde(default)]
    pub https_endpoints: Vec<HttpsEndpointEntry>,
}

#[derive(Debug,Clone,Deserialize,PartialEq,Eq)]
pub struct MailboxRole {
    pub multiaddr:String,
    pub protocol:String,
    pub max_record_bytes:u32,
    pub max_retention_secs:u64,
}

/// Signed WSS endpoint advertisement (manifest v1 additive field).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct HttpsEndpointEntry {
    pub peer_id: String,
    pub host: String,
    pub port: u16,
    #[serde(default = "default_wss_path")]
    pub path: String,
    #[serde(default)]
    pub roles: Vec<String>,
}

fn default_wss_path() -> String {
    "/me55/transport/v1".to_string()
}

impl HttpsEndpointEntry {
    /// Typed encoding preserves the path as one WSS protocol value.
    pub fn multiaddr(&self) -> Result<Multiaddr> {
        use libp2p::multiaddr::Protocol;
        Ok(Multiaddr::empty()
            .with(Protocol::Dns4(self.host.to_ascii_lowercase().into()))
            .with(Protocol::Tcp(self.port))
            .with(Protocol::Wss(self.path.clone().into()))
            .with(Protocol::P2p(self.peer_id.parse()?)))
    }
}

/// The running product has a single pinned discovery source. Synthetic trust
/// material is available only to in-crate tests, never Config/CLI/IPC or releases.
pub(crate) enum ManifestSource {
    Production,
    #[cfg(test)]
    Lab(LabManifestSource),
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct LabManifestSource {
    pub url: String,
    pub pinned: [u8; 32],
    pub trust_ders: Vec<Vec<u8>>,
    pub allow_lab_ports: bool,
}

pub(crate) async fn fetch_for_source(source: &ManifestSource) -> Result<BootstrapManifest> {
    match source {
        ManifestSource::Production => fetch_signed_manifest(DEFAULT_MANIFEST_URL, &MAINTAINER_PUBKEY).await,
        #[cfg(test)]
        ManifestSource::Lab(source) => fetch_signed_manifest_lab(source).await,
    }
}

#[cfg(test)]
pub(crate) async fn fetch_signed_manifest_lab(source: &LabManifestSource) -> Result<BootstrapManifest> {
    fetch_manifest_inner(&source.url, &source.pinned, &source.trust_ders, source.allow_lab_ports).await
}

/// F35 (WP-N): is client `current` semver strictly below `floor`? Empty floor =
/// no minimum = false. Malformed versions fail closed; prerelease precedence
/// follows SemVer instead of treating an RC as its stable release.
pub fn client_below_floor(current: &str, floor: &str) -> bool {
    if floor.trim().is_empty() {
        return false;
    }
    match (
        semver::Version::parse(current.trim()),
        semver::Version::parse(floor.trim()),
    ) {
        (Ok(current), Ok(floor)) => current.cmp_precedence(&floor).is_lt(),
        _ => true,
    }
}

/// Enforced policy rejects the whole network startup, not only one source list
/// followed by a silent hardcoded/PEX bypass. Returns whether warn-only is below.
pub fn check_minimum_version(current: &str, floor: &str, enforce: bool) -> Result<bool> {
    let below = client_below_floor(current, floor);
    anyhow::ensure!(
        !enforce || !below,
        "Client {current} is below signed network minimum {floor}; upgrade required"
    );
    Ok(below)
}

/// Reasonable cap on manifest size. The signed JSON has no reason to
/// exceed this; bounding the fetch body protects against a hostile
/// manifest host trying to OOM us.
const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Reasonable cap on staleness: refuse to honor a manifest issued
/// more than this many seconds ago, even if its `expires_at` says
/// otherwise (defence against a manifest with an absurdly distant
/// expiry signed long ago by a maintainer key that has since rotated).
const MAX_MANIFEST_AGE_SECS: i64 = 90 * 24 * 3600;

/// Parse [`DEFAULT_BOOTSTRAPS`] into `Multiaddr` values. Entries that
/// fail to parse are silently skipped — they're our own constants, so
/// a panic here would just kill startup for an obviously wrong build.
/// Returns an empty vec while [`DEFAULT_BOOTSTRAPS`] is empty.
pub fn hardcoded_defaults() -> Vec<Multiaddr> {
    DEFAULT_BOOTSTRAPS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// DNSADDR lookup. Resolves TXT records at `domain` and parses each
/// value as `dnsaddr=<multiaddr>` per the libp2p convention. Returns
/// an empty vec on any error (network unreachable, NXDOMAIN, parse
/// failure for every entry, etc) — DNS-blocked environments are
/// expected; we just fall through to the hardcoded list.
///
/// Async because hickory-resolver wants an async runtime; ME55 startup
/// is already inside tokio.
pub async fn dnsaddr_lookup(domain: &str) -> Vec<Multiaddr> {
    use hickory_resolver::config::{ResolverConfig, ResolverOpts};
    use hickory_resolver::TokioAsyncResolver;

    // Default to system resolver config — `from_system_conf` may fail
    // on platforms without /etc/resolv.conf or equivalent. Fall back
    // to Cloudflare UDP/TCP DNS in that case. This is NOT DoH and does not
    // establish a process-wide 443-only or VPN-aware resolver guarantee.
    let resolver = match TokioAsyncResolver::tokio_from_system_conf() {
        Ok(r) => r,
        Err(_) => TokioAsyncResolver::tokio(ResolverConfig::cloudflare(), ResolverOpts::default()),
    };
    let Ok(Ok(response)) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        resolver.txt_lookup(domain),
    )
    .await
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for record in response.iter() {
        if out.len() >= 32 {
            tracing::warn!("DNSADDR candidate limit reached");
            break;
        }
        if record
            .txt_data()
            .iter()
            .map(|chunk| chunk.len())
            .sum::<usize>()
            > 1024
        {
            continue;
        }
        let joined: Vec<u8> = record
            .txt_data()
            .iter()
            .flat_map(|chunk| chunk.iter().copied())
            .collect();
        if let Ok(s) = std::str::from_utf8(&joined) {
            if let Some(addr) = s
                .strip_prefix("dnsaddr=")
                .and_then(|s| seed_address(s).ok())
            {
                out.push(addr);
            }
        }
    }
    out
}

/// Fetch the signed HTTPS manifest, verify the detached signature
/// against [`MAINTAINER_PUBKEY`], and return the parsed
/// [`BootstrapManifest`] on success. Soft failure: returns Err so the
/// caller can log and fall through.
///
/// The signature is fetched from `<url>.sig` (raw 64 bytes).
pub async fn fetch_signed_manifest(
    url: &str,
    pinned_pubkey: &[u8; 32],
) -> Result<BootstrapManifest> {
    fetch_manifest_inner(url, pinned_pubkey, &[], false).await
}

async fn fetch_manifest_inner(
    url: &str,
    pinned_pubkey: &[u8; 32],
    extra_trust: &[Vec<u8>],
    allow_lab_ports: bool,
) -> Result<BootstrapManifest> {
    // Refuse to do anything if the pinned key is the all-zero
    // placeholder — that would mean accepting a manifest signed by
    // anybody, which is worse than no manifest at all.
    if pinned_pubkey == &[0u8; 32] {
        return Err(anyhow!(
            "MAINTAINER_PUBKEY is the placeholder zero — skipping manifest fetch"
        ));
    }

    anyhow::ensure!(url.len() <= 2048 && !url.bytes().any(|b| b.is_ascii_control()), "invalid manifest URL");
    let url = reqwest::Url::parse(url)?;
    anyhow::ensure!(
        url.scheme() == "https" && url.host_str().is_some()
            && url.username().is_empty() && url.password().is_none()
            && url.query().is_none() && url.fragment().is_none()
            && crate::network::admission::valid_ws_path(url.path())
            && (allow_lab_ports || url.port_or_known_default() == Some(443)),
        "manifest URL requires a fixed HTTPS origin without credentials/query/fragment"
    );
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .http1_only();
    for certificate in extra_trust {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(certificate)?);
    }
    #[cfg(test)]
    if !extra_trust.is_empty() { builder = builder.no_proxy(); }
    let client = builder.build()?;

    // Manifest body
    let resp = client.get(url.clone()).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!("manifest fetch HTTP {}", resp.status()));
    }
    let body = read_bounded(resp, MAX_MANIFEST_BYTES).await?;

    // Detached signature, raw 64 bytes
    let mut sig_url = url.clone();
    sig_url.set_path(&format!("{}.sig", url.path()));
    let sig_resp = client.get(sig_url).send().await?;
    if !sig_resp.status().is_success() {
        return Err(anyhow!("manifest sig fetch HTTP {}", sig_resp.status()));
    }
    let sig_bytes = read_bounded(sig_resp, 64).await?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!(
            "manifest sig wrong length: got {} expected 64",
            sig_bytes.len()
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    verify_manifest_bytes_inner(&body, &sig_bytes, pinned_pubkey, now, allow_lab_ports)
}

async fn read_bounded(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    anyhow::ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "manifest response too large"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= limit.saturating_sub(body.len()),
            "manifest response too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Validate one TCP-capable seed with a single final peer identity.
pub fn seed_address(value: &str) -> Result<Multiaddr> {
    use libp2p::multiaddr::Protocol;
    anyhow::ensure!(value.len() <= 1024, "seed address too long");
    let address: Multiaddr = value.parse()?;
    if value.len() > 512 {
        // The extra budget is only for a typed canonical WSS endpoint, not a
        // blanket expansion of untrusted Legacy/DNSADDR/PEX seed grammar.
        anyhow::ensure!(matches!(crate::network::admission::classify(&address),
            crate::network::admission::AddrClass::Wss { peer: Some(_), .. }), "legacy seed address too long");
        crate::network::admission::admit_dial(crate::network::TransportPolicy::HttpsOnly, &address,
            crate::network::admission::AdmitOpts { allow_non_443: true, privileged_ingress: false })?;
    }
    let mut transport = address.clone();
    anyhow::ensure!(
        matches!(transport.pop(), Some(Protocol::P2p(_))),
        "seed must end in /p2p/<PeerId>"
    );
    anyhow::ensure!(
        transport.iter().any(|p| matches!(p, Protocol::Tcp(_)))
            && !transport
                .iter()
                .any(|p| matches!(p, Protocol::P2p(_) | Protocol::P2pCircuit)),
        "unsupported seed transport"
    );
    Ok(address)
}

/// Canonicalise our own cache writeback and legacy repeated identical suffixes.
/// Other embedded identities are not removed and fail strict seed validation.
pub fn with_peer_suffix(mut address: Multiaddr, peer: libp2p::PeerId) -> Multiaddr {
    use libp2p::multiaddr::Protocol;
    while matches!(address.iter().last(), Some(Protocol::P2p(pid)) if pid == peer) {
        address.pop();
    }
    address.push(Protocol::P2p(peer));
    address
}

/// Existing detached Ed25519/v1 format, with bounded shape and time checks.
pub fn verify_manifest_bytes(
    body: &[u8],
    signature: &[u8],
    pinned: &[u8; 32],
    now: i64,
) -> Result<BootstrapManifest> {
    verify_manifest_bytes_inner(body, signature, pinned, now, false)
}

fn verify_manifest_bytes_inner(
    body: &[u8], signature: &[u8], pinned: &[u8; 32], now: i64, allow_lab_ports: bool,
) -> Result<BootstrapManifest> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    anyhow::ensure!(
        pinned != &[0; 32],
        "MAINTAINER_PUBKEY is the placeholder zero"
    );
    anyhow::ensure!(body.len() <= MAX_MANIFEST_BYTES, "manifest body too large");
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| anyhow!("manifest signature must be 64 bytes"))?;
    VerifyingKey::from_bytes(pinned)?
        .verify(body, &Signature::from_bytes(&signature))
        .map_err(|_| anyhow!("manifest signature did not verify against pinned pubkey"))?;
    let mut manifest: BootstrapManifest = serde_json::from_slice(body)?;
    anyhow::ensure!(manifest.version == 1, "unsupported manifest version");
    anyhow::ensure!(
        manifest.issued_at > 0
            && manifest.issued_at <= now.saturating_add(300)
            && now.saturating_sub(manifest.issued_at) <= MAX_MANIFEST_AGE_SECS,
        "manifest issued_at outside allowed range"
    );
    anyhow::ensure!(
        manifest.expires_at > now
            && manifest.expires_at > manifest.issued_at
            && manifest.expires_at.saturating_sub(manifest.issued_at) <= MAX_MANIFEST_AGE_SECS,
        "manifest expired or invalid lifetime"
    );
    anyhow::ensure!(
        !manifest.bootstraps.is_empty() && manifest.bootstraps.len() <= 32,
        "manifest requires 1–32 seeds"
    );
    if !manifest.min_client_version.is_empty() {
        semver::Version::parse(&manifest.min_client_version)
            .map_err(|_| anyhow!("malformed minimum client version"))?;
    }
    let mut seen = std::collections::HashSet::new();
    for entry in &manifest.bootstraps {
        seed_address(&entry.multiaddr)?;
        anyhow::ensure!(seen.insert(&entry.multiaddr), "duplicate manifest seed");
        anyhow::ensure!(
            entry.regions.len() <= 8 && entry.regions.iter().all(|s| s.len() <= 16),
            "region metadata too large"
        );
    }
    anyhow::ensure!(manifest.roles.len()<=8,"too many manifest roles");
    let mut keepers=std::collections::HashSet::new();
    for role in &manifest.roles {
        let mut address=seed_address(&role.multiaddr)?;
        let Some(libp2p::multiaddr::Protocol::P2p(peer))=address.pop() else {unreachable!()};
        anyhow::ensure!(keepers.insert(peer) && role.protocol=="/ME55/mailbox/1.0.0"
            && role.max_record_bytes==crate::protocol::mailbox::MAX_WIRE as u32
            && role.max_retention_secs==crate::protocol::prekey::MAX_ENVELOPE_LIFETIME as u64,
            "unsupported or duplicate keeper role");
        let hash=peer.as_ref();anyhow::ensure!(hash.code()==0,"keeper requires inline Ed25519 identity");
        libp2p::identity::PublicKey::try_decode_protobuf(hash.digest())?.try_into_ed25519()?;
    }
    // HC06: optional https_endpoints — bounds + grammar; does not auto-enable HttpsOnly.
    anyhow::ensure!(
        manifest.https_endpoints.len() <= 16,
        "too many https_endpoints (max 16)"
    );
    let mut https_peers = std::collections::HashSet::new();
    let mut https_fingerprints = std::collections::HashSet::new();
    for ep in &mut manifest.https_endpoints {
        anyhow::ensure!(ep.port != 0 && (ep.port == 443 || allow_lab_ports), "https_endpoints port must be 443");
        anyhow::ensure!(
            crate::network::admission::valid_dns_host(&ep.host),
            "invalid https_endpoints host"
        );
        ep.host.make_ascii_lowercase();
        anyhow::ensure!(
            crate::network::admission::valid_ws_path(&ep.path),
            "invalid https_endpoints path"
        );
        anyhow::ensure!(!ep.roles.is_empty() && ep.roles.len() <= 4, "https endpoint requires 1–4 roles");
        let mut role_names = std::collections::HashSet::new();
        for r in &ep.roles {
            anyhow::ensure!(
                matches!(r.as_str(), "relay" | "mailbox" | "bootstrap" | "ingress") && role_names.insert(r),
                "unsupported or duplicate https_endpoints role"
            );
        }
        let peer: libp2p::PeerId = ep
            .peer_id
            .parse()
            .map_err(|_| anyhow!("invalid https_endpoints peer_id"))?;
        anyhow::ensure!(!ep.roles.iter().any(|role| role == "mailbox") || keepers.contains(&peer),
            "HTTPS mailbox endpoint requires a matching signed keeper capability");
        anyhow::ensure!(ep.multiaddr()?.to_string().len() <= 1024, "HTTPS endpoint too long");
        https_peers.insert(peer);
        anyhow::ensure!(
            https_peers.len() <= 8,
            "too many distinct https_endpoints peers (max 8)"
        );
        let fp = format!("{}|{}|{}|{}", ep.peer_id, ep.host.to_ascii_lowercase(), ep.port, ep.path);
        anyhow::ensure!(https_fingerprints.insert(fp), "duplicate https_endpoints entry");
    }
    Ok(manifest)
}

#[cfg(test)]
#[path = "bootstrap_tests.rs"]
pub(crate) mod hardening_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_idn_and_ascii_manifest_url_are_identical() {
        let idn = reqwest::Url::parse("https://этоии.рф/me55/bootstrap/manifest.json").unwrap();
        assert_eq!(idn.as_str(), DEFAULT_MANIFEST_URL);
        assert_eq!(idn.scheme(), "https");
        assert_eq!(idn.host_str(), Some("xn--h1aaqp8c.xn--p1ai"));
    }

    #[test]
    fn default_list_parses_cleanly() {
        for s in DEFAULT_BOOTSTRAPS {
            assert!(
                s.parse::<Multiaddr>().is_ok(),
                "default bootstrap entry {:?} doesn't parse",
                s
            );
        }
    }

    #[test]
    fn hardcoded_defaults_matches_constant_count() {
        assert_eq!(hardcoded_defaults().len(), DEFAULT_BOOTSTRAPS.len());
    }

    #[test]
    fn manifest_json_parses() {
        let json = br#"{
            "version": 1,
            "issued_at": 1748016000,
            "expires_at": 1750608000,
            "bootstraps": [
                {
                    "multiaddr": "/dns4/bootstrap-1.me55.network/tcp/4001/p2p/12D3KooWQYhTKfcv2VyG6tBzqGUaTQbqM7sBJG9PsbcsW7BCsTvT",
                    "regions": ["RU"],
                    "added_at": 1748000000
                }
            ],
            "min_client_version": "",
            "https_endpoints": [
                {
                    "peer_id": "12D3KooWQYhTKfcv2VyG6tBzqGUaTQbqM7sBJG9PsbcsW7BCsTvT",
                    "host": "ingress.example.test",
                    "port": 443,
                    "path": "/me55/transport/v1",
                    "roles": ["relay"]
                }
            ]
        }"#;
        let m: BootstrapManifest = serde_json::from_slice(json).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.https_endpoints.len(), 1);
        assert_eq!(m.bootstraps.len(), 1);
        assert_eq!(m.bootstraps[0].regions, vec!["RU".to_string()]);
    }

    #[test]
    fn placeholder_pubkey_refuses_to_verify() {
        // Sanity: while MAINTAINER_PUBKEY is all zeros, calling
        // fetch_signed_manifest must refuse rather than accept
        // arbitrary signed-by-anyone manifests.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let err = rt
            .block_on(fetch_signed_manifest(
                "http://127.0.0.1:1/manifest.json",
                &[0u8; 32],
            ))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("placeholder zero"),
            "expected placeholder refusal, got: {}",
            err
        );
    }

    #[test]
    fn client_below_floor_compares_semver() {
        assert!(client_below_floor("0.1.0", "0.2.0"));
        assert!(client_below_floor("0.1.0", "0.1.1"));
        assert!(!client_below_floor("0.2.0", "0.1.9"));
        assert!(!client_below_floor("1.0.0", "1.0.0")); // equal is not "below"
        assert!(!client_below_floor("0.1.0", "")); // empty floor = no minimum
        assert!(client_below_floor("0.1.0-rc1", "0.1.0"));
    }

    /// Built-in owner HTTPS ingress must be a canonical, PeerId-pinned WSS/443
    /// route that HttpsOnly admission and authority accept exactly like a
    /// signed endpoint, and must equal the signed-entry construction.
    #[test]
    fn built_in_https_endpoints_are_canonical_pinned_wss_443() {
        use crate::network::admission::{admit_dial, classify, AddrClass, AdmitOpts};
        use crate::network::TransportPolicy;
        let routes = default_https_endpoints().unwrap();
        assert!(!routes.is_empty() && routes.len() <= 16);
        for ((host, path, peer, roles), (address, built_roles)) in
            DEFAULT_HTTPS_ENDPOINTS.iter().zip(&routes)
        {
            let signed_form = HttpsEndpointEntry {
                peer_id: (*peer).to_owned(),
                host: (*host).to_owned(),
                port: 443,
                path: (*path).to_owned(),
                roles: roles.iter().map(|r| (*r).to_owned()).collect(),
            };
            assert_eq!(&signed_form.multiaddr().unwrap(), address);
            assert_eq!(roles, built_roles);
            assert!(roles.iter().all(|r| ["bootstrap", "relay", "mailbox"].contains(r)));
            assert!(matches!(classify(address),
                AddrClass::Wss { port: 443, peer: Some(_), .. }));
            admit_dial(TransportPolicy::HttpsOnly, address, AdmitOpts::default()).unwrap();
            assert!(seed_address(&address.to_string()).is_ok());
            #[cfg(feature = "https-transport")]
            crate::network::https_transport::HttpsAuthority::new(AdmitOpts::default())
                .authorize_explicit(address)
                .unwrap();
        }
        // The legacy hardcoded peer and the HTTPS ingress are the same keeper.
        assert!(DEFAULT_BOOTSTRAPS.iter().any(|s| s.ends_with(DEFAULT_HTTPS_ENDPOINTS[0].2)));
    }
}
