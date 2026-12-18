//! `me55-tools` — maintainer-side CLI for the Phase 1.A.2 bootstrap
//! manifest signing flow.
//!
//! Subcommands:
//!   me55-tools keygen   --out PATH
//!       Generate a fresh Ed25519 maintainer keypair, save the 32-byte
//!       private key to PATH (mode 0600 on unix). Run ONCE.
//!
//!   me55-tools pubkey   --in PATH
//!       Print the Ed25519 public key (hex) for pasting into
//!       `src/network/bootstrap.rs::MAINTAINER_PUBKEY`. After pasting,
//!       rebuild the binary so clients verify manifests against this
//!       pubkey.
//!
//!   me55-tools sign     --key PATH --in MANIFEST_JSON
//!       Compute a detached Ed25519 signature over the raw bytes of
//!       MANIFEST_JSON, write the 64-byte signature to
//!       MANIFEST_JSON.sig. The runtime fetches both files separately
//!       and verifies the sig against MAINTAINER_PUBKEY.
//!
//!   me55-tools verify   --pubkey HEX --in MANIFEST_JSON
//!       Verify a manifest file's signature locally. Useful for CI
//!       checks before publishing the manifest to the HTTPS endpoint.
//!
//!   me55-tools build-manifest --nodes NODES_JSON --out MANIFEST_JSON
//!       Assemble a fresh UNSIGNED manifest from a short node list and check
//!       it with the client's own rules. Signing stays a separate step.
//!
//! The maintainer private key is sensitive: anyone with it can sign a
//! malicious manifest pointing every fresh ME55 install at adversary
//! bootstrap nodes. Store offline (USB, paper backup) and consider
//! threshold-signing (e.g. frost-ed25519) before broad release.

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "me55-tools",
    about = "Maintainer-side tools for the ME55 bootstrap manifest",
    version
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate a signed manifest with the exact production pin and runtime rules.
    ValidateManifest {
        /// JSON file; its detached .sig must be present alongside it.
        #[arg(long, value_name = "MANIFEST_JSON")]
        r#in: PathBuf,
    },
    /// Assemble an UNSIGNED manifest from a node list and check it with the
    /// client's rules. Reads no keys and publishes nothing.
    BuildManifest {
        /// Node list, see ops/https/nodes.example.json.
        #[arg(long, value_name = "NODES_JSON")]
        nodes: PathBuf,
        /// New file; an existing one is never overwritten.
        #[arg(long, value_name = "MANIFEST_JSON")]
        out: PathBuf,
        /// Lifetime in days. Clients refuse more than 90.
        #[arg(long, default_value_t = 80)]
        days: u32,
        #[arg(long, default_value = "0.1.0")]
        min_client_version: String,
    },
    /// Build and validate a canonical public WSS multiaddr (no network access).
    HttpsAddress {
        #[arg(long)]
        host: String,
        #[arg(long)]
        peer: libp2p::PeerId,
        #[arg(long, default_value_t = 443)]
        port: u16,
        #[arg(long, default_value = "/me55/transport/v1")]
        path: String,
        /// Explicit isolated-lab allowance for a non-443 port.
        #[arg(long)]
        lab: bool,
    },
    /// Generate a fresh Ed25519 maintainer keypair, write private to file.
    Keygen {
        /// Path to write the 32-byte private key (raw bytes).
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the pubkey of a saved private key as 64-char hex.
    Pubkey {
        /// Path to the private key file produced by `keygen`.
        #[arg(long, value_name = "PATH")]
        r#in: PathBuf,
    },
    /// Detached-sign a manifest file with a private key.
    Sign {
        /// Path to private key file.
        #[arg(long)]
        key: PathBuf,
        /// Path to manifest JSON (signed verbatim; .sig written alongside).
        #[arg(long, value_name = "MANIFEST_JSON")]
        r#in: PathBuf,
    },
    /// Verify a manifest + .sig pair against a hex-encoded pubkey.
    Verify {
        /// 64-char hex Ed25519 pubkey to verify against.
        #[arg(long)]
        pubkey: String,
        /// Path to manifest JSON; .sig must exist alongside.
        #[arg(long, value_name = "MANIFEST_JSON")]
        r#in: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::ValidateManifest { r#in } => validate_runtime_manifest(r#in),
        Cmd::BuildManifest { nodes, out, days, min_client_version } => {
            build_manifest_file(nodes, out, days, &min_client_version)
        }
        Cmd::HttpsAddress { host, peer, port, path, lab } => {
            use libp2p::{multiaddr::Protocol, Multiaddr};
            use ME55_messenger::network::{admission, TransportPolicy};
            let host = host.to_ascii_lowercase();
            anyhow::ensure!(lab || (host != "localhost" && !host.ends_with(".localhost")), "localhost is lab-only");
            let mut address = Multiaddr::empty();
            address.push(Protocol::Dns4(host.into()));
            address.push(Protocol::Tcp(port));
            address.push(Protocol::Wss(path.into()));
            address.push(Protocol::P2p(peer));
            admission::admit_dial(TransportPolicy::HttpsOnly, &address,
                admission::AdmitOpts { allow_non_443: lab, privileged_ingress: false })?;
            anyhow::ensure!(address.to_string().len() <= 1024, "endpoint too long");
            println!("{address}");
            Ok(())
        }
        Cmd::Keygen { out } => keygen(out),
        Cmd::Pubkey { r#in } => pubkey(r#in),
        Cmd::Sign { key, r#in } => sign_manifest(key, r#in),
        Cmd::Verify { pubkey, r#in } => verify_manifest(pubkey, r#in),
    }
}

fn validate_runtime_manifest(input: PathBuf) -> Result<()> {
    use ME55_messenger::network::bootstrap::{verify_manifest_bytes, MAINTAINER_PUBKEY};
    anyhow::ensure!(std::fs::metadata(&input)?.len() <= 64 * 1024, "manifest body too large");
    let signature_path = sig_path_for(&input);
    anyhow::ensure!(std::fs::metadata(&signature_path)?.len() == 64, "signature must be 64 bytes");
    let body = std::fs::read(&input)?;
    let signature = std::fs::read(&signature_path)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let manifest = verify_manifest_bytes(&body, &signature, &MAINTAINER_PUBKEY, now)?;
    println!("VALID: production signature, lifetime, schema and capabilities; {} legacy seeds, {} keeper identities, {} HTTPS endpoints; expires_at={}",
        manifest.bootstraps.len(), manifest.roles.len(), manifest.https_endpoints.len(), manifest.expires_at);
    for endpoint in manifest.https_endpoints {
        println!("{} roles={}", endpoint.multiaddr()?, endpoint.roles.join(","));
    }
    Ok(())
}

/// Nodes that must never be published again. 45.9.40.37 was found running a miner
/// and reverse shells under the service user, so its node key counts as exposed.
use ME55_messenger::network::bootstrap::revocation::REVOKED_PEERS;
const REVOKED_HOSTS: &[&str] = &["45.9.40.37"];

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeList {
    nodes: Vec<Node>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    peer_id: String,
    /// Direct address without `/p2p`, for clients in direct mode. Optional.
    #[serde(default)]
    raw: Option<String>,
    /// HTTPS entrances of this node. Several entrances are still one node.
    #[serde(default)]
    https: Vec<Entrance>,
    /// Stores messages for offline recipients.
    #[serde(default)]
    keeper: bool,
    /// When the node was first published; defaults to now.
    #[serde(default)]
    added_at: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Entrance {
    host: String,
    path: String,
    #[serde(default)]
    fallback_ipv4: Vec<std::net::Ipv4Addr>,
}

fn build_manifest(list: &NodeList, now: i64, days: u32, floor: &str) -> Result<Vec<u8>> {
    use serde_json::json;
    use ME55_messenger::network::bootstrap::{verify_manifest_bytes, HttpsEndpointEntry};
    anyhow::ensure!((1..=90).contains(&days), "lifetime must be 1 to 90 days");
    anyhow::ensure!(!list.nodes.is_empty(), "the node list is empty");
    let (mut bootstraps, mut roles, mut endpoints) = (Vec::new(), Vec::new(), Vec::new());
    let mut peers = std::collections::HashSet::new();
    for node in &list.nodes {
        // Canonical text, so that another spelling cannot hide a revoked identity.
        let peer = node.peer_id.parse::<libp2p::PeerId>()
            .map_err(|_| anyhow!("invalid peer_id {}", node.peer_id))?.to_string();
        anyhow::ensure!(!REVOKED_PEERS.contains(&peer.as_str()), "node {peer} is revoked");
        anyhow::ensure!(peers.insert(peer.clone()), "node {peer} is listed twice");
        anyhow::ensure!(node.raw.is_some() || !node.https.is_empty(), "node {peer} has no address");
        let mut first_address = None;
        if let Some(raw) = &node.raw {
            let raw: libp2p::Multiaddr = raw.parse().map_err(|_| anyhow!("invalid raw address {raw}"))?;
            use libp2p::multiaddr::Protocol;
            let parts: Vec<_> = raw.iter().collect();
            let host = match parts.as_slice() {
                [Protocol::Ip4(ip), Protocol::Tcp(_)] => ip.to_string(),
                [Protocol::Ip6(ip), Protocol::Tcp(_)] => {
                    ip.to_ipv4_mapped().map_or(ip.to_string(), |v4| v4.to_string())
                }
                [Protocol::Dns4(host) | Protocol::Dns6(host) | Protocol::Dns(host), Protocol::Tcp(_)] => host.to_string(),
                _ => return Err(anyhow!("raw address must be host/tcp/port without /p2p: {raw}")),
            };
            anyhow::ensure!(!REVOKED_HOSTS.contains(&host.as_str()), "address {host} is revoked");
            let address = format!("{raw}/p2p/{peer}");
            bootstraps.push(json!({"multiaddr": address, "added_at": node.added_at.unwrap_or(now)}));
            first_address = Some(address);
        }
        for entrance in &node.https {
            let mut granted = vec!["bootstrap", "relay"];
            if node.keeper {
                granted.push("mailbox");
            }
            let entry = HttpsEndpointEntry {
                peer_id: peer.clone(),
                host: entrance.host.to_ascii_lowercase(),
                port: 443,
                path: entrance.path.clone(),
                roles: granted.iter().map(|role| (*role).to_owned()).collect(),
                fallback_ipv4: entrance.fallback_ipv4.clone(),
            };
            let address = entry.multiaddr()?.to_string();
            endpoints.push(json!({"peer_id": entry.peer_id, "host": entry.host, "port": entry.port,
                "path": entry.path, "roles": entry.roles, "fallback_ipv4": entry.fallback_ipv4}));
            first_address.get_or_insert(address);
        }
        if node.keeper {
            roles.push(json!({
                "multiaddr": first_address,
                "protocol": "/ME55/mailbox/1.0.0",
                "max_record_bytes": ME55_messenger::protocol::mailbox::MAX_WIRE,
                "max_retention_secs": ME55_messenger::protocol::prekey::MAX_ENVELOPE_LIFETIME,
            }));
        }
    }
    anyhow::ensure!(!bootstraps.is_empty(),
        "at least one node needs a raw address: released clients reject a manifest without direct seeds");
    let manifest = json!({
        "version": 1,
        "issued_at": now,
        "expires_at": now + i64::from(days) * 24 * 3600,
        "min_client_version": floor,
        "bootstraps": bootstraps,
        "roles": roles,
        "https_endpoints": endpoints,
    });
    let mut body = serde_json::to_vec_pretty(&manifest)?;
    body.push(b'\n');
    // Exactly the client's check. It needs some signature, so a throwaway key is
    // made here and dropped; its signature is neither shown nor saved.
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    verify_manifest_bytes(&body, &key.sign(&body).to_bytes(), &key.verifying_key().to_bytes(), now)?;
    Ok(body)
}

fn build_manifest_file(nodes: PathBuf, out: PathBuf, days: u32, floor: &str) -> Result<()> {
    use std::io::Write;
    anyhow::ensure!(std::fs::metadata(&nodes)?.len() <= 64 * 1024, "node list too large");
    let text = std::fs::read_to_string(&nodes)?;
    // Windows editors like to add a byte order mark.
    let list: NodeList = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs() as i64;
    let body = build_manifest(&list, now, days, floor)?;
    anyhow::ensure!(!sig_path_for(&out).exists(), "a signature already exists next to {}", out.display());
    std::fs::OpenOptions::new().write(true).create_new(true).open(&out)
        .map_err(|e| anyhow!("cannot create {}: {e}", out.display()))?
        .write_all(&body)?;
    println!("UNSIGNED manifest written to {}: {} nodes, valid {days} days", out.display(), list.nodes.len());
    println!("Clients accept it only after the owner signs it:");
    println!("  me55-tools sign --key OWNER_KEY --in {}", out.display());
    println!("  me55-tools validate-manifest --in {}", out.display());
    Ok(())
}

fn keygen(out: PathBuf) -> Result<()> {
    use rand::rngs::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let sk_bytes = sk.to_bytes();

    // Restrict permissions before writing the key on unix. On Windows
    // we just write — file ACL inheritance picks up the user-only default.
    std::fs::write(&out, sk_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&out)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(&out, perms)?;
    }
    let vk = sk.verifying_key();
    println!("Generated maintainer keypair");
    println!("Private key saved to: {}", out.display());
    println!("Public key (paste into src/network/bootstrap.rs::MAINTAINER_PUBKEY):");
    println!("  {}", hex::encode(vk.to_bytes()));
    println!();
    println!("As a Rust constant:");
    println!("  pub const MAINTAINER_PUBKEY: [u8; 32] = [");
    let bytes = vk.to_bytes();
    for chunk in bytes.chunks(8) {
        let line: Vec<String> = chunk.iter().map(|b| format!("0x{:02X}", b)).collect();
        println!("      {},", line.join(", "));
    }
    println!("  ];");
    Ok(())
}

fn pubkey(path: PathBuf) -> Result<()> {
    let sk = load_private(&path)?;
    let vk = sk.verifying_key();
    println!("{}", hex::encode(vk.to_bytes()));
    Ok(())
}

fn sign_manifest(key: PathBuf, input: PathBuf) -> Result<()> {
    let sk = load_private(&key)?;
    let body = std::fs::read(&input)?;
    let sig: Signature = sk.sign(&body);
    let sig_path = sig_path_for(&input);
    std::fs::write(&sig_path, sig.to_bytes())?;
    println!(
        "Signed {} ({} bytes) → {} (64 bytes)",
        input.display(),
        body.len(),
        sig_path.display()
    );
    Ok(())
}

fn verify_manifest(pubkey_hex: String, input: PathBuf) -> Result<()> {
    let pk_bytes = hex::decode(pubkey_hex.trim())
        .map_err(|e| anyhow!("pubkey hex decode: {}", e))?;
    if pk_bytes.len() != 32 {
        return Err(anyhow!("pubkey must be 32 bytes (got {})", pk_bytes.len()));
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|e| anyhow!("pubkey decode: {}", e))?;

    let body = std::fs::read(&input)?;
    let sig_path = sig_path_for(&input);
    let sig_bytes = std::fs::read(&sig_path)?;
    if sig_bytes.len() != 64 {
        return Err(anyhow!("sig must be 64 bytes (got {})", sig_bytes.len()));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(&sig_arr);

    vk.verify(&body, &sig)
        .map_err(|_| anyhow!("signature did NOT verify"))?;
    println!(
        "OK: {} ({} bytes) verified against pubkey {}",
        input.display(),
        body.len(),
        hex::encode(vk.to_bytes())
    );
    Ok(())
}

fn load_private(path: &PathBuf) -> Result<SigningKey> {
    let bytes = std::fs::read(path)?;
    if bytes.len() != 32 {
        return Err(anyhow!(
            "private key file must be exactly 32 bytes (got {})",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&arr))
}

fn sig_path_for(input: &PathBuf) -> PathBuf {
    let mut out = input.clone();
    let mut name = input.file_name().unwrap_or_default().to_owned();
    name.push(".sig");
    out.set_file_name(name);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ME55_messenger::network::bootstrap::BootstrapManifest;

    const NOW: i64 = 1_800_000_000;
    const NODE_46: &str = "12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1";

    fn build(json: &str, days: u32) -> Result<BootstrapManifest> {
        let body = build_manifest(&serde_json::from_str(json)?, NOW, days, "0.1.0")?;
        Ok(serde_json::from_slice(&body)?)
    }
    fn node_46(extra: &str) -> String {
        format!(r#"{{"peer_id":"{NODE_46}","raw":"/ip4/46.21.250.147/tcp/4001","keeper":true,
            "https":[{{"host":"XN--H1AAQP8C.xn--p1ai","path":"/me55/transport/v1"}}]{extra}}}"#)
    }

    #[test]
    fn one_keeper_is_accepted_by_the_client_rules() {
        let manifest = build(&format!(r#"{{"nodes":[{}]}}"#, node_46("")), 80).unwrap();
        assert_eq!(manifest.roles.len(), 1);
        assert_eq!(manifest.bootstraps.len(), 1);
        assert_eq!(manifest.https_endpoints[0].host, "xn--h1aaqp8c.xn--p1ai");
        assert_eq!(manifest.https_endpoints[0].roles, ["bootstrap", "relay", "mailbox"]);
        assert_eq!(manifest.expires_at, NOW + 80 * 86400);
    }

    #[test]
    fn second_node_may_be_https_only() {
        let second = ME55_messenger::Identity::generate().peer_id();
        let manifest = build(&format!(r#"{{"nodes":[{},{{"peer_id":"{second}","keeper":true,
            "https":[{{"host":"second.example.net","path":"/live/updates"}}]}}]}}"#, node_46("")), 90).unwrap();
        assert_eq!(manifest.bootstraps.len(), 1);
        assert_eq!(manifest.https_endpoints.len(), 2);
        assert!(manifest.roles[1].multiaddr.contains("second.example.net"));
    }

    #[test]
    fn shipped_example_builds() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ops/https/nodes.example.json")).unwrap();
        let manifest = build(&text, 80).unwrap();
        assert_eq!(manifest.https_endpoints[0].fallback_ipv4,
            vec![std::net::Ipv4Addr::new(46,21,250,147)]);
        for fallback in [
            serde_json::json!(["127.0.0.1"]),
            serde_json::json!(["46.21.250.147","46.21.250.147"]),
            serde_json::json!(["46.21.250.147","8.8.8.8","1.1.1.1"]),
        ] {
            let mut input: serde_json::Value = serde_json::from_str(&text).unwrap();
            input["nodes"][0]["https"][0]["fallback_ipv4"] = fallback;
            assert!(build(&input.to_string(),80).is_err());
        }
    }

    #[test]
    fn revoked_invalid_and_overlong_input_is_refused() {
        let revoked = REVOKED_PEERS[0];
        let good = node_46("");
        for (json, days, reason) in [
            (format!(r#"{{"nodes":[{good},{{"peer_id":"{revoked}","raw":"/ip4/192.0.2.1/tcp/4001"}}]}}"#), 80, "revoked"),
            (good.replace("46.21.250.147", "45.9.40.37"), 80, "revoked"),
            (good.replace("/ip4/46.21.250.147", "/ip6/::ffff:45.9.40.37"), 80, "revoked"),
            (format!(r#"{{"nodes":[{good},{good}]}}"#), 80, "twice"),
            (good.clone(), 91, "90 days"),
            (good.clone(), 0, "90 days"),
            (good.replace("/me55/transport/v1", "/a/../b"), 80, "path"),
            (good.replace("XN--H1AAQP8C.xn--p1ai", "46.21.250.147"), 80, "host"),
            (good.replace("/tcp/4001", &format!("/tcp/4001/p2p/{NODE_46}")), 80, "without /p2p"),
            (good.replace(r#""raw":"/ip4/46.21.250.147/tcp/4001","#, ""), 80, "direct seeds"),
            (node_46(r#","rolez":[]"#), 80, "unknown field"),
            (r#"{"nodes":[]}"#.to_owned(), 80, "empty"),
        ] {
            let json = if json.starts_with(r#"{"nodes""#) { json } else { format!(r#"{{"nodes":[{json}]}}"#) };
            let error = build(&json, days).unwrap_err().to_string();
            assert!(error.contains(reason), "expected {reason:?}, got {error:?} for {json}");
        }
    }

    #[test]
    fn existing_manifest_or_signature_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let (nodes, out) = (dir.path().join("nodes.json"), dir.path().join("manifest.json"));
        std::fs::write(&nodes, format!("\u{feff}{{\"nodes\":[{}]}}", node_46(""))).unwrap();
        build_manifest_file(nodes.clone(), out.clone(), 80, "0.1.0").unwrap();
        let first = std::fs::read(&out).unwrap();
        assert!(build_manifest_file(nodes.clone(), out.clone(), 80, "0.1.0").is_err());
        assert_eq!(std::fs::read(&out).unwrap(), first);
        std::fs::remove_file(&out).unwrap();
        std::fs::write(sig_path_for(&out), [0u8; 64]).unwrap();
        assert!(build_manifest_file(nodes, out.clone(), 80, "0.1.0").is_err());
        assert!(!out.exists());
    }
}
