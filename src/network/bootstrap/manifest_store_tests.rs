//! C1: revoked entries, mirrors, local copy and manual import of the signed list.
use super::hardening_tests::{http, TlsFixture};
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use manifest_store::{import_bundle, load, read_import, MANIFEST_CACHE_FILE};
use serde_json::{json, Value};
use std::{
    path::Path,
    time::{Duration, Instant},
};

const OLD: &str = revocation::REVOKED_PEERS[0];

fn key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

fn list(issued_ago: i64, expires_in: i64) -> Value {
    let now = unix_now();
    json!({"version":1, "issued_at":now-issued_ago, "expires_at":now+expires_in,
        "min_client_version":"0.1.0", "bootstraps":[{"multiaddr":DEFAULT_BOOTSTRAPS[0]}]})
}

fn sign(value: &Value, key: &SigningKey) -> (Vec<u8>, [u8; 64]) {
    let body = serde_json::to_vec(value).unwrap();
    let signature = key.sign(&body).to_bytes();
    (body, signature)
}

fn bundle(value: &Value, key: &SigningKey) -> Vec<u8> {
    let (body, signature) = sign(value, key);
    [&signature[..], &body].concat()
}

async fn mirror(value: &Value, signer: &SigningKey, pinned: &SigningKey) -> TlsFixture {
    let (body, signature) = sign(value, signer);
    TlsFixture::start(
        vec![http(&body), http(&signature)],
        pinned.verifying_key().to_bytes(),
        None,
    )
    .await
}

/// Accepts connections and never answers: the worst kind of dead mirror.
async fn silent() -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://localhost:{}/manifest.json",
        listener.local_addr().unwrap().port()
    );
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    (url, task)
}

/// One source made of several single-mirror fixtures, each with its own CA.
fn joined(mirrors: &[&TlsFixture]) -> LabManifestSource {
    let mut source = mirrors[0].source.clone();
    for mirror in &mirrors[1..] {
        source.mirrors.push(mirror.source.url.clone());
        source.trust_ders.extend(mirror.source.trust_ders.clone());
    }
    source
}

fn cached(directory: &Path, key: &SigningKey) -> Result<Option<i64>> {
    load(directory, &key.verifying_key().to_bytes(), unix_now(), true)
        .map(|found| found.map(|signed| signed.manifest.issued_at))
}

fn files(directory: &Path) -> Vec<String> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

#[test]
fn compiled_in_lists_never_name_a_revoked_peer() {
    let config = crate::core::Config::default();
    let relays = config.effective_relays();
    let keepers = config.effective_mailbox_keepers();
    assert!(!relays.is_empty() && !keepers.is_empty());
    for value in DEFAULT_BOOTSTRAPS
        .iter()
        .copied()
        .chain(relays.iter().chain(&keepers).map(String::as_str))
    {
        assert!(seed_address(value).is_ok(), "{value}");
    }
    for endpoint in default_https_endpoints() {
        assert!(endpoint.allowed(), "{}", endpoint.peer_id);
    }
}

#[test]
fn old_signed_list_stays_usable_but_loses_every_revoked_entry() {
    let key = key();
    // A keeper role needs a real inline Ed25519 identity.
    let good = crate::core::Identity::generate().peer_id();
    let mut value = list(60, 600);
    let old_address = format!("/ip4/45.9.40.37/tcp/4001/p2p/{OLD}");
    let good_address = format!("/ip4/203.0.113.5/tcp/4001/p2p/{good}");
    let role = |address: &str| {
        json!({"multiaddr":address,"protocol":"/ME55/mailbox/1.0.0",
        "max_record_bytes":262144,"max_retention_secs":604800})
    };
    let endpoint = |peer: &str, host: &str| {
        json!({"peer_id":peer,"host":host,"port":443,
        "path":"/me55/transport/v1","roles":["bootstrap","relay","mailbox"]})
    };
    value["bootstraps"] = json!([{"multiaddr":old_address}, {"multiaddr":good_address}]);
    value["roles"] = json!([role(&old_address), role(&good_address)]);
    value["https_endpoints"] = json!([
        endpoint(OLD, "old.example"),
        endpoint(&good.to_string(), "good.example")
    ]);
    let verify = |value: &Value| {
        let (body, signature) = sign(value, &key);
        verify_manifest_bytes(
            &body,
            &signature,
            &key.verifying_key().to_bytes(),
            unix_now(),
        )
    };
    let manifest = verify(&value).unwrap();
    assert_eq!(manifest.bootstraps.len(), 1);
    assert_eq!(manifest.bootstraps[0].multiaddr, good_address);
    assert_eq!(manifest.roles.len(), 1);
    assert_eq!(manifest.roles[0].multiaddr, good_address);
    assert_eq!(manifest.https_endpoints.len(), 1);
    assert_eq!(manifest.https_endpoints[0].host, "good.example");
    // A list naming only the revoked node is valid but offers nothing.
    value["bootstraps"] = json!([{"multiaddr":old_address}]);
    value["roles"] = json!([role(&old_address)]);
    value["https_endpoints"] = json!([endpoint(OLD, "old.example")]);
    let manifest = verify(&value).unwrap();
    assert!(manifest.bootstraps.is_empty() && manifest.roles.is_empty());
    assert!(manifest.https_endpoints.is_empty());
}

/// The list really published on 27.10.2026, signed by the real owner key: both
/// its bootstraps and its keepers name the compromised node.
#[test]
fn published_owner_list_verifies_and_yields_only_the_healthy_node() {
    let body = include_bytes!("testdata/published-20261027.json");
    let signature = include_bytes!("testdata/published-20261027.json.sig");
    let raw: Value = serde_json::from_slice(body).unwrap();
    assert!(raw["bootstraps"][0]["multiaddr"]
        .as_str()
        .unwrap()
        .ends_with(OLD));
    let at = raw["issued_at"].as_i64().unwrap() + 60;
    let manifest = verify_manifest_bytes(body, signature, &MAINTAINER_PUBKEY, at).unwrap();
    assert_eq!(manifest.bootstraps.len(), 1);
    assert_eq!(manifest.bootstraps[0].multiaddr, DEFAULT_BOOTSTRAPS[0]);
    assert_eq!(manifest.roles.len(), 1);
    assert_eq!(manifest.roles[0].multiaddr, DEFAULT_BOOTSTRAPS[0]);
}

#[tokio::test]
async fn silent_forged_and_expired_mirrors_do_not_stop_a_good_one() {
    let owner = key();
    let stranger = key();
    let directory = tempfile::tempdir().unwrap();
    let good = list(60, 600);

    // What a good mirror alone costs on this machine. Windows needs 2 s to refuse
    // the IPv6 half of "localhost", once per connection, and that is not our wait.
    let alone = mirror(&good, &owner, &owner).await;
    let began = Instant::now();
    discover(&ManifestSource::Lab(alone.source.clone()), directory.path()).await.unwrap();
    let alone = began.elapsed();

    let directory = tempfile::tempdir().unwrap();
    let (dead, _task) = silent().await;
    let last = mirror(&good, &owner, &owner).await;
    let mut source = last.source.clone();
    source.mirrors = vec![std::mem::replace(&mut source.url, dead)];
    let began = Instant::now();
    let (found, origin) = discover(&ManifestSource::Lab(source), directory.path())
        .await
        .unwrap();
    assert_eq!(origin, ManifestOrigin::Mirror);
    assert_eq!(found.issued_at, good["issued_at"]);
    // Waiting the silent mirror out would add its whole download deadline.
    let added = began.elapsed().saturating_sub(alone);
    assert!(
        added < Duration::from_secs(4),
        "silent mirror held startup for {added:?} more than {alone:?}"
    );

    let forged = mirror(&good, &stranger, &owner).await;
    let expired = mirror(&list(600, -1), &owner, &owner).await;
    let last = mirror(&good, &owner, &owner).await;
    let source = joined(&[&forged, &expired, &last]);
    let directory = tempfile::tempdir().unwrap();
    let (_, origin) = discover(&ManifestSource::Lab(source), directory.path())
        .await
        .unwrap();
    assert_eq!(origin, ManifestOrigin::Mirror);
    assert_eq!(forged.paths().len(), 2, "each mirror is fully checked");
    assert_eq!(expired.paths().len(), 2);
    assert_eq!(
        cached(directory.path(), &owner).unwrap(),
        good["issued_at"].as_i64()
    );
}

#[tokio::test]
async fn all_mirrors_silent_is_bounded_by_one_shared_deadline() {
    let owner = key();
    let fixture = mirror(&list(60, 600), &owner, &owner).await;
    let mut source = fixture.source.clone();
    let mut tasks = Vec::new();
    source.mirrors.clear();
    for index in 0..4 {
        let (url, task) = silent().await;
        if index == 0 {
            source.url = url;
        } else {
            source.mirrors.push(url);
        }
        tasks.push(task);
    }
    let directory = tempfile::tempdir().unwrap();
    let began = Instant::now();
    assert!(discover(&ManifestSource::Lab(source), directory.path())
        .await
        .is_err());
    assert!(
        began.elapsed() < manifest_store::DISCOVERY_DEADLINE + Duration::from_secs(2),
        "four dead mirrors took {:?}",
        began.elapsed()
    );
    assert!(files(directory.path()).is_empty());
}

#[tokio::test]
async fn stored_list_covers_dead_mirrors_and_an_old_replay_cannot_roll_it_back() {
    let owner = key();
    let directory = tempfile::tempdir().unwrap();
    let newer = list(60, 600);
    let older = list(3600, 600);
    let server = mirror(&newer, &owner, &owner).await;
    let source = ManifestSource::Lab(server.source.clone());
    assert_eq!(
        discover(&source, directory.path()).await.unwrap().1,
        ManifestOrigin::Mirror
    );
    // The fixture has served its only answer, so the mirror is now dead.
    let (found, origin) = discover(&source, directory.path()).await.unwrap();
    assert_eq!(origin, ManifestOrigin::Cache);
    assert_eq!(found.issued_at, newer["issued_at"]);
    assert_eq!(
        found.expires_at, newer["expires_at"],
        "term is never extended"
    );

    let replay = mirror(&older, &owner, &owner).await;
    let (found, origin) = discover(
        &ManifestSource::Lab(replay.source.clone()),
        directory.path(),
    )
    .await
    .unwrap();
    assert_eq!(origin, ManifestOrigin::Cache);
    assert_eq!(found.issued_at, newer["issued_at"]);
    assert_eq!(
        cached(directory.path(), &owner).unwrap(),
        newer["issued_at"].as_i64()
    );
}

#[test]
fn stored_list_is_fully_verified_again_on_every_load() {
    let owner = key();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(MANIFEST_CACHE_FILE);
    assert_eq!(cached(directory.path(), &owner).unwrap(), None);
    let good = bundle(&list(60, 600), &owner);
    std::fs::write(&path, &good).unwrap();
    assert!(cached(directory.path(), &owner).unwrap().is_some());
    let mut flipped = good.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let oversized = [&good[..64], &vec![b' '; MAX_MANIFEST_BYTES + 1][..]].concat();
    for (name, bytes) in [
        ("empty", Vec::new()),
        ("signature only", good[..64].to_vec()),
        ("truncated", good[..good.len() - 10].to_vec()),
        ("modified", flipped),
        ("oversized", oversized),
        ("expired", bundle(&list(600, -1), &owner)),
        ("foreign signature", bundle(&list(60, 600), &key())),
    ] {
        std::fs::write(&path, bytes).unwrap();
        assert!(
            cached(directory.path(), &owner).is_err(),
            "{name} was accepted"
        );
    }
}

#[test]
fn manual_import_accepts_only_a_current_owner_list_and_never_goes_back() {
    let owner = key();
    let pinned = owner.verifying_key().to_bytes();
    let directory = tempfile::tempdir().unwrap();
    let import = |bytes: &[u8]| import_bundle(directory.path(), bytes, &pinned, unix_now());
    let code = |bytes: &[u8]| import(bytes).unwrap_err().code();

    assert_eq!(
        code(&bundle(&list(60, 600), &key())),
        "manifest_signature"
    );
    assert_eq!(code(&bundle(&list(600, -1), &owner)), "manifest_expired");
    assert_eq!(code(&bundle(&list(-3600, 7200), &owner)), "manifest_expired");
    assert_eq!(code(b"not a list"), "manifest_invalid");
    assert_eq!(
        code(&bundle(&json!({"version": 1}), &owner)),
        "manifest_invalid"
    );
    assert!(files(directory.path()).is_empty(), "rejected import left files");

    // A damaged earlier copy must not block a good list.
    std::fs::write(directory.path().join(MANIFEST_CACHE_FILE), b"damaged").unwrap();
    let current = list(60, 600);
    let imported = import(&bundle(&current, &owner)).unwrap();
    assert_eq!(imported.issued_at, current["issued_at"]);
    assert_eq!(imported.expires_at, current["expires_at"]);
    assert!(!imported.already_current);
    assert!(import(&bundle(&current, &owner)).unwrap().already_current);
    assert_eq!(code(&bundle(&list(3600, 900), &owner)), "manifest_older");
    assert_eq!(
        cached(directory.path(), &owner).unwrap(),
        current["issued_at"].as_i64()
    );
    let newer = list(10, 900);
    assert!(!import(&bundle(&newer, &owner)).unwrap().already_current);
    assert_eq!(
        cached(directory.path(), &owner).unwrap(),
        newer["issued_at"].as_i64()
    );
    assert_eq!(files(directory.path()), [MANIFEST_CACHE_FILE]);
}

#[test]
fn import_reads_a_single_file_or_the_detached_pair_made_by_the_signing_tool() {
    let owner = key();
    let directory = tempfile::tempdir().unwrap();
    let value = list(60, 600);
    let (body, signature) = sign(&value, &owner);
    let single = directory.path().join("list.me55");
    std::fs::write(&single, bundle(&value, &owner)).unwrap();
    let pair = directory.path().join("manifest.json");
    std::fs::write(&pair, &body).unwrap();
    std::fs::write(directory.path().join("manifest.json.sig"), signature).unwrap();
    assert_eq!(read_import(&single).unwrap(), read_import(&pair).unwrap());
    std::fs::write(directory.path().join("manifest.json.sig"), b"short").unwrap();
    assert_eq!(
        read_import(&pair).unwrap_err().code(),
        "manifest_signature"
    );
    let missing = directory.path().join("missing");
    assert_eq!(read_import(&missing).unwrap_err().code(), "manifest_io");
    // The public entry point pins the real owner key, so a lab list is refused.
    let profile = tempfile::tempdir().unwrap();
    assert_eq!(
        import_manifest_file(profile.path(), &single)
            .unwrap_err()
            .code(),
        "manifest_signature"
    );
    assert!(files(profile.path()).is_empty());
}
