use super::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::timeout;

const NOW: i64 = 1_800_000_000;

fn manifest() -> serde_json::Value {
    json!({"version":1, "issued_at":NOW-60, "expires_at":NOW+3600,
        "min_client_version":"0.1.0", "bootstraps":[{"multiaddr":DEFAULT_BOOTSTRAPS[0], "regions":["RU"]}]})
}

fn verify(value: &serde_json::Value, key: &SigningKey) -> Result<BootstrapManifest> {
    let body = serde_json::to_vec(value).unwrap();
    verify_manifest_bytes(
        &body,
        &key.sign(&body).to_bytes(),
        &key.verifying_key().to_bytes(),
        NOW,
    )
}

#[test]
fn signed_manifest_checks_signature_shape_and_time_without_network() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    assert_eq!(verify(&manifest(), &key).unwrap().bootstraps.len(), 1);
    let body = serde_json::to_vec(&manifest()).unwrap();
    let sig = key.sign(&body).to_bytes();
    let wrong = SigningKey::generate(&mut rand::rngs::OsRng)
        .verifying_key()
        .to_bytes();
    assert!(verify_manifest_bytes(&body, &sig, &wrong, NOW).is_err());
    assert!(
        verify_manifest_bytes(&body, &sig[..63], &key.verifying_key().to_bytes(), NOW).is_err()
    );
    assert!(
        verify_manifest_bytes(b"tampered", &sig, &key.verifying_key().to_bytes(), NOW).is_err()
    );
    assert!(verify_manifest_bytes(&body, &sig, &[0; 32], NOW).is_err());
    for (field, value) in [
        ("version", json!(2)),
        ("issued_at", json!(0)),
        ("issued_at", json!(NOW + 301)),
        ("issued_at", json!(NOW - MAX_MANIFEST_AGE_SECS - 1)),
        ("expires_at", json!(NOW)),
        ("expires_at", json!(NOW + MAX_MANIFEST_AGE_SECS)),
        ("min_client_version", json!("newest")),
        ("bootstraps", json!([])),
        (
            "bootstraps",
            json!(vec![manifest()["bootstraps"][0].clone(); 33]),
        ),
    ] {
        let mut changed = manifest();
        changed[field] = value;
        assert!(verify(&changed, &key).is_err(), "{field}: {changed}");
    }
    let mut duplicate = manifest();
    duplicate["bootstraps"]
        .as_array_mut()
        .unwrap()
        .push(manifest()["bootstraps"][0].clone());
    assert!(verify(&duplicate, &key).is_err());
    let mut bad_address = manifest();
    bad_address["bootstraps"][0]["multiaddr"] = "/ip4/127.0.0.1/tcp/4001".into();
    assert!(verify(&bad_address, &key).is_err());
    assert!(client_below_floor("0.1.0-rc.1", "0.1.0"));
    assert!(!client_below_floor("0.1.0+build.7", "0.1.0"));
    assert!(client_below_floor("garbage", "0.1.0"));
    assert!(client_below_floor("0.1.0", "garbage"));
    assert!(check_minimum_version("0.1.0-rc.1", "0.1.0", true).is_err());
    assert!(check_minimum_version("0.1.0", "0.2.0", false).unwrap());
    assert!(!check_minimum_version("0.2.0", "0.2.0", true).unwrap());
}

#[test]
fn keeper_roles_are_explicitly_signed_bounded_and_do_not_follow_pex() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut body = manifest();
    body["roles"] = json!([{"multiaddr":DEFAULT_BOOTSTRAPS[0],"protocol":"/ME55/mailbox/1.0.0",
        "max_record_bytes":262144,"max_retention_secs":604800}]);
    assert_eq!(verify(&body, &key).unwrap().roles.len(), 1);
    for field in ["protocol", "max_record_bytes", "max_retention_secs"] {
        let mut bad = body.clone();
        bad["roles"][0][field] = if field == "protocol" {
            json!("/evil/1")
        } else {
            json!(1)
        };
        assert!(verify(&bad, &key).is_err(), "{field}");
    }
    let mut duplicate = body.clone();
    duplicate["roles"] = json!([body["roles"][0], body["roles"][0]]);
    assert!(verify(&duplicate, &key).is_err());
    body["roles"] = json!([]);
    assert!(verify(&body, &key).unwrap().roles.is_empty());
    let config = crate::core::Config {
        use_default_bootstraps: false,
        ..Default::default()
    };
    assert!(config.effective_mailbox_keepers().is_empty());
    let config = crate::core::Config::default();
    assert!(!config.enable_mailbox_keeper);
    // One keeper since the former primary was revoked: one copy, not two.
    assert_eq!(config.effective_mailbox_keepers().len(), 1);
}

#[test]
fn signed_fallback_addresses_are_optional_public_bounded_and_covered_by_the_signature() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let with = |addresses: serde_json::Value| {
        let mut value = manifest();
        value["https_endpoints"] = json!([{"peer_id":DEFAULT_HTTPS_ENDPOINTS[0].peer_id,
            "host":"relay.example","port":443,"roles":["bootstrap","relay"],
            "fallback_ipv4":addresses}]);
        value
    };
    let good = with(json!(["46.21.250.147"]));
    let verified = verify(&good, &key).unwrap();
    let endpoint = &verified.https_endpoints[0];
    assert_eq!(endpoint.fallback_ipv4, [std::net::Ipv4Addr::new(46, 21, 250, 147)]);
    // The name, not the address, is what gets dialed and checked by TLS.
    assert!(endpoint.multiaddr().unwrap().to_string().starts_with("/dns4/relay.example/tcp/443/"));
    let mut absent = good.clone();
    absent["https_endpoints"][0].as_object_mut().unwrap().remove("fallback_ipv4");
    assert!(verify(&absent, &key).unwrap().https_endpoints[0].fallback_ipv4.is_empty());
    for bad in [
        json!(["127.0.0.1"]), json!(["192.168.1.5"]), json!(["198.18.9.67"]), json!(["0.0.0.0"]),
        json!(["46.21.250.147", "46.21.250.147"]), json!(["8.8.8.8", "8.8.4.4", "1.1.1.1"]),
        json!(["relay.example"]), json!(["2a00:1450::1"]), json!("46.21.250.147"),
    ] {
        assert!(verify(&with(bad.clone()), &key).is_err(), "{bad}");
    }
    // Replacing the address invalidates the owner's signature.
    let signature = key.sign(&serde_json::to_vec(&good).unwrap()).to_bytes();
    let changed = serde_json::to_vec(&with(json!(["46.21.250.148"]))).unwrap();
    assert!(
        verify_manifest_bytes(&changed, &signature, &key.verifying_key().to_bytes(), NOW).is_err()
    );
}

#[test]
fn pinned_owner_key_matches_public_signing_proof_not_a_manifest() {
    let body = include_bytes!("../../ops/bootstrap/maintainer-public.json");
    let signature = include_bytes!("../../ops/bootstrap/maintainer-public.json.sig");
    VerifyingKey::from_bytes(&MAINTAINER_PUBKEY)
        .unwrap()
        .verify(body, &Signature::from_bytes(signature))
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(body).unwrap();
    assert_eq!(
        record["public_key_ed25519_hex"],
        hex::encode(MAINTAINER_PUBKEY)
    );
    assert!(
        verify_manifest_bytes(body, signature, &MAINTAINER_PUBKEY, NOW).is_err(),
        "public proof cannot be substituted for manifest"
    );
}

#[test]
fn cache_suffix_is_canonical_and_cannot_replace_another_peer_identity() {
    use libp2p::{multiaddr::Protocol, PeerId};
    let peer = PeerId::random();
    let transport: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
    let canonical = with_peer_suffix(transport.clone(), peer);
    assert_eq!(with_peer_suffix(canonical.clone(), peer), canonical);
    assert_eq!(
        with_peer_suffix(canonical.clone().with(Protocol::P2p(peer)), peer),
        canonical
    );
    assert!(seed_address(&canonical.to_string()).is_ok());
    let wrong = transport.with(Protocol::P2p(PeerId::random()));
    assert!(seed_address(&with_peer_suffix(wrong, peer).to_string()).is_err());
}

// Synthetic CA and leaf are shared with the in-crate first-dial fixture. No
// existing profile, system trust store or production signing material is used.
pub(crate) struct LabTls {
    pub ca: Vec<u8>,
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
}

/// Covered by the lab certificate but never resolvable (RFC 6761).
pub(crate) const UNRESOLVABLE_HOST: &str = "ingress.me55-lab.invalid";

impl LabTls {
    pub fn new() -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into(), UNRESOLVABLE_HOST.into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        Self {
            ca: ca.der().to_vec(),
            cert: cert.der().to_vec(),
            key: key.serialize_der(),
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct ResponseGate {
    pub response_index: usize,
    pub reached: Arc<Notify>,
    pub release: Arc<Notify>,
}

pub(crate) struct TlsFixture {
    pub source: LabManifestSource,
    paths: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TlsFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TlsFixture {
    pub async fn start(
        responses: Vec<Vec<u8>>,
        pinned: [u8; 32],
        gate: Option<ResponseGate>,
    ) -> Self {
        use tokio_rustls::{rustls, TlsAcceptor};
        let tls = LabTls::new();
        let mut config = rustls::ServerConfig::builder()
            .with_safe_default_cipher_suites()
            .with_safe_default_kx_groups()
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::Certificate(tls.cert)],
                rustls::PrivateKey(tls.key),
            )
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source = LabManifestSource {
            url: format!(
                "https://localhost:{}/manifest.json",
                listener.local_addr().unwrap().port()
            ),
            mirrors: Vec::new(),
            pinned,
            trust_ders: vec![tls.ca],
            allow_lab_ports: true,
            built_in: Vec::new(),
            built_in_raw: Vec::new(),
            unusable_grace: None,
        };
        let paths = Arc::new(Mutex::new(Vec::new()));
        let observed = paths.clone();
        let task = tokio::spawn(async move {
            for (index, response) in responses.into_iter().enumerate() {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = timeout(Duration::from_secs(5), acceptor.accept(stream))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    stream.get_ref().1.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
                let request = timeout(Duration::from_secs(5), async {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 8192 {
                        let mut byte = [0; 1];
                        if stream.read(&mut byte).await.unwrap() == 0 {
                            break;
                        }
                        request.push(byte[0]);
                    }
                    request
                })
                .await
                .unwrap();
                let first_line = String::from_utf8(request)
                    .unwrap()
                    .lines()
                    .next()
                    .unwrap()
                    .to_owned();
                observed.lock().unwrap().push(first_line);
                if let Some(gate) = gate.as_ref().filter(|gate| gate.response_index == index) {
                    gate.reached.notify_one();
                    timeout(Duration::from_secs(10), gate.release.notified())
                        .await
                        .unwrap();
                }
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            }
        });
        Self {
            source,
            paths,
            task,
        }
    }

    pub fn paths(&self) -> Vec<String> {
        self.paths.lock().unwrap().clone()
    }

    async fn complete(&mut self) {
        timeout(Duration::from_secs(5), &mut self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

pub(crate) fn http(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

#[tokio::test]
async fn real_https_manifest_fetch_verifies_owner_and_rejects_streamed_overflow() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut value = manifest();
    value["issued_at"] = (now - 1).into();
    value["expires_at"] = (now + 600).into();
    let body = serde_json::to_vec(&value).unwrap();
    let sig = key.sign(&body).to_bytes();
    let mut server = TlsFixture::start(
        vec![http(&body), http(&sig)],
        key.verifying_key().to_bytes(),
        None,
    )
    .await;
    assert!(fetch_signed_manifest_lab(&server.source).await.is_ok());
    server.complete().await;
    assert_eq!(
        server.paths(),
        [
            "GET /manifest.json HTTP/1.1",
            "GET /manifest.json.sig HTTP/1.1"
        ]
    );
    let mut overflow =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    overflow.extend_from_slice(format!("{:x}\r\n", MAX_MANIFEST_BYTES + 1).as_bytes());
    overflow.extend(std::iter::repeat_n(b'x', MAX_MANIFEST_BYTES + 1));
    overflow.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut server = TlsFixture::start(vec![overflow], key.verifying_key().to_bytes(), None).await;
    let error = fetch_signed_manifest_lab(&server.source)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("too large"), "{error}");
    server.complete().await;
    assert_eq!(
        server.paths().len(),
        1,
        "overflow must stop before fetching a signature"
    );
    let mut server = TlsFixture::start(
        vec![http(&body), http(&[0; 65])],
        key.verifying_key().to_bytes(),
        None,
    )
    .await;
    assert!(fetch_signed_manifest_lab(&server.source).await.is_err());
    server.complete().await;
}

#[tokio::test]
async fn production_http_manifest_is_rejected_before_any_network_io() {
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/manifest.json", trap.local_addr().unwrap());
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    assert!(fetch_signed_manifest(&url, &key.verifying_key().to_bytes())
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(150), trap.accept())
        .await
        .is_err());
}

#[tokio::test]
async fn https_manifest_and_signature_redirects_never_touch_the_downgrade_host() {
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect = format!("HTTP/1.1 302 Found\r\nLocation: http://{}/forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", trap.local_addr().unwrap()).into_bytes();
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    for responses in [
        vec![redirect.clone()],
        vec![http(b"untrusted body"), redirect],
    ] {
        let expected_hits = responses.len();
        let mut server = TlsFixture::start(responses, key.verifying_key().to_bytes(), None).await;
        let error = fetch_signed_manifest_lab(&server.source)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("302"), "{error}");
        server.complete().await;
        assert_eq!(server.paths().len(), expected_hits);
        assert!(
            timeout(Duration::from_millis(150), trap.accept())
                .await
                .is_err(),
            "redirect target was contacted"
        );
    }
}

#[tokio::test]
async fn https_discovery_rejects_forgery_expiry_and_json_signature_version_mismatch() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let wrong_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut value = manifest();
    value["issued_at"] = json!(now - 60);
    value["expires_at"] = json!(now + 600);
    let body = serde_json::to_vec(&value).unwrap();
    let forged = wrong_key.sign(&body).to_bytes();
    value["expires_at"] = json!(now - 1);
    let expired = serde_json::to_vec(&value).unwrap();
    let expired_sig = key.sign(&expired).to_bytes();
    for (body, signature) in [
        (body.clone(), forged),
        (expired.clone(), expired_sig),
        (body, expired_sig),
    ] {
        let mut server = TlsFixture::start(
            vec![http(&body), http(&signature)],
            key.verifying_key().to_bytes(),
            None,
        )
        .await;
        assert!(fetch_signed_manifest_lab(&server.source).await.is_err());
        server.complete().await;
        assert_eq!(server.paths().len(), 2);
    }
}

#[test]
fn https_endpoints_are_additive_canonical_and_do_not_invent_keeper_authority() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let peer = crate::core::Identity::generate().peer_id();
    let mut value = manifest();
    value["https_endpoints"] = json!([{"peer_id":peer.to_string(), "host":"Relay.Example", "port":443,
        "path":"/me55/transport/v1", "roles":["relay","bootstrap"]}]);
    let verified = verify(&value, &key).unwrap();
    assert_eq!(verified.https_endpoints[0].host, "relay.example");
    #[derive(serde::Deserialize)]
    struct FrozenLegacy {
        version: u32,
        bootstraps: Vec<BootstrapEntry>,
    }
    let legacy: FrozenLegacy = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(legacy.version, 1);
    assert_eq!(legacy.bootstraps[0].multiaddr, DEFAULT_BOOTSTRAPS[0]);
    for (field, replacement) in [
        ("host", json!("127.0.0.1")),
        ("host", json!("bad_host.example")),
        ("host", json!("relay.example.")),
        ("host", json!("user@relay.example")),
        ("host", json!("релей.example")),
        ("path", json!("//me55/transport/v1")),
        ("path", json!("/me55/../transport")),
        ("path", json!("/me55/%2e%2e/transport")),
        ("path", json!("/transport?token=1")),
        ("peer_id", json!("invalid")),
        ("port", json!(8443)),
        ("port", json!(0)),
        ("roles", json!([])),
        ("roles", json!(["relay", "relay"])),
        ("roles", json!(["admin"])),
        ("roles", json!(["mailbox"])),
    ] {
        let mut bad = value.clone();
        bad["https_endpoints"][0][field] = replacement;
        assert!(verify(&bad, &key).is_err(), "accepted {field}: {bad}");
    }
    let mut duplicate = value.clone();
    let mut alias = value["https_endpoints"][0].clone();
    alias["host"] = json!("relay.example");
    duplicate["https_endpoints"]
        .as_array_mut()
        .unwrap()
        .push(alias);
    assert!(verify(&duplicate, &key).is_err());
    let mut mailbox = value.clone();
    mailbox["https_endpoints"][0]["roles"] = json!(["mailbox"]);
    mailbox["roles"] = json!([{"multiaddr":format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}"),
        "protocol":"/ME55/mailbox/1.0.0","max_record_bytes":262144,"max_retention_secs":604800}]);
    assert_eq!(verify(&mailbox, &key).unwrap().roles.len(), 1);
    let mut alternate = mailbox["https_endpoints"][0].clone();
    alternate["host"] = json!("backup.example");
    mailbox["https_endpoints"]
        .as_array_mut()
        .unwrap()
        .push(alternate);
    let verified = verify(&mailbox, &key).unwrap();
    assert_eq!(
        verified.roles.len(),
        1,
        "two URLs must not mint a second keeper identity"
    );
    assert_eq!(verified.https_endpoints.len(), 2);
    let mut too_many = value.clone();
    too_many["https_endpoints"] = json!((0..17)
        .map(|i| {
            let mut entry = value["https_endpoints"][0].clone();
            entry["host"] = json!(format!("r{i}.example"));
            entry
        })
        .collect::<Vec<_>>());
    assert!(verify(&too_many, &key).is_err());
    too_many["https_endpoints"] = json!((0..9)
        .map(|i| {
            let mut entry = value["https_endpoints"][0].clone();
            entry["host"] = json!(format!("r{i}.example"));
            entry["peer_id"] = json!(crate::core::Identity::generate().peer_id().to_string());
            entry
        })
        .collect::<Vec<_>>());
    assert!(verify(&too_many, &key).is_err());
    eprintln!("F03 parser PASS: v1 frozen legacy compatibility, canonical DNS dedup, host/path/peer/roles/port/bounds, signed keeper identity");
}
