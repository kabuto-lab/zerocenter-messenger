//! Local negative tests. All certificates, identities and sockets are ephemeral.
#![cfg(feature = "https-transport")]

#[path = "support/client_hello.rs"]
mod client_hello;

use client_hello::{is_grease, ClientHello};
use futures::StreamExt;
use libp2p::{
    core::transport::{Boxed, ListenerId},
    identity::Keypair,
    multiaddr::Protocol,
    tcp, websocket, Multiaddr, Transport,
};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use ME55_messenger::network::{
    admission::{admit_dial, admit_listen, AdmitOpts},
    https_transport::{
        build_wss_noise_yamux, build_wss_relay_noise_yamux, fetch_https_documents,
        tls_client_with_anchor, tls_server, DEFAULT_WSS_PATH,
    },
    transport_failure::classify_transport_error,
    TransportFailureKind, TransportPolicy,
};

fn ws_addr(host: Protocol<'static>, port: u16, tls: bool, path: &str) -> Multiaddr {
    let mut addr = Multiaddr::empty();
    addr.push(host);
    addr.push(Protocol::Tcp(port));
    addr.push(if tls {
        Protocol::Wss(path.to_owned().into())
    } else {
        Protocol::Ws(path.to_owned().into())
    });
    addr
}

async fn bound<O>(transport: &mut Boxed<O>) -> Multiaddr {
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(addr) = transport.next().await.unwrap().into_new_address() {
                return addr;
            }
        }
    })
    .await
    .unwrap()
}

fn port(addr: &Multiaddr) -> u16 {
    addr.iter()
        .find_map(|p| {
            if let Protocol::Tcp(port) = p {
                Some(port)
            } else {
                None
            }
        })
        .unwrap()
}

#[test]
fn exact_stack_and_loopback_listener_admission() {
    let opts = AdmitOpts {
        allow_non_443: true,
        privileged_ingress: true,
    };
    for value in [
        "/ip4/0.0.0.0/tcp/443/ws",
        "/ip4/10.0.0.1/tcp/443/ws",
        "/ip4/127.0.0.1/tcp/443",
        "/ip6/::/tcp/443/ws",
    ] {
        assert!(
            admit_listen(TransportPolicy::HttpsOnly, &value.parse().unwrap(), opts).is_err(),
            "{value}"
        );
    }
    let loopback = ws_addr(
        Protocol::Ip4([127, 0, 0, 1].into()),
        0,
        false,
        DEFAULT_WSS_PATH,
    );
    assert!(admit_listen(TransportPolicy::HttpsOnly, &loopback, opts).is_ok());
    assert!(admit_dial(TransportPolicy::HttpsOnly, &loopback, opts).is_err());
    let valid = ws_addr(
        Protocol::Dns4("localhost".into()),
        443,
        true,
        DEFAULT_WSS_PATH,
    );
    for suffix in [
        Protocol::Ws("/".into()),
        Protocol::Tcp(443),
        Protocol::Wss("/".into()),
        Protocol::P2pCircuit,
    ] {
        let mut malformed = valid.clone();
        malformed.push(suffix);
        assert!(admit_dial(TransportPolicy::HttpsOnly, &malformed, opts).is_err());
    }
    for path in [
        "/bad?query",
        "/bad#fragment",
        "/../up",
        "/bad path",
        "/%2e%2e/up",
    ] {
        let addr = ws_addr(Protocol::Dns4("localhost".into()), 443, true, path);
        assert!(admit_dial(TransportPolicy::HttpsOnly, &addr, opts).is_err());
    }
    let dnsaddr = ws_addr(
        Protocol::Dnsaddr("example.test".into()),
        443,
        true,
        DEFAULT_WSS_PATH,
    );
    assert!(admit_dial(TransportPolicy::HttpsOnly, &dnsaddr, opts).is_err());
}

#[tokio::test]
async fn complete_transport_denies_plain_raw_and_relay_before_socket_io() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound_port = listener.local_addr().unwrap().port();
    let keypair = Keypair::generate_ed25519();
    let (mut transport, _paired_behaviour) = build_wss_relay_noise_yamux(
        &keypair,
        websocket::tls::Config::client(),
        AdmitOpts {
            allow_non_443: true,
            privileged_ingress: false,
        },
    )
    .unwrap();
    let raw: Multiaddr = format!("/ip4/127.0.0.1/tcp/{bound_port}").parse().unwrap();
    let clear = ws_addr(
        Protocol::Ip4([127, 0, 0, 1].into()),
        bound_port,
        false,
        DEFAULT_WSS_PATH,
    );
    let relay = Keypair::generate_ed25519().public().to_peer_id();
    let target = Keypair::generate_ed25519().public().to_peer_id();
    let circuit = clear
        .clone()
        .with(Protocol::P2p(relay))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(target));
    for addr in [raw, clear, circuit] {
        assert!(transport.dial(addr.clone()).is_err());
        assert!(transport.dial_as_listener(addr.clone()).is_err());
        assert!(transport.listen_on(ListenerId::next(), addr).is_err());
    }
    assert!(timeout(Duration::from_millis(100), listener.accept())
        .await
        .is_err());
}

/// First TLS record a client sends, as `(record bytes, handshake message)`.
async fn first_record(listener: &TcpListener) -> Vec<u8> {
    timeout(Duration::from_secs(5), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut record = vec![0u8; 5];
        stream.read_exact(&mut record).await.unwrap();
        assert_eq!(
            record[0], 22,
            "first bytes must be TLS handshake, no Scramble/Noise"
        );
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert!(len < 16 * 1024);
        record.resize(5 + len, 0);
        stream.read_exact(&mut record[5..]).await.unwrap();
        record
    })
    .await
    .expect("client sent no ClientHello")
}

/// ClientHello record of the WSS carrier.
async fn carrier_hello() -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut transport = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
    )
    .unwrap();
    let dial = transport
        .dial(ws_addr(
            Protocol::Dns4("localhost".into()),
            listener.local_addr().unwrap().port(),
            true,
            DEFAULT_WSS_PATH,
        ))
        .unwrap();
    let (record, dialed) = futures::join!(first_record(&listener), dial);
    assert!(dialed.is_err(), "a closed handshake must fail");
    record
}

/// ClientHello record of the HTTPS discovery client.
async fn discovery_hello() -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let documents = [("/manifest.json", 1024)];
    let (record, fetched) = futures::join!(
        first_record(&listener),
        fetch_https_documents("localhost", port, &documents, &[])
    );
    assert!(fetched.is_err(), "a closed handshake must fail");
    record
}

fn parse(record: &[u8]) -> ClientHello {
    ClientHello::parse(&record[5..]).unwrap()
}

#[tokio::test]
async fn actual_client_hello_offers_only_tls13_h1_and_no_early_data() {
    for hello in [
        parse(&carrier_hello().await),
        parse(&discovery_hello().await),
    ] {
        let versions: Vec<_> = hello
            .versions
            .iter()
            .copied()
            .filter(|v| !is_grease(*v))
            .collect();
        // D01 as amended by C2: the browser profile also *offers* TLS 1.2; that it
        // is never *accepted* is proven by `tls12_only_server_is_refused`.
        if cfg!(feature = "browser-tls") {
            assert_eq!(versions, [0x0304, 0x0303]);
        } else {
            assert_eq!(versions, [0x0304]);
        }
        assert_eq!(hello.alpn, ["http/1.1"]);
        let extensions = hello.extension_types();
        assert!(!extensions.contains(&42), "early_data must not be offered");
        assert!(!extensions.contains(&41), "no session may be resumed");
    }
}

/// Accidental fingerprint changes (dependency update, option edit) fail here.
/// After an *intended* change follow vendor/libp2p-websocket/README.ME55.md.
#[cfg(not(feature = "browser-tls"))]
const PINNED_JA4: &str = "t13d0310h1_55b375c5d22e_6a7d638fc319";
#[cfg(feature = "browser-tls")]
const PINNED_JA4: &str = "t13d1516h1_8daaf6152771_5b37b36a67c0";

#[tokio::test]
async fn both_https_clients_show_the_single_pinned_fingerprint() {
    for _ in 0..3 {
        assert_eq!(parse(&carrier_hello().await).ja4(), PINNED_JA4);
        assert_eq!(parse(&discovery_hello().await).ja4(), PINNED_JA4);
    }
}

/// JA4 sorts extensions and drops GREASE, so pin what it cannot see as well.
#[cfg(feature = "browser-tls")]
#[tokio::test]
async fn browser_profile_matches_reference_beyond_ja4() {
    let mut orders = std::collections::HashSet::new();
    for _ in 0..4 {
        let hello = parse(&carrier_hello().await);
        let kinds = hello.extension_types();
        assert!(is_grease(hello.ciphers[0]));
        assert!(is_grease(hello.versions[0]));
        assert!(is_grease(hello.groups[0]));
        assert!(is_grease(hello.key_shares[0]));
        assert!(is_grease(kinds[0]) && is_grease(kinds[kinds.len() - 1]));
        assert_eq!(hello.groups[1..], [0x11ec, 0x001d, 0x0017, 0x0018]);
        assert_eq!(hello.key_shares[1..], [0x11ec, 0x001d]);
        assert_eq!(hello.session_id_len, 32);
        // Chrome Root Store hint: 28 one-byte-length-prefixed IDs + list length.
        assert!(hello.extensions.contains(&(0xca34, 186)));
        orders.insert(kinds[1..kinds.len() - 1].to_vec());

        // The WebSocket profile differs from a page load only by ALPN and by ALPS
        // (0x44cd). Adding both must give FoxIO's published JA4 for Chrome.
        let mut page = hello.clone();
        page.alpn.insert(0, "h2".into());
        page.extensions.push((0x44cd, 5));
        assert_eq!(page.ja4(), "t13d1517h2_8daaf6152771_cb7bf5808d99");
    }
    assert!(orders.len() > 1, "extension order must be permuted");
}

/// Evidence for reports: `ME55_HELLO_OUT=<file>`, run with `--ignored`.
#[tokio::test]
#[ignore = "writes ClientHello evidence, needs ME55_HELLO_OUT"]
async fn export_client_hellos() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://localhost:{}/", listener.local_addr().unwrap().port());
    // The client that `bootstrap.rs` used before C2.
    let client = reqwest::Client::builder()
        .https_only(true)
        .http1_only()
        .no_proxy()
        .build()
        .unwrap();
    let (old, _) = futures::join!(first_record(&listener), client.get(url).send());
    let mut lines = String::new();
    for (name, record) in [
        ("wss_carrier", carrier_hello().await),
        ("https_discovery", discovery_hello().await),
        ("reqwest", old),
    ] {
        let hello = parse(&record);
        lines += &serde_json::json!({
            "client": name,
            "browser_tls": cfg!(feature = "browser-tls"),
            "record_bytes": record.len(),
            "ja4": hello.ja4(),
            "ja3_string": hello.ja3_string(),
            "extensions": hello.extensions,
            "record_hex": hex::encode(&record),
        })
        .to_string();
        lines.push('\n');
    }
    std::fs::write(std::env::var_os("ME55_HELLO_OUT").unwrap(), lines).unwrap();
}

/// Real certificate chains, brotli-compressed certificates and servers that read
/// the trust-anchor hint: `ME55_LIVE_HOSTS=a.example,b.example`, `--ignored`.
/// Only the handshake is made; no request is sent.
#[tokio::test]
#[ignore = "contacts the public hosts named in ME55_LIVE_HOSTS"]
async fn live_public_hosts_complete_verified_handshakes() {
    let hosts = std::env::var("ME55_LIVE_HOSTS").expect("set ME55_LIVE_HOSTS");
    let mut failed = Vec::new();
    for host in hosts.split(',') {
        let stream = TcpStream::connect((host, 443)).await.unwrap();
        let result = websocket::tls::Config::client()
            .connect(host, tcp::tokio::TcpStream(stream))
            .await;
        match result {
            Ok(_) => println!("{host}: verified TLS 1.3, http/1.1"),
            Err(error) => failed.push(format!("{host}: {:?} {error}", error.failure_kind())),
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

fn rustls_acceptor(
    leaf: Vec<u8>,
    key: Vec<u8>,
    versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> tokio_rustls::TlsAcceptor {
    use tokio_rustls::rustls;
    let mut config = rustls::ServerConfig::builder()
        .with_safe_default_cipher_suites()
        .with_safe_default_kx_groups()
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![rustls::Certificate(leaf)], rustls::PrivateKey(key))
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
    std::sync::Arc::new(config).into()
}

/// rustls server with one leaf for `localhost`; returns its port, the trust anchor (DER)
/// and a task yielding the decrypted request head (`None`: no handshake).
async fn tls_fixture(
    versions: &[&'static tokio_rustls::rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
    response: Vec<u8>,
) -> (
    u16,
    Vec<u8>,
    tokio::task::JoinHandle<Option<Vec<u8>>>,
) {
    let leaf = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let acceptor = rustls_acceptor(
        leaf.cert.der().to_vec(),
        leaf.key_pair.serialize_der(),
        versions,
        alpn,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.ok()?;
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            if !matches!(stream.read(&mut byte).await, Ok(1)) {
                return Some(request);
            }
            request.push(byte[0]);
        }
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        Some(request)
    });
    (port, leaf.cert.der().to_vec(), task)
}

/// Client configuration trusting only-for-this-test `leaf` besides public roots.
fn trusting(leaf: &[u8]) -> websocket::tls::Config {
    tls_client_with_anchor(&websocket::tls::Certificate::new(leaf.to_vec())).unwrap()
}

async fn dial_carrier(port: u16, tls: websocket::tls::Config) -> TransportFailureKind {
    let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), tls).unwrap();
    let dial = client
        .dial(ws_addr(
            Protocol::Dns4("localhost".into()),
            port,
            true,
            DEFAULT_WSS_PATH,
        ))
        .unwrap();
    let error = timeout(Duration::from_secs(10), dial)
        .await
        .unwrap()
        .err()
        .expect("connection must be refused");
    classify_transport_error(&error)
}

use tokio_rustls::rustls::version::{TLS12, TLS13};

#[tokio::test]
async fn tls12_only_server_is_refused_before_any_request() {
    for discovery in [false, true] {
        let (port, leaf, server) = tls_fixture(&[&TLS12], &[b"http/1.1"], Vec::new()).await;
        let kind = if discovery {
            let error = fetch_https_documents(
                "localhost",
                port,
                &[("/manifest.json", 64)],
                &[leaf.clone()],
            )
            .await
            .unwrap_err();
            classify_transport_error(&error)
        } else {
            dial_carrier(port, trusting(&leaf)).await
        };
        assert_eq!(kind, TransportFailureKind::TlsPolicyMismatch);
        // The server may or may not consider the handshake finished; either way no
        // request byte may have been sent over TLS 1.2.
        assert!(server.await.unwrap().unwrap_or_default().is_empty());
    }
}

#[tokio::test]
async fn missing_http1_alpn_is_refused_before_any_request() {
    let (port, leaf, server) = tls_fixture(&[&TLS13], &[], Vec::new()).await;
    assert_eq!(
        dial_carrier(port, trusting(&leaf)).await,
        TransportFailureKind::TlsPolicyMismatch
    );
    assert!(server.await.unwrap().unwrap_or_default().is_empty());
}

#[tokio::test]
async fn discovery_verifies_trust_anchor_and_hostname() {
    // Trusted nowhere.
    let (port, _, _server) = tls_fixture(&[&TLS13], &[b"http/1.1"], Vec::new()).await;
    let documents = [("/manifest.json", 64)];
    let error = fetch_https_documents("localhost", port, &documents, &[])
        .await
        .unwrap_err();
    assert_eq!(
        classify_transport_error(&error),
        TransportFailureKind::TlsCertificateInvalid
    );
    // Trusted, but issued for another name: the resolver has no such host here, so
    // run the handshake itself against the already open local port.
    let (port, leaf, _server) = tls_fixture(&[&TLS13], &[b"http/1.1"], Vec::new()).await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let error = trusting(&leaf)
        .connect("other.example.test", tcp::tokio::TcpStream(stream))
        .await
        .err()
        .expect("foreign hostname accepted");
    assert_eq!(
        error.failure_kind(),
        websocket::tls::FailureKind::CertificateInvalid
    );
}

#[tokio::test]
async fn discovery_returns_bounded_documents_and_never_follows_redirects() {
    let reply = |text: &str| text.as_bytes().to_vec();
    let cases = [
        (
            reply("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"),
            Some(b"body".to_vec()),
        ),
        (
            reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n"),
            Some(b"body".to_vec()),
        ),
        (
            reply("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\noversized"),
            None,
        ),
        (
            reply("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\ncut"),
            None,
        ),
        (
            reply("HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n"),
            None,
        ),
    ];
    for (response, expected) in cases {
        let (port, leaf, server) = tls_fixture(&[&TLS13], &[b"http/1.1"], response).await;
        let result = fetch_https_documents(
            "localhost",
            port,
            &[("/manifest.json", 8)],
            &[leaf.clone()],
        )
        .await;
        assert_eq!(result.ok(), expected.map(|body| vec![body]));
        let request = String::from_utf8(server.await.unwrap().unwrap()).unwrap();
        assert!(request.starts_with("GET /manifest.json HTTP/1.1\r\nHost: localhost:"));
        assert_eq!(
            request.contains("\r\nUser-Agent: Mozilla/5.0 ("),
            cfg!(feature = "browser-tls")
        );
    }
}

#[tokio::test]
async fn upgrade_headers_are_consistent_and_free_of_unique_words() {
    let response = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
    let (port, leaf, server) = tls_fixture(&[&TLS13], &[b"http/1.1"], response.to_vec()).await;
    assert_eq!(
        dial_carrier(port, trusting(&leaf)).await,
        TransportFailureKind::WsUpgradeRejected
    );
    let request = String::from_utf8(server.await.unwrap().unwrap()).unwrap();
    let lower = request.to_ascii_lowercase();
    for word in ["soketto", "rust", "libp2p", "reqwest", "hyper"] {
        assert!(!lower.contains(word), "{word} in {request}");
    }
    if cfg!(feature = "browser-tls") {
        let names: Vec<_> = request
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": ").map(|(name, _)| name))
            .collect();
        assert_eq!(
            names,
            [
                "Host",
                "Connection",
                "Pragma",
                "Cache-Control",
                "User-Agent",
                "Upgrade",
                "Origin",
                "Sec-WebSocket-Version",
                "Accept-Encoding",
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Extensions",
            ]
        );
        assert!(request.contains(&format!("\r\nOrigin: https://localhost:{port}\r\n")));
    }
}

/// A third-party server that accepts whatever compression the client offers.
#[cfg(feature = "browser-tls")]
#[derive(Debug)]
struct AcceptDeflate(bool);
#[cfg(feature = "browser-tls")]
impl soketto::extension::Extension for AcceptDeflate {
    fn is_enabled(&self) -> bool {
        self.0
    }
    fn name(&self) -> &str {
        "permessage-deflate"
    }
    fn params(&self) -> &[soketto::extension::Param<'_>] {
        &[]
    }
    fn configure(&mut self, _: &[soketto::extension::Param]) -> Result<(), soketto::BoxedError> {
        self.0 = true;
        Ok(())
    }
    fn encode(
        &mut self,
        _: &mut soketto::base::Header,
        _: &mut soketto::Storage,
    ) -> Result<(), soketto::BoxedError> {
        Ok(())
    }
    fn decode(
        &mut self,
        _: &mut soketto::base::Header,
        _: &mut Vec<u8>,
    ) -> Result<(), soketto::BoxedError> {
        Ok(())
    }
}

/// The profile offers permessage-deflate like the reference but does not implement
/// it: a server that switches it on must be refused, never misread.
#[cfg(feature = "browser-tls")]
#[tokio::test]
async fn accepted_websocket_compression_is_refused() {
    use soketto::handshake::{server::Response, Server};
    use tokio_util::compat::TokioAsyncReadCompatExt;
    let leaf = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let tls = trusting(leaf.cert.der());
    let acceptor = rustls_acceptor(
        leaf.cert.der().to_vec(),
        leaf.key_pair.serialize_der(),
        &[&TLS13],
        &[b"http/1.1"],
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let stream = acceptor.accept(stream).await.unwrap();
        let mut server = Server::new(stream.compat());
        server.add_extension(Box::new(AcceptDeflate(false)));
        let key = server.receive_request().await.unwrap().key();
        let response = Response::Accept {
            key,
            protocol: None,
        };
        server.send_response(&response).await.unwrap();
        let enabled = server.drain_extensions().any(|e| e.is_enabled());
        enabled
    });
    assert_eq!(
        dial_carrier(port, tls).await,
        TransportFailureKind::WsUpgradeRejected
    );
    assert!(server.await.unwrap(), "the fixture must have enabled it");
}

fn cert(host: &str) -> (websocket::tls::Certificate, websocket::tls::PrivateKey) {
    let result = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    (
        websocket::tls::Certificate::new(result.cert.der().to_vec()),
        websocket::tls::PrivateKey::new(result.key_pair.serialize_der()),
    )
}

#[tokio::test]
async fn real_tls_wrong_hostname_and_untrusted_cert_fail_before_noise() {
    for trust_leaf in [false, true] {
        let (leaf, key) = cert(if trust_leaf {
            "wrong.example.test"
        } else {
            "localhost"
        });
        let client_tls = if trust_leaf {
            tls_client_with_anchor(&leaf).unwrap()
        } else {
            websocket::tls::Config::client()
        };
        let mut server = build_wss_noise_yamux(
            &Keypair::generate_ed25519(),
            tls_server(key, vec![leaf]).unwrap(),
        )
        .unwrap();
        server
            .listen_on(
                ListenerId::next(),
                ws_addr(
                    Protocol::Ip4([127, 0, 0, 1].into()),
                    0,
                    true,
                    DEFAULT_WSS_PATH,
                ),
            )
            .unwrap();
        let addr = bound(&mut server).await;
        let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), client_tls).unwrap();
        let outbound = client
            .dial(ws_addr(
                Protocol::Dns4("localhost".into()),
                port(&addr),
                true,
                DEFAULT_WSS_PATH,
            ))
            .unwrap();
        let inbound = async {
            loop {
                if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                    return upgrade.await;
                }
            }
        };
        let (incoming, outgoing) = timeout(Duration::from_secs(10), async {
            futures::join!(inbound, outbound)
        })
        .await
        .unwrap();
        assert!(incoming.is_err());
        let error = outgoing.err().expect("invalid certificate must fail");
        assert_eq!(
            classify_transport_error(&error),
            TransportFailureKind::TlsCertificateInvalid,
            "unexpected failure: {error}"
        );
    }
}

async fn backend_response(request: Vec<u8>) -> (Vec<u8>, bool) {
    let mut server =
        websocket::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default())).boxed();
    server
        .listen_on(
            ListenerId::next(),
            ws_addr(
                Protocol::Ip4([127, 0, 0, 1].into()),
                0,
                false,
                DEFAULT_WSS_PATH,
            ),
        )
        .unwrap();
    let address = bound(&mut server).await;
    let task = tokio::spawn(async move {
        loop {
            if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                return upgrade.await.is_err();
            }
        }
    });
    let mut stream = TcpStream::connect(("127.0.0.1", port(&address)))
        .await
        .unwrap();
    stream.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    let read = timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap();
    let reset = match read {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => true,
        Err(error) => panic!("unexpected backend read failure: {error}"),
    };
    assert!(task.await.unwrap());
    (response, reset)
}

#[tokio::test]
async fn backend_refuses_wrong_path_non_upgrade_and_oversize_headers() {
    let request = b"GET /other HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert!(backend_response(request.to_vec())
        .await
        .0
        .starts_with(b"HTTP/1.1 404"));
    assert!(backend_response(
        b"GET /me55/transport/v1 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()
    )
    .await
    .0
    .starts_with(b"HTTP/1.1 400"));
    let mut huge = b"GET /me55/transport/v1 HTTP/1.1\r\nHost: localhost\r\nX-Huge: ".to_vec();
    huge.extend(vec![b'a'; 20 * 1024]);
    huge.extend(b"\r\n\r\n");
    let (response, reset) = backend_response(huge).await;
    // Closing with unread excessive bytes can yield a Windows TCP reset even
    // after the backend flushed 400; both are bounded refusal before upgrade.
    assert!(!response.starts_with(b"HTTP/1.1 101"));
    assert!(reset || response.starts_with(b"HTTP/1.1 400"));
}

#[tokio::test]
async fn client_rejects_unbounded_http_response_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound_port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        // A TCP read can be partial. Drain the bounded Upgrade headers before
        // replying so a fragmented request cannot turn this header-limit test
        // into an unrelated connection-reset failure.
        let mut request = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let count = stream.read(&mut chunk).await.unwrap();
                assert!(count > 0, "client closed before completing Upgrade headers");
                request.extend_from_slice(&chunk[..count]);
                assert!(request.len() <= 16 * 1024, "client request headers too large");
            }
        }).await.expect("client stalled before completing Upgrade headers");
        let mut response = b"HTTP/1.1 101 Switching Protocols\r\nX-Huge: ".to_vec();
        response.extend(vec![b'a'; 20 * 1024]);
        let _ = stream.write_all(&response).await;
    });
    // Isolated cleartext fixture exercises the decoder, never the strict node.
    let mut client = websocket::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
    let dial = client
        .dial(ws_addr(
            Protocol::Ip4([127, 0, 0, 1].into()),
            bound_port,
            false,
            DEFAULT_WSS_PATH,
        ))
        .unwrap();
    let error = timeout(Duration::from_secs(5), dial)
        .await
        .unwrap()
        .err()
        .expect("oversized HTTP header accepted");
    assert!(
        error.to_string().contains("16 KiB"),
        "unexpected failure: {error}"
    );
    task.await.unwrap();
}

#[tokio::test]
async fn websocket_receive_cap_applies_to_both_dial_and_listen_sides() {
    for limit_client in [false, true] {
        let mut server =
            websocket::framed::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
        server.set_max_data_size(if limit_client { 1024 } else { 128 });
        let mut server = server.boxed();
        server
            .listen_on(
                ListenerId::next(),
                ws_addr(
                    Protocol::Ip4([127, 0, 0, 1].into()),
                    0,
                    false,
                    DEFAULT_WSS_PATH,
                ),
            )
            .unwrap();
        let address = bound(&mut server).await;
        let mut client =
            websocket::framed::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
        client.set_max_data_size(if limit_client { 128 } else { 1024 });
        let dial = client.dial(address).unwrap();
        let incoming = async {
            loop {
                if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                    return upgrade.await;
                }
            }
        };
        let (server, client) = timeout(Duration::from_secs(5), async {
            futures::join!(incoming, dial)
        })
        .await
        .unwrap();
        let (mut server, mut client) = (server.unwrap(), client.unwrap());
        let (sender, receiver) = if limit_client {
            (&mut server, &mut client)
        } else {
            (&mut client, &mut server)
        };
        sender.send_data(vec![7; 256]).await.unwrap();
        let result = timeout(Duration::from_secs(5), receiver.next())
            .await
            .unwrap()
            .unwrap();
        assert!(
            result.is_err(),
            "oversized frame accepted, limit_client={limit_client}"
        );
    }
}

#[tokio::test]
async fn binary_writes_are_chunked_without_changing_stream_bytes() {
    let mut server =
        websocket::framed::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()))
            .boxed();
    server
        .listen_on(
            ListenerId::next(),
            ws_addr(
                Protocol::Ip4([127, 0, 0, 1].into()),
                0,
                false,
                DEFAULT_WSS_PATH,
            ),
        )
        .unwrap();
    let address = bound(&mut server).await;
    let mut client =
        websocket::framed::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
    let dial = client.dial(address).unwrap();
    let incoming = async {
        loop {
            if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                return upgrade.await;
            }
        }
    };
    let (server, client) = timeout(Duration::from_secs(5), async {
        futures::join!(incoming, dial)
    })
    .await
    .unwrap();
    let (mut server, mut client) = (server.unwrap(), client.unwrap());
    let payload: Vec<u8> = (0..(64 * 1024 + 17)).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    timeout(Duration::from_secs(5), async {
        let send = client.send_data(payload);
        let receive = async {
            let mut bytes = Vec::new();
            for length in [64 * 1024, 17] {
                let incoming = server.next().await.unwrap().unwrap();
                match incoming {
                    websocket::framed::Incoming::Data(websocket::framed::Data::Binary(chunk)) => {
                        assert_eq!(chunk.len(), length);
                        bytes.extend(chunk);
                    }
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
            assert_eq!(bytes, expected);
        };
        let (sent, _) = futures::join!(send, receive);
        sent.unwrap();
    })
    .await
    .unwrap();
}
