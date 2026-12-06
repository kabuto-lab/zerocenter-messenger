//! F02: real nginx TLS ingress -> explicit same-process loopback WS backend.
//!
//! Run explicitly (missing nginx is a failure, never a synthetic pass):
//! ME55_NGINX_EXE=<absolute nginx.exe path> cargo test --locked --offline \
//!   --features https-transport --test https_ingress -- --ignored --test-threads=1 --nocapture
//! Optional ME55_INGRESS_LOG_DIR preserves nginx access/error logs and rendered
//! config, but never the temporary TLS key, profiles or database.
#![cfg(feature = "https-transport")]

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use ME55_messenger::{
    core::{MessageDto, NodeStatusDto},
    crypto::keyring::DekSource,
    network::{https_transport::DEFAULT_WSS_PATH, TransportPolicy},
    storage::DeliveryState,
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

const WAIT: Duration = Duration::from_secs(60);

struct TlsMaterial {
    ca: Vec<u8>,
    cert_pem: String,
    key_pem: String,
}
impl TlsMaterial {
    fn new() -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params.signed_by(&key, &ca, &ca_key).unwrap();
        Self {
            ca: ca.der().to_vec(),
            cert_pem: leaf.pem(),
            key_pem: key.serialize_pem(),
        }
    }
    fn client(&self, port: u16) -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(&self.ca).unwrap())
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .max_tls_version(reqwest::tls::Version::TLS_1_3)
            .resolve("localhost", ([127, 0, 0, 1], port).into())
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .unwrap()
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
fn wss(port: u16, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
        .with(Protocol::P2p(peer))
}
fn ws(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([127, 0, 0, 1].into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Ws(DEFAULT_WSS_PATH.into()))
}

struct Node {
    peer: PeerId,
    config: Config,
    identity: Identity,
    dir: tempfile::TempDir,
    tx: mpsc::Sender<NodeCommand>,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl Drop for Node {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}
impl Node {
    async fn start(
        tls: &TlsMaterial,
        policy: TransportPolicy,
        ingress: Option<(u16, u16)>,
        relays: Vec<String>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let peer = identity.peer_id();
        let config = Config {
            data_dir: dir.path().into(),
            use_default_bootstraps: false,
            disable_mdns: true,
            relay_only: true,
            enable_relay_server: ingress.is_some(),
            transport_policy: policy,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            https_ingress_listen: ingress.map(|(backend, _)| ws(backend).to_string()),
            https_external_addrs: ingress
                .map(|(_, public)| vec![wss(public, peer).to_string()])
                .unwrap_or_default(),
            relay_addrs: relays,
            ..Config::default()
        };
        let (tx, _) = mpsc::channel(1);
        let mut node = Self {
            peer,
            config,
            identity,
            dir,
            tx,
            task: None,
        };
        node.restart().await;
        node
    }
    async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
    async fn restart(&mut self) {
        self.stop().await;
        let lock = ProfileLock::acquire(&self.config.data_dir).unwrap();
        let mut node = P2PNode::new(
            self.config.clone(),
            self.identity.clone(),
            [63; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        assert_eq!(node.peer_id(), self.peer);
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        self.tx = tx;
        self.task = Some(tokio::spawn(async move {
            node.run_with_commands(rx).await.unwrap();
        }));
    }
    async fn command(&self, value: NodeCommand) {
        timeout(Duration::from_secs(5), self.tx.send(value))
            .await
            .unwrap()
            .unwrap();
    }
    async fn status(&self) -> NodeStatusDto {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryStatus(tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }
    async fn listeners(&self) -> Vec<Multiaddr> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryListenAddrs(tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }
    async fn connected(&self, peer: PeerId) {
        timeout(WAIT, async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.command(NodeCommand::QueryConnectedPeers(tx)).await;
                if timeout(Duration::from_secs(5), rx)
                    .await
                    .unwrap()
                    .unwrap()
                    .contains(&peer)
                {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("expected Noise identity did not connect through ingress");
    }
    async fn reserved(&self, public_port: u16, relay: PeerId) {
        timeout(WAIT, async {
            loop {
                if self.status().await.relay_reservations == 1 {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("nginx WSS relay reservation failed");
        self.connected(relay).await;
        let addrs = self.status().await.listen_addresses;
        assert!(!addrs.is_empty());
        for value in addrs {
            let addr: Multiaddr = value.parse().unwrap();
            assert!(addr.iter().any(|p| matches!(p, Protocol::P2pCircuit)));
            assert!(addr.iter().any(|p| matches!(p, Protocol::Wss(_))));
            assert!(addr
                .iter()
                .any(|p| matches!(p,Protocol::Dns4(host) if host == "localhost")));
            assert!(addr
                .iter()
                .any(|p| matches!(p,Protocol::Tcp(port) if port == public_port)));
            assert!(
                !addr
                    .iter()
                    .any(|p| matches!(p, Protocol::Ip4(_) | Protocol::Ip6(_) | Protocol::Ws(_))),
                "reservation exposed a private backend address"
            );
        }
    }
    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryMessages(peer, tx)).await;
        timeout(Duration::from_secs(5), rx).await.unwrap().unwrap()
    }
    async fn send(&self, peer: PeerId, text: &str) -> i64 {
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::SendStored(peer, text.to_owned(), tx))
            .await;
        let outbox = timeout(Duration::from_secs(5), rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let id = self
            .messages(peer)
            .await
            .into_iter()
            .find(|m| m.is_own && m.content == text)
            .unwrap()
            .id;
        let (tx, rx) = oneshot::channel();
        self.command(NodeCommand::QueryDeliveryStatus(id, tx)).await;
        assert_eq!(
            timeout(Duration::from_secs(5), rx)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .unwrap()
                .outbox_id,
            outbox
        );
        id
    }
    async fn acknowledged_by(&self, recipient: &Self, id: i64, text: &str) {
        timeout(Duration::from_secs(120), async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.command(NodeCommand::QueryDeliveryStatus(id, tx)).await;
                let status = timeout(Duration::from_secs(5), rx)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let rows = recipient.messages(self.peer).await;
                let found: Vec<_> = rows
                    .iter()
                    .filter(|m| !m.is_own && m.content == text)
                    .collect();
                assert!(found.len() <= 1);
                if status.state == DeliveryState::Acknowledged && found.len() == 1 {
                    assert_eq!(status.expires_at, found[0].expires_at);
                    return;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("recipient application commit/ACK did not complete through nginx");
    }
}

fn nginx_command(exe: &Path, prefix: &Path) -> Command {
    let mut command = Command::new(exe);
    command
        .arg("-p")
        .arg(format!("{}/", prefix.to_string_lossy().replace('\\', "/")))
        .args(["-c", "nginx.conf"])
        .current_dir(prefix);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    command
}
struct Nginx {
    exe: PathBuf,
    dir: tempfile::TempDir,
    child: Child,
    port: u16,
}
impl Nginx {
    async fn start(tls: &TlsMaterial, backend: u16, port: u16) -> Self {
        let exe = PathBuf::from(
            std::env::var_os("ME55_NGINX_EXE")
                .expect("set ME55_NGINX_EXE to a real native nginx executable before --ignored"),
        );
        assert!(
            exe.is_absolute() && exe.is_file(),
            "ME55_NGINX_EXE must name an existing absolute executable"
        );
        let dir = tempfile::tempdir().unwrap();
        for name in ["logs", "html", "temp"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(dir.path().join("leaf.pem"), &tls.cert_pem).unwrap();
        fs::write(dir.path().join("leaf-key.pem"), &tls.key_pem).unwrap();
        fs::write(
            dir.path().join("html/index.html"),
            "synthetic protected site",
        )
        .unwrap();
        // An empty password database is intentional: nobody authenticates to this
        // unrelated synthetic site, and only the exact transport path bypasses it.
        fs::write(dir.path().join("users.htpasswd"), "").unwrap();
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("ops/https");
        let location = fs::read_to_string(source.join("nginx-transport.conf"))
            .unwrap()
            .replace("ME55_WS_PORT", &backend.to_string());
        fs::write(dir.path().join("transport.conf"), location).unwrap();
        fs::copy(
            source.join("nginx-http-limits.conf"),
            dir.path().join("limits.conf"),
        )
        .unwrap();
        let config = format!(
            r#"daemon off;
master_process off;
worker_processes 1;
pid logs/nginx.pid;
error_log logs/error.log info;
events {{ worker_connections 256; }}
http {{
    access_log logs/access.log combined;
    client_body_temp_path temp/client;
    proxy_temp_path temp/proxy;
    include limits.conf;
    client_header_buffer_size 1k;
    large_client_header_buffers 2 4k;
    client_header_timeout 3s;
    client_body_timeout 3s;
    send_timeout 10s;
    keepalive_timeout 5s;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name localhost;
        ssl_protocols TLSv1.3;
        ssl_certificate leaf.pem;
        ssl_certificate_key leaf-key.pem;
        ssl_session_cache off;
        ssl_session_tickets off;
        auth_basic "Synthetic protected application";
        auth_basic_user_file users.htpasswd;
        location / {{ root html; }}
        include transport.conf;
    }}
}}
"#
        );
        fs::write(dir.path().join("nginx.conf"), config).unwrap();
        let check = nginx_command(&exe, dir.path()).arg("-t").output().unwrap();
        assert!(
            check.status.success(),
            "nginx -t failed: {}",
            String::from_utf8_lossy(&check.stderr)
        );
        let child = nginx_command(&exe, dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut instance = Self {
            exe,
            dir,
            child,
            port,
        };
        let client = tls.client(port);
        timeout(Duration::from_secs(15), async {
            loop {
                assert!(
                    instance.child.try_wait().unwrap().is_none(),
                    "nginx exited: {}",
                    fs::read_to_string(instance.dir.path().join("logs/error.log"))
                        .unwrap_or_default()
                );
                if let Ok(response) = client.get(instance.url("/")).send().await {
                    assert_eq!(response.status(), 401);
                    break;
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("real nginx TLS listener did not start");
        instance
    }
    fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }
    fn reload(&self) {
        let result = nginx_command(&self.exe, self.dir.path())
            .args(["-s", "reload"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "nginx reload failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}
impl Drop for Nginx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(destination) = std::env::var_os("ME55_INGRESS_LOG_DIR") {
            let destination = PathBuf::from(destination).join(format!("nginx-{}", self.port));
            if fs::create_dir_all(&destination).is_ok() {
                for name in [
                    "nginx.conf",
                    "transport.conf",
                    "limits.conf",
                    "logs/access.log",
                    "logs/error.log",
                ] {
                    let _ = fs::copy(
                        self.dir.path().join(name),
                        destination.join(Path::new(name).file_name().unwrap()),
                    );
                }
            }
        }
    }
}

fn upgrade(client: &reqwest::Client, url: String) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header("Upgrade", "websocket")
        .header("Connection", "Upgrade")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
}
async fn check_http_and_text(tls: &TlsMaterial, nginx: &Nginx) {
    let client = tls.client(nginx.port);
    for path in [
        "/",
        "/unknown",
        "/me55/transport/v1/",
        "/me55/transport/other",
    ] {
        assert_eq!(
            client.get(nginx.url(path)).send().await.unwrap().status(),
            401,
            "unrelated auth changed for {path}"
        );
    }
    assert_eq!(
        client
            .get(nginx.url(DEFAULT_WSS_PATH))
            .send()
            .await
            .unwrap()
            .status(),
        426
    );
    assert_eq!(
        client
            .post(nginx.url(DEFAULT_WSS_PATH))
            .header("Upgrade", "websocket")
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    let huge = client
        .get(nginx.url(DEFAULT_WSS_PATH))
        .header("X-Oversized", "a".repeat(20 * 1024))
        .send()
        .await
        .unwrap();
    assert!(matches!(huge.status().as_u16(), 400 | 431));
    let response = upgrade(&client, nginx.url(DEFAULT_WSS_PATH))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 101);
    assert!(response.headers().get("sec-websocket-extensions").is_none());
    let mut stream = response.upgrade().await.unwrap();
    // Client masking is mandatory. TEXT must be refused by the binary carrier
    // before any authenticated peer or application state can be established.
    let mask = [11u8, 23, 37, 49];
    let payload = b"F02 synthetic forbidden text";
    let mut frame = vec![0x81, 0x80 | payload.len() as u8];
    frame.extend(mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    stream.write_all(&frame).await.unwrap();
    stream.flush().await.unwrap();
    timeout(Duration::from_secs(10), async {
        let mut total = 0usize;
        let mut buffer = [0u8; 4096];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total += n;
                    assert!(total <= 16384, "unexpected unbounded response to text");
                }
            }
        }
    })
    .await
    .expect("TEXT frame did not trigger bounded connection refusal");
    // A deliberately incomplete TLS record cannot monopolize an edge worker.
    let mut slow = tokio::net::TcpStream::connect(("127.0.0.1", nginx.port))
        .await
        .unwrap();
    slow.write_all(&[0x16]).await.unwrap();
    let mut byte = [0u8; 1];
    let closed = timeout(Duration::from_secs(8), slow.read(&mut byte))
        .await
        .expect("incomplete TLS handshake was not bounded");
    assert!(matches!(closed, Ok(0) | Err(_)));
    eprintln!("F02 PASS: nginx -t, TLS1.3, exact Upgrade101, inherited auth401, nonupgrade426, method405, oversized header refusal, TEXT refusal, incomplete TLS timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ME55_NGINX_EXE; run explicitly with --ignored (no missing-tool skip)"]
async fn nginx_strict_ingress_reservation_dm_ack_reload_and_backend_recovery() {
    let tls = TlsMaterial::new();
    let backend = free_port();
    let public = free_port();
    let mut relay = Node::start(
        &tls,
        TransportPolicy::HttpsOnly,
        Some((backend, public)),
        vec![],
    )
    .await;
    let nginx = Nginx::start(&tls, backend, public).await;
    check_http_and_text(&tls, &nginx).await;
    let listeners = relay.listeners().await;
    assert_eq!(
        listeners,
        vec![ws(backend)],
        "strict relay must expose only the explicitly selected loopback WS socket"
    );
    let route = wss(public, relay.peer).to_string();
    let alice = Node::start(&tls, TransportPolicy::HttpsOnly, None, vec![route.clone()]).await;
    let bob = Node::start(&tls, TransportPolicy::HttpsOnly, None, vec![route]).await;
    alice.reserved(public, relay.peer).await;
    bob.reserved(public, relay.peer).await;
    let first = alice
        .send(bob.peer, "F02 synthetic nginx circuit first")
        .await;
    alice
        .acknowledged_by(&bob, first, "F02 synthetic nginx circuit first")
        .await;
    let reply = bob
        .send(alice.peer, "F02 synthetic nginx circuit reply")
        .await;
    bob.acknowledged_by(&alice, reply, "F02 synthetic nginx circuit reply")
        .await;
    assert_eq!(
        alice.status().await.relayed_peers,
        vec![bob.peer.to_string()]
    );
    assert_eq!(
        bob.status().await.relayed_peers,
        vec![alice.peer.to_string()]
    );
    let identity = relay.peer;
    nginx.reload();
    sleep(Duration::from_secs(1)).await;
    let after_reload = alice
        .send(bob.peer, "F02 synthetic after edge reload")
        .await;
    alice
        .acknowledged_by(&bob, after_reload, "F02 synthetic after edge reload")
        .await;
    assert_eq!(relay.peer, identity);
    assert!(relay.messages(alice.peer).await.is_empty());
    assert!(relay.messages(bob.peer).await.is_empty());

    relay.stop().await;
    let client = tls.client(public);
    let response = upgrade(&client, nginx.url(DEFAULT_WSS_PATH))
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        502,
        "dead fixed backend must fail without redirect or fallback"
    );
    let pending = alice
        .send(bob.peer, "F02 synthetic queued during backend outage")
        .await;
    relay.restart().await;
    assert_eq!(relay.peer, identity);
    alice
        .acknowledged_by(&bob, pending, "F02 synthetic queued during backend outage")
        .await;
    alice.reserved(public, relay.peer).await;
    bob.reserved(public, relay.peer).await;
    assert_eq!(
        client.get(nginx.url("/")).send().await.unwrap().status(),
        401
    );
    eprintln!("F02 PASS: real nginx WSS->loopback WS, outbound-only reservations advertise public DNS WSS, forced circuit recipient ACK, reload identity stable, backend502 and durable queue recovery");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ME55_NGINX_EXE; run explicitly with --ignored (no missing-tool skip)"]
async fn nginx_legacy_raw_and_ws_use_the_same_node_identity_and_history() {
    let tls = TlsMaterial::new();
    let backend = free_port();
    let public = free_port();
    let relay = Node::start(
        &tls,
        TransportPolicy::Legacy,
        Some((backend, public)),
        vec![],
    )
    .await;
    let _nginx = Nginx::start(&tls, backend, public).await;
    let raw_addr = timeout(WAIT, async {
        loop {
            let listeners = relay.listeners().await;
            assert!(listeners.iter().any(|a| a == &ws(backend)));
            if let Some(port) = listeners
                .iter()
                .filter(|a| {
                    !a.iter()
                        .any(|p| matches!(p, Protocol::Ws(_) | Protocol::Wss(_)))
                })
                .flat_map(|a| a.iter())
                .find_map(|p| match p {
                    Protocol::Tcp(port) => Some(port),
                    _ => None,
                })
            {
                return Multiaddr::empty()
                    .with(Protocol::Ip4([127, 0, 0, 1].into()))
                    .with(Protocol::Tcp(port))
                    .with(Protocol::P2p(relay.peer));
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("Legacy listener missing alongside WS ingress");
    let raw = Node::start(&tls, TransportPolicy::Legacy, None, vec![]).await;
    let secure = Node::start(&tls, TransportPolicy::HttpsOnly, None, vec![]).await;
    raw.command(NodeCommand::Connect(raw_addr)).await;
    secure
        .command(NodeCommand::Connect(wss(public, relay.peer)))
        .await;
    raw.connected(relay.peer).await;
    secure.connected(relay.peer).await;
    let first = raw.send(relay.peer, "F02 synthetic raw same process").await;
    raw.acknowledged_by(&relay, first, "F02 synthetic raw same process")
        .await;
    let second = secure
        .send(relay.peer, "F02 synthetic WSS same process")
        .await;
    secure
        .acknowledged_by(&relay, second, "F02 synthetic WSS same process")
        .await;
    assert_eq!(relay.messages(raw.peer).await.len(), 1);
    assert_eq!(relay.messages(secure.peer).await.len(), 1);
    assert!(
        secure.listeners().await.is_empty(),
        "HttpsOnly client unexpectedly opened a raw listener"
    );
    assert!(relay.dir.path().join("messages.db").is_file());
    eprintln!("F02 PASS: one Legacy node/profile/PeerId accepts raw and nginx WSS application commits; strict outbound client has no raw listener");
}
