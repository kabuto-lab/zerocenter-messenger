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
/// Neutral public path. The edge maps it to the same backend as the old one.
const NEUTRAL_PATH: &str = "/live/updates";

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
    wss_at(port, DEFAULT_WSS_PATH, peer)
}
fn wss_at(port: u16, path: &'static str, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(path.into()))
        .with(Protocol::P2p(peer))
}
fn ws(port: u16) -> Multiaddr {
    ws_at(port, DEFAULT_WSS_PATH)
}
fn ws_at(port: u16, path: &'static str) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([127, 0, 0, 1].into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Ws(path.into()))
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
        Self::start_at(tls, policy, ingress, &[DEFAULT_WSS_PATH], relays).await
    }
    /// `paths`: public paths the relay announces; the first one is its backend path.
    async fn start_at(
        tls: &TlsMaterial,
        policy: TransportPolicy,
        ingress: Option<(u16, u16)>,
        paths: &[&'static str],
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
            https_ingress_listen: ingress.map(|(backend, _)| ws_at(backend, paths[0]).to_string()),
            https_external_addrs: ingress
                .map(|(_, public)| {
                    paths
                        .iter()
                        .map(|path| wss_at(public, path, peer).to_string())
                        .collect()
                })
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
    /// Site behind a login: unknown pages answer 401.
    port: u16,
    /// Plain static site with its own 404 page, like the cover site.
    cover: u16,
    /// Application that redirects unknown pages to a login with a return path.
    app: u16,
}
/// `http2 on` replaced the listen flag in 1.25.1; distributions still ship older.
fn http2_syntax(exe: &Path) -> (&'static str, &'static str) {
    let output = Command::new(exe).arg("-v").output().unwrap();
    let text = String::from_utf8_lossy(&output.stderr).into_owned();
    let version: Vec<u32> = text
        .rsplit('/')
        .next()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .split('.')
        .map(|part| part.parse().unwrap())
        .collect();
    if version >= vec![1, 25, 1] {
        ("", "http2 on;")
    } else {
        (" http2", "")
    }
}
impl Nginx {
    async fn start(tls: &TlsMaterial, backend: u16, port: u16) -> Self {
        Self::start_at(tls, backend, DEFAULT_WSS_PATH, port).await
    }
    async fn start_at(tls: &TlsMaterial, backend: u16, backend_path: &str, port: u16) -> Self {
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
            .replace(
                &format!("ME55_WS_PORT{DEFAULT_WSS_PATH}"),
                &format!("{backend}{backend_path}"),
            );
        assert!(!location.contains("http://127.0.0.1:ME55"));
        fs::write(dir.path().join("transport.conf"), location).unwrap();
        fs::copy(
            source.join("nginx-http-limits.conf"),
            dir.path().join("limits.conf"),
        )
        .unwrap();
        fs::write(dir.path().join("html/404.html"), "synthetic missing page").unwrap();
        let (cover, app) = (free_port(), free_port());
        let (h2_listen, h2_on) = http2_syntax(&exe);
        // Servers run a master with workers. Single-process mode is for debugging:
        // on Linux its TLS listener answers in plain text after a reload. Windows
        // keeps it, because killing a Windows master would leave the worker alive.
        let process = if cfg!(unix) {
            "user root root; master_process on;"
        } else {
            "master_process off;"
        };
        let config = format!(
            r#"daemon off;
{process}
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
    server_name_in_redirect off;
    ssl_protocols TLSv1.3;
    ssl_certificate leaf.pem;
    ssl_certificate_key leaf-key.pem;
    ssl_session_cache off;
    ssl_session_tickets off;
    server {{
        listen 127.0.0.1:{port} ssl{h2_listen};
        {h2_on}
        auth_basic "Synthetic protected application";
        auth_basic_user_file users.htpasswd;
        location / {{ root html; }}
        include transport.conf;
    }}
    server {{
        listen 127.0.0.1:{cover} ssl{h2_listen};
        {h2_on}
        root html;
        error_page 404 /404.html;
        add_header X-Content-Type-Options nosniff always;
        location / {{ try_files $uri $uri/ =404; }}
        include transport.conf;
    }}
    server {{
        listen 127.0.0.1:{app} ssl{h2_listen};
        {h2_on}
        location / {{ return 302 /login?next=$request_uri; }}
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
            cover,
            app,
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
        if cfg!(unix) {
            // Lets the master end its workers; a killed master would orphan them.
            let _ = nginx_command(&self.exe, self.dir.path()).args(["-s", "stop"]).output();
            for _ in 0..50 {
                if !matches!(self.child.try_wait(), Ok(None)) { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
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
    for request in [
        client.get(nginx.url(DEFAULT_WSS_PATH)),
        client
            .post(nginx.url(DEFAULT_WSS_PATH))
            .header("Upgrade", "websocket"),
    ] {
        assert_eq!(
            request.send().await.unwrap().status(),
            401,
            "the carrier path must answer like any other page of this site"
        );
    }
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
    eprintln!("F02 PASS: nginx -t, TLS1.3, exact Upgrade101, inherited auth401 also on the carrier path, oversized header refusal, TEXT refusal, incomplete TLS timeout");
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
        401,
        "dead fixed backend must look like any other page of this site"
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
    eprintln!("F02 PASS: real nginx WSS->loopback WS, outbound-only reservations advertise public DNS WSS, forced circuit recipient ACK, reload identity stable, hidden backend outage and durable queue recovery");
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

/// One raw HTTP/1 exchange over TLS 1.3; returns the stream after the response
/// head so that a successful Upgrade can be continued.
struct Raw {
    head: String,
    body: Vec<u8>,
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
}
impl TlsMaterial {
    async fn connect(
        &self,
        port: u16,
        alpn: &[u8],
    ) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        use tokio_rustls::rustls;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(&rustls::Certificate(self.ca.clone())).unwrap();
        let mut config = rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap()
    }
    /// One HTTP/2 request on its own connection. Returns the status and
    /// everything an observer sees except the clock and the address asked for.
    async fn h2(&self, port: u16, method: &str, address: &str, handshake: bool) -> (u16, String) {
        let stream = self.connect(port, b"h2").await;
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(&b"h2"[..]),
            "the site does not speak HTTP/2, nothing would be compared"
        );
        let exchange = async {
            let (sender, connection) = h2::client::handshake(stream).await.unwrap();
            let driver = tokio::spawn(connection);
            let mut sender = sender.ready().await.unwrap();
            let mut request = http::Request::builder()
                .method(method)
                .uri(format!("https://localhost:{port}{address}"));
            if handshake {
                // Upgrade and Connection do not exist in HTTP/2.
                request = request
                    .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                    .header("sec-websocket-version", "13");
            }
            let has_body = method == "POST";
            let (response, mut upload) = sender
                .send_request(request.body(()).unwrap(), !has_body)
                .unwrap();
            if has_body {
                upload.send_data("abc".into(), true).unwrap();
            }
            let response = response.await.unwrap();
            // RFC 8441 would open a second door to the carrier.
            assert!(!sender.is_extended_connect_protocol_enabled());
            let status = response.status();
            let mut seen = format!("{:?} {status}\n", response.version());
            for (name, value) in response.headers() {
                if name != "date" {
                    seen += &format!("{name}: {}\n", value.to_str().unwrap());
                }
            }
            let length = response
                .headers()
                .get("content-length")
                .map(|value| value.to_str().unwrap().parse::<usize>().unwrap());
            let mut body = response.into_body();
            let (mut bytes, mut end) = (Vec::new(), "");
            while let Some(chunk) = body.data().await {
                match chunk {
                    Ok(chunk) => {
                        body.flow_control().release_capacity(chunk.len()).unwrap();
                        bytes.extend_from_slice(&chunk);
                    }
                    // RFC 9113 8.1: a server that answered in full without reading the
                    // upload ends the stream this way. An observer sees it, so compare it.
                    Err(error) if error.is_reset() && error.reason() == Some(h2::Reason::NO_ERROR) => {
                        end = "\nstream reset: NO_ERROR";
                        break;
                    }
                    Err(error) => panic!("{method} {address}: {error}"),
                }
            }
            if let (Some(length), false) = (length, method == "HEAD") {
                assert_eq!(bytes.len(), length, "{method} {address}: cut body");
            }
            seen += &String::from_utf8_lossy(&bytes);
            seen += end;
            driver.abort();
            (status.as_u16(), seen.replace(address, "<path>"))
        };
        timeout(Duration::from_secs(15), exchange)
            .await
            .expect("no bounded HTTP/2 response")
    }
    async fn raw(&self, port: u16, request: &str) -> Raw {
        let mut stream = self.connect(port, b"http/1.1").await;
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let no_body = request.starts_with("HEAD ");
        let (head, body) = timeout(Duration::from_secs(15), async {
            let mut bytes = Vec::new();
            let mut byte = [0u8; 1];
            while !bytes.ends_with(b"\r\n\r\n") {
                assert_eq!(stream.read(&mut byte).await.unwrap(), 1, "no response head");
                bytes.push(byte[0]);
                assert!(bytes.len() < 16384);
            }
            let head = String::from_utf8(bytes).unwrap();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .map_or(0, |value| value.parse::<usize>().unwrap());
            let mut body = vec![0; if no_body { 0 } else { length }];
            stream.read_exact(&mut body).await.unwrap();
            if head.contains("chunked") && !no_body {
                while !body.ends_with(b"0\r\n\r\n") {
                    assert_eq!(stream.read(&mut byte).await.unwrap(), 1, "cut chunked body");
                    body.push(byte[0]);
                }
            }
            (head, body)
        })
        .await
        .expect("no bounded HTTP response");
        Raw { head, body, stream }
    }
}
impl Raw {
    fn status(&self) -> &str {
        self.head.split(' ').nth(1).unwrap()
    }
    /// Everything an observer sees except the clock and the address it asked for.
    fn visible(&self, path: &str) -> String {
        let head: String = self
            .head
            .lines()
            .filter(|line| !line.starts_with("Date: "))
            .map(|line| format!("{line}\n"))
            .collect();
        format!("{head}{}", String::from_utf8_lossy(&self.body)).replace(path, "<path>")
    }
}

const UPGRADE: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n";

fn handshake(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{UPGRADE}{extra}\r\n")
}
/// Address of the same length that no site has, so Content-Length can be compared.
fn missing(path: &str) -> String {
    format!("{}0", &path[..path.len() - 1])
}

/// Probes that are not a complete WebSocket handshake on the exact address.
fn probes(path: &str) -> Vec<(&'static str, String)> {
    let host = "Host: localhost\r\n";
    let without = |line: &str| {
        let kept: String = UPGRADE
            .split_inclusive("\r\n")
            .filter(|header| !header.starts_with(line))
            .collect();
        format!("GET {path} HTTP/1.1\r\n{host}{kept}\r\n")
    };
    let changed = |from: &str, to: &str| {
        format!("GET {path} HTTP/1.1\r\n{host}{}\r\n", UPGRADE.replace(from, to))
    };
    vec![
        ("GET", format!("GET {path} HTTP/1.1\r\n{host}\r\n")),
        ("GET close", format!("GET {path} HTTP/1.1\r\n{host}Connection: close\r\n\r\n")),
        ("HEAD", format!("HEAD {path} HTTP/1.1\r\n{host}\r\n")),
        ("POST", format!("POST {path} HTTP/1.1\r\n{host}Content-Length: 3\r\n\r\nabc")),
        ("POST with handshake", format!("POST {path} HTTP/1.1\r\n{host}{UPGRADE}Content-Length: 0\r\n\r\n")),
        ("PUT", format!("PUT {path} HTTP/1.1\r\n{host}Content-Length: 0\r\n\r\n")),
        ("DELETE", format!("DELETE {path} HTTP/1.1\r\n{host}\r\n")),
        ("OPTIONS", format!("OPTIONS {path} HTTP/1.1\r\n{host}\r\n")),
        ("TRACE", format!("TRACE {path} HTTP/1.1\r\n{host}\r\n")),
        ("HTTP/1.0", format!("GET {path} HTTP/1.0\r\n{host}\r\n")),
        ("HTTP/1.0 with handshake", format!("GET {path} HTTP/1.0\r\n{host}{UPGRADE}\r\n")),
        ("absolute form", format!("GET https://localhost{path} HTTP/1.1\r\n{host}\r\n")),
        ("query", format!("GET {path}?a=1 HTTP/1.1\r\n{host}\r\n")),
        ("query with handshake", handshake(&format!("{path}?a=1"), "")),
        ("trailing slash with handshake", handshake(&format!("{path}/"), "")),
        ("double slash with handshake", handshake(&format!("/{path}"), "")),
        ("other case with handshake", handshake(&path.to_uppercase(), "")),
        ("escaped with handshake", handshake(&path.replacen("/l", "/%6c", 1).replacen("/m", "/%6d", 1), "")),
        ("handshake with body", handshake(path, "Content-Length: 3\r\n") + "abc"),
        ("no Upgrade", without("Upgrade")),
        ("no Connection", without("Connection")),
        ("no key", without("Sec-WebSocket-Key")),
        ("no version", without("Sec-WebSocket-Version")),
        ("h2c Upgrade", changed("websocket", "h2c")),
        ("wrong version", changed("13", "12")),
        ("short key", changed("dGhlIHNhbXBsZSBub25jZQ==", "dGhlIHNhbXBsZQ==")),
        ("noncanonical key", changed("jZQ==", "jZR==")),
        ("oversized header", format!("GET {path} HTTP/1.1\r\n{host}X-Big: {}\r\n\r\n", "a".repeat(20 * 1024))),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ME55_NGINX_EXE; run explicitly with --ignored (no missing-tool skip)"]
async fn nginx_carrier_path_answers_probes_exactly_like_a_missing_page() {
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
    let sites = [
        ("login", nginx.port, "401"),
        ("cover", nginx.cover, "404"),
        ("app", nginx.app, "302"),
    ];
    let mut differences = Vec::new();
    let mut compared = 0;
    for (site, port, expected) in sites {
        for path in [DEFAULT_WSS_PATH, NEUTRAL_PATH] {
            let absent = missing(path);
            for ((name, real), (_, control)) in probes(path).into_iter().zip(probes(&absent)) {
                let real = tls.raw(port, &real).await;
                let control = tls.raw(port, &control).await;
                if name == "GET" {
                    assert_eq!(control.status(), expected, "fixture site {site}");
                }
                // "other case" and "escaped" spell the address differently.
                let (seen, wanted) = (
                    real.visible(path).replace(&path.to_uppercase(), "<path>"),
                    control.visible(&absent).replace(&absent.to_uppercase(), "<path>"),
                );
                compared += 1;
                let normalized = |text: String| {
                    if name.starts_with("escaped") {
                        // Same spelling on both sides apart from the last symbol.
                        text.lines()
                            .map(|line| {
                                if line.starts_with("Location: ") { &line[..line.len() - 1] } else { line }
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    } else {
                        text
                    }
                };
                if normalized(seen.clone()) != normalized(wanted.clone()) {
                    differences.push(format!(
                        "{site} {path} [{name}]\n--- carrier path\n{seen}\n--- missing page\n{wanted}"
                    ));
                }
            }
            // HTTP/2 cannot carry this handshake, so every request is ordinary.
            for method in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"] {
                for handshake in [false, true] {
                    let (status, seen) = tls.h2(port, method, path, handshake).await;
                    let (_, wanted) = tls.h2(port, method, &absent, handshake).await;
                    if method == "GET" {
                        assert_eq!(status.to_string(), expected, "HTTP/2 on site {site}");
                    }
                    compared += 1;
                    if seen != wanted {
                        differences.push(format!(
                            "{site} {path} [HTTP/2 {method}]\n--- carrier path\n{seen}\n--- missing page\n{wanted}"
                        ));
                    }
                }
            }
        }
    }
    // Names used inside the nginx configuration must not be reachable either.
    for address in ["/me55-carrier", "/@me55-carrier"] {
        let seen = tls.raw(nginx.cover, &handshake(address, "")).await;
        assert_eq!(seen.status(), "404");
    }
    assert!(
        differences.is_empty(),
        "{} of {compared} probes tell the carrier path from a missing page:\n{}",
        differences.len(),
        differences.join("\n\n")
    );

    // A complete handshake still opens the carrier, on both addresses and with
    // more request headers than the backend parser would accept by itself.
    let many: String = (0..60).map(|i| format!("X-Extra-{i}: value\r\n")).collect();
    for path in [DEFAULT_WSS_PATH, NEUTRAL_PATH] {
        for extra in ["", "Cookie: a=b\r\nSec-WebSocket-Extensions: permessage-deflate\r\n", &many] {
            let seen = tls.raw(nginx.cover, &handshake(path, extra)).await;
            assert_eq!(seen.status(), "101", "{path}: {}", seen.head);
            let head = seen.head.to_ascii_lowercase();
            for word in ["soketto", "me55", "libp2p", "extensions"] {
                assert!(!head.contains(word), "101 response reveals {word}: {head}");
            }
            sleep(Duration::from_millis(300)).await;
        }
    }

    // Junk inside a correct Upgrade: the node may only close the connection.
    let frame = |opcode: u8, payload: &[u8]| {
        let mask = [11u8, 23, 37, 49];
        let mut frame = vec![0x80 | opcode, 0x80 | payload.len() as u8];
        frame.extend(mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    };
    for (name, junk) in [
        ("raw bytes", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec()),
        ("text frame", frame(1, b"{\"hello\":\"world\"}")),
        ("binary frame", frame(2, &[0xA5; 100])),
        ("ping then junk", [frame(9, b"x"), frame(2, b"\x00\x01\x02")].concat()),
        ("silence", Vec::new()),
    ] {
        let mut seen = tls.raw(nginx.cover, &handshake(NEUTRAL_PATH, "")).await;
        assert_eq!(seen.status(), "101");
        seen.stream.write_all(&junk).await.unwrap();
        seen.stream.flush().await.unwrap();
        let mut answer = Vec::new();
        let started = std::time::Instant::now();
        timeout(Duration::from_secs(60), async {
            let mut buffer = [0u8; 1024];
            while let Ok(n @ 1..) = seen.stream.read(&mut buffer).await {
                answer.extend_from_slice(&buffer[..n]);
                assert!(answer.len() <= 256, "unbounded answer to junk");
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: connection was not closed"));
        let text = String::from_utf8_lossy(&answer).to_ascii_lowercase();
        for word in ["me55", "libp2p", "multistream", "noise", "yamux"] {
            assert!(!text.contains(word), "{name}: backend reveals {word}");
        }
        eprintln!("junk [{name}]: {} bytes back {answer:02x?}, closed after {:?}", answer.len(), started.elapsed());
        sleep(Duration::from_millis(300)).await;
    }

    // Overload limits are still enforced, and a refused handshake is a missing page.
    sleep(Duration::from_secs(5)).await;
    for (site, port, _) in sites {
        let absent = missing(NEUTRAL_PATH);
        let control = tls.raw(port, &handshake(&absent, "")).await.visible(&absent);
        let started = std::time::Instant::now();
        let mut accepted = 0u32;
        let mut refused = 0u32;
        while refused < 5 {
            let seen = tls.raw(port, &handshake(NEUTRAL_PATH, "")).await;
            if seen.status() == "101" {
                accepted += 1;
                assert!(
                    f64::from(accepted) <= 22.0 + 5.0 * started.elapsed().as_secs_f64(),
                    "request limit is not enforced"
                );
            } else {
                refused += 1;
                assert_eq!(seen.visible(NEUTRAL_PATH), control, "{site}: over limit");
            }
        }
        eprintln!("limit [{site}]: {accepted} accepted before 5 refusals");
    }
    sleep(Duration::from_secs(5)).await;

    // A dead backend must not answer 502 on one address only.
    relay.stop().await;
    for (site, port, _) in sites {
        for path in [DEFAULT_WSS_PATH, NEUTRAL_PATH] {
            let absent = missing(path);
            let seen = tls.raw(port, &handshake(path, "")).await.visible(path);
            let control = tls.raw(port, &handshake(&absent, "")).await.visible(&absent);
            assert_eq!(seen, control, "{site} {path}: backend down");
        }
    }
    eprintln!("C3 PASS: {compared} probe pairs identical on three site types; limits, junk and dead backend covered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ME55_NGINX_EXE; run explicitly with --ignored (no missing-tool skip)"]
async fn nginx_old_and_neutral_paths_both_deliver_dm_with_ack() {
    // An existing ingress keeps the old path, a new one is set up on the neutral
    // path. A relay announces exactly the path its clients are allowed to use.
    for path in [DEFAULT_WSS_PATH, NEUTRAL_PATH] {
        let tls = TlsMaterial::new();
        let backend = free_port();
        let public = free_port();
        let ingress = Some((backend, public));
        let strict = TransportPolicy::HttpsOnly;
        let relay = Node::start_at(&tls, strict, ingress, &[path], vec![]).await;
        let _nginx = Nginx::start_at(&tls, backend, path, public).await;
        let route = wss_at(public, path, relay.peer).to_string();
        let alice = Node::start(&tls, strict, None, vec![route.clone()]).await;
        let bob = Node::start(&tls, strict, None, vec![route]).await;
        alice.reserved(public, relay.peer).await;
        bob.reserved(public, relay.peer).await;
        for (from, to, text) in [(&alice, &bob, "C3 there"), (&bob, &alice, "C3 back")] {
            let id = from.send(to.peer, text).await;
            from.acknowledged_by(to, id, text).await;
        }
        eprintln!("C3 PASS: DM and commit ACK both ways through {path}");
    }
}

/// Two complete ingresses (own nginx, own relay, own identity and path). One is
/// switched off while a burst is being sent, then the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires ME55_NGINX_EXE; run explicitly with --ignored (no missing-tool skip)"]
async fn nginx_one_of_two_ingresses_stopped_while_sending_loses_no_queued_message() {
    const BURST: usize = 24;
    const STOP_AFTER: usize = 8;
    async fn reservations(node: &Node, wanted: usize) {
        timeout(Duration::from_secs(120), async {
            while node.status().await.relay_reservations != wanted {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("node did not reach {wanted} reservations"));
    }

    let tls = TlsMaterial::new();
    let paths = [DEFAULT_WSS_PATH, NEUTRAL_PATH];
    let (mut relays, mut edges, mut ports, mut routes) = (vec![], vec![], vec![], vec![]);
    for path in paths {
        let (backend, public) = (free_port(), free_port());
        let relay = Node::start_at(
            &tls,
            TransportPolicy::HttpsOnly,
            Some((backend, public)),
            &[path],
            vec![],
        )
        .await;
        edges.push(Some(Nginx::start_at(&tls, backend, path, public).await));
        routes.push(wss_at(public, path, relay.peer).to_string());
        ports.push((backend, public));
        relays.push(relay);
    }
    assert_ne!(relays[0].peer, relays[1].peer);
    let alice = Node::start(&tls, TransportPolicy::HttpsOnly, None, routes.clone()).await;
    let bob = Node::start(&tls, TransportPolicy::HttpsOnly, None, routes).await;
    reservations(&alice, 2).await;
    reservations(&bob, 2).await;
    for (from, to, text) in [(&alice, &bob, "R2 warm there"), (&bob, &alice, "R2 warm back")] {
        let id = from.send(to.peer, text).await;
        from.acknowledged_by(to, id, text).await;
    }

    for lost in [0, 1] {
        let queued = std::sync::atomic::AtomicUsize::new(0);
        let sending = async {
            let mut sent = Vec::new();
            for number in 0..BURST {
                let (from, to) = if number % 2 == 0 { (&alice, &bob) } else { (&bob, &alice) };
                let text = format!("R2 burst {lost} message {number}");
                let id = from.send(to.peer, &text).await;
                queued.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                sent.push((number % 2 == 0, id, text));
                sleep(Duration::from_millis(40)).await;
            }
            sent
        };
        let edge = edges[lost].take();
        let relay = &mut relays[lost];
        let stopping = async {
            while queued.load(std::sync::atomic::Ordering::SeqCst) < STOP_AFTER {
                sleep(Duration::from_millis(5)).await;
            }
            drop(edge);
            relay.stop().await;
            queued.load(std::sync::atomic::Ordering::SeqCst)
        };
        let started = std::time::Instant::now();
        let (sent, stopped_at) = tokio::join!(sending, stopping);
        assert!(stopped_at < BURST, "the ingress was stopped only after the whole burst");
        for (from_alice, id, text) in &sent {
            let (from, to) = if *from_alice { (&alice, &bob) } else { (&bob, &alice) };
            from.acknowledged_by(to, *id, text).await;
        }
        reservations(&alice, 1).await;
        reservations(&bob, 1).await;
        eprintln!(
            "R2: ingress {lost} stopped after {stopped_at} of {BURST}; all acknowledged {:?} after the first",
            started.elapsed()
        );
        relays[lost].restart().await;
        let (backend, public) = ports[lost];
        edges[lost] = Some(Nginx::start_at(&tls, backend, paths[lost], public).await);
        reservations(&alice, 2).await;
        reservations(&bob, 2).await;
    }

    // A late retry through the returned ingress must not add a second copy.
    sleep(Duration::from_secs(6)).await;
    for (node, peer) in [(&alice, bob.peer), (&bob, alice.peer)] {
        let rows = node.messages(peer).await;
        let unique: std::collections::HashSet<_> =
            rows.iter().map(|row| (row.is_own, row.content.clone())).collect();
        assert_eq!(rows.len(), unique.len(), "duplicate history row");
        assert_eq!(rows.len(), 2 + 2 * BURST, "lost or extra message");
        assert!(node.listeners().await.iter().all(|address| {
            address.iter().any(|part| matches!(part, Protocol::P2pCircuit))
        }), "a direct listener was opened");
    }
    eprintln!("R2 PASS: {} messages, each ingress stopped once while sending, none lost or doubled", 2 + 2 * BURST);
}
