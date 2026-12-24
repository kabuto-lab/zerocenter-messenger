//! V3: what a recorded voice message looks like on the wire, and what it costs
//! a relay circuit and a keeper. Loopback only, disposable keys, synthetic data.
//!
//! The core does not send voice yet. A part is replaced by a text message that
//! occupies as many RPC bytes as the voice contract prescribes, because it takes
//! the same path: Double Ratchet, sealed envelope, direct-message RPC, Yamux,
//! Noise, WebSocket, TLS. For comparison the same audio is also sent the way
//! today's text format would carry it.
//!
//! The measurements are `#[ignore]`d: run them one at a time, without builds
//! alongside. Assertions use sizes and lower bounds of pauses only.
#![cfg(feature = "https-transport")]
#[path = "support/https_measurements_capture.rs"]
#[allow(dead_code)] // HC09 uses the rest of it
mod capture;
#[path = "support/client_hello.rs"]
mod client_hello;

use capture::{Evidence, Gateway, Inspect};
use libp2p::{identity::Keypair, multiaddr::Protocol, Multiaddr, PeerId};
use rand::{Rng, RngCore};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{layer::SubscriberExt, Layer};
use ME55_messenger::{
    core::{
        voice_api::{VoiceChat, VoiceDeliveryState, VoiceSend},
        voice_pacing::*,
        MessageDto, NodeStatusDto,
    },
    crypto::{keyring::DekSource, megolm::SenderChain},
    network::{https_transport::DEFAULT_WSS_PATH, DirectMessageRequest, TransportPolicy},
    protocol::{
        group::{build_group_ad_v2, GroupMessageEnvelope},
        mailbox::*,
        voice::VoiceCodec,
        EncryptedPayload, EnvelopeV2, ProtocolMessage,
    },
    storage::{DeliveryState, KeeperStore},
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

/// Upper end of the planned 16-24 kbit/s, container overhead not included.
const BYTES_PER_SECOND: usize = 24_000 / 8;
const QUERY: Duration = Duration::from_secs(10);
const NETWORK: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(5);

// ---------------------------------------------------------------- fixtures

struct Tls {
    ca: Vec<u8>,
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}
impl Tls {
    fn new() -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &ca, &ca_key).unwrap();
        Self {
            ca: ca.der().to_vec(),
            cert,
            key,
        }
    }
}

fn wss(port: u16, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
        .with(Protocol::P2p(peer))
}
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Counts closed connections by reading the node's own log events.
#[derive(Clone, Default)]
struct Closed(Arc<AtomicUsize>);
impl<S: tracing::Subscriber> Layer<S> for Closed {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Visitor<'a>(&'a AtomicUsize);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message"
                    && format!("{value:?}").contains("Connection closed to")
                {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        event.record(&mut Visitor(&self.0));
    }
}

struct Node {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
    closed: Closed,
    _dir: tempfile::TempDir,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Node {
    async fn start(tls: &Tls, adjust: impl FnOnce(&mut Config, PeerId)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate();
        let peer = identity.peer_id();
        let mut config = Config {
            data_dir: dir.path().into(),
            use_default_bootstraps: false,
            disable_mdns: true,
            relay_only: true,
            transport_policy: TransportPolicy::HttpsOnly,
            https_lab_ports: true,
            https_lab_trust_ders: vec![tls.ca.clone()],
            ..Config::default()
        };
        adjust(&mut config, peer);
        let lock = ProfileLock::acquire(dir.path()).unwrap();
        let mut node = P2PNode::new(config, identity, [53; 32], DekSource::Ephemeral, lock)
            .await
            .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let closed = Closed::default();
        let subscriber = tracing_subscriber::registry().with(closed.clone());
        let task = tokio::spawn(
            async move { node.run_with_commands(rx).await.unwrap() }.with_subscriber(subscriber),
        );
        Self {
            peer,
            tx,
            task,
            closed,
            _dir: dir,
        }
    }
    /// The deployed layout: a relay (and optionally keeper) with a loopback WS
    /// backend, published under the origins of the capture points. A reservation
    /// is refused when it names another origin than the client dialled.
    async fn relay(tls: &Tls, backend: u16, origins: &[&Gateway], keeper: bool) -> Self {
        Self::start(tls, |config, peer| {
            let listen = Multiaddr::empty()
                .with(Protocol::Ip4([127, 0, 0, 1].into()))
                .with(Protocol::Tcp(backend))
                .with(Protocol::Ws(DEFAULT_WSS_PATH.into()));
            config.enable_relay_server = true;
            config.enable_mailbox_keeper = keeper;
            config.https_ingress_listen = Some(listen.to_string());
            config.https_external_addrs = origins
                .iter()
                .map(|gate| wss(gate.address.port(), peer).to_string())
                .collect();
        })
        .await
    }
    /// A client whose only route is the relay behind this capture point.
    async fn client(tls: &Tls, gate: &Gateway, relay: PeerId, keeper: bool) -> Self {
        let address = wss(gate.address.port(), relay).to_string();
        let node = Self::start(tls, |config, _| {
            config.relay_addrs = vec![address.clone()];
            if keeper {
                config.mailbox_keepers = vec![address];
            }
        })
        .await;
        let reserved = timeout(NETWORK, async {
            while node.status().await.relay_reservations == 0 {
                sleep(POLL).await;
            }
        });
        if reserved.await.is_err() {
            let status = node.status().await;
            panic!("no reservation: {status:?}, gate {}", gate.counters.value());
        }
        node
    }
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> NodeCommand) -> T {
        let (tx, rx) = oneshot::channel();
        assert!(self.tx.send(command(tx)).await.is_ok(), "node stopped");
        match timeout(QUERY, rx).await {
            Ok(Ok(answer)) => answer,
            _ => panic!("node did not answer"),
        }
    }
    async fn status(&self) -> NodeStatusDto {
        self.ask(NodeCommand::QueryStatus).await
    }
    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        self.ask(|tx| NodeCommand::QueryMessages(peer, tx)).await
    }
    async fn received(&self, peer: PeerId) -> usize {
        let rows = self.messages(peer).await;
        rows.iter().filter(|row| !row.is_own).count()
    }
    /// Commit locally and return the history id.
    async fn queue(&self, to: PeerId, text: &str) -> i64 {
        self.ask(|tx| NodeCommand::SendStored(to, text.into(), tx))
            .await
            .unwrap();
        let rows = self.messages(to).await;
        let own: Vec<_> = rows
            .iter()
            .filter(|row| row.is_own && row.content == text)
            .collect();
        assert_eq!(own.len(), 1);
        own[0].id
    }
    async fn send(&self, to: PeerId, text: &str) {
        let id = self.queue(to, text).await;
        wait(NETWORK, "recipient ACK", || async {
            let delivery = self
                .ask(|tx| NodeCommand::QueryDeliveryStatus(id, tx))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(delivery.state, DeliveryState::Failed);
            (delivery.state == DeliveryState::Acknowledged).then_some(())
        })
        .await;
    }
}

async fn wait<T, F, Fut>(limit: Duration, what: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let result = timeout(limit, async {
        loop {
            if let Some(value) = probe().await {
                return value;
            }
            sleep(POLL).await;
        }
    })
    .await;
    result.unwrap_or_else(|_| panic!("{what} did not happen within {limit:?}"))
}

/// Both directions of every connection through a capture point.
fn spent(gate: &Gateway) -> usize {
    let load = |counter: &AtomicU64| counter.load(Ordering::SeqCst) as usize;
    load(&gate.counters.up_bytes) + load(&gate.counters.down_bytes)
}

fn text(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}
/// Today's text format as a voice shape: 16000 bytes is the text limit. `live` is
/// twice `wire`, because CBOR spends two bytes on every JSON character.
const TODAY: Shape = Shape {
    ladder: &[json_rung(4_000), json_rung(8_000), json_rung(16_000)],
    header: 70,
    max_parts: 1000,
};
/// Mean envelope of a direct message, held by `envelope_cost_of_todays_text_format`.
const JSON_PER_MILLE: usize = 10_720;
const JSON_FIXED: usize = 2_900;
const fn json_rung(frame: usize) -> Rung {
    let wire = JSON_FIXED + frame * JSON_PER_MILLE / 1000;
    Rung {
        frame,
        wire,
        live: 2 * wire + wire / 100 + 1024,
    }
}
/// Text whose RPC is as long as the RPC of a voice wire of this size.
fn stand_in(wire: usize) -> usize {
    (wire / 2 - JSON_FIXED) * 1000 / JSON_PER_MILLE
}
/// Text whose stored envelope is as long as a voice wire of this size.
fn stored_stand_in(wire: usize) -> usize {
    (wire - JSON_FIXED) * 1000 / JSON_PER_MILLE
}
fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
/// A signed and sealed envelope around a random ciphertext: serialization
/// cannot tell it from a real one. `hello` adds the hybrid session opening.
fn envelope(from: &Identity, to: &Identity, plaintext: usize, hello: bool) -> Vec<u8> {
    let at = unix_now();
    let payload = EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(at),
        recipient_prekey: Some(to.prekey_locator()),
        x3dh_identity: hello.then(|| from.signed_prekey_ref().unwrap()),
        x3dh_responder: hello.then(|| to.prekey_locator()),
        dh: random(32).try_into().unwrap(),
        pn: 10,
        n: 10,
        ct: random(plaintext + 16),
        x3dh_eph: hello.then(|| random(32).try_into().unwrap()),
        otpk_id: hello.then_some(1000),
        kind: 0,
        ml_kem_ct: hello.then(|| random(1088)),
        repair_tag: None,
    };
    let context = EnvelopeV2 {
        recipient: to.peer_id().to_bytes(),
        recipient_prekey: Some(to.prekey_locator()),
        timestamp: at,
        expires_at: at + 7 * 24 * 3600,
        deniable: false,
    };
    ProtocolMessage::new_v2_expiring(context, payload.to_bytes().unwrap(), from.keypair())
        .unwrap()
        .to_bytes()
        .unwrap()
}

struct Nginx {
    dir: tempfile::TempDir,
    child: Child,
}
impl Nginx {
    /// The shipped ingress templates plus an ordinary upload form handler.
    async fn start(tls: &Tls, port: u16, websocket: u16, upload: u16) -> Self {
        let exe = PathBuf::from(std::env::var_os("ME55_NGINX_EXE").expect("set ME55_NGINX_EXE"));
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, body: &str| std::fs::write(dir.path().join(name), body).unwrap();
        for folder in ["logs", "temp"] {
            std::fs::create_dir(dir.path().join(folder)).unwrap();
        }
        file("leaf.pem", &tls.cert.pem());
        file("leaf-key.pem", &tls.key.serialize_pem());
        let ops = Path::new(env!("CARGO_MANIFEST_DIR")).join("ops/https");
        let template = |name: &str| std::fs::read_to_string(ops.join(name)).unwrap();
        file("limits.conf", &template("nginx-http-limits.conf"));
        file(
            "transport.conf",
            &template("nginx-transport.conf").replace("ME55_WS_PORT", &websocket.to_string()),
        );
        file(
            "nginx.conf",
            &format!(
                "daemon off; master_process off; worker_processes 1;
                pid logs/nginx.pid; error_log logs/error.log;
                events {{ worker_connections 256; }}
                http {{
                    access_log off;
                    client_body_temp_path temp/client;
                    proxy_temp_path temp/proxy;
                    include limits.conf;
                    server {{
                        listen 127.0.0.1:{port} ssl;
                        server_name localhost;
                        ssl_protocols TLSv1.3;
                        ssl_certificate leaf.pem;
                        ssl_certificate_key leaf-key.pem;
                        location / {{ return 200 'synthetic origin'; }}
                        location = /upload {{
                            client_max_body_size 64m;
                            proxy_pass http://127.0.0.1:{upload};
                        }}
                        include transport.conf;
                    }}
                }}"
            ),
        );
        let mut command = Command::new(exe);
        let prefix = dir.path().to_string_lossy().replace('\\', "/");
        command
            .args(["-p", &format!("{prefix}/"), "-c", "nginx.conf"])
            .current_dir(dir.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
        let mut nginx = Self {
            child: command.spawn().unwrap(),
            dir,
        };
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return nginx;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let log = std::fs::read_to_string(nginx.dir.path().join("logs/error.log"));
        panic!("nginx did not start: {:?} {log:?}", nginx.child.try_wait());
    }
}
impl Drop for Nginx {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// TLS termination in front of the WS backend for tests that need no nginx.
async fn tls_front(tls: &Tls, backend: u16) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio_rustls::rustls::{Certificate, PrivateKey, ServerConfig};
    let mut config = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(
            vec![Certificate(tls.cert.der().to_vec())],
            PrivateKey(tls.key.serialize_der()),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut outer) = acceptor.accept(socket).await else {
                    return;
                };
                if let Ok(mut inner) = TcpStream::connect(("127.0.0.1", backend)).await {
                    let _ = tokio::io::copy_bidirectional(&mut outer, &mut inner).await;
                }
            });
        }
    });
    (port, task)
}

/// Reads one request body and answers 204, as a picture upload handler would.
async fn upload_sink() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
            let length = head.split("content-length:").nth(1).unwrap();
            let length: u64 = length.lines().next().unwrap().trim().parse().unwrap();
            let mut body = (&mut socket).take(length);
            let read = tokio::io::copy(&mut body, &mut tokio::io::sink()).await;
            assert_eq!(read.unwrap(), length);
            let answer = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
            socket.write_all(answer).await.unwrap();
        }
    });
    (port, task)
}

// ---------------------------------------------------------------- analysis

fn spread(mut values: Vec<u64>) -> Value {
    values.sort_unstable();
    if values.is_empty() {
        return Value::Null;
    }
    let mean = values.iter().sum::<u64>() as f64 / values.len() as f64;
    let squares: f64 = values.iter().map(|v| (*v as f64 - mean).powi(2)).sum();
    let deviation = (squares / values.len() as f64).sqrt();
    json!({
        "n": values.len(), "min": values[0], "median": values[values.len() / 2],
        "max": values[values.len() - 1], "mean": mean.round(),
        "cv": (deviation / mean * 100.0).round() / 100.0,
    })
}

/// TLS application records of one phase in one direction. A burst is at least
/// 8 KiB of records without a silence of 500 ms inside it.
fn summary(events: &Path, phase: &str, direction: &str) -> Value {
    let rows: Vec<Value> = std::fs::read_to_string(events)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let select = |kind: &str, direction: &str| -> Vec<(u64, u64)> {
        rows.iter()
            .filter(|r| r["phase"] == phase && r["kind"] == kind && r["direction"] == direction)
            .filter(|r| kind != "tls_record" || r["content_type"] == 23)
            .map(|r| {
                let size = r["wire_bytes"].as_u64().or(r["payload_bytes"].as_u64());
                (r["elapsed_us"].as_u64().unwrap() / 1000, size.unwrap())
            })
            .collect()
    };
    let opposite = if direction == "up" { "down" } else { "up" };
    let records = select("tls_record", direction);
    let total = |rows: &[(u64, u64)]| rows.iter().map(|r| r.1).sum::<u64>();
    let mut bursts: Vec<(u64, u64, u64)> = Vec::new(); // start, end, bytes
    for &(at, size) in &records {
        match bursts.last_mut() {
            Some(burst) if at - burst.1 < 500 => {
                burst.1 = at;
                burst.2 += size;
            }
            _ => bursts.push((at, at, size)),
        }
    }
    bursts.retain(|burst| burst.2 >= 8 * 1024);
    let silences = bursts.windows(2).map(|w| w[1].0 - w[0].1).collect();
    let starts = bursts.windows(2).map(|w| w[1].0 - w[0].0).collect();
    json!({
        "bytes": total(&records),
        "opposite_bytes": total(&select("tls_record", opposite)),
        "duration_ms": records.last().map_or(0, |l| l.0) - records.first().map_or(0, |f| f.0),
        "tls_records": spread(records.iter().map(|r| r.1).collect()),
        "full_tls_records": records.iter().filter(|r| r.1 > 16_000).count(),
        "ws_frames": spread(select("ws_frame", direction).iter().map(|r| r.1).collect()),
        "bursts_bytes": spread(bursts.iter().map(|b| b.2).collect()),
        "silence_ms": spread(silences),
        "start_to_start_ms": spread(starts),
    })
}

// ---------------------------------------------------------------- tests

/// Why voice needs its own encoding: ciphertext is a JSON number array inside
/// another JSON number array (a third one in groups), then CBOR doubles it.
#[test]
fn envelope_cost_of_todays_text_format() {
    let (a, b) = (Identity::generate(), Identity::generate());
    let live = |wire: Vec<u8>| {
        let request = DirectMessageRequest(wire);
        cbor4ii::serde::to_vec(Vec::new(), &request).unwrap().len()
    };
    for plain in [100, 1_000, 4_000, 16_000] {
        let wire = envelope(&a, &b, plain, false);
        let first = envelope(&a, &b, plain, true).len();
        let model = JSON_FIXED + plain * JSON_PER_MILLE / 1000;
        eprintln!(
            "direct: plaintext={plain} wire={} (x{:.1}) first={first} live={} (x{:.1}) model={model}",
            wire.len(),
            wire.len() as f64 / plain as f64,
            live(wire.clone()),
            live(wire.clone()) as f64 / plain as f64,
        );
        assert!(
            wire.len().abs_diff(model) < 1500 + model / 100,
            "stand-in sizes are off"
        );
    }
    for plain in [1_000, 5_000] {
        let mut chain = SenderChain::new();
        let bundle = chain.current_bundle();
        let sender = a.peer_id().to_bytes();
        let ad = build_group_ad_v2(&[7; 32], &sender, 1, bundle.gen, &bundle.verify_pub);
        let body = GroupMessageEnvelope {
            ver: 2,
            group_id: random(32).try_into().unwrap(),
            epoch: 1,
            generation: bundle.gen,
            verify_pub: bundle.verify_pub,
            msg: chain.encrypt_v2(&random(plain), &ad),
        };
        let wire = envelope(&a, &b, body.to_bytes().unwrap().len(), false).len();
        eprintln!(
            "group: plaintext={plain} wire={wire} (x{:.1}) live=x{:.1} per member",
            wire as f64 / plain as f64,
            2.0 * wire as f64 / plain as f64
        );
        assert!(wire > 35 * plain && wire < MAX_WIRE);
    }
    // One 120 KiB voice wire holds 89 kB of audio; here it would hold 11 kB.
    assert!(envelope(&a, &b, 25_000, false).len() > MAX_WIRE);
}

/// Real keeper storage: how much audio its quotas hold, and that paced parts
/// never meet the request limiter.
#[test]
fn keeper_quotas_and_rate_limit_for_voice_parts() {
    let at = unix_now();
    let sender = Identity::generate();
    let record = |to: &Identity, plaintext: usize| {
        let wire = envelope(&sender, to, plaintext, false);
        MailboxRecord::new(wire, sender.keypair(), at).unwrap()
    };
    let keeper = Keypair::generate_ed25519();
    let put = |store: &mut KeeperStore, record: MailboxRecord, now: i64| {
        let id = keeper.public().to_peer_id();
        let body = RequestBody::Put { record };
        let request = MailboxRequest::new(id.to_bytes(), body, sender.keypair(), now).unwrap();
        let peer = sender.peer_id();
        store.handle(&request, peer, &keeper, now).unwrap().body
    };
    let open = |dir: &tempfile::TempDir| {
        KeeperStore::open(dir.path(), [53; 32], keeper.public().to_peer_id()).unwrap()
    };
    let part = VOICE.ladder[2];
    for (name, text, audio) in [
        ("today 16000", 16_000, 16_000 - TODAY.header),
        (
            "voice 120 KiB",
            stored_stand_in(part.wire),
            part.frame - VOICE.header,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(&dir);
        let mut stored = Vec::new();
        let (mut now, mut wire) = (at, 0);
        // One recipient until the pair quota, then more until the sender quota.
        for _ in 0..4 {
            let to = Identity::generate();
            let mut count = 0;
            loop {
                now += 1; // PAUSE_MIN: the shortest possible pause, every time
                let record = record(&to, text);
                wire = record.wire.len();
                match put(&mut store, record, now) {
                    ResponseBody::Stored { .. } => count += 1,
                    ResponseBody::Rejected {
                        code: RejectCode::QuotaExceeded,
                    } => break,
                    other => panic!("paced part refused: {other:?}"),
                }
            }
            stored.push(count);
        }
        let pair = stored[0];
        let all: usize = stored.iter().sum();
        eprintln!(
            "keeper {name}: record={wire} pair={pair} parts = {} s, sender={all} parts = {} s",
            pair * audio / BYTES_PER_SECOND,
            all * audio / BYTES_PER_SECOND
        );
        assert!(pair * wire <= 2 * 1024 * 1024 && (pair + 1) * (wire + 4096) > 2 * 1024 * 1024);
        assert!(all * wire <= 4 * 1024 * 1024);
    }
    // Control: without pauses the same limiter refuses the 17th request.
    let dir = tempfile::tempdir().unwrap();
    let (mut store, to) = (open(&dir), Identity::generate());
    for index in 0..17 {
        let refused = matches!(
            put(&mut store, record(&to, 100), at),
            ResponseBody::Rejected {
                code: RejectCode::RateLimited
            }
        );
        assert_eq!(refused, index == 16, "request {index} within one second");
    }
}

/// The budget is an estimate, the relay is the judge: parts admitted by the
/// budget keep the circuit, and spending on past it loses the circuit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn budgeted_parts_keep_the_relay_circuit_and_unbudgeted_parts_tear_it() {
    let tls = Tls::new();
    let dir = tempfile::tempdir().unwrap();
    let evidence = Evidence::new(&dir.path().join("events.jsonl"));
    let backend = free_port();
    let (port, _front) = tls_front(&tls, backend).await;
    let gate_a = Gateway::start(0, port, Inspect::TlsFiltered, evidence.clone()).await;
    let gate_b = Gateway::start(0, port, Inspect::TlsFiltered, evidence.clone()).await;
    let relay = Node::relay(&tls, backend, &[&gate_a, &gate_b], false).await;
    let alice = Node::client(&tls, &gate_a, relay.peer, false).await;
    let bob = Node::client(&tls, &gate_b, relay.peer, false).await;
    // Everything the relay counts for the circuit passes Bob's only socket, in
    // both directions, plus the outer layers: an upper bound of the real count.
    let base = spent(&gate_b);
    let circuit = || spent(&gate_b) - base;
    let closed = || alice.closed.0.load(Ordering::SeqCst);

    let started = Instant::now();
    let mut budget = CircuitBudget::default();
    alice.send(bob.peer, "session opening").await;
    let opening = circuit();
    assert_eq!(closed(), 0);

    let part = VOICE.split(VOICE.ladder[2].frame - VOICE.header).unwrap();
    let (body, model) = (stand_in(part[0].rung.wire), part[0].rung.live);
    let admitted = |budget: &CircuitBudget| {
        let age = started.elapsed();
        route(&VOICE, &part, Link::Circuit { budget, age }) == Route::Live
    };
    let mut parts = 0;
    while admitted(&budget) {
        let before = circuit();
        alice.send(bob.peer, &text(body)).await;
        let measured = circuit() - before;
        eprintln!("circuit part {parts}: measured={measured} model={model}");
        budget.charge(model);
        parts += 1;
    }
    let used = circuit();
    eprintln!(
        "circuit: opening={opening} parts={parts} used={used} limit={RELAY_CIRCUIT_LIMIT} left={}",
        RELAY_CIRCUIT_LIMIT - used
    );
    assert!(
        opening < RELAY_CIRCUIT_RESERVE,
        "reserve must cover the opening"
    );
    assert_eq!(parts, 2);
    assert_eq!(closed(), 0, "budgeted voice closed the circuit");
    // Still room for the part that the peer could have sent at the same time.
    assert!(used + model < RELAY_CIRCUIT_LIMIT);

    // Control: ignore the budget. Same sizes, the relay cuts the circuit.
    let mut extra = 0;
    while closed() == 0 {
        assert!(
            circuit() < 2 * RELAY_CIRCUIT_LIMIT,
            "relay did not enforce its limit"
        );
        alice.send(bob.peer, &text(body)).await;
        extra += 1;
    }
    eprintln!(
        "circuit lost after {extra} parts over budget, measured={}",
        circuit()
    );
    assert!(circuit() >= RELAY_CIRCUIT_LIMIT);
    // The part that hit the limit was retried on a new circuit, without a copy.
    assert_eq!(bob.received(alice.peer).await, 1 + parts + extra);
}

async fn recording(alice: &Node, bob: &Node, shape: &Shape, bytes: usize) -> Vec<u64> {
    let parts = shape.split(bytes).unwrap();
    let mut pacer = Pacer::new(parts.len(), Instant::now());
    let (mut answered, mut pauses): (Option<Instant>, Vec<u64>) = (None, Vec::new());
    loop {
        match pacer.poll(Instant::now()) {
            Step::Done => return pauses,
            Step::Wait(pause) => sleep(pause).await,
            Step::InFlight(_) => unreachable!("parts are awaited one by one"),
            Step::Send(index) => {
                let rung = parts[index].rung;
                let body = text(if shape == &TODAY {
                    rung.frame
                } else {
                    stand_in(rung.wire)
                });
                let now = Instant::now();
                if let Some(answered) = answered {
                    let pause = now.duration_since(answered);
                    assert!(pause >= PAUSE_MIN, "parts left without a pause");
                    pauses.push(pause.as_millis() as u64);
                }
                pacer.begin(index, body.as_bytes(), now).unwrap();
                alice.send(bob.peer, &body).await;
                let now = Instant::now();
                pacer.confirmed(index, now, &mut rand::thread_rng());
                answered = Some(now);
            }
        }
    }
}

/// A real recording through the node: its own parts, encryption and pauses.
async fn real_recording(alice: &Node, bob: &Node, seconds: usize, bytes: usize) {
    let mut file = random(bytes);
    file[..4].copy_from_slice(&[0x1a, 0x45, 0xdf, 0xa3]); // WebM
    let voice = VoiceSend {
        chat: VoiceChat::Direct(bob.peer),
        client_id: random(16).try_into().unwrap(),
        codec: VoiceCodec::OpusWebm,
        duration_ms: seconds as u32 * 1000,
        bytes: file.clone(),
    };
    let id = alice
        .ask(|tx| NodeCommand::SendVoiceStored(voice, tx))
        .await
        .unwrap();
    wait(NETWORK, "the recording", || async {
        let rows = alice.messages(bob.peer).await;
        let voice = rows.into_iter().find(|row| row.id == id)?.voice?;
        let delivery = voice.delivery?;
        assert_ne!(delivery.state, VoiceDeliveryState::Failed);
        (delivery.state == VoiceDeliveryState::Acknowledged).then_some(())
    })
    .await;
    let rows = bob.messages(alice.peer).await;
    let voice = rows.into_iter().filter_map(|row| row.voice).next_back();
    let id = voice.unwrap().voice_id.parse().unwrap();
    let blob = bob.ask(|tx| NodeCommand::QueryVoiceBlob(id, tx)).await;
    assert!(blob.unwrap().bytes == file, "the recording has changed");
}

/// Text, voice of 30 s / 2 min / 5 min, and an HTTPS upload of the same audio
/// through one nginx and one capture point. Writes events.jsonl and summary.json.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, minutes long: set ME55_NGINX_EXE and a fresh ME55_MEASUREMENT_DIR"]
async fn measure_voice_text_and_upload() {
    let output = PathBuf::from(std::env::var_os("ME55_MEASUREMENT_DIR").unwrap());
    std::fs::create_dir_all(&output).unwrap();
    let events = output.join("events.jsonl");
    assert!(!events.exists(), "never overwrite previous measurements");
    let evidence = Evidence::new(&events);
    let tls = Tls::new();
    let (backend, inner) = (free_port(), free_port());
    let mut gate = Gateway::start(0, inner, Inspect::TlsFiltered, evidence.clone()).await;
    let public = gate.address.port();
    let bob = Node::relay(&tls, backend, &[&gate], false).await;
    let mut frames = Gateway::start(0, backend, Inspect::WebSocket, evidence.clone()).await;
    let (upload, sink) = upload_sink().await;
    let nginx = Nginx::start(&tls, inner, frames.address.port(), upload).await;
    let alice = Node::start(&tls, |_, _| {}).await;
    let connect = NodeCommand::Connect(wss(public, bob.peer));
    assert!(alice.tx.send(connect).await.is_ok());
    alice.send(bob.peer, "warm up, opens the session").await;
    bob.send(alice.peer, "warm up, opens the reverse chain")
        .await;
    sleep(Duration::from_secs(2)).await;

    let mut report = serde_json::Map::new();
    let mut messages = 1;
    evidence.phase("text");
    for length in [24, 60, 140, 35, 400, 80, 15, 220, 50, 1000] {
        alice.send(bob.peer, &text(length)).await;
        messages += 1;
        sleep(random_pause(&mut rand::thread_rng())).await;
    }
    report.insert("text".into(), json!({"messages": 10}));
    for (name, seconds) in [("30s", 30), ("2min", 120), ("5min", 300)] {
        let bytes = seconds * BYTES_PER_SECOND;
        for (encoding, shape) in [("today", &TODAY), ("contract", &VOICE)] {
            let phase = format!("voice_{name}_{encoding}");
            let parts = shape.split(bytes).unwrap();
            let wire: usize = parts.iter().map(|p| p.rung.wire).sum();
            let model: usize = parts.iter().map(|p| p.rung.live).sum();
            evidence.phase(&phase);
            let pauses = recording(&alice, &bob, shape, bytes).await;
            evidence.phase("between");
            messages += parts.len();
            report.insert(
                phase,
                json!({"audio_bytes": bytes, "parts": parts.len(), "wire_bytes": wire,
                    "model_bytes": model, "app_pause_ms": spread(pauses)}),
            );
            sleep(Duration::from_secs(1)).await;
        }
        let phase = format!("voice_{name}_node");
        let parts = VOICE.split(bytes).unwrap();
        evidence.phase(&phase);
        real_recording(&alice, &bob, seconds, bytes).await;
        evidence.phase("between");
        messages += 1;
        report.insert(
            phase,
            json!({"audio_bytes": bytes, "parts": parts.len(),
                "wire_bytes": parts.iter().map(|p| p.rung.wire).sum::<usize>(),
                "model_bytes": parts.iter().map(|p| p.rung.live).sum::<usize>()}),
        );
        sleep(Duration::from_secs(1)).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_der(&tls.ca).unwrap())
            .resolve("localhost", ([127, 0, 0, 1], public).into())
            .build()
            .unwrap();
        let mut body = vec![0; bytes];
        rand::thread_rng().fill_bytes(&mut body);
        evidence.phase(&format!("upload_{name}"));
        let request = client.post(format!("https://localhost:{public}/upload"));
        let response = request.body(body).send().await.unwrap();
        assert_eq!(response.status(), 204);
        drop(client);
        sleep(Duration::from_millis(300)).await;
        evidence.phase("between");
        report.insert(format!("upload_{name}"), json!({"audio_bytes": bytes}));
        sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(
        bob.received(alice.peer).await,
        messages,
        "lost or duplicated parts"
    );
    assert_eq!(gate.counters.errors.load(Ordering::SeqCst), 0);
    evidence.flush();
    for (phase, row) in &mut report {
        row["up"] = summary(&events, phase, "up");
        eprintln!("{phase}: {row}");
    }
    let json = serde_json::to_vec_pretty(&report).unwrap();
    std::fs::write(output.join("summary.json"), json).unwrap();
    for (phase, row) in &report {
        let up = &row["up"];
        assert!(up["tls_records"]["max"].as_u64().unwrap() <= 5 + 16 * 1024 + 256);
        if let Some(model) = row["model_bytes"].as_u64() {
            // The model must stay an upper bound; pings and outer layers are extra.
            let measured = up["bytes"].as_u64().unwrap() + up["opposite_bytes"].as_u64().unwrap();
            assert!(
                measured <= model + model / 50 + 64 * 1024,
                "{phase}: {measured} exceeds the model {model}"
            );
            assert!(
                measured >= model * 8 / 10,
                "{phase}: {measured} is far below the model {model}"
            );
        }
    }
    gate.stop().await;
    frames.stop().await;
    sink.abort();
    drop(nginx);
}

/// What an idle circuit costs, and how today's unpaced keeper sender and
/// receiver move the parts of a 30 s recording.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement, minutes long: set a fresh ME55_MEASUREMENT_DIR"]
async fn measure_idle_circuit_and_unpaced_keeper_path() {
    let output = PathBuf::from(std::env::var_os("ME55_MEASUREMENT_DIR").unwrap());
    std::fs::create_dir_all(&output).unwrap();
    let up = output.join("sender.jsonl");
    let down = output.join("recipient.jsonl");
    assert!(!up.exists(), "never overwrite previous measurements");
    let (sent, fetched) = (Evidence::new(&up), Evidence::new(&down));
    let tls = Tls::new();
    let backend = free_port();
    let (port, _front) = tls_front(&tls, backend).await;
    let gate_a = Gateway::start(0, port, Inspect::TlsFiltered, sent.clone()).await;
    let gate_b = Gateway::start(0, port, Inspect::TlsFiltered, fetched.clone()).await;
    let relay = Node::relay(&tls, backend, &[&gate_a, &gate_b], true).await;
    let alice = Node::client(&tls, &gate_a, relay.peer, true).await;
    let bob = Node::client(&tls, &gate_b, relay.peer, true).await;
    sleep(Duration::from_secs(10)).await;
    let before = spent(&gate_b);
    sleep(Duration::from_secs(60)).await;
    let without = spent(&gate_b) - before;
    alice.send(bob.peer, "session opening").await;
    bob.send(alice.peer, "reverse chain").await;
    sleep(Duration::from_secs(10)).await;
    let before = spent(&gate_b);
    sleep(Duration::from_secs(60)).await;
    let with = spent(&gate_b) - before;
    eprintln!("idle minute on one socket: without circuit={without}, with circuit={with}");
    assert_eq!(alice.closed.0.load(Ordering::SeqCst), 0);

    gate_b.cut();
    wait(NETWORK, "recipient offline", || async {
        alice.status().await.relayed_peers.is_empty().then_some(())
    })
    .await;
    sent.phase("keeper_put");
    let parts = TODAY.split(30 * BYTES_PER_SECOND).unwrap();
    for part in &parts {
        alice.queue(bob.peer, &text(part.rung.frame)).await;
    }
    // Every deposit is one PUT; give the 5 s tick of the current sender its time.
    sleep(Duration::from_secs(25)).await;
    sent.phase("after");
    fetched.phase("keeper_get");
    gate_b.resume();
    wait(NETWORK, "offline parts", || async {
        (bob.received(alice.peer).await == 1 + parts.len()).then_some(())
    })
    .await;
    fetched.phase("after");
    sent.flush();
    fetched.flush();
    let report = json!({
        "idle_minute_bytes": {"without_circuit": without, "with_circuit": with},
        "parts": parts.len(),
        "keeper_put_up": summary(&up, "keeper_put", "up"),
        "keeper_get_down": summary(&down, "keeper_get", "down"),
    });
    eprintln!("{report:#}");
    let path = output.join("summary-keeper.json");
    std::fs::write(path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    assert!(with.saturating_sub(without) <= CIRCUIT_IDLE_PER_MINUTE);
}
