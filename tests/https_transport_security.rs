//! Local negative tests. All certificates, identities and sockets are ephemeral.
#![cfg(feature = "https-transport")]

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
        build_wss_noise_yamux, build_wss_relay_noise_yamux, tls_client_with_anchor, tls_server,
        DEFAULT_WSS_PATH,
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

fn take_u16(bytes: &[u8], offset: &mut usize) -> usize {
    let value = u16::from_be_bytes(bytes[*offset..*offset + 2].try_into().unwrap()) as usize;
    *offset += 2;
    value
}

#[tokio::test]
async fn actual_client_hello_offers_only_tls13_h1_and_no_early_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut transport = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
    )
    .unwrap();
    let addr = ws_addr(
        Protocol::Dns4("localhost".into()),
        listener.local_addr().unwrap().port(),
        true,
        DEFAULT_WSS_PATH,
    );
    let dial = transport.dial(addr).unwrap();
    let task = tokio::spawn(async move { dial.await.is_err() });
    let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut header = [0u8; 5];
    timeout(Duration::from_secs(5), stream.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        header[0], 22,
        "first bytes must be TLS handshake, no Scramble/Noise"
    );
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    assert!(len < 16 * 1024);
    let mut hello = vec![0; len];
    stream.read_exact(&mut hello).await.unwrap();
    assert_eq!(hello[0], 1);
    let mut offset = 4 + 2 + 32;
    offset += 1 + hello[offset] as usize;
    let suites = take_u16(&hello, &mut offset);
    offset += suites;
    offset += 1 + hello[offset] as usize;
    let extensions = take_u16(&hello, &mut offset);
    assert_eq!(offset + extensions, hello.len());
    let mut versions = None;
    let mut alpn = None;
    while offset < hello.len() {
        let kind = take_u16(&hello, &mut offset);
        let size = take_u16(&hello, &mut offset);
        let data = &hello[offset..offset + size];
        offset += size;
        match kind {
            43 => versions = Some(data.to_vec()),
            16 => alpn = Some(data.to_vec()),
            42 => panic!("early_data must not be offered"),
            _ => {}
        }
    }
    assert_eq!(versions.unwrap(), [2, 3, 4]);
    assert_eq!(alpn.unwrap(), b"\x00\x09\x08http/1.1");
    drop(stream);
    assert!(timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap());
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
        let mut request = vec![0; 4096];
        stream.read(&mut request).await.unwrap();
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
