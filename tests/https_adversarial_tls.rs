//! F06: real TLS/HTTP refusal boundaries and a falsifiable Legacy probe claim.
#![cfg(feature = "https-transport")]

use libp2p::{identity::Keypair, multiaddr::Protocol, websocket, Multiaddr, Transport};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{rustls, TlsAcceptor};
use ME55_messenger::network::{
    https_transport::{build_wss_noise_yamux, tls_client_with_anchor, DEFAULT_WSS_PATH},
    transport_failure::classify_transport_error,
    TransportFailureKind,
};

fn address(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
}

struct Task<T>(JoinHandle<T>);
impl<T> Drop for Task<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn tls_fixture(dates: Option<(i32, i32)>) -> (TlsAcceptor, websocket::tls::Config) {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    if let Some((start, end)) = dates {
        params.not_before = rcgen::date_time_ymd(start, 1, 1);
        params.not_after = rcgen::date_time_ymd(end, 1, 1);
    }
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert = cert.der().to_vec();
    let mut config = rustls::ServerConfig::builder()
        .with_safe_default_cipher_suites()
        .with_safe_default_kx_groups()
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::Certificate(cert.clone())],
            rustls::PrivateKey(key.serialize_der()),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let client = tls_client_with_anchor(&websocket::tls::Certificate::new(cert)).unwrap();
    (TlsAcceptor::from(Arc::new(config)), client)
}

#[tokio::test]
async fn expired_and_future_trusted_certificates_fail_before_any_http_or_noise() {
    for (name, dates) in [("expired", (2000, 2001)), ("future", (2100, 2101))] {
        let (acceptor, client_tls) = tls_fixture(Some(dates));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut peer = Task(tokio::spawn(async move {
            let (socket, _) = timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            match timeout(Duration::from_secs(5), acceptor.accept(socket)).await {
                Ok(Ok(mut tls)) => {
                    let mut first_http = [0; 1];
                    // A rejected certificate must not permit even HTTP Upgrade,
                    // still less Noise or an application commit.
                    match timeout(Duration::from_secs(2), tls.read(&mut first_http)).await {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    }
                }
                Ok(Err(_)) => 0,
                Err(_) => panic!("certificate refusal did not close the real TLS socket"),
            }
        }));
        let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), client_tls).unwrap();
        let error = timeout(Duration::from_secs(8), client.dial(address(port)).unwrap())
            .await
            .unwrap()
            .err()
            .expect("invalid validity period accepted");
        assert_eq!(
            classify_transport_error(&error),
            TransportFailureKind::TlsCertificateInvalid,
            "{name}: {error}"
        );
        assert_eq!(
            timeout(Duration::from_secs(3), &mut peer.0)
                .await
                .unwrap()
                .unwrap(),
            0
        );
        eprintln!("F06 {name}: trusted hostname certificate refused; HTTP/application bytes=0");
    }
}

async fn bounded_upgrade_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        let mut byte = [0; 1];
        stream.read_exact(&mut byte).await.unwrap();
        request.push(byte[0]);
        assert!(
            request.len() <= 16 * 1024,
            "fixture received excessive request"
        );
    }
    assert!(request.starts_with(b"GET /me55/transport/v1 HTTP/1.1\r\n"));
    request
}

#[tokio::test]
async fn redirects_html_invalid_accept_and_giant_headers_never_become_noise_or_redirected_io() {
    let forbidden = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = forbidden.local_addr().unwrap().port();
    let responses = vec![
        ("302-http", format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/forbidden\r\nContent-Length: 0\r\n\r\n").into_bytes()),
        ("307-other-origin", format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: https://localhost:{target_port}/other-path\r\nContent-Length: 0\r\n\r\n").into_bytes()),
        ("200-html", b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>".to_vec()),
        ("invalid-accept", b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: invalid\r\n\r\n".to_vec()),
        ("chunked-html", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\n".to_vec()),
        ("giant-header", format!("HTTP/1.1 101 Switching Protocols\r\nX-Oversize: {}\r\n\r\n", "x".repeat(20 * 1024)).into_bytes()),
    ];
    for (name, response) in responses {
        let (acceptor, client_tls) = tls_fixture(None);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut peer = Task(tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            bounded_upgrade_request(&mut tls).await;
            // A close while writing the excess header is the desired refusal.
            let _ = tls.write_all(&response).await;
            let _ = tls.flush().await;
            let mut post_http = [0; 1];
            match timeout(Duration::from_secs(3), tls.read(&mut post_http)).await {
                Ok(Ok(n)) => n,
                Ok(Err(_)) => 0,
                Err(_) => panic!("rejected HTTP kept the socket alive"),
            }
        }));
        let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), client_tls).unwrap();
        let error = timeout(Duration::from_secs(8), client.dial(address(port)).unwrap())
            .await
            .unwrap()
            .err()
            .expect("malicious HTTP response accepted");
        assert_eq!(
            classify_transport_error(&error),
            TransportFailureKind::WsUpgradeRejected,
            "{name}: {error}"
        );
        assert_eq!(
            timeout(Duration::from_secs(4), &mut peer.0)
                .await
                .unwrap()
                .unwrap(),
            0,
            "{name} emitted Noise after rejected HTTP"
        );
        assert!(
            timeout(Duration::from_millis(100), forbidden.accept())
                .await
                .is_err(),
            "{name} opened a redirected socket"
        );
        eprintln!("F06 {name}: authenticated TLS1.3/h1; HTTP rejected; Noise bytes=0; redirect socket hits=0");
    }
}

#[tokio::test]
async fn scramble_listener_replies_to_keyless_probe_before_key_authentication() {
    use tokio_util::compat::TokioAsyncReadCompatExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut server = Task(tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        // This fixture key never enters the probe. No Noise or ME55 protocol is run.
        let _ =
            ME55_messenger::network::scramble_handshake(socket.compat(), &[77; 32], false, None)
                .await;
    }));
    let mut probe = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    probe.write_all(&[0x42; 32]).await.unwrap();
    probe.flush().await.unwrap();
    let mut reply = [0; 32];
    timeout(Duration::from_secs(3), probe.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    drop(probe);
    timeout(Duration::from_secs(3), &mut server.0)
        .await
        .unwrap()
        .unwrap();
    eprintln!("F06 Legacy probe: arbitrary32 bytes -> actual32-byte reply without obfs_key; no Noise/application acceptance claim");
}

#[tokio::test]
async fn ipv6_raw_plain_ws_quic_and_encoded_paths_are_denied_before_real_socket_io() {
    use libp2p::core::transport::TransportError;
    let tcp_spy = TcpListener::bind("[::1]:0").await.unwrap();
    let udp_spy = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let tcp_port = tcp_spy.local_addr().unwrap().port();
    let udp_port = udp_spy.local_addr().unwrap().port();
    let raw = Multiaddr::empty()
        .with(Protocol::Ip6(std::net::Ipv6Addr::LOCALHOST))
        .with(Protocol::Tcp(tcp_port));
    let dns = Multiaddr::empty()
        .with(Protocol::Dns6("localhost".into()))
        .with(Protocol::Tcp(tcp_port));
    let mut candidates = vec![
        raw.clone(),
        raw.clone().with(Protocol::Ws("/".into())),
        raw.with(Protocol::Wss(DEFAULT_WSS_PATH.into())),
        dns.clone().with(Protocol::Ws(DEFAULT_WSS_PATH.into())),
        Multiaddr::empty()
            .with(Protocol::Ip6(std::net::Ipv6Addr::LOCALHOST))
            .with(Protocol::Udp(udp_port))
            .with(Protocol::QuicV1),
    ];
    for path in [
        "/me55/%2e%2e",
        "/me55//transport/v1",
        "/me55/./transport/v1",
        "/me55/transport/v1?x=1",
    ] {
        candidates.push(dns.clone().with(Protocol::Wss(path.into())));
    }
    let mut client = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
    )
    .unwrap();
    for candidate in candidates {
        let error = match client.dial(candidate.clone()) {
            Err(TransportError::Other(error)) => error,
            _ => panic!("not synchronously denied: {candidate}"),
        };
        assert_eq!(
            classify_transport_error(&error),
            TransportFailureKind::PolicyDenied
        );
    }
    let (tcp, udp) = tokio::join!(
        timeout(Duration::from_millis(200), tcp_spy.accept()),
        async {
            let mut data = [0; 128];
            timeout(Duration::from_millis(200), udp_spy.recv_from(&mut data)).await
        },
    );
    assert!(tcp.is_err(), "denied IPv6 route opened TCP socket");
    assert!(udp.is_err(), "denied QUIC route emitted UDP datagram");
    eprintln!("F06 IPv6/raw/WS/QUIC/encoded path refusal: TCP accepts=0, UDP datagrams=0");
}
