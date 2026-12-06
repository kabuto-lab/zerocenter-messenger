//! HC08: OS DNS resolution must not replace the TLS/HTTP origin with its IP.
#![cfg(feature = "https-transport")]

use libp2p::{identity::Keypair, multiaddr::Protocol, websocket, Multiaddr, Transport};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::{rustls, TlsAcceptor};
use ME55_messenger::network::{
    https_transport::{build_wss_noise_yamux, tls_client_with_anchor, DEFAULT_WSS_PATH},
    transport_failure::classify_transport_error,
    TransportFailureKind,
};

#[tokio::test]
async fn real_system_dns_preserves_tls_sni_and_http_host() {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = identity.cert.der().to_vec();
    let mut tls = rustls::ServerConfig::builder()
        .with_safe_default_cipher_suites()
        .with_safe_default_kx_groups()
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::Certificate(cert.clone())],
            rustls::PrivateKey(identity.key_pair.serialize_der()),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut stream = TlsAcceptor::from(Arc::new(tls))
            .accept(socket)
            .await
            .unwrap();
        assert_eq!(stream.get_ref().1.server_name(), Some("localhost"));
        assert_eq!(
            stream.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice())
        );
        let mut request = Vec::new();
        loop {
            let mut byte = [0];
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
            assert!(request.len() <= 16 * 1024);
            if request.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with(&format!("GET {DEFAULT_WSS_PATH} HTTP/1.1\r\n")));
        assert!(request
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&format!("host: localhost:{port}"))));
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
    });
    let mut client = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        tls_client_with_anchor(&websocket::tls::Certificate::new(cert)).unwrap(),
    )
    .unwrap();
    let address = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()));
    let error = timeout(Duration::from_secs(8), client.dial(address).unwrap())
        .await
        .unwrap()
        .err()
        .expect("fixture deliberately rejects WS upgrade");
    assert_eq!(
        classify_transport_error(&error),
        TransportFailureKind::WsUpgradeRejected
    );
    timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
}
