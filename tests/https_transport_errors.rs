//! F04: real failures retain their transport layer without application repair.
#![cfg(feature = "https-transport")]

use futures::StreamExt;
use libp2p::{
    core::transport::ListenerId, identity::Keypair, multiaddr::Protocol, tcp, websocket, Multiaddr,
    Transport,
};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use ME55_messenger::network::{
    https_transport::{
        build_wss_noise_yamux, tls_client_with_anchor, tls_server, DEFAULT_WSS_PATH,
    },
    transport_failure::classify_transport_error,
    TransportFailureKind as Kind,
};

fn address(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
}

#[tokio::test]
async fn actual_tls_version_alpn_and_http_rejections_have_distinct_typed_causes() {
    use tokio_rustls::{rustls, TlsAcceptor};
    for (mode, expected) in [
        ("tls12", Kind::TlsPolicyMismatch),
        ("no_alpn", Kind::TlsPolicyMismatch),
        ("http403", Kind::WsUpgradeRejected),
    ] {
        let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = identity.cert.der().to_vec();
        let key = identity.key_pair.serialize_der();
        let versions = if mode == "tls12" {
            vec![&rustls::version::TLS12]
        } else {
            vec![&rustls::version::TLS13]
        };
        let mut config = rustls::ServerConfig::builder()
            .with_safe_default_cipher_suites()
            .with_safe_default_kx_groups()
            .with_protocol_versions(&versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::Certificate(cert.clone())],
                rustls::PrivateKey(key),
            )
            .unwrap();
        if mode != "no_alpn" {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            if let Ok(mut tls) = TlsAcceptor::from(Arc::new(config)).accept(stream).await {
                let mut request = [0; 4096];
                let _ = tls.read(&mut request).await;
                if mode == "http403" {
                    tls.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                    tls.flush().await.unwrap();
                }
            }
        });
        let tls = tls_client_with_anchor(&websocket::tls::Certificate::new(cert)).unwrap();
        let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), tls).unwrap();
        let error = timeout(Duration::from_secs(8), client.dial(address(port)).unwrap())
            .await
            .unwrap()
            .err()
            .expect("invalid TLS/HTTP accepted");
        assert_eq!(
            classify_transport_error(&error),
            expected,
            "{mode}: {error}"
        );
        timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn actual_unavailable_tcp_endpoint_is_not_tls_or_crypto_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut client = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
    )
    .unwrap();
    let error = timeout(Duration::from_secs(8), client.dial(address(port)).unwrap())
        .await
        .unwrap()
        .err()
        .expect("closed TCP listener accepted");
    assert_eq!(classify_transport_error(&error), Kind::TcpFailed, "{error}");
}

#[tokio::test]
async fn malformed_noise_after_valid_tls_and_websocket_is_noise_failed() {
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let leaf = websocket::tls::Certificate::new(identity.cert.der().to_vec());
    let client_tls = tls_client_with_anchor(&leaf).unwrap();
    let server_tls = tls_server(
        websocket::tls::PrivateKey::new(identity.key_pair.serialize_der()),
        vec![leaf],
    )
    .unwrap();
    let mut server = websocket::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
    server.set_tls_config(server_tls);
    let mut server = server.boxed();
    server
        .listen_on(
            ListenerId::next(),
            Multiaddr::empty()
                .with(Protocol::Ip4([127, 0, 0, 1].into()))
                .with(Protocol::Tcp(0))
                .with(Protocol::Wss(DEFAULT_WSS_PATH.into())),
        )
        .unwrap();
    let bound = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(address) = server.next().await.unwrap().into_new_address() {
                break address;
            }
        }
    })
    .await
    .unwrap();
    let port = bound
        .iter()
        .find_map(|p| {
            if let Protocol::Tcp(port) = p {
                Some(port)
            } else {
                None
            }
        })
        .unwrap();
    let malicious_peer = tokio::spawn(async move {
        let mut stream = loop {
            if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                break upgrade.await.unwrap();
            }
        };
        for expected in [b"/multistream/1.0.0\n".as_slice(), b"/noise\n".as_slice()] {
            let mut length = [0; 1];
            futures::AsyncReadExt::read_exact(&mut stream, &mut length)
                .await
                .unwrap();
            assert_eq!(length[0] as usize, expected.len());
            let mut body = vec![0; expected.len()];
            futures::AsyncReadExt::read_exact(&mut stream, &mut body)
                .await
                .unwrap();
            assert_eq!(body, expected);
            futures::AsyncWriteExt::write_all(&mut stream, &length)
                .await
                .unwrap();
            futures::AsyncWriteExt::write_all(&mut stream, expected)
                .await
                .unwrap();
            futures::AsyncWriteExt::flush(&mut stream).await.unwrap();
        }
        let mut length = [0; 2];
        futures::AsyncReadExt::read_exact(&mut stream, &mut length)
            .await
            .unwrap();
        let length = u16::from_be_bytes(length) as usize;
        assert!(length <= 4096);
        let mut first_noise_message = vec![0; length];
        futures::AsyncReadExt::read_exact(&mut stream, &mut first_noise_message)
            .await
            .unwrap();
        // A one-byte second XX message cannot contain an authenticated Noise handshake.
        futures::AsyncWriteExt::write_all(&mut stream, &[0, 1, 0])
            .await
            .unwrap();
        futures::AsyncWriteExt::flush(&mut stream).await.unwrap();
    });
    let mut client = build_wss_noise_yamux(&Keypair::generate_ed25519(), client_tls).unwrap();
    let error = timeout(Duration::from_secs(8), client.dial(address(port)).unwrap())
        .await
        .unwrap()
        .err()
        .expect("malformed Noise accepted");
    assert_eq!(
        classify_transport_error(&error),
        Kind::NoiseFailed,
        "{error}"
    );
    timeout(Duration::from_secs(3), malicious_peer)
        .await
        .unwrap()
        .unwrap();
}
