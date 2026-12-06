//! F03: authority is checked before socket I/O and remains valid throughout dial.
#![cfg(feature = "https-transport")]

use libp2p::{
    core::{muxing::StreamMuxerBox, transport::Boxed},
    identity::Keypair,
    multiaddr::Protocol,
    websocket, Multiaddr, PeerId, Transport,
};
use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use ME55_messenger::network::{
    admission::AdmitOpts,
    https_transport::{build_authorized_wss_relay_noise_yamux, HttpsAuthority},
};

fn opts() -> AdmitOpts {
    AdmitOpts {
        allow_non_443: true,
        privileged_ingress: false,
    }
}

fn route(host: &str, port: u16, path: &str, peer: PeerId) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4(host.to_owned().into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(path.to_owned().into()))
        .with(Protocol::P2p(peer))
}

fn transport(authority: HttpsAuthority) -> Boxed<(PeerId, StreamMuxerBox)> {
    let (transport, _) = build_authorized_wss_relay_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
        opts(),
        authority,
    )
    .unwrap();
    transport
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn permission_denied(mut error: &io::Error) -> bool {
    // libp2p's Boxed transport wraps an io::Error in io::ErrorKind::Other.
    loop {
        if error.kind() == io::ErrorKind::PermissionDenied {
            return true;
        }
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<io::Error>())
        {
            Some(inner) => error = inner,
            None => return false,
        }
    }
}

async fn read_tls_hello(socket: &mut TcpStream) {
    let mut first = [0; 1];
    timeout(Duration::from_secs(3), socket.read_exact(&mut first))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        [22],
        "admitted TCP connection must begin with a TLS handshake record"
    );
}

async fn expect_closed(mut socket: TcpStream) {
    timeout(Duration::from_secs(5), async {
        let mut bytes = [0u8; 4096];
        let mut received = 0;
        loop {
            match socket.read(&mut bytes).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    received += n;
                    assert!(received < 64 * 1024);
                }
            }
        }
    })
    .await
    .expect("cancelled or expired handshake retained its TCP socket");
}

#[tokio::test]
async fn untrusted_wss_host_path_port_and_peer_are_denied_before_socket_io() {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let peer = PeerId::random();
    let authority = HttpsAuthority::new(opts());
    let allowed = route("localhost", port, "/me55/transport/v1", peer);
    authority.authorize_explicit(&allowed).unwrap();
    let mut transport = transport(authority);
    let other_peer = PeerId::random();
    let wrong = [
        route("untrusted.invalid", port, "/me55/transport/v1", peer),
        route("localhost", port, "/other", peer),
        route(
            "localhost",
            if port == u16::MAX { port - 1 } else { port + 1 },
            "/me55/transport/v1",
            peer,
        ),
        route("localhost", port, "/me55/transport/v1", other_peer),
        route("localhost", port, "/me55/transport/v1", other_peer)
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(peer)),
    ];
    for address in wrong {
        assert!(
            transport.dial(address.clone()).is_err(),
            "untrusted implicit candidate was admitted: {address}"
        );
        assert!(transport.dial_as_listener(address).is_err());
    }
    let mut no_peer = allowed;
    no_peer.pop();
    assert!(transport.dial(no_peer).is_err());
    assert!(
        timeout(Duration::from_millis(200), socket.accept())
            .await
            .is_err(),
        "denied candidate opened a TCP socket"
    );
}

#[tokio::test]
async fn signed_expiry_cancels_a_real_pending_tls_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = route(
        "localhost",
        listener.local_addr().unwrap().port(),
        "/me55/transport/v1",
        PeerId::random(),
    );
    let authority = HttpsAuthority::new(opts());
    authority
        .replace_signed(&[address.clone()], unix_now() + 2)
        .unwrap();
    let mut transport = transport(authority);
    let dial = transport.dial(address).unwrap();
    let server = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_tls_hello(&mut socket).await;
        // Deliberately leave TLS pending; expiry must close it before the 30s dial budget.
        expect_closed(socket).await;
    };
    let (result, ()) = timeout(Duration::from_secs(6), async { tokio::join!(dial, server) })
        .await
        .unwrap();
    let error = result
        .err()
        .expect("unsigned peer unexpectedly completed handshake");
    assert!(permission_denied(&error), "{error:?}");
    assert!(error.to_string().contains("expired"));
}

#[tokio::test]
async fn signed_revocation_cancels_a_real_pending_tls_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = route(
        "localhost",
        listener.local_addr().unwrap().port(),
        "/me55/transport/v1",
        PeerId::random(),
    );
    let authority = HttpsAuthority::new(opts());
    authority
        .replace_signed(&[address.clone()], unix_now() + 60)
        .unwrap();
    let mut transport = transport(authority.clone());
    let dial = transport.dial(address).unwrap();
    let server = async {
        let (mut socket, _) = listener.accept().await.unwrap();
        read_tls_hello(&mut socket).await;
        authority.replace_signed(&[], unix_now() + 60).unwrap();
        expect_closed(socket).await;
    };
    let (result, ()) = timeout(Duration::from_secs(6), async { tokio::join!(dial, server) })
        .await
        .unwrap();
    let error = result.err().expect("revoked handshake succeeded");
    assert!(permission_denied(&error), "{error:?}");
}

#[tokio::test]
async fn caller_cancellation_drops_a_real_pending_tls_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = route(
        "localhost",
        listener.local_addr().unwrap().port(),
        "/me55/transport/v1",
        PeerId::random(),
    );
    let authority = HttpsAuthority::new(opts());
    authority.authorize_explicit(&address).unwrap();
    let mut transport = transport(authority);
    let pending = tokio::spawn(transport.dial(address).unwrap());
    let (mut socket, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    read_tls_hello(&mut socket).await;
    pending.abort();
    assert!(matches!(pending.await, Err(error) if error.is_cancelled()));
    // An idle server need not send even one TLS response to release the client.
    expect_closed(socket).await;
}
