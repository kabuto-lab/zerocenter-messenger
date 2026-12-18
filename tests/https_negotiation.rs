//! HC10: actual sockets prove bounded upgrades, pre-dial refusal and cancellation.
#![cfg(feature = "https-transport")]
use futures::{FutureExt, StreamExt};
use libp2p::{
    core::{
        muxing::StreamMuxerBox,
        transport::{Boxed, ListenerId},
    },
    identity::Keypair,
    multiaddr::Protocol,
    websocket, Multiaddr, PeerId, Transport,
};
use std::time::Duration;
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};
use ME55_messenger::network::{
    admission::AdmitOpts,
    https_transport::{
        build_wss_noise_yamux, build_wss_relay_noise_yamux, tls_client_with_anchor, tls_server,
        DEFAULT_WSS_PATH,
    },
};

type Stack = Boxed<(PeerId, StreamMuxerBox)>;
fn origin(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Wss(DEFAULT_WSS_PATH.into()))
}
fn listener(tls: bool) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([127, 0, 0, 1].into()))
        .with(Protocol::Tcp(0))
        .with(if tls {
            Protocol::Wss(DEFAULT_WSS_PATH.into())
        } else {
            Protocol::Ws(DEFAULT_WSS_PATH.into())
        })
}
async fn bound(server: &mut Stack) -> u16 {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(addr) = server.next().await.unwrap().into_new_address() {
                break addr
                    .iter()
                    .find_map(|p| {
                        if let Protocol::Tcp(p) = p {
                            Some(p)
                        } else {
                            None
                        }
                    })
                    .unwrap();
            }
        }
    })
    .await
    .unwrap()
}
// Intentionally return the unpolled handshake: the quota test must collect
// eight futures that own permits before driving or cancelling any of them.
#[allow(clippy::async_yields_async)]
async fn upgrade(server: &mut Stack) -> <Stack as Transport>::ListenerUpgrade {
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some((upgrade, _)) = server.next().await.unwrap().into_incoming() {
                break upgrade;
            }
        }
    })
    .await
    .unwrap()
}
fn configs() -> (websocket::tls::Config, websocket::tls::Config) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let leaf = websocket::tls::Certificate::new(cert.cert.der().to_vec());
    let client = tls_client_with_anchor(&leaf).unwrap();
    let server = tls_server(
        websocket::tls::PrivateKey::new(cert.key_pair.serialize_der()),
        vec![leaf],
    )
    .unwrap();
    (client, server)
}

#[tokio::test]
async fn eight_actual_cold_handshakes_ninth_has_no_socket_then_cancel_recovers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin(listener.local_addr().unwrap().port());
    let mut client = build_wss_noise_yamux(
        &Keypair::generate_ed25519(),
        websocket::tls::Config::client(),
    )
    .unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    for _ in 0..8 {
        jobs.spawn(client.dial(address.clone()).unwrap());
    }
    let mut sockets = Vec::new();
    for _ in 0..8 {
        let (mut stream, _) = timeout(Duration::from_secs(3), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let first = timeout(Duration::from_secs(3), stream.read_u8())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            first, 22,
            "each accepted socket starts a real TLS handshake"
        );
        sockets.push(stream);
    }
    assert!(
        client.dial(address.clone()).is_err(),
        "ninth pending dial accepted"
    );
    assert!(
        timeout(Duration::from_millis(150), listener.accept())
            .await
            .is_err(),
        "denied dial opened a socket"
    );
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
    // Cancellation closes every remote socket, with bounded reads of remaining
    // ClientHello bytes; no detached task may retain a handshake or its permit.
    for socket in sockets {
        let mut bytes = Vec::new();
        let result = timeout(
            Duration::from_secs(2),
            socket.take(16 * 1024).read_to_end(&mut bytes),
        )
        .await
        .unwrap();
        assert!(
            result.is_ok() || result.unwrap_err().kind() == std::io::ErrorKind::ConnectionReset
        );
        assert!(bytes.len() < 16 * 1024);
    }
    jobs.spawn(client.dial(address).unwrap());
    let (mut recovered, _) = timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), recovered.read_u8())
            .await
            .unwrap()
            .unwrap(),
        22
    );
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
}

#[tokio::test]
async fn incoming_ws_backend_and_wss_upgrades_share_eight_slot_bound() {
    for tls in [false, true] {
        let (_, config) = configs();
        let mut server = build_wss_noise_yamux(&Keypair::generate_ed25519(), config).unwrap();
        server.listen_on(ListenerId::next(), listener(tls)).unwrap();
        let port = bound(&mut server).await;
        let mut sockets = Vec::new();
        let mut pending = Vec::new();
        for _ in 0..8 {
            sockets.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
            pending.push(upgrade(&mut server).await);
        }
        let mut refused = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        assert!(timeout(Duration::from_secs(1), upgrade(&mut server).await)
            .await
            .unwrap()
            .is_err());
        let closed = timeout(Duration::from_secs(1), refused.read_u8())
            .await
            .unwrap();
        assert!(closed.is_err(), "refused upgrade retained open socket");
        drop(pending.pop());
        let recovered = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut accepted = upgrade(&mut server).await;
        assert!(
            accepted.as_mut().now_or_never().is_none(),
            "freed upgrade slot was not reusable"
        );
        drop((pending, sockets, accepted, recovered, refused, server));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seven_pending_inner_circuits_leave_room_for_authenticated_outer_carrier() {
    // Budget reservation is enforced at dial() before any socket I/O. Full Noise
    // over a bare OrTransport (no Swarm poll loop) is covered by Swarm fixtures
    // in https_circuit / https_application; this test locks the dial-time reserve.
    let (client_tls, _) = configs();
    let relay_peer = Keypair::generate_ed25519().public().to_peer_id();
    let hop = origin(443).with(Protocol::P2p(relay_peer));
    let (mut client, _paired_behaviour) = build_wss_relay_noise_yamux(
        &Keypair::generate_ed25519(),
        client_tls,
        AdmitOpts {
            allow_non_443: true,
            privileged_ingress: false,
        },
    )
    .unwrap();
    let circuit = hop.clone().with(Protocol::P2pCircuit).with(Protocol::P2p(
        Keypair::generate_ed25519().public().to_peer_id(),
    ));
    let mut pending = Vec::new();
    for _ in 0..7 {
        pending.push(client.dial(circuit.clone()).unwrap());
    }
    assert!(
        client.dial(circuit.clone()).is_err(),
        "eighth inner circuit took the outer carrier reserve"
    );
    let outer = client
        .dial(hop)
        .expect("inner circuits exhausted outer carrier reserve");
    // Denied dials must not consume the reserved outer future.
    drop(outer);
    drop(pending);
    assert!(
        client.dial(circuit).is_ok(),
        "cancelled inner slots retained"
    );
}
