//! F02: dual Legacy/WSS reservation advertisements and a real raw-only circuit.
//! Every socket is loopback. Public addresses below are synthetic payload only:
//! the test never dials or resolves either advertised public route.
#![cfg(feature = "https-transport")]

use futures::StreamExt;
use libp2p::{
    core::{muxing::StreamMuxerBox, transport::Boxed, upgrade::Version, Transport},
    identity::Keypair,
    multiaddr::Protocol,
    noise, relay,
    swarm::SwarmEvent,
    tcp, websocket, yamux, Multiaddr, PeerId, Swarm, SwarmBuilder,
};
use std::{collections::HashSet, net::Ipv4Addr, time::Duration};
use ME55_messenger::{network::Behaviour, Identity};

const PATH: &str = "/me55/transport/v1";

fn ws_transport(key: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    let mut websocket = websocket::WsConfig::new(tcp::tokio::Transport::new(
        tcp::Config::default().nodelay(true),
    ));
    websocket.set_max_data_size(1024 * 1024);
    websocket.set_max_redirects(0);
    websocket
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(key).unwrap())
        .multiplex(yamux::Config::default())
        .timeout(Duration::from_secs(15))
        .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
        .boxed()
}

fn raw_client() -> Swarm<relay::client::Behaviour> {
    SwarmBuilder::with_existing_identity(Keypair::generate_ed25519())
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, relay_client| relay_client)
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

#[tokio::test]
async fn legacy_ingress_reservation_contains_public_raw_and_wss_without_backend() {
    let identity = Identity::generate();
    let peer = identity.peer_id();
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let backend = Multiaddr::empty()
        .with(Protocol::Ip4(Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(probe.local_addr().unwrap().port()))
        .with(Protocol::Ws(PATH.into()));
    let configured = backend.clone();
    let mut server = SwarmBuilder::with_existing_identity(identity.keypair().clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_other_transport(|key| Ok(ws_transport(key)))
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(move |_, relay_client| {
            Behaviour::new(&identity, relay_client, true, true, true)?
                .with_loopback_ingress_quotas(peer, &configured)
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    drop(probe);
    server.listen_on(backend.clone()).unwrap();
    server
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    let local_raw = tokio::time::timeout(Duration::from_secs(10), async {
        let mut raw = None;
        let mut ws_ready = false;
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                if address == backend {
                    ws_ready = true;
                } else {
                    raw = Some(address);
                }
                if ws_ready && raw.is_some() {
                    return raw.unwrap();
                }
            }
        }
    })
    .await
    .unwrap();

    // Represent the public raw bind admitted by the production classifier and
    // the operator-configured WSS origin. No public socket is opened by this test.
    let public_raw: Multiaddr = format!("/ip4/45.9.40.37/tcp/4001/p2p/{peer}")
        .parse()
        .unwrap();
    let public_wss = Multiaddr::empty()
        .with(Protocol::Dns4("relay.example.test".into()))
        .with(Protocol::Tcp(443))
        .with(Protocol::Wss(PATH.into()))
        .with(Protocol::P2p(peer));
    server.add_external_address(public_raw.clone());
    server.add_external_address(public_wss.clone());
    let expected: HashSet<_> = [public_raw, public_wss].into_iter().collect();
    assert_eq!(
        server.external_addresses().cloned().collect::<HashSet<_>>(),
        expected
    );
    assert!(!server
        .external_addresses()
        .any(|address| address == &backend));

    // This receiver has raw TCP plus relay transport only, like a pre-WSS build.
    let mut bob = raw_client();
    let bob_peer = *bob.local_peer_id();
    let relay_route = local_raw.with(Protocol::P2p(peer));
    bob.listen_on(relay_route.clone().with(Protocol::P2pCircuit))
        .unwrap();
    let expected_circuits: HashSet<_> = expected
        .iter()
        .cloned()
        .map(|address| {
            address
                .with(Protocol::P2pCircuit)
                .with(Protocol::P2p(bob_peer))
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut advertised = HashSet::new();
        let mut accepted = false;
        while advertised.len() < 2 || !accepted {
            tokio::select! {
                _ = server.select_next_some() => {}
                event = bob.select_next_some() => match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        assert!(expected_circuits.contains(&address), "unexpected backend/private reservation address: {address}");
                        advertised.insert(address);
                    }
                    SwarmEvent::Behaviour(relay::client::Event::ReservationReqAccepted { .. }) => accepted = true,
                    SwarmEvent::OutgoingConnectionError { error, .. } => panic!("reservation failed: {error}"),
                    _ => {}
                }
            }
        }
        assert_eq!(advertised, expected_circuits);
    }).await.expect("raw-only client did not receive both reservation routes");

    // Independently prove the preserved raw listener serves a real relayed
    // Noise/Yamux connection. The dial is the actual loopback route, not payload.
    let mut alice = raw_client();
    let alice_peer = *alice.local_peer_id();
    alice
        .dial(
            relay_route
                .with(Protocol::P2pCircuit)
                .with(Protocol::P2p(bob_peer)),
        )
        .unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut alice_connected = false;
        let mut bob_connected = false;
        while !alice_connected || !bob_connected {
            tokio::select! {
                _ = server.select_next_some() => {}
                event = alice.select_next_some() => match event {
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } if peer_id == bob_peer => {
                        assert!(endpoint.is_relayed()); alice_connected = true;
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => panic!("raw circuit failed: {error}"),
                    _ => {}
                },
                event = bob.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } = event {
                        if peer_id == alice_peer { assert!(endpoint.is_relayed()); bob_connected = true; }
                    }
                }
            }
        }
    }).await.expect("raw-only clients could not establish the relay circuit");
    eprintln!("F02 PASS: actual reservation carries public raw + WSS, no loopback backend; raw-only clients establish a local relay circuit");
}
