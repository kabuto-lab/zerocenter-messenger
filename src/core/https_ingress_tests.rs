use super::*;
use crate::crypto::keyring::DekSource;
use libp2p::multiaddr::Protocol;

fn ingress_config(peer: PeerId) -> Config {
    Config {
        enable_relay_server: true,
        use_default_bootstraps: false,
        https_ingress_listen: Some("/ip4/127.0.0.1/tcp/4101/ws".into()),
        https_external_addrs: vec![format!("/dns4/relay.example.test/tcp/443/wss/p2p/{peer}")],
        transport_policy: crate::network::TransportPolicy::HttpsOnly,
        ..Config::default()
    }
}

#[test]
fn ingress_validation_binds_public_address_to_own_identity() {
    let peer = PeerId::random();
    let mut config = ingress_config(peer);
    assert!(P2PNode::validate_https_ingress_identity(&config, peer)
        .unwrap()
        .is_some());
    assert!(P2PNode::validate_https_ingress_identity(&config, PeerId::random()).is_err());
    for invalid in [
        "/ip4/0.0.0.0/tcp/4101/ws",
        "/ip4/127.0.0.1/tcp/4101",
        "/ip4/127.0.0.1/tcp/0/ws",
        "/dns4/localhost/tcp/4101/ws",
    ] {
        config.https_ingress_listen = Some(invalid.into());
        assert!(P2PNode::validate_https_ingress_identity(&config, peer).is_err());
    }
    config = ingress_config(peer);
    config.https_external_addrs = vec![format!("/ip4/127.0.0.1/tcp/4001/p2p/{peer}")];
    assert!(P2PNode::validate_https_ingress_identity(&config, peer).is_err());
}

#[test]
fn ingress_public_raw_listener_excludes_private_and_special_ranges() {
    for address in [
        "/ip4/45.9.40.37/tcp/4001",
        "/ip4/46.21.250.147/tcp/4001",
        "/ip6/2606:4700:4700::1111/tcp/4001",
        "/ip6/2a00:1450::1/tcp/4001",
    ] {
        assert!(
            P2PNode::public_raw_listener(&address.parse().unwrap()),
            "{address}"
        );
    }
    for address in [
        "/ip4/0.0.0.0/tcp/4001",
        "/ip4/127.0.0.1/tcp/4001",
        "/ip4/10.1.2.3/tcp/4001",
        "/ip4/172.16.0.1/tcp/4001",
        "/ip4/192.168.1.1/tcp/4001",
        "/ip4/169.254.1.1/tcp/4001",
        "/ip4/100.64.0.1/tcp/4001",
        "/ip4/100.127.255.254/tcp/4001",
        "/ip4/192.0.0.1/tcp/4001",
        "/ip4/192.0.2.1/tcp/4001",
        "/ip4/198.51.100.1/tcp/4001",
        "/ip4/203.0.113.1/tcp/4001",
        "/ip4/198.18.0.1/tcp/4001",
        "/ip4/192.88.99.1/tcp/4001",
        "/ip4/224.0.0.1/tcp/4001",
        "/ip4/240.0.0.1/tcp/4001",
        "/ip4/255.255.255.255/tcp/4001",
        "/ip4/45.9.40.37/tcp/0",
        "/ip4/45.9.40.37/tcp/4001/ws",
        "/ip4/45.9.40.37/tcp/4001/wss",
        "/dns4/relay.example.test/tcp/4001",
        "/ip6/::/tcp/4001",
        "/ip6/::1/tcp/4001",
        "/ip6/::ffff:45.9.40.37/tcp/4001",
        "/ip6/fd00::1/tcp/4001",
        "/ip6/fe80::1/tcp/4001",
        "/ip6/ff02::1/tcp/4001",
        "/ip6/2001:db8::1/tcp/4001",
        "/ip6/3fff::1/tcp/4001",
        "/ip6/2001:2::1/tcp/4001",
        "/ip6/2002::1/tcp/4001",
    ] {
        assert!(
            !P2PNode::public_raw_listener(&address.parse().unwrap()),
            "{address}"
        );
    }
}

#[test]
fn ingress_lab_wss_publication_requires_explicit_lab_server_and_exact_loopback() {
    let peer = PeerId::random();
    let mut config = Config {
        transport_policy: crate::network::TransportPolicy::HttpsOnly,
        https_lab_ports: true,
        https_lab_server_cert_key: Some((Vec::new(), Vec::new())),
        enable_relay_server: true,
        ..Config::default()
    };
    let backend = Multiaddr::empty()
        .with(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(12345))
        .with(Protocol::Wss("/me55/transport/v1".into()));
    let expected = Multiaddr::empty()
        .with(Protocol::Dns4("localhost".into()))
        .with(Protocol::Tcp(12345))
        .with(Protocol::Wss("/me55/transport/v1".into()))
        .with(Protocol::P2p(peer));
    assert_eq!(
        P2PNode::lab_wss_public_address(&config, peer, &backend),
        Some(expected)
    );
    for invalid in [
        "/ip4/127.0.0.1/tcp/12345",
        "/ip4/127.0.0.1/tcp/12345/ws",
        "/ip4/0.0.0.0/tcp/12345/wss",
        "/ip4/127.0.0.1/tcp/0/wss",
        "/ip4/45.9.40.37/tcp/12345/wss",
    ] {
        assert!(
            P2PNode::lab_wss_public_address(&config, peer, &invalid.parse().unwrap()).is_none()
        );
    }
    config.https_ingress_listen = Some("/ip4/127.0.0.1/tcp/4101/ws".into());
    assert!(P2PNode::lab_wss_public_address(&config, peer, &backend).is_none());
    config.https_ingress_listen = None;
    config.https_lab_ports = false;
    assert!(P2PNode::lab_wss_public_address(&config, peer, &backend).is_none());
    config.https_lab_ports = true;
    config.https_lab_server_cert_key = None;
    assert!(P2PNode::lab_wss_public_address(&config, peer, &backend).is_none());
}

#[tokio::test]
async fn strict_ingress_has_only_ws_backend_and_rejects_raw_below_swarm() {
    let identity = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut config = ingress_config(identity.peer_id());
    config.data_dir = dir.path().to_path_buf();
    config.https_ingress_listen = Some(format!("/ip4/127.0.0.1/tcp/{port}/ws"));
    let lock = ProfileLock::acquire(&config.data_dir).unwrap();
    let mut node = P2PNode::new(config, identity, [0; 32], DekSource::Ephemeral, lock)
        .await
        .unwrap();
    node.start().await.unwrap();
    let mut swarm = node.swarm.take().unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } =
                swarm.select_next_some().await
            {
                assert_eq!(address.iter().last(), Some(Protocol::Ws("/".into())));
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(swarm.listeners().count(), 1);
    assert!(swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .is_err());
    swarm
        .dial("/ip4/127.0.0.1/tcp/4001".parse::<Multiaddr>().unwrap())
        .unwrap();
    swarm
        .dial(
            format!(
                "/ip4/127.0.0.1/tcp/4001/p2p/{}/p2p-circuit/p2p/{}",
                PeerId::random(),
                PeerId::random()
            )
            .parse::<Multiaddr>()
            .unwrap(),
        )
        .unwrap();
    // Swarm queues transport admission errors as outgoing-connection events.
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut refused = 0;
        while refused < 2 {
            match swarm.select_next_some().await {
                libp2p::swarm::SwarmEvent::OutgoingConnectionError { error, .. } => {
                    assert!(matches!(error, libp2p::swarm::DialError::Transport(_)));
                    refused += 1;
                }
                libp2p::swarm::SwarmEvent::ConnectionEstablished { .. } => {
                    panic!("strict transport must not establish either raw route")
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap();
}
