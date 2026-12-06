//! F02: bounded real relay reservations on the explicit loopback WS backend.
//! This is a local quota test, not evidence of public TLS/nginx availability.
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
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
use ME55_messenger::{
    network::{Behaviour, BehaviourEvent},
    Identity,
};

const PATH: &str = "/me55/transport/v1";

fn ws_transport(key: &Keypair) -> Boxed<(PeerId, StreamMuxerBox)> {
    websocket::WsConfig::new(tcp::tokio::Transport::new(
        tcp::Config::default().nodelay(true),
    ))
    .upgrade(Version::V1Lazy)
    .authenticate(noise::Config::new(key).unwrap())
    .multiplex(yamux::Config::default())
    .timeout(Duration::from_secs(15))
    .map(|(peer, muxer), _| (peer, StreamMuxerBox::new(muxer)))
    .boxed()
}

enum Event {
    Accepted(PeerId),
    Denied(PeerId),
    Ready(usize),
    Failed(String),
}

#[derive(Default)]
struct Results {
    accepted: Vec<PeerId>,
    denied: Vec<PeerId>,
    ready: HashSet<usize>,
}

impl Results {
    async fn until(
        &mut self,
        rx: &mut mpsc::Receiver<Event>,
        accepts: usize,
        denies: usize,
        ready: usize,
    ) {
        timeout(Duration::from_secs(45), async {
            while self.accepted.len() < accepts
                || self.denied.len() < denies
                || self.ready.len() < ready
            {
                match rx.recv().await.expect("relay event channel ended") {
                    Event::Accepted(peer) => self.accepted.push(peer),
                    Event::Denied(peer) => self.denied.push(peer),
                    Event::Ready(index) => {
                        self.ready.insert(index);
                    }
                    Event::Failed(error) => panic!("local quota transport failed: {error}"),
                }
                assert!(
                    self.accepted.len() <= accepts,
                    "unexpected reservation acceptance"
                );
                assert!(self.denied.len() <= denies, "unexpected reservation denial");
            }
        })
        .await
        .expect("bounded local reservation batch did not finish");
        assert_eq!(self.accepted.len(), accepts);
        assert_eq!(self.denied.len(), denies);
        assert_eq!(self.ready.len(), ready);
    }
}

#[derive(Default)]
struct Tasks(Vec<JoinHandle<()>>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

fn start_client(
    tasks: &mut Tasks,
    key: Keypair,
    relay_address: Multiaddr,
    index: usize,
    events: mpsc::Sender<Event>,
) {
    let mut client: Swarm<relay::client::Behaviour> = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_other_transport(|key| Ok(ws_transport(key)))
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, relay_client| relay_client)
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(90)))
        .build();
    client
        .listen_on(relay_address.with(Protocol::P2pCircuit))
        .unwrap();
    tasks.0.push(tokio::spawn(async move {
        loop {
            let event = match client.select_next_some().await {
                SwarmEvent::Behaviour(relay::client::Event::ReservationReqAccepted { .. }) => {
                    Some(Event::Ready(index))
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    Some(Event::Failed(error.to_string()))
                }
                _ => None,
            };
            if let Some(event) = event {
                if events.send(event).await.is_err() {
                    return;
                }
            }
        }
    }));
}

async fn quota_scenario(ingress_enabled: bool) {
    let identity = Identity::generate();
    let server_peer = identity.peer_id();
    // Select a free loopback port; no public addresses or sockets are involved.
    let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = probe.local_addr().unwrap().port();
    let listen = Multiaddr::empty()
        .with(Protocol::Ip4(Ipv4Addr::LOCALHOST))
        .with(Protocol::Tcp(port))
        .with(Protocol::Ws(PATH.into()));
    let configured = listen.clone();
    let mut server = SwarmBuilder::with_existing_identity(identity.keypair().clone())
        .with_tokio()
        .with_other_transport(|key| Ok(ws_transport(key)))
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(move |_, relay_client| {
            let behaviour = Behaviour::new(&identity, relay_client, true, true, true)?;
            if ingress_enabled {
                behaviour.with_loopback_ingress_quotas(server_peer, &configured)
            } else {
                Ok(behaviour)
            }
        })
        .unwrap()
        .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(90)))
        .build();
    drop(probe);
    server.listen_on(listen.clone()).unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                assert_eq!(address, listen);
                break;
            }
        }
    })
    .await
    .unwrap();
    // Explicit lab-only advertised route is needed for accepted reservations.
    // Production ingress advertisement is checked separately in https_ingress.
    server.add_external_address(listen.clone());
    let relay_address = listen.with(Protocol::P2p(server_peer));
    let (events, mut rx) = mpsc::channel(512);
    let mut tasks = Tasks::default();
    let server_events = events.clone();
    tasks.0.push(tokio::spawn(async move {
        loop {
            let event = match server.select_next_some().await {
                SwarmEvent::Behaviour(BehaviourEvent::RelayServer(
                    relay::Event::ReservationReqAccepted {
                        src_peer_id,
                        renewed: false,
                    },
                )) => Some(Event::Accepted(src_peer_id)),
                SwarmEvent::Behaviour(BehaviourEvent::RelayServer(
                    relay::Event::ReservationReqDenied { src_peer_id },
                )) => Some(Event::Denied(src_peer_id)),
                SwarmEvent::IncomingConnectionError { error, .. } => {
                    Some(Event::Failed(error.to_string()))
                }
                _ => None,
            };
            if let Some(event) = event {
                if server_events.send(event).await.is_err() {
                    return;
                }
            }
        }
    }));
    let batch_start = std::time::Instant::now();
    for index in 0..61 {
        start_client(
            &mut tasks,
            Keypair::generate_ed25519(),
            relay_address.clone(),
            index,
            events.clone(),
        );
    }
    let mut result = Results::default();
    if !ingress_enabled {
        result.until(&mut rx, 60, 1, 60).await;
        assert!(
            batch_start.elapsed() < Duration::from_secs(60),
            "baseline crossed token-refill interval"
        );
        eprintln!("loopback IP aggregation: 61 identities, 60 reservations accepted, 1 denied");
        return;
    }
    result.until(&mut rx, 61, 0, 61).await;
    assert!(batch_start.elapsed() < Duration::from_secs(60));

    // Three separate sockets authenticated as one identity: the third must be
    // refused by the unchanged per-peer concurrent reservation limit.
    let noisy = Keypair::generate_ed25519();
    let noisy_peer = noisy.public().to_peer_id();
    for index in 61..64 {
        start_client(
            &mut tasks,
            noisy.clone(),
            relay_address.clone(),
            index,
            events.clone(),
        );
    }
    result.until(&mut rx, 63, 1, 63).await;
    assert_eq!(result.denied, vec![noisy_peer]);
    assert_eq!(
        result
            .accepted
            .iter()
            .filter(|peer| **peer == noisy_peer)
            .count(),
        2
    );

    start_client(
        &mut tasks,
        Keypair::generate_ed25519(),
        relay_address,
        64,
        events,
    );
    result.until(&mut rx, 64, 1, 64).await;
    assert!(
        result.ready.contains(&64),
        "independent client must survive noisy peer denial"
    );
    eprintln!("explicit ingress: 61 identities accepted; noisy peer 2 accepted/1 denied; independent client accepted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_ingress_avoids_ip_aggregation_but_preserves_peer_reservation_quota() {
    quota_scenario(false).await;
    quota_scenario(true).await;
}
