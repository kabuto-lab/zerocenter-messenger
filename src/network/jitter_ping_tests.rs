use super::*;
use libp2p::core::{transport::MemoryTransport, upgrade::Version};
use libp2p::swarm::{Swarm, SwarmEvent};
use libp2p::{identity::Keypair, noise, ping, yamux, Transport};
use std::time::Instant;

fn swarm<B: NetworkBehaviour>(behaviour: B) -> Swarm<B> {
    let key = Keypair::generate_ed25519();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    Swarm::new(
        transport,
        behaviour,
        key.public().to_peer_id(),
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60)),
    )
}

async fn connect<A: NetworkBehaviour, B: NetworkBehaviour>(a: &mut Swarm<A>, b: &mut Swarm<B>) {
    a.listen_on("/memory/0".parse().unwrap()).unwrap();
    let address = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = a.select_next_some().await {
            break address;
        }
    };
    b.dial(address).unwrap();
}

/// Released clients and relays run `libp2p::ping`: both sides must be content.
#[tokio::test]
async fn talks_to_the_libp2p_ping_in_both_directions_at_random_moments() {
    let (min, max) = (Duration::from_millis(40), Duration::from_millis(160));
    let mut ours = swarm(Behaviour::with_pause(min, max));
    let mut theirs = swarm(ping::Behaviour::new(
        ping::Config::new().with_interval(Duration::from_millis(50)),
    ));
    connect(&mut ours, &mut theirs).await;
    let (mut our_times, mut answered) = (Vec::new(), 0);
    tokio::time::timeout(Duration::from_secs(20), async {
        while our_times.len() < 25 || answered < 5 {
            tokio::select! {
                event = ours.select_next_some() => {
                    if let SwarmEvent::Behaviour(event) = event {
                        event.result.unwrap();
                        our_times.push(Instant::now());
                    }
                }
                event = theirs.select_next_some() => {
                    if let SwarmEvent::Behaviour(event) = event {
                        event.result.unwrap();
                        answered += 1;
                    }
                }
            }
        }
    })
    .await
    .unwrap();
    let pauses: Vec<_> = our_times.windows(2).map(|w| w[1] - w[0]).collect();
    let (short, long) = (pauses.iter().min().unwrap(), pauses.iter().max().unwrap());
    assert!(*short >= min - Duration::from_millis(15), "{pauses:?}");
    assert!(*long > *short + (max - min) / 3, "not random: {pauses:?}");
}

#[tokio::test]
async fn a_peer_without_ping_is_reported_once_and_keeps_the_connection() {
    let mut ours = swarm(Behaviour::with_pause(Duration::ZERO, Duration::ZERO));
    let mut theirs = swarm(libp2p::swarm::dummy::Behaviour);
    connect(&mut ours, &mut theirs).await;
    let (mut reports, mut closed) = (0, false);
    let _ = tokio::time::timeout(Duration::from_millis(700), async {
        loop {
            tokio::select! {
                event = ours.select_next_some() => match event {
                    SwarmEvent::Behaviour(event) => {
                        assert!(matches!(event.result, Err(Failure::Unsupported)));
                        reports += 1;
                    }
                    SwarmEvent::ConnectionClosed { .. } => closed = true,
                    _ => {}
                },
                _ = theirs.select_next_some() => {}
            }
        }
    })
    .await;
    assert_eq!((reports, closed), (1, false));
}

#[test]
fn pauses_stay_below_the_strictest_nat_timeout() {
    assert!(PAUSE_MIN < PAUSE_MAX && PAUSE_MAX < Duration::from_secs(30));
}
