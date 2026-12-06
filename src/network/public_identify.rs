//! Keep reverse-proxy backend listeners out of Identify advertisements.
//!
//! libp2p-identify combines every listen address with confirmed external
//! addresses. A proxy backend is never a remotely dialable address, so explicit
//! ingress nodes feed Identify only their confirmed public address set.
use libp2p::core::Endpoint;
use libp2p::identify;
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use std::task::{Context, Poll};

pub struct PublicIdentify {
    inner: identify::Behaviour,
    hide_listens: bool,
}

impl PublicIdentify {
    pub fn new(inner: identify::Behaviour) -> Self {
        Self {
            inner,
            hide_listens: false,
        }
    }

    /// Call before polling the swarm, before any listen-address event is seen.
    pub fn hide_listen_addresses(&mut self) {
        self.hide_listens = true;
    }
}

impl NetworkBehaviour for PublicIdentify {
    type ConnectionHandler = <identify::Behaviour as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = identify::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner
            .handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        address: &Multiaddr,
        role: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_outbound_connection(id, peer, address, role)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        if self.hide_listens
            && matches!(
                event,
                FromSwarm::NewListenAddr(_) | FromSwarm::ExpiredListenAddr(_)
            )
        {
            return;
        }
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use libp2p::{identity, noise, tcp, yamux, Swarm, SwarmBuilder};
    use std::time::Duration;

    fn swarm(hide_listens: bool) -> Swarm<PublicIdentify> {
        SwarmBuilder::with_existing_identity(identity::Keypair::generate_ed25519())
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| {
                let mut identify = PublicIdentify::new(identify::Behaviour::new(
                    identify::Config::new("/ME55/identify-ingress-test".into(), key.public())
                        .with_interval(Duration::from_millis(100)),
                ));
                if hide_listens {
                    identify.hide_listen_addresses();
                }
                identify
            })
            .unwrap()
            .with_swarm_config(|config| {
                config.with_idle_connection_timeout(Duration::from_secs(30))
            })
            .build()
    }

    async fn received_addresses(
        server: &mut Swarm<PublicIdentify>,
        client: &mut Swarm<PublicIdentify>,
        expected: &[Multiaddr],
    ) {
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                tokio::select! {
                    _ = server.select_next_some() => {}
                    event = client.select_next_some() => {
                        if let libp2p::swarm::SwarmEvent::Behaviour(identify::Event::Received { peer_id, info }) = event {
                            assert_eq!(peer_id, *server.local_peer_id());
                            // A loopback listen address must never be advertised, even
                            // while waiting for a later periodic Identify update.
                            assert!(info.listen_addrs.iter().all(|address| address.iter().all(|part| {
                                !matches!(part, libp2p::multiaddr::Protocol::Ip4(_) | libp2p::multiaddr::Protocol::Ip6(_))
                            })));
                            if info.listen_addrs == expected { return; }
                        }
                    }
                }
            }
        }).await.expect("public Identify address update did not arrive");
    }

    #[tokio::test]
    async fn ingress_identify_advertises_only_public_routes_and_withdraws_them() {
        let mut server = swarm(true);
        let mut client = swarm(false);
        server
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let bound = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let libp2p::swarm::SwarmEvent::NewListenAddr { address, .. } =
                    server.select_next_some().await
                {
                    break address;
                }
            }
        })
        .await
        .unwrap();
        let public: Multiaddr = format!(
            "/dns4/relay.example.test/tcp/443/wss/p2p/{}",
            server.local_peer_id()
        )
        .parse()
        .unwrap();
        server.add_external_address(public.clone());
        client
            .dial(bound.with(libp2p::multiaddr::Protocol::P2p(*server.local_peer_id())))
            .unwrap();
        received_addresses(&mut server, &mut client, &[public.clone()]).await;
        server.remove_external_address(&public);
        received_addresses(&mut server, &mut client, &[]).await;
        assert_eq!(
            server.listeners().count(),
            1,
            "listener remains alive while its public advertisement is withdrawn"
        );
    }
}
