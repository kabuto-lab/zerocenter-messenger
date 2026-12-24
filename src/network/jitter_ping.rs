//! `/ipfs/ping/1.0.0` with a random pause before every ping instead of the exact
//! 15 s of `libp2p::ping`, whose handler takes one fixed interval. The wire is the
//! same: 32 random bytes and their echo on one long-lived stream per direction.
use futures::future::BoxFuture;
use futures::prelude::*;
use libp2p::core::upgrade::ReadyUpgrade;
use libp2p::core::Endpoint;
use libp2p::ping::{Failure, PROTOCOL_NAME};
use libp2p::swarm::handler::{
    ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound,
};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm,
    NetworkBehaviour, Stream, StreamProtocol, StreamUpgradeError, SubstreamProtocol, THandler,
    THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use rand::Rng;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

/// Below the 30 s after which the strictest mobile networks forget a connection.
pub const PAUSE_MIN: Duration = Duration::from_secs(10);
pub const PAUSE_MAX: Duration = Duration::from_secs(25);
const TIMEOUT: Duration = Duration::from_secs(20);
const SIZE: usize = 32;

#[derive(Debug)]
pub struct Event {
    pub peer: PeerId,
    pub result: Result<(), Failure>,
}

pub struct Behaviour {
    pause: (Duration, Duration),
    events: VecDeque<Event>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self::with_pause(PAUSE_MIN, PAUSE_MAX)
    }
}

impl Behaviour {
    pub(crate) fn with_pause(min: Duration, max: Duration) -> Self {
        Self {
            pause: (min, max),
            events: VecDeque::new(),
        }
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(Handler::new(self.pause))
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(Handler::new(self.pause))
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        _: ConnectionId,
        result: THandlerOutEvent<Self>,
    ) {
        self.events.push_back(Event { peer, result });
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        match self.events.pop_front() {
            Some(event) => Poll::Ready(ToSwarm::GenerateEvent(event)),
            None => Poll::Pending,
        }
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}
}

enum Outbound {
    /// No stream: open one when the timer fires.
    None,
    Opening,
    Idle(Stream),
    Pinging(BoxFuture<'static, Result<Stream, Failure>>),
}

pub struct Handler {
    pause: (Duration, Duration),
    timer: Pin<Box<tokio::time::Sleep>>,
    outbound: Outbound,
    inbound: Option<BoxFuture<'static, io::Result<Stream>>>,
    error: Option<Failure>,
    unsupported: bool,
}

impl Handler {
    fn new(pause: (Duration, Duration)) -> Self {
        Self {
            pause,
            // The first ping leaves at once, as in libp2p.
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            outbound: Outbound::None,
            inbound: None,
            error: None,
            unsupported: false,
        }
    }

    fn rest(&mut self) {
        let pause = rand::thread_rng().gen_range(self.pause.0..=self.pause.1);
        self.timer
            .as_mut()
            .reset(tokio::time::Instant::now() + pause);
    }
}

async fn ping(mut stream: Stream) -> Result<Stream, Failure> {
    let exchange = async {
        let sent: [u8; SIZE] = rand::random();
        let mut echo = [0; SIZE];
        stream.write_all(&sent).await?;
        stream.flush().await?;
        stream.read_exact(&mut echo).await?;
        if echo != sent {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ping echo differs",
            ));
        }
        Ok(())
    };
    match tokio::time::timeout(TIMEOUT, exchange).await {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(error)) => Err(Failure::Other {
            error: Box::new(error),
        }),
        Err(_) => Err(Failure::Timeout),
    }
}

async fn pong(mut stream: Stream) -> io::Result<Stream> {
    let mut bytes = [0; SIZE];
    stream.read_exact(&mut bytes).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(stream)
}

type Upgrade = ReadyUpgrade<StreamProtocol>;

impl ConnectionHandler for Handler {
    type FromBehaviour = Infallible;
    type ToBehaviour = Result<(), Failure>;
    type InboundProtocol = Upgrade;
    type OutboundProtocol = Upgrade;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Upgrade, ()> {
        SubstreamProtocol::new(ReadyUpgrade::new(PROTOCOL_NAME), ())
    }

    fn on_behaviour_event(&mut self, event: Infallible) {
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<Upgrade, (), Self::ToBehaviour>> {
        while let Some(answer) = self.inbound.as_mut() {
            match answer.poll_unpin(cx) {
                Poll::Pending => break,
                Poll::Ready(Ok(stream)) => self.inbound = Some(pong(stream).boxed()),
                Poll::Ready(Err(_)) => self.inbound = None,
            }
        }
        if let Some(error) = self.error.take() {
            return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(Err(error)));
        }
        if self.unsupported {
            return Poll::Pending;
        }
        loop {
            match std::mem::replace(&mut self.outbound, Outbound::None) {
                Outbound::Pinging(mut exchange) => match exchange.poll_unpin(cx) {
                    Poll::Pending => {
                        self.outbound = Outbound::Pinging(exchange);
                        return Poll::Pending;
                    }
                    Poll::Ready(result) => {
                        self.rest();
                        let result = result.map(|stream| self.outbound = Outbound::Idle(stream));
                        return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(result));
                    }
                },
                Outbound::Idle(stream) => {
                    if self.timer.as_mut().poll(cx).is_pending() {
                        self.outbound = Outbound::Idle(stream);
                        return Poll::Pending;
                    }
                    self.outbound = Outbound::Pinging(ping(stream).boxed());
                }
                Outbound::Opening => {
                    self.outbound = Outbound::Opening;
                    return Poll::Pending;
                }
                Outbound::None => {
                    if self.timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.outbound = Outbound::Opening;
                    return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest {
                        protocol: self.listen_protocol(),
                    });
                }
            }
        }
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Upgrade, Upgrade, (), ()>,
    ) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound {
                protocol: mut stream,
                ..
            }) => {
                stream.ignore_for_keep_alive();
                self.inbound = Some(pong(stream).boxed());
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound {
                protocol: mut stream,
                ..
            }) => {
                stream.ignore_for_keep_alive();
                self.outbound = Outbound::Pinging(ping(stream).boxed());
            }
            ConnectionEvent::DialUpgradeError(DialUpgradeError { error, .. }) => {
                self.outbound = Outbound::None;
                self.rest();
                self.error = Some(match error {
                    StreamUpgradeError::NegotiationFailed => {
                        self.unsupported = true;
                        Failure::Unsupported
                    }
                    StreamUpgradeError::Timeout => Failure::Timeout,
                    StreamUpgradeError::Io(error) => Failure::Other {
                        error: Box::new(error),
                    },
                    // `ReadyUpgrade` never fails.
                    StreamUpgradeError::Apply(_) => return,
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "jitter_ping_tests.rs"]
mod tests;
