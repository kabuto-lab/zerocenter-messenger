//! `/ME55/voice-message/1.0.0`: one padded voice wire per stream. The length is
//! one of three values and is checked before the buffer is allocated.
use super::group_recovery::{read as read_json, write as write_json};
use super::DirectMessageResponse;
use crate::protocol::voice::{self, TIERS};
use async_trait::async_trait;
use libp2p::{
    core::Endpoint,
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response,
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm,
    },
    Multiaddr, PeerId, StreamProtocol,
};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::Semaphore;

const MAX_RESPONSE: usize = 1024;
/// Streams read at the same time, over all peers, and of one peer, over all its
/// connections. An honest client sends one part at a time; its second place is
/// for the stream of a connection that has just died.
const READERS: usize = 16;
const READERS_PER_PEER: usize = 2;
/// A stream that stays silent this long gives its place back.
const IDLE_READ: Duration = Duration::from_secs(10);
const READ_STEP: usize = 4096;

/// One complete voice wire message. `Debug` never prints the content.
#[derive(Clone, PartialEq, Eq)]
pub struct VoiceWire(pub Vec<u8>);
impl std::fmt::Debug for VoiceWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VoiceWire({} bytes)", self.0.len())
    }
}

/// The codec is not told whose stream it reads, but libp2p clones the codec of
/// the behaviour for every new connection. [`VoiceBehaviour`] names the peer
/// before that, and the clone keeps the places of this peer for good.
pub struct VoiceStreamCodec {
    all: Arc<Semaphore>,
    own: Arc<Semaphore>,
    /// Only in the codec of the behaviour itself.
    next: Option<Arc<Mutex<Arc<Semaphore>>>>,
}
impl Clone for VoiceStreamCodec {
    fn clone(&self) -> Self {
        let own = match &self.next {
            Some(next) => next.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            None => self.own.clone(),
        };
        Self {
            all: self.all.clone(),
            own,
            next: None,
        }
    }
}
impl Default for VoiceStreamCodec {
    fn default() -> Self {
        Self {
            all: Arc::new(Semaphore::new(READERS)),
            own: Arc::new(Semaphore::new(READERS_PER_PEER)),
            next: None,
        }
    }
}

async fn read_some<T: AsyncRead + Unpin + Send>(io: &mut T, part: &mut [u8]) -> io::Result<()> {
    match tokio::time::timeout(IDLE_READ, io.read_exact(part)).await {
        Ok(read) => read,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "voice stream is silent",
        )),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[async_trait]
impl request_response::Codec for VoiceStreamCodec {
    type Protocol = StreamProtocol;
    type Request = VoiceWire;
    type Response = DirectMessageResponse;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<VoiceWire> {
        let mut prefix = [0; 4];
        io.read_exact(&mut prefix).await?;
        let len = u32::from_be_bytes(prefix) as usize;
        if !TIERS.iter().any(|tier| tier.wire == len) {
            return Err(invalid("voice frame size rejected"));
        }
        let busy = |_| io::Error::new(io::ErrorKind::WouldBlock, "voice read capacity exhausted");
        let _own = self.own.clone().try_acquire_owned().map_err(busy)?;
        let _all = self.all.clone().try_acquire_owned().map_err(busy)?;
        let mut wire = vec![0; len];
        for part in wire.chunks_mut(READ_STEP) {
            read_some(io, part).await?;
        }
        // Waiting for the end of the stream holds the place as well.
        match tokio::time::timeout(IDLE_READ, io.read(&mut [0])).await {
            Ok(Ok(0)) => {}
            Ok(Ok(_)) => return Err(invalid("trailing voice bytes")),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        }
        if !voice::is_voice_wire(&wire) {
            return Err(invalid("not a voice frame"));
        }
        Ok(VoiceWire(wire))
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<DirectMessageResponse> {
        read_json(io, MAX_RESPONSE).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        VoiceWire(wire): VoiceWire,
    ) -> io::Result<()> {
        if !TIERS.iter().any(|tier| tier.wire == wire.len()) {
            return Err(invalid("voice frame size rejected"));
        }
        io.write_all(&(wire.len() as u32).to_be_bytes()).await?;
        io.write_all(&wire).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: DirectMessageResponse,
    ) -> io::Result<()> {
        write_json(io, value, MAX_RESPONSE).await
    }
}

type Inner = request_response::Behaviour<VoiceStreamCodec>;

/// `request_response` with a share of the readers for every peer.
pub struct VoiceBehaviour {
    inner: Inner,
    next: Arc<Mutex<Arc<Semaphore>>>,
    peers: HashMap<PeerId, Weak<Semaphore>>,
    #[cfg(test)]
    all: Arc<Semaphore>,
}
impl VoiceBehaviour {
    /// The connection established next belongs to `peer`.
    fn expect(&mut self, peer: PeerId) {
        let known = self.peers.get(&peer).and_then(Weak::upgrade);
        let places = known.unwrap_or_else(|| {
            self.peers.retain(|_, places| places.strong_count() > 0);
            let places = Arc::new(Semaphore::new(READERS_PER_PEER));
            self.peers.insert(peer, Arc::downgrade(&places));
            places
        });
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = places;
    }
}
impl std::ops::Deref for VoiceBehaviour {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}
impl std::ops::DerefMut for VoiceBehaviour {
    fn deref_mut(&mut self) -> &mut Inner {
        &mut self.inner
    }
}

impl NetworkBehaviour for VoiceBehaviour {
    type ConnectionHandler = <Inner as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <Inner as NetworkBehaviour>::ToSwarm;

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
        self.expect(peer);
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
        self.expect(peer);
        self.inner
            .handle_established_outbound_connection(id, peer, address, role)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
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

/// Supporting this protocol is also how a peer learns that we accept voice.
pub(super) fn behaviour() -> VoiceBehaviour {
    let next = Arc::new(Mutex::new(Arc::new(Semaphore::new(READERS_PER_PEER))));
    let codec = VoiceStreamCodec {
        next: Some(next.clone()),
        ..Default::default()
    };
    #[cfg(test)]
    let all = codec.all.clone();
    let inner = request_response::Behaviour::with_codec(
        codec,
        [(
            StreamProtocol::new(voice::VOICE_PROTOCOL),
            request_response::ProtocolSupport::Full,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(60))
            .with_max_concurrent_streams(4),
    );
    VoiceBehaviour {
        inner,
        next,
        peers: HashMap::new(),
        #[cfg(test)]
        all,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::futures::io::Cursor;
    use request_response::Codec;

    fn protocol() -> StreamProtocol {
        StreamProtocol::new(voice::VOICE_PROTOCOL)
    }

    #[tokio::test]
    async fn a_wrong_length_is_refused_before_allocation() {
        let mut codec = VoiceStreamCodec::default();
        for len in [0, 1, 16383, 16385, 122_881, u32::MAX] {
            // Only the prefix is there: reading on would be UnexpectedEof.
            let mut input = Cursor::new(len.to_be_bytes().to_vec());
            let error = codec
                .read_request(&protocol(), &mut input)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{len}");
            let mut out = Cursor::new(vec![]);
            if len < 200_000 {
                let wire = VoiceWire(vec![0; len as usize]);
                assert!(codec
                    .write_request(&protocol(), &mut out, wire)
                    .await
                    .is_err());
                assert!(out.into_inner().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn text_wire_and_trailing_bytes_are_refused_and_readers_are_bounded() {
        let mut codec = VoiceStreamCodec::default();
        let mut frame = (TIERS[0].wire as u32).to_be_bytes().to_vec();
        frame.resize(4 + TIERS[0].wire, b' ');
        let error = codec
            .read_request(&protocol(), &mut Cursor::new(frame.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "not a voice frame");
        frame.push(0);
        let error = codec
            .read_request(&protocol(), &mut Cursor::new(frame.clone()))
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "trailing voice bytes");
        // The clones of one connection share the places of its peer.
        for (places, limit) in [
            (codec.own.clone(), READERS_PER_PEER),
            (codec.all.clone(), READERS),
        ] {
            let mut clone = codec.clone();
            let held: Vec<_> = (0..limit)
                .map(|_| places.clone().try_acquire_owned().unwrap())
                .collect();
            let error = clone
                .read_request(&protocol(), &mut Cursor::new(frame.clone()))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            drop(held);
        }
    }

    /// Announces a part and never sends it.
    #[derive(Clone)]
    struct Silent;
    #[async_trait]
    impl Codec for Silent {
        type Protocol = StreamProtocol;
        type Request = ();
        type Response = ();
        async fn read_request<T: AsyncRead + Unpin + Send>(
            &mut self,
            _: &StreamProtocol,
            _: &mut T,
        ) -> io::Result<()> {
            Ok(())
        }
        async fn read_response<T: AsyncRead + Unpin + Send>(
            &mut self,
            _: &StreamProtocol,
            _: &mut T,
        ) -> io::Result<()> {
            Ok(())
        }
        async fn write_request<T: AsyncWrite + Unpin + Send>(
            &mut self,
            _: &StreamProtocol,
            io: &mut T,
            _: (),
        ) -> io::Result<()> {
            io.write_all(&(TIERS[2].wire as u32).to_be_bytes()).await?;
            io.flush().await?;
            std::future::pending().await
        }
        async fn write_response<T: AsyncWrite + Unpin + Send>(
            &mut self,
            _: &StreamProtocol,
            _: &mut T,
            _: (),
        ) -> io::Result<()> {
            Ok(())
        }
    }

    fn swarm<B: NetworkBehaviour>(behaviour: B) -> libp2p::Swarm<B> {
        use libp2p::{noise, tcp, yamux, SwarmBuilder};
        SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::generate_ed25519())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| behaviour)
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build()
    }

    /// Two connections with eight silent streams do not stop anybody else, and
    /// the places of a silent stream are free again after a pause.
    #[tokio::test]
    async fn silent_streams_of_one_peer_do_not_stop_the_parts_of_another() {
        use libp2p::{futures::StreamExt, swarm::SwarmEvent};
        let mut receiver = swarm(behaviour());
        receiver
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .unwrap();
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = receiver.select_next_some().await {
                break address;
            }
        };
        let to = *receiver.local_peer_id();
        let silent = || {
            request_response::Behaviour::with_codec(
                Silent,
                [(protocol(), request_response::ProtocolSupport::Outbound)],
                request_response::Config::default(),
            )
        };
        let mut attacker = swarm(silent());
        let mut honest = swarm(behaviour());
        honest.add_peer_address(to, address.clone());
        attacker.dial(address.clone()).unwrap();
        tokio::spawn(async move {
            loop {
                let event = attacker.select_next_some().await;
                if matches!(event, SwarmEvent::ConnectionEstablished { .. }) {
                    for _ in 0..8 {
                        attacker.behaviour_mut().send_request(&to, ());
                    }
                }
            }
        });
        let places = receiver.behaviour().all.clone();
        // Wait until the silent streams hold everything they can get.
        let held = async {
            while places.available_permits() > READERS - READERS_PER_PEER {
                tokio::select! {
                    _ = receiver.select_next_some() => {}
                    _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(10), held)
            .await
            .expect("the attack did not start");
        let wire = honest_wire();
        honest.behaviour_mut().send_request(&to, VoiceWire(wire));
        let arrived = async {
            loop {
                tokio::select! {
                    event = receiver.select_next_some() => {
                        if let SwarmEvent::Behaviour(request_response::Event::Message { peer, .. }) = event {
                            return peer;
                        }
                    }
                    _ = honest.select_next_some() => {}
                }
            }
        };
        let from = tokio::time::timeout(Duration::from_secs(5), arrived)
            .await
            .expect("the honest part was not read");
        assert!(from != to);
        let freed = async {
            while places.available_permits() < READERS {
                tokio::select! {
                    _ = receiver.select_next_some() => {}
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        };
        tokio::time::timeout(IDLE_READ + Duration::from_secs(5), freed)
            .await
            .expect("silent streams keep their places");
    }

    /// The smallest frame that passes the outer check.
    fn honest_wire() -> Vec<u8> {
        let mut wire = b"{\"payload\":[],\"timestamp\":0}".to_vec();
        wire.resize(TIERS[0].wire, b' ');
        assert!(voice::is_voice_wire(&wire));
        wire
    }

    #[tokio::test]
    async fn a_stream_that_is_never_closed_gives_its_place_back() {
        struct Open(Cursor<Vec<u8>>);
        impl AsyncRead for Open {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if self.0.position() == self.0.get_ref().len() as u64 {
                    return Poll::Pending;
                }
                std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        let wire = honest_wire();
        let mut frame = (wire.len() as u32).to_be_bytes().to_vec();
        frame.extend(wire);
        let mut codec = VoiceStreamCodec::default();
        let protocol = protocol();
        let mut open = Open(Cursor::new(frame));
        let read = codec.read_request(&protocol, &mut open);
        let limit = IDLE_READ + Duration::from_secs(5);
        let error = tokio::time::timeout(limit, read)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(codec.all.available_permits(), READERS);
    }

    #[tokio::test]
    async fn responses_round_trip_and_debug_hides_the_content() {
        let mut codec = VoiceStreamCodec::default();
        let response = DirectMessageResponse::rejected();
        let mut out = Cursor::new(vec![]);
        codec
            .write_response(&protocol(), &mut out, response.clone())
            .await
            .unwrap();
        out.set_position(0);
        assert_eq!(
            codec.read_response(&protocol(), &mut out).await.unwrap(),
            response
        );
        assert_eq!(
            format!("{:?}", VoiceWire(vec![65; 3])),
            "VoiceWire(3 bytes)"
        );
    }
}
