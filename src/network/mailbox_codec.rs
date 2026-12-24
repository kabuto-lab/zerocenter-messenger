//! A bounded length-prefixed CBOR stream, distinct from the lossy Kad v1 records.
use super::peer_share::{PerPeer, Places};
use crate::protocol::mailbox::{MailboxRequest, MailboxResponse, MAX_FRAME};
use async_trait::async_trait;
use libp2p::{
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response, StreamProtocol,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{io, time::Duration};

/// Requests read at the same time, over all peers, and of one peer, over all its
/// connections. A client asks one keeper for at most four things at once.
const READERS: usize = 64;
const READERS_PER_PEER: usize = 4;
/// A stream that stays silent this long gives its place back.
const IDLE_READ: Duration = Duration::from_secs(10);
const READ_STEP: usize = 4096;

pub(crate) fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let data = cbor4ii::serde::to_vec(Vec::new(), value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid mailbox encoding"))?;
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mailbox frame too large",
        ));
    }
    Ok(data)
}
pub(crate) fn decode<T: DeserializeOwned>(data: &[u8]) -> io::Result<T> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mailbox frame too large",
        ));
    }
    let reader = cbor4ii::core::utils::IoReader::new(io::Cursor::new(data));
    let mut de = cbor4ii::serde::Deserializer::new(reader);
    let value = T::deserialize(&mut de)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid mailbox frame"))?;
    if de.into_inner().into_inner().position() as usize != data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing mailbox CBOR",
        ));
    }
    Ok(value)
}
async fn read_size<T: AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<usize> {
    let mut prefix = [0; 4];
    io.read_exact(&mut prefix).await?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mailbox frame size rejected",
        ));
    }
    Ok(size)
}
/// Every step of a stranger's request has to arrive in time.
async fn in_time<V>(read: impl std::future::Future<Output = io::Result<V>>) -> io::Result<V> {
    match tokio::time::timeout(IDLE_READ, read).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "mailbox stream is silent",
        )),
    }
}
async fn read<T: AsyncRead + Unpin + Send, V: DeserializeOwned>(io: &mut T) -> io::Result<V> {
    let size = read_size(io).await?;
    let mut data = vec![0; size];
    io.read_exact(&mut data).await?;
    let mut trailing = [0];
    if io.read(&mut trailing).await? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing mailbox frame bytes",
        ));
    }
    decode(&data)
}
async fn write<T: AsyncWrite + Unpin + Send, V: Serialize>(
    io: &mut T,
    value: &V,
) -> io::Result<()> {
    let data = encode(value)?;
    io.write_all(&(data.len() as u32).to_be_bytes()).await?;
    io.write_all(&data).await
}

#[derive(Clone)]
pub struct MailboxCodec {
    places: Places,
}
impl Default for MailboxCodec {
    fn default() -> Self {
        Self {
            places: Places::new(READERS, READERS_PER_PEER),
        }
    }
}
#[async_trait]
impl request_response::Codec for MailboxCodec {
    type Protocol = StreamProtocol;
    type Request = MailboxRequest;
    type Response = MailboxResponse;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request> {
        // The length comes first: a stream that only opens takes no place.
        let size = in_time(read_size(io)).await?;
        let _place = self.places.enter()?;
        let mut data = vec![0; size];
        for part in data.chunks_mut(READ_STEP) {
            in_time(io.read_exact(part)).await?;
        }
        // Waiting for the end of the stream holds the place as well.
        if in_time(io.read(&mut [0])).await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing mailbox frame bytes",
            ));
        }
        decode(&data)
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response> {
        read(io).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: Self::Request,
    ) -> io::Result<()> {
        write(io, &value).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: Self::Response,
    ) -> io::Result<()> {
        write(io, &value).await
    }
}

/// The offline RPC, for a node and for the connection of an alias.
pub(crate) type MailboxBehaviour = PerPeer<MailboxCodec>;

pub(crate) fn behaviour() -> MailboxBehaviour {
    PerPeer::new(READERS, READERS_PER_PEER, |places| {
        request_response::Behaviour::with_codec(
            MailboxCodec { places },
            [(
                StreamProtocol::new("/ME55/mailbox/1.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            // A 120 KiB voice record needs more than 15 s on a slow uplink.
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(60))
                .with_max_concurrent_streams(16),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::mailbox::RequestBody;
    use libp2p::{futures::io::Cursor, identity::Keypair};
    fn protocol() -> StreamProtocol {
        StreamProtocol::new("/ME55/mailbox/1.0.0")
    }
    #[tokio::test]
    async fn clones_share_the_places_and_the_length_is_checked_before_them() {
        use request_response::Codec;
        let codec = MailboxCodec::default();
        for (places, limit) in [
            (codec.places.own.clone(), READERS_PER_PEER),
            (codec.places.all.clone(), READERS),
        ] {
            let mut other = codec.clone();
            let held: Vec<_> = (0..limit)
                .map(|_| places.clone().try_acquire_owned().unwrap())
                .collect();
            // Refused before the frame is allocated or read.
            let mut input = Cursor::new(8u32.to_be_bytes().to_vec());
            let error = other.read_request(&protocol(), &mut input).await;
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::WouldBlock);
            // A wrong length is refused even when everything is taken.
            for len in [0, MAX_FRAME as u32 + 1, u32::MAX] {
                let mut input = Cursor::new(len.to_be_bytes().to_vec());
                let error = other.read_request(&protocol(), &mut input).await;
                assert_eq!(error.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert_eq!(input.position(), 4);
            }
            drop(held);
            let mut input = Cursor::new(8u32.to_be_bytes().to_vec());
            let error = other.read_request(&protocol(), &mut input).await;
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        }
    }
    #[tokio::test]
    async fn silent_streams_give_their_places_back() {
        use request_response::Codec;
        struct Silent(Cursor<Vec<u8>>);
        impl AsyncRead for Silent {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut [u8],
            ) -> std::task::Poll<io::Result<usize>> {
                if self.0.position() == self.0.get_ref().len() as u64 {
                    return std::task::Poll::Pending;
                }
                std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }
        // Silent inside the length, inside the frame, and after the frame.
        let silent = [2, 4 + 10, 4 + 5000].map(|sent| async move {
            let mut frame = 5000u32.to_be_bytes().to_vec();
            frame.resize(sent, 0);
            let mut codec = MailboxCodec::default();
            let mut input = Silent(Cursor::new(frame));
            let error = codec.read_request(&protocol(), &mut input).await;
            assert_eq!(error.unwrap_err().kind(), io::ErrorKind::TimedOut, "{sent}");
            assert_eq!(codec.places.all.available_permits(), READERS);
            assert_eq!(codec.places.own.available_permits(), READERS_PER_PEER);
        });
        libp2p::futures::future::join_all(silent).await;
    }
    #[tokio::test]
    async fn codec_bounds_before_allocation_and_rejects_trailing_and_truncated_data() {
        let a = Keypair::generate_ed25519();
        let k = Keypair::generate_ed25519();
        let request = MailboxRequest::new(
            k.public().to_peer_id().to_bytes(),
            RequestBody::List {
                recipient: a.public().to_peer_id().to_bytes(),
                after: 0,
                upper: None,
                limit: 128,
            },
            &a,
            1000,
        )
        .unwrap();
        let mut output = Cursor::new(Vec::new());
        write(&mut output, &request).await.unwrap();
        let bytes = output.into_inner();
        let back: MailboxRequest = read(&mut Cursor::new(bytes.clone())).await.unwrap();
        assert_eq!(request, back);
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(read::<_, MailboxRequest>(&mut Cursor::new(extra))
            .await
            .is_err());
        assert!(
            read::<_, MailboxRequest>(&mut Cursor::new(bytes[..bytes.len() - 1].to_vec()))
                .await
                .is_err()
        );
        let mut oversized = Cursor::new(u32::MAX.to_be_bytes().to_vec());
        assert!(read::<_, MailboxRequest>(&mut oversized).await.is_err());
        assert_eq!(oversized.position(), 4);
        let mut inner = encode(&request).unwrap();
        inner.push(0);
        assert!(decode::<MailboxRequest>(&inner).is_err());
        assert!(decode::<MailboxResponse>(&encode(&request).unwrap()).is_err());
    }
}
