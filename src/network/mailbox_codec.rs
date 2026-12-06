//! A bounded length-prefixed CBOR stream, distinct from the lossy Kad v1 records.
use crate::protocol::mailbox::{MailboxRequest, MailboxResponse, MAX_FRAME};
use async_trait::async_trait;
use libp2p::{
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response, StreamProtocol,
};
use serde::{de::DeserializeOwned, Serialize};
use std::io;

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
async fn read<T: AsyncRead + Unpin + Send, V: DeserializeOwned>(io: &mut T) -> io::Result<V> {
    let mut prefix = [0; 4];
    io.read_exact(&mut prefix).await?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mailbox frame size rejected",
        ));
    }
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
    readers: std::sync::Arc<tokio::sync::Semaphore>,
}
impl Default for MailboxCodec {
    fn default() -> Self {
        Self {
            readers: std::sync::Arc::new(tokio::sync::Semaphore::new(16)),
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
        let _permit = self.readers.clone().try_acquire_owned().map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "mailbox read capacity exhausted")
        })?;
        read(io).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::mailbox::RequestBody;
    use libp2p::{futures::io::Cursor, identity::Keypair};
    #[tokio::test]
    async fn cloned_codecs_share_sixteen_incoming_read_permits_before_frame_allocation() {
        use request_response::Codec;
        let codec = MailboxCodec::default();
        let mut other = codec.clone();
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(codec.readers.clone().try_acquire_owned().unwrap());
        }
        let mut input = Cursor::new(u32::MAX.to_be_bytes().to_vec());
        let error = other
            .read_request(&StreamProtocol::new("/ME55/mailbox/1.0.0"), &mut input)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(input.position(), 0);
        held.pop();
        let error = other
            .read_request(&StreamProtocol::new("/ME55/mailbox/1.0.0"), &mut input)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(input.position(), 4);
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
