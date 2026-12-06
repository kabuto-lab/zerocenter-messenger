//! Bounded recovery codec: requests <=4 KiB, non-secret replies <=256 KiB.
use crate::protocol::group_recovery::{RecoveryRequest, RecoveryStatus};
use async_trait::async_trait;
use libp2p::{
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response, StreamProtocol,
};
use serde::{de::DeserializeOwned, Serialize};
use std::io;

#[derive(Clone, Default)]
pub struct RecoveryCodec;

pub(super) async fn read<T: AsyncRead + Unpin + Send, V: DeserializeOwned>(
    io: &mut T,
    max: usize,
) -> io::Result<V> {
    let mut data = Vec::new();
    io.take(max as u64 + 1).read_to_end(&mut data).await?;
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery frame too large",
        ));
    }
    serde_json::from_slice(&data)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid recovery frame"))
}
pub(super) async fn write<T: AsyncWrite + Unpin + Send, V: Serialize + Send>(
    io: &mut T,
    value: V,
    max: usize,
) -> io::Result<()> {
    let data = serde_json::to_vec(&value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid recovery frame"))?;
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovery frame too large",
        ));
    }
    io.write_all(&data).await
}

#[async_trait]
impl request_response::Codec for RecoveryCodec {
    type Protocol = StreamProtocol;
    type Request = RecoveryRequest;
    type Response = RecoveryStatus;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request> {
        read(io, 4096).await
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response> {
        read(io, 256 * 1024).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: Self::Request,
    ) -> io::Result<()> {
        write(io, value, 4096).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: Self::Response,
    ) -> io::Result<()> {
        write(io, value, 256 * 1024).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::group_recovery::RecoveryNeed;
    use libp2p::{futures::io::Cursor, identity::Keypair};

    #[tokio::test]
    async fn codec_limits_request_reply_and_rejects_trailing_bytes() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let request = RecoveryRequest::new(
            [1; 32],
            b.public().to_peer_id().to_bytes(),
            RecoveryNeed::Roster { known_epoch: None },
            &a,
            1000,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&request).unwrap();
        let back: RecoveryRequest = read(&mut Cursor::new(bytes.clone()), 4096).await.unwrap();
        assert_eq!(back.nonce, request.nonce);
        let mut over = bytes.clone();
        over.resize(4097, b' ');
        assert!(read::<_, RecoveryRequest>(&mut Cursor::new(over), 4096)
            .await
            .is_err());
        let mut trailing = bytes;
        trailing.push(b'x');
        assert!(read::<_, RecoveryRequest>(&mut Cursor::new(trailing), 4096)
            .await
            .is_err());
        assert!(read::<_, RecoveryStatus>(
            &mut Cursor::new(vec![b' '; 256 * 1024 + 1]),
            256 * 1024
        )
        .await
        .is_err());
        let mut malformed = request;
        malformed.signature = vec![0; 4097];
        let mut output = Cursor::new(vec![]);
        assert!(write(&mut output, malformed, 4096).await.is_err());
        assert!(output.into_inner().is_empty());
    }
}
