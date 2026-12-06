use super::group_recovery::{read, write};
use crate::protocol::session_repair::{RepairFrame, MAX_FRAME};
use async_trait::async_trait;
use libp2p::{
    futures::{AsyncRead, AsyncWrite},
    request_response, StreamProtocol,
};
use std::io;

#[derive(Clone, Default)]
pub struct RepairCodec;
#[async_trait]
impl request_response::Codec for RepairCodec {
    type Protocol = StreamProtocol;
    type Request = RepairFrame;
    type Response = RepairFrame;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<RepairFrame> {
        read(io, MAX_FRAME).await
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<RepairFrame> {
        read(io, MAX_FRAME).await
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: RepairFrame,
    ) -> io::Result<()> {
        write(io, value, MAX_FRAME).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        value: RepairFrame,
    ) -> io::Result<()> {
        write(io, value, MAX_FRAME).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::session_repair::{RepairBody, RepairContext};
    use libp2p::{futures::io::Cursor, identity::Keypair};
    #[tokio::test]
    async fn repair_codec_bounds_both_directions_and_rejects_trailing_data() {
        let a = Keypair::generate_ed25519();
        let b = Keypair::generate_ed25519();
        let frame = RepairFrame::new(
            RepairContext {
                cause: crate::protocol::session_repair::RepairCause::StateLoss,
                recipient: b.public().to_peer_id().to_bytes(),
                old_commitment: [1; 32],
                generation: 1,
                nonce_a: [2; 32],
                nonce_b: [0; 32],
                expires_at: 100,
            },
            RepairBody::Probe,
            &a,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&frame).unwrap();
        let back: RepairFrame = read(&mut Cursor::new(bytes.clone()), MAX_FRAME)
            .await
            .unwrap();
        assert_eq!(back, frame);
        let mut trailing = bytes.clone();
        trailing.push(b'x');
        assert!(
            read::<_, RepairFrame>(&mut Cursor::new(trailing), MAX_FRAME)
                .await
                .is_err()
        );
        let mut oversized = bytes;
        oversized.resize(MAX_FRAME + 1, b' ');
        assert!(
            read::<_, RepairFrame>(&mut Cursor::new(oversized), MAX_FRAME)
                .await
                .is_err()
        );
        let mut invalid = frame;
        invalid.signature.resize(MAX_FRAME, 0);
        let mut out = Cursor::new(vec![]);
        assert!(write(&mut out, invalid, MAX_FRAME).await.is_err());
        assert!(out.into_inner().is_empty());
    }
}
