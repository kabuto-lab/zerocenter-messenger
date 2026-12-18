//! `/ME55/voice-message/1.0.0`: one padded voice wire per stream. The length is
//! one of three values and is checked before the buffer is allocated.
use super::group_recovery::{read as read_json, write as write_json};
use super::DirectMessageResponse;
use crate::protocol::voice::{self, TIERS};
use async_trait::async_trait;
use libp2p::{
    futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    request_response, StreamProtocol,
};
use std::{io, sync::Arc, time::Duration};

const MAX_RESPONSE: usize = 1024;
/// Streams read at the same time, over all peers.
const READERS: usize = 4;

/// One complete voice wire message. `Debug` never prints the content.
#[derive(Clone, PartialEq, Eq)]
pub struct VoiceWire(pub Vec<u8>);
impl std::fmt::Debug for VoiceWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VoiceWire({} bytes)", self.0.len())
    }
}

#[derive(Clone)]
pub struct VoiceStreamCodec {
    readers: Arc<tokio::sync::Semaphore>,
}
impl Default for VoiceStreamCodec {
    fn default() -> Self {
        Self {
            readers: Arc::new(tokio::sync::Semaphore::new(READERS)),
        }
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
        let _permit = self.readers.clone().try_acquire_owned().map_err(|_| {
            io::Error::new(io::ErrorKind::WouldBlock, "voice read capacity exhausted")
        })?;
        let mut wire = vec![0; len];
        io.read_exact(&mut wire).await?;
        if io.read(&mut [0]).await? != 0 {
            return Err(invalid("trailing voice bytes"));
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

pub type VoiceBehaviour = request_response::Behaviour<VoiceStreamCodec>;

/// Supporting this protocol is also how a peer learns that we accept voice.
pub(super) fn behaviour() -> VoiceBehaviour {
    request_response::Behaviour::with_codec(
        VoiceStreamCodec::default(),
        [(
            StreamProtocol::new(voice::VOICE_PROTOCOL),
            request_response::ProtocolSupport::Full,
        )],
        request_response::Config::default()
            .with_request_timeout(Duration::from_secs(60))
            .with_max_concurrent_streams(READERS),
    )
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
        let mut clone = codec.clone();
        let held: Vec<_> = (0..READERS)
            .map(|_| codec.readers.clone().try_acquire_owned().unwrap())
            .collect();
        let error = clone
            .read_request(&protocol(), &mut Cursor::new(frame))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        drop(held);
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
