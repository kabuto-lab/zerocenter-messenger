//! HC10: bounded, synthetic raw peers exercise the actual WebSocket adapter.
#![cfg(feature = "https-transport")]

use futures::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, StreamExt};
use libp2p::{
    core::transport::ListenerId, multiaddr::Protocol, tcp, websocket, Multiaddr, Transport,
};
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_util::compat::TokioAsyncReadCompatExt;

const CAP: usize = 1024 * 1024;
const PATH: &str = "/me55/transport/v1";
trait CarrierIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> CarrierIo for T {}
type Carrier = Box<dyn CarrierIo>;

fn address(port: u16) -> Multiaddr {
    Multiaddr::empty()
        .with(Protocol::Ip4([127, 0, 0, 1].into()))
        .with(Protocol::Tcp(port))
        .with(Protocol::Ws(PATH.into()))
}

/// `server_side` is the role of the adapter under test. Only handshake processing
/// is shared with soketto; the adversary's framing is independent raw TCP bytes.
async fn pair(server_side: bool) -> (Carrier, TcpStream) {
    timeout(Duration::from_secs(5), async {
        let mut target = websocket::WsConfig::new(tcp::tokio::Transport::new(tcp::Config::default()));
        target.set_max_data_size(CAP);
        target.set_max_redirects(0);
        if server_side {
            let mut target = target.boxed();
            target.listen_on(ListenerId::next(), address(0)).unwrap();
            let bound = loop {
                if let Some(addr) = target.next().await.unwrap().into_new_address() { break addr; }
            };
            let port = bound.iter().find_map(|p| if let Protocol::Tcp(p)=p {Some(p)} else {None}).unwrap();
            let attacker = async {
                let mut raw = TcpStream::connect(("127.0.0.1",port)).await.unwrap();
                raw.write_all(b"GET /me55/transport/v1 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").await.unwrap();
                let mut response = Vec::new();
                while !response.ends_with(b"\r\n\r\n") {
                    assert!(response.len()<4096);
                    response.push(raw.read_u8().await.unwrap());
                }
                assert!(response.starts_with(b"HTTP/1.1 101"));
                raw
            };
            let receiver = async {
                loop {
                    if let Some((upgrade,_))=target.next().await.unwrap().into_incoming() {
                        break upgrade.await.unwrap();
                    }
                }
            };
            let (receiver, attacker)=futures::join!(receiver,attacker);
            (Box::new(websocket::byte_stream::ByteStream::new(receiver)) as Carrier,attacker)
        } else {
            let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dial=target.dial(address(listener.local_addr().unwrap().port())).unwrap();
            let attacker=async {
                let (raw,_)=listener.accept().await.unwrap();
                let mut handshake=soketto::handshake::Server::new(raw.compat());
                let key=handshake.receive_request().await.unwrap().key();
                handshake.send_response(&soketto::handshake::server::Response::Accept{key,protocol:None}).await.unwrap();
                handshake.into_inner().into_inner()
            };
            let (receiver,attacker)=futures::join!(dial,attacker);
            (Box::new(websocket::byte_stream::ByteStream::new(receiver.unwrap())) as Carrier,attacker)
        }
    }).await.expect("bounded fixture setup")
}

fn header(fin: bool, opcode: u8, masked: bool, length: u64) -> Vec<u8> {
    let mut frame = vec![(if fin { 0x80 } else { 0 }) | opcode];
    let mask_bit = if masked { 0x80 } else { 0 };
    if length < 126 {
        frame.push(mask_bit | length as u8);
    } else if length <= u16::MAX as u64 {
        frame.push(mask_bit | 126);
        frame.extend((length as u16).to_be_bytes());
    } else {
        frame.push(mask_bit | 127);
        frame.extend(length.to_be_bytes());
    }
    if masked {
        frame.extend([1, 2, 3, 4]);
    }
    frame
}

fn frame(fin: bool, opcode: u8, masked: bool, payload: &[u8]) -> Vec<u8> {
    let mut frame = header(fin, opcode, masked, payload.len() as u64);
    frame.extend(payload.iter().enumerate().map(|(i, b)| {
        if masked {
            *b ^ [1, 2, 3, 4][i % 4]
        } else {
            *b
        }
    }));
    frame
}

async fn read_once(target: &mut Carrier) -> io::Result<usize> {
    let mut byte = [0];
    target.read(&mut byte).await
}

#[tokio::test]
async fn fragmented_binary_with_interleaved_pong_preserves_bytes_on_both_roles() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        let mut wire = frame(false, 2, server_side, b"first");
        wire.extend(frame(true, 10, server_side, b"control"));
        wire.extend(frame(true, 0, server_side, b"second"));
        raw.write_all(&wire).await.unwrap();
        let mut bytes = [0; 11];
        let result = timeout(Duration::from_secs(2), target.read_exact(&mut bytes)).await;
        drop(raw);
        drop(target);
        result
            .expect("fragment read deadline")
            .expect("valid fragmented message was rejected");
        assert_eq!(&bytes, b"firstsecond");
    }
}

#[tokio::test]
async fn pong_cannot_reset_assembled_message_limit() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        let payload = vec![7; 600 * 1024];
        let mut wire = frame(false, 2, server_side, &payload);
        wire.extend(frame(true, 10, server_side, b""));
        wire.extend(frame(false, 2, server_side, &payload));
        wire.extend(frame(true, 10, server_side, b""));
        wire.extend(frame(true, 2, server_side, b"x"));
        let (sent, read) = timeout(Duration::from_secs(3), async {
            let read = async move {
                let result = read_once(&mut target).await;
                drop(target);
                result
            };
            futures::join!(raw.write_all(&wire), read)
        })
        .await
        .expect("bounded adversarial transfer");
        drop(raw);
        // Early rejection may reset the writer before all 1.2 MiB is sent.
        let _ = sent;
        assert!(
            read.is_err(),
            "invalid fragmented sequence bypassed assembled bound; role_server={server_side}"
        );
    }
}

#[tokio::test]
async fn giant_advertised_frame_is_refused_without_payload_allocation() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        // Only a 10/14-byte header is supplied; no giant payload is allocated by
        // the fixture, transmitted, or needed for refusal by the receiver.
        raw.write_all(&header(true, 2, server_side, (1u64 << 62) + 17))
            .await
            .unwrap();
        let result = timeout(Duration::from_secs(2), read_once(&mut target)).await;
        drop(raw);
        drop(target);
        assert!(result
            .expect("giant frame header rejection deadline")
            .is_err());
    }
}

#[tokio::test]
async fn text_and_truncated_frames_never_deliver_application_bytes() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        raw.write_all(&frame(true, 1, server_side, b"text"))
            .await
            .unwrap();
        let result = timeout(Duration::from_secs(2), read_once(&mut target)).await;
        drop(raw);
        drop(target);
        assert!(result.unwrap().is_err());

        let (mut target, mut raw) = pair(server_side).await;
        raw.write_all(&header(true, 2, server_side, 1024))
            .await
            .unwrap();
        raw.write_all(&[0; 7]).await.unwrap();
        raw.shutdown().await.unwrap();
        let result = timeout(Duration::from_secs(2), read_once(&mut target)).await;
        drop(raw);
        drop(target);
        assert!(matches!(result.unwrap(), Ok(0) | Err(_)));
    }
}

#[tokio::test]
async fn bounded_control_empty_and_tiny_fragment_batches_preserve_progress() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        let mut wire = Vec::new();
        for _ in 0..2048 {
            wire.extend(frame(true, 10, server_side, b""));
            wire.extend(frame(true, 2, server_side, b""));
        }
        wire.extend(frame(false, 2, server_side, b"a"));
        for _ in 0..2048 {
            wire.extend(frame(false, 0, server_side, b""));
        }
        wire.extend(frame(true, 0, server_side, b"b"));
        let mut bytes = [0; 2];
        let result = timeout(Duration::from_secs(3), async {
            futures::join!(raw.write_all(&wire), target.read_exact(&mut bytes))
        })
        .await;
        drop(raw);
        drop(target);
        let (sent, read) = result.expect("bounded flood progress");
        sent.unwrap();
        read.unwrap();
        assert_eq!(&bytes, b"ab");
    }
}

#[tokio::test]
async fn websocket_requires_masking_for_client_and_forbids_it_for_server() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        raw.write_all(&frame(true, 2, !server_side, b"x"))
            .await
            .unwrap();
        let result = timeout(Duration::from_secs(2), read_once(&mut target)).await;
        drop(raw);
        drop(target);
        assert!(
            result.expect("masking rejection deadline").is_err(),
            "wrong masking accepted; role_server={server_side}"
        );
    }
}

#[tokio::test]
async fn assembled_overflow_is_rejected_from_header_without_waiting_for_body() {
    for server_side in [true, false] {
        let (mut target, mut raw) = pair(server_side).await;
        let mut wire = frame(false, 2, server_side, &vec![7; 600 * 1024]);
        // This frame's individual size is legal; its aggregate exceeds 1 MiB.
        wire.extend(header(true, 0, server_side, 600 * 1024));
        let result = timeout(Duration::from_secs(2), async {
            let (sent, read) = futures::join!(raw.write_all(&wire), read_once(&mut target));
            sent.unwrap();
            read
        })
        .await;
        drop(raw);
        drop(target);
        assert!(result
            .expect("receiver waited for over-limit payload body")
            .is_err());
    }
}

#[tokio::test]
async fn byte_stream_short_write_bounds_copy_before_allocation() {
    for server_side in [true, false] {
        let (mut target, raw) = pair(server_side).await;
        let payload = vec![3; 2 * CAP];
        let result = timeout(Duration::from_secs(2), target.write(&payload)).await;
        drop(raw);
        drop(target);
        let accepted = result
            .expect("write deadline")
            .expect("large byte stream writes must be chunked, not rejected");
        assert_eq!(
            accepted,
            64 * 1024,
            "copy must be bounded before conversion to queued Vec"
        );
    }
}
