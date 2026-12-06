//! HC02 carrier spike: TLS1.3 + WSS + Noise + Yamux (feature `https-transport`).
#![cfg(feature = "https-transport")]

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::Boxed;
use libp2p::identity::Keypair;
use libp2p::multiaddr::{Multiaddr, Protocol};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::websocket::tls::{Certificate, PrivateKey};
use libp2p::{PeerId, StreamProtocol, Swarm, SwarmBuilder};
use ME55_messenger::network::https_transport::{
    build_wss_noise_yamux, tls_client_with_anchor, tls_server, WS_MAX_DATA_BYTES,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use sha2::{Digest, Sha256};
use std::io;
use std::time::Duration;
use tokio::time::timeout;

/// Length-prefixed raw bytes codec for HC02 payload digest (≤1 MiB).
#[derive(Debug, Clone, Default)]
struct RawBytesCodec;

async fn read_lp<T: AsyncRead + Unpin + Send>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "payload too large"));
    }
    let mut buf = vec![0u8; len];
    io.read_exact(&mut buf).await?;
    Ok(buf)
}

async fn write_lp<T: AsyncWrite + Unpin + Send>(io: &mut T, data: Vec<u8>, max: usize) -> io::Result<()> {
    if data.len() > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "payload too large"));
    }
    io.write_all(&(data.len() as u32).to_be_bytes()).await?;
    io.write_all(&data).await?;
    io.close().await?;
    Ok(())
}

#[async_trait::async_trait]
impl request_response::Codec for RawBytesCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request> {
        read_lp(io, WS_MAX_DATA_BYTES).await
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response> {
        read_lp(io, WS_MAX_DATA_BYTES).await
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()> {
        write_lp(io, req, WS_MAX_DATA_BYTES).await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()> {
        write_lp(io, res, WS_MAX_DATA_BYTES).await
    }
}

/// Temporary CA + leaf for controlled hostname (lab only; never in production roots).
fn temp_ca_and_leaf(host: &str) -> (Certificate, PrivateKey, Certificate) {
    let ca_key = KeyPair::generate().expect("ca key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "ME55 HC02 Temp CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
    let trust = Certificate::new(ca_cert.der().to_vec());

    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf_params = CertificateParams::new(vec![host.to_string()]).expect("leaf params");
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, host);
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .expect("leaf cert");
    (
        trust,
        PrivateKey::new(leaf_key.serialize_der()),
        Certificate::new(leaf_cert.der().to_vec()),
    )
}

#[derive(NetworkBehaviour)]
struct PingOnly {
    ping: libp2p::ping::Behaviour,
}

impl Default for PingOnly {
    fn default() -> Self {
        Self {
            ping: libp2p::ping::Behaviour::default(),
        }
    }
}

#[derive(NetworkBehaviour)]
struct EchoBytes {
    rr: request_response::Behaviour<RawBytesCodec>,
}

fn echo_behaviour() -> EchoBytes {
    EchoBytes {
        rr: request_response::Behaviour::with_codec(
            RawBytesCodec,
            [(StreamProtocol::new("/me55/hc02/echo/1"), ProtocolSupport::Full)],
            request_response::Config::default(),
        ),
    }
}

fn swarm_from_transport(
    keypair: Keypair,
    transport: Boxed<(PeerId, StreamMuxerBox)>,
) -> Swarm<PingOnly> {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_other_transport(|_| Ok(transport))
        .expect("transport")
        .with_behaviour(|_| Ok(PingOnly::default()))
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

fn swarm_echo(
    keypair: Keypair,
    transport: Boxed<(PeerId, StreamMuxerBox)>,
) -> Swarm<EchoBytes> {
    SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_other_transport(|_| Ok(transport))
        .expect("transport")
        .with_behaviour(|_| Ok(echo_behaviour()))
        .expect("behaviour")
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build()
}

async fn wait_listen_addr(server: &mut Swarm<PingOnly>) -> Multiaddr {
    timeout(Duration::from_secs(8), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .expect("listen")
}

fn tcp_port(addr: &Multiaddr) -> u16 {
    addr.iter()
        .find_map(|p| match p {
            Protocol::Tcp(p) => Some(p),
            _ => None,
        })
        .expect("tcp port")
}

fn wss_listen() -> Multiaddr {
    let mut a = Multiaddr::empty();
    a.push(Protocol::Ip4([127, 0, 0, 1].into()));
    a.push(Protocol::Tcp(0));
    a.push(Protocol::Wss("/me55/transport/v1".into()));
    a
}

fn wss_dial(host: &str, port: u16, peer: PeerId) -> Multiaddr {
    let mut a = Multiaddr::empty();
    a.push(Protocol::Dns4(host.into()));
    a.push(Protocol::Tcp(port));
    a.push(Protocol::Wss("/me55/transport/v1".into()));
    a.push(Protocol::P2p(peer));
    a
}

#[tokio::test]
async fn wss_swarm_ping_roundtrip() {
    assert_eq!(WS_MAX_DATA_BYTES, 1024 * 1024);

    let host = "localhost";
    let (trust, leaf_key, leaf_cert) = temp_ca_and_leaf(host);
    let server_tls = tls_server(leaf_key, vec![leaf_cert]).unwrap();
    let client_tls = tls_client_with_anchor(&trust).unwrap();

    let server_kp = Keypair::generate_ed25519();
    let client_kp = Keypair::generate_ed25519();
    let server_peer = server_kp.public().to_peer_id();

    let server_transport = build_wss_noise_yamux(&server_kp, server_tls).unwrap();
    let client_transport = build_wss_noise_yamux(&client_kp, client_tls).unwrap();
    let mut server = swarm_from_transport(server_kp, server_transport);
    let mut client = swarm_from_transport(client_kp, client_transport);

    server.listen_on(wss_listen()).unwrap();
    let bound = wait_listen_addr(&mut server).await;
    eprintln!("server listen addr: {bound}");
    let dial = wss_dial(host, tcp_port(&bound), server_peer);
    eprintln!("client dial addr: {dial}");
    client.dial(dial).unwrap();

    let mut connected = false;
    let mut ping_ok = false;
    timeout(Duration::from_secs(30), async {
        loop {
            tokio::select! {
                ev = server.select_next_some() => {
                    eprintln!("server event: {ev:?}");
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = ev {
                        assert_eq!(peer_id, *client.local_peer_id());
                        connected = true;
                    }
                }
                ev = client.select_next_some() => {
                    eprintln!("client event: {ev:?}");
                    match ev {
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            panic!("client dial failed: {error}");
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                            assert_eq!(peer_id, server_peer);
                            connected = true;
                        }
                        SwarmEvent::Behaviour(PingOnlyEvent::Ping(libp2p::ping::Event {
                            result: Ok(rtt),
                            ..
                        })) => {
                            assert!(rtt < Duration::from_secs(5));
                            ping_ok = true;
                        }
                        _ => {}
                    }
                }
            }
            if connected && ping_ok {
                break;
            }
        }
    })
    .await
    .expect("wss ping");
}

#[tokio::test]
async fn wss_request_response_payload_digest() {
    let host = "localhost";
    let (trust, leaf_key, leaf_cert) = temp_ca_and_leaf(host);
    let server_tls = tls_server(leaf_key, vec![leaf_cert]).unwrap();
    let client_tls = tls_client_with_anchor(&trust).unwrap();

    let server_kp = Keypair::generate_ed25519();
    let client_kp = Keypair::generate_ed25519();
    let server_peer = server_kp.public().to_peer_id();

    let server_transport = build_wss_noise_yamux(&server_kp, server_tls).unwrap();
    let client_transport = build_wss_noise_yamux(&client_kp, client_tls).unwrap();
    let mut server = swarm_echo(server_kp, server_transport);
    let mut client = swarm_echo(client_kp, client_transport);

    server.listen_on(wss_listen()).unwrap();
    let bound = timeout(Duration::from_secs(8), async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = server.select_next_some().await {
                break address;
            }
        }
    })
    .await
    .expect("listen");
    eprintln!("echo listen: {bound}");
    client
        .dial(wss_dial(host, tcp_port(&bound), server_peer))
        .unwrap();

    // Two sizes: mid chunk + 64KiB+17 crossing WS/yamux boundaries.
    let payloads: Vec<Vec<u8>> = vec![
        (0..4099).map(|i| (i % 251) as u8).collect(),
        (0..(64 * 1024 + 17)).map(|i| ((i * 7) % 251) as u8).collect(),
    ];

    let mut connected = false;
    let mut done = 0usize;
    timeout(Duration::from_secs(45), async {
        loop {
            tokio::select! {
                ev = server.select_next_some() => {
                    match ev {
                        SwarmEvent::Behaviour(EchoBytesEvent::Rr(
                            request_response::Event::Message { message, peer, .. },
                        )) => {
                            if let request_response::Message::Request {
                                request,
                                channel,
                                ..
                            } = message
                            {
                                assert_eq!(peer, *client.local_peer_id());
                                server
                                    .behaviour_mut()
                                    .rr
                                    .send_response(channel, request)
                                    .expect("echo");
                            }
                        }
                        other => eprintln!("echo server: {other:?}"),
                    }
                }
                ev = client.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                            assert_eq!(peer_id, server_peer);
                            connected = true;
                            for p in &payloads {
                                client.behaviour_mut().rr.send_request(&server_peer, p.clone());
                            }
                        }
                        SwarmEvent::OutgoingConnectionError { error, .. } => {
                            panic!("echo dial failed: {error}");
                        }
                        SwarmEvent::Behaviour(EchoBytesEvent::Rr(
                            request_response::Event::Message { message, .. },
                        )) => {
                            if let request_response::Message::Response { response, .. } = message
                            {
                                let expect = Sha256::digest(&payloads[done]);
                                assert_eq!(response.len(), payloads[done].len());
                                assert_eq!(Sha256::digest(&response[..]), expect);
                                done += 1;
                            }
                        }
                        other => eprintln!("echo client: {other:?}"),
                    }
                }
            }
            if connected && done == payloads.len() {
                break;
            }
        }
    })
    .await
    .expect("echo digests");
}

#[tokio::test]
async fn wrong_hostname_rejected() {
    let (trust, leaf_key, leaf_cert) = temp_ca_and_leaf("correct.example.test");
    let server_tls = tls_server(leaf_key, vec![leaf_cert]).unwrap();
    let client_tls = tls_client_with_anchor(&trust).unwrap();

    let server_kp = Keypair::generate_ed25519();
    let client_kp = Keypair::generate_ed25519();
    let server_transport = build_wss_noise_yamux(&server_kp, server_tls).unwrap();
    let client_transport = build_wss_noise_yamux(&client_kp, client_tls).unwrap();
    let mut server = swarm_from_transport(server_kp, server_transport);
    let mut client = swarm_from_transport(client_kp, client_transport);

    server.listen_on(wss_listen()).unwrap();
    let bound = wait_listen_addr(&mut server).await;
    let dial = wss_dial(
        "wrong.example.test",
        tcp_port(&bound),
        *server.local_peer_id(),
    );
    client.dial(dial).unwrap();

    let failed = timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                ev = client.select_next_some() => {
                    eprintln!("wrong-host client: {ev:?}");
                    match ev {
                        SwarmEvent::OutgoingConnectionError { .. } => return true,
                        SwarmEvent::ConnectionEstablished { .. } => return false,
                        _ => {}
                    }
                }
                _ = server.select_next_some() => {}
            }
        }
    })
    .await
    .expect("dial outcome");
    assert!(failed, "wrong SNI hostname must not establish Noise session");
}
