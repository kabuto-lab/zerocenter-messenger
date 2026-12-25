//! R8 red-team reproductions. Loopback only, throwaway identities.
//!
//! Each test states the behaviour we want and failed before R9 (F01 to F08,
//! `plans/RELEASE_100/reports/R8.md`). Two of them fill a keeper and take
//! minutes in a debug build.
use async_trait::async_trait;
use libp2p::{
    futures::{
        io::{AsyncRead, AsyncWrite, AsyncWriteExt},
        StreamExt,
    },
    identity::Keypair,
    multiaddr::Protocol,
    noise, request_response,
    request_response::ProtocolSupport,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder,
};
use std::{io, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use ME55_messenger::{
    crypto::keyring::DekSource,
    network::{
        mailbox_codec::MailboxCodec, DirectMessageRequest, DirectMessageResponse, PrekeyRequest,
        PrekeyResponse,
    },
    protocol::{
        mailbox::*, prekey::PrekeyLocator, prekey::SignedPrekeyRef, EncryptedPayload, EnvelopeV2,
        ProtocolMessage,
    },
    storage::KeeperStore,
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// ------------------------------------------------------------- real node

struct Node {
    peer: PeerId,
    tx: mpsc::Sender<NodeCommand>,
    task: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Node {
    async fn start(edit: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config {
            profile: "claude-r8-security".into(),
            data_dir: dir.path().to_owned(),
            use_default_bootstraps: false,
            disable_mdns: true,
            ..Config::default()
        };
        edit(&mut config);
        let identity = Identity::generate();
        let lock = ProfileLock::acquire(dir.path()).unwrap();
        let mut node = P2PNode::new(
            config,
            identity.clone(),
            [8; 32],
            DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        let task = tokio::spawn(async move {
            let _ = node.run_with_commands(rx).await;
        });
        Self {
            peer: identity.peer_id(),
            tx,
            task,
            _dir: dir,
        }
    }
    /// `/ip4/127.0.0.1/tcp/<port>`, without the identity.
    async fn address(&self) -> Multiaddr {
        timeout(Duration::from_secs(20), async {
            loop {
                let (tx, rx) = oneshot::channel();
                self.tx
                    .send(NodeCommand::QueryListenAddrs(tx))
                    .await
                    .unwrap();
                let port = rx.await.unwrap().iter().find_map(|a| {
                    a.iter().find_map(|p| match p {
                        Protocol::Tcp(port) => Some(port),
                        _ => None,
                    })
                });
                if let Some(port) = port {
                    return format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    }
    async fn connected(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryConnectedPeers(tx))
            .await
            .unwrap();
        rx.await.unwrap().len()
    }
    async fn texts_from(&self, peer: PeerId) -> usize {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(NodeCommand::QueryMessages(peer, tx))
            .await
            .unwrap();
        rx.await.unwrap().len()
    }
}

fn swarm<B: NetworkBehaviour>(key: &Keypair, behaviour: B) -> Swarm<B> {
    SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_behaviour(|_| behaviour)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build()
}

// ------------------------------------------- F01: who talks to whom oracle

type Rpc<Q, R> = request_response::cbor::Behaviour<Q, R>;

/// One request of a stranger over its own connection.
async fn ask<Q, R>(protocol: &'static str, node: &Node, request: Q) -> R
where
    Q: serde::Serialize + serde::de::DeserializeOwned + Send + 'static,
    R: serde::Serialize + serde::de::DeserializeOwned + Send + 'static,
{
    let key = Keypair::generate_ed25519();
    let mut stranger = swarm(
        &key,
        Rpc::<Q, R>::new(
            [(StreamProtocol::new(protocol), ProtocolSupport::Outbound)],
            request_response::Config::default(),
        ),
    );
    stranger.add_peer_address(node.peer, node.address().await);
    stranger.behaviour_mut().send_request(&node.peer, request);
    timeout(Duration::from_secs(20), async {
        loop {
            match stranger.select_next_some().await {
                SwarmEvent::Behaviour(request_response::Event::Message {
                    message: request_response::Message::Response { response, .. },
                    ..
                }) => return response,
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    error, ..
                }) => panic!("request failed: {error}"),
                _ => {}
            }
        }
    })
    .await
    .expect("no answer")
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A sealed envelope that claims to come from `victim`. Needs only public data:
/// the prekey of the recipient and the signed prekey reference of the victim.
/// The empty inner signature is the "deniable" form, which is always accepted.
fn forged_sealed_hello(
    recipient: PeerId,
    recipient_prekey: PrekeyLocator,
    victim: PeerId,
    victim_ref: SignedPrekeyRef,
) -> Vec<u8> {
    let at = now();
    let ephemeral = x25519_dalek::StaticSecret::from([0x42; 32]);
    let payload = EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(at),
        recipient_prekey: Some(recipient_prekey),
        x3dh_identity: Some(victim_ref),
        x3dh_responder: Some(recipient_prekey),
        dh: *x25519_dalek::PublicKey::from(&ephemeral).as_bytes(),
        pn: 0,
        n: 0,
        ct: vec![0; 48],
        x3dh_eph: Some(*x25519_dalek::PublicKey::from(&ephemeral).as_bytes()),
        otpk_id: None,
        kind: 0,
        ml_kem_ct: None,
        repair_tag: None,
    };
    let mut envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: recipient.to_bytes(),
            recipient_prekey: Some(recipient_prekey),
            timestamp: at,
            expires_at: at + 600,
            deniable: true,
        },
        payload.to_bytes().unwrap(),
        &Keypair::generate_ed25519(),
    )
    .unwrap();
    let mut ad = b"ME55-sealed-selector-ad-v2".to_vec();
    lp(&mut ad, &recipient.to_bytes());
    lp(&mut ad, &recipient_prekey.canonical());
    let mut cert = Vec::new();
    lp(&mut cert, &victim.to_bytes());
    lp(&mut cert, &[]);
    envelope.sealed_sender =
        ME55_messenger::crypto::sealed_v2::seal(&recipient_prekey.public, &cert, &ad).unwrap();
    envelope.to_bytes().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn forged_sealed_sender_does_not_reveal_who_has_a_session() {
    let alice = Node::start(|_| {}).await;
    let bob = Node::start(|_| {}).await;
    let outsider = Identity::generate(); // Never talked to Bob.

    let mut address = bob.address().await;
    address.push(Protocol::P2p(bob.peer));
    alice.tx.send(NodeCommand::Connect(address)).await.unwrap();
    alice
        .tx
        .send(NodeCommand::Send(bob.peer, "hello".into()))
        .await
        .unwrap();
    timeout(Duration::from_secs(40), async {
        while bob.texts_from(alice.peer).await == 0 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("Alice and Bob did not establish a session");

    // Everything below is done by a stranger with public data only.
    let prekey = |node| async move {
        let response: PrekeyResponse = ask("/ME55/prekey/2.0.0", node, PrekeyRequest).await;
        response.prekey.expect("signed prekey reference")
    };
    let (bob_ref, alice_ref) = (prekey(&bob).await, prekey(&alice).await);
    let mut answers = Vec::new();
    for (peer, reference) in [
        (alice.peer, alice_ref),
        (outsider.peer_id(), outsider.signed_prekey_ref().unwrap()),
    ] {
        let wire = forged_sealed_hello(bob.peer, bob_ref.locator, peer, reference);
        let answer: DirectMessageResponse = ask(
            "/ME55/direct-message/8.0.0",
            &bob,
            DirectMessageRequest(wire),
        )
        .await;
        answers.push(answer);
    }
    println!(
        "R8-F01 has a session: {:?}; no session: {:?}",
        answers[0], answers[1]
    );
    assert_eq!(
        answers[0], answers[1],
        "the answer to a stranger depends on Bob's private contact graph"
    );
}

// --------------------------------------- F02: silent mailbox streams

/// Opens the stream, sends one byte of the length prefix and goes silent.
#[derive(Clone, Default)]
struct SilentCodec;
#[async_trait]
impl request_response::Codec for SilentCodec {
    type Protocol = StreamProtocol;
    type Request = ();
    type Response = ();
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
    ) -> io::Result<()> {
        Ok(())
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
    ) -> io::Result<()> {
        Ok(())
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        stream: &mut T,
        _: (),
    ) -> io::Result<()> {
        stream.write_all(&[0]).await?;
        stream.flush().await?;
        std::future::pending().await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
        _: (),
    ) -> io::Result<()> {
        Ok(())
    }
}

const MAILBOX: StreamProtocol = StreamProtocol::new("/ME55/mailbox/1.0.0");

async fn list_inbox(keeper: &Node) -> Result<ResponseBody, String> {
    let key = Keypair::generate_ed25519();
    let mut client = swarm(
        &key,
        request_response::Behaviour::with_codec(
            MailboxCodec::default(),
            [(MAILBOX, ProtocolSupport::Outbound)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(10)),
        ),
    );
    client.add_peer_address(keeper.peer, keeper.address().await);
    let request = MailboxRequest::new(
        keeper.peer.to_bytes(),
        RequestBody::List {
            recipient: key.public().to_peer_id().to_bytes(),
            after: 0,
            upper: None,
            limit: 8,
        },
        &key,
        now(),
    )
    .unwrap();
    client.behaviour_mut().send_request(&keeper.peer, request);
    timeout(Duration::from_secs(20), async {
        loop {
            match client.select_next_some().await {
                SwarmEvent::Behaviour(request_response::Event::Message {
                    message: request_response::Message::Response { response, .. },
                    ..
                }) => return Ok(response.body),
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    error, ..
                }) => return Err(error.to_string()),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| Err("no answer in 20 s".into()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn one_silent_peer_does_not_close_the_mailbox_for_others() {
    let keeper = Node::start(|c| c.enable_mailbox_keeper = true).await;
    list_inbox(&keeper)
        .await
        .expect("the keeper must work before the attack");

    let mut attacker = swarm(
        &Keypair::generate_ed25519(),
        request_response::Behaviour::with_codec(
            SilentCodec,
            [(MAILBOX, ProtocolSupport::Outbound)],
            request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
        ),
    );
    // Connect first: requests made before that dial in parallel and all fail.
    let mut address = keeper.address().await;
    address.push(Protocol::P2p(keeper.peer));
    attacker.dial(address).unwrap();
    let target = keeper.peer;
    let (opened_tx, opened) = oneshot::channel();
    let failures = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = failures.clone();
    let attack = tokio::spawn(async move {
        let mut opened_tx = Some(opened_tx);
        loop {
            match attacker.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => {
                    for _ in 0..16 {
                        attacker.behaviour_mut().send_request(&target, ());
                    }
                    if let Some(tx) = opened_tx.take() {
                        let _ = tx.send(());
                    }
                }
                SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                    error, ..
                }) => seen.lock().unwrap().push(error.to_string()),
                _ => {}
            }
        }
    });
    opened.await.expect("the silent peer did not connect");
    sleep(Duration::from_secs(3)).await;
    let mut during = Vec::new();
    for _ in 0..4 {
        during.push(list_inbox(&keeper).await.map(|_| "served"));
    }
    attack.abort();
    // A fix may close silent streams, so failures are printed, not asserted.
    println!(
        "R8-F02 silent streams closed: {}; honest clients: {during:?}",
        failures.lock().unwrap().len()
    );
    assert!(
        during.iter().all(|answer| answer.is_ok()),
        "one silent peer closed the mailbox for others"
    );
}

// -------------------------------------------- F03: unlimited connections

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_limits_connections_from_one_address() {
    const TRIED: usize = 400;
    let node = Node::start(|c| c.enable_relay_server = true).await;
    let address = node.address().await;
    // One process, one address, a fresh identity for each connection.
    let mut held = Vec::new();
    for _ in 0..TRIED {
        let mut s = swarm(
            &Keypair::generate_ed25519(),
            libp2p::swarm::dummy::Behaviour,
        );
        s.dial(address.clone()).unwrap();
        held.push(tokio::spawn(async move {
            loop {
                s.select_next_some().await;
            }
        }));
    }
    let mut peak = 0;
    for _ in 0..40 {
        peak = peak.max(node.connected().await);
        if peak == TRIED {
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    for task in held {
        task.abort();
    }
    println!("R8-F03 connections held from one address: {peak} of {TRIED}");
    assert!(
        peak <= 64,
        "{peak} connections of one address were accepted at once"
    );
}

// ------------------------------------------------- F04: relay slots

#[derive(NetworkBehaviour)]
struct RelayUser {
    relay: libp2p::relay::client::Behaviour,
}

fn relay_user() -> (PeerId, Swarm<RelayUser>) {
    let key = Keypair::generate_ed25519();
    let swarm = SwarmBuilder::with_existing_identity(key.clone())
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .unwrap()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, relay| RelayUser { relay })
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(600)))
        .build();
    (key.public().to_peer_id(), swarm)
}

/// Reserve a place at the relay and keep serving it. `false` if refused.
async fn reserve(relay: &Multiaddr) -> Option<(PeerId, tokio::task::JoinHandle<()>)> {
    let (peer, mut user) = relay_user();
    user.listen_on(relay.clone().with(Protocol::P2pCircuit))
        .unwrap();
    let accepted = timeout(Duration::from_secs(15), async {
        loop {
            match user.select_next_some().await {
                SwarmEvent::Behaviour(RelayUserEvent::Relay(
                    libp2p::relay::client::Event::ReservationReqAccepted { .. },
                )) => return true,
                SwarmEvent::ListenerClosed { .. } => return false,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    accepted.then(|| {
        (
            peer,
            tokio::spawn(async move {
                loop {
                    user.select_next_some().await;
                }
            }),
        )
    })
}

/// Open one circuit to `target` and hold it.
async fn circuit(relay: &Multiaddr, target: PeerId) -> Option<tokio::task::JoinHandle<()>> {
    let (_, mut user) = relay_user();
    user.dial(
        relay
            .clone()
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(target)),
    )
    .unwrap();
    let opened = timeout(Duration::from_secs(15), async {
        loop {
            match user.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                    return true
                }
                SwarmEvent::OutgoingConnectionError { .. } => return false,
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    opened.then(|| {
        tokio::spawn(async move {
            loop {
                user.select_next_some().await;
            }
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_cannot_take_every_circuit_of_the_relay() {
    let relay = Node::start(|c| c.enable_relay_server = true).await;
    let mut address = relay.address().await;
    address.push(Protocol::P2p(relay.peer));

    let (honest, _honest_task) = reserve(&address).await.expect("honest reservation");
    let warm = circuit(&address, honest)
        .await
        .expect("the relay must work before the attack");
    warm.abort();
    let _ = warm.await;
    sleep(Duration::from_secs(1)).await;

    let (sink, _sink_task) = reserve(&address).await.expect("attacker reservation");
    let mut held = Vec::new();
    for _ in 0..24 {
        match circuit(&address, sink).await {
            Some(task) => held.push(task),
            None => break,
        }
    }
    let during = circuit(&address, honest).await;
    println!(
        "R8-F04 circuits held by one address: {}; honest circuit opened: {}",
        held.len(),
        during.is_some()
    );
    for task in held {
        task.abort();
    }
    assert!(
        during.is_some(),
        "no circuit is left for two honest people behind NAT"
    );
}

/// Calls to people who are not at the relay leave no trace in the share of an
/// address: four users behind it, ten such calls each, then a real one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_to_absent_people_do_not_use_up_the_circuits_of_an_address() {
    let relay = Node::start(|c| c.enable_relay_server = true).await;
    let mut address = relay.address().await;
    address.push(Protocol::P2p(relay.peer));
    let (present, _task) = reserve(&address).await.expect("reservation");
    let mut users = Vec::new();
    for _ in 0..4 {
        let (_, mut user) = relay_user();
        user.dial(address.clone()).unwrap();
        while !user.is_connected(&relay.peer) {
            user.select_next_some().await;
        }
        for _ in 0..10 {
            let absent = PeerId::random();
            let call = address
                .clone()
                .with(Protocol::P2pCircuit)
                .with(Protocol::P2p(absent));
            user.dial(call).unwrap();
            let refused = timeout(Duration::from_secs(15), async {
                loop {
                    if let SwarmEvent::OutgoingConnectionError {
                        peer_id: Some(p), ..
                    } = user.select_next_some().await
                    {
                        if p == absent {
                            return;
                        }
                    }
                }
            });
            refused.await.expect("the relay must answer");
        }
        // Still connected: a closed connection would give everything back.
        assert!(user.is_connected(&relay.peer));
        users.push(user);
    }
    assert!(circuit(&address, present).await.is_some());
}

// --------------------------------------------- F05: keeper capacity

/// A maximum size drop from a fresh identity to `recipient`.
fn big_drop(publisher: &Keypair, recipient: PeerId, salt: u32, at: i64) -> MailboxRecord {
    let mut envelope = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: recipient.to_bytes(),
            recipient_prekey: None,
            timestamp: at,
            expires_at: at + 7 * 24 * 3600,
            deniable: true,
        },
        salt.to_be_bytes().to_vec(),
        publisher,
    )
    .unwrap();
    // The keeper cannot open the payload, so its content is not checked. Bytes
    // are JSON numbers: a zero costs two characters.
    envelope.payload.resize((MAX_WIRE - 2048) / 2, 0);
    MailboxRecord::new(envelope.to_bytes().unwrap(), publisher, at).unwrap()
}

/// Strangers fill the storage until it refuses. Returns identities and drops used.
fn flood(
    store: &mut KeeperStore,
    keeper: &Keypair,
    mut recipient: impl FnMut() -> PeerId,
    identities: usize,
    at: i64,
) -> (usize, usize) {
    let mut accepted = 0;
    for index in 0..identities {
        let publisher = Keypair::generate_ed25519();
        let target = recipient();
        let before = accepted;
        for salt in 0..16 {
            let record = big_drop(&publisher, target, salt, at);
            if !put(store, keeper, &publisher, record, at) {
                break;
            }
            accepted += 1;
        }
        if accepted == before {
            return (index, accepted);
        }
    }
    (identities, accepted)
}

fn put(
    store: &mut KeeperStore,
    keeper: &Keypair,
    publisher: &Keypair,
    record: MailboxRecord,
    at: i64,
) -> bool {
    let request = MailboxRequest::new(
        keeper.public().to_peer_id().to_bytes(),
        RequestBody::Put { record },
        publisher,
        at,
    )
    .unwrap();
    match store.handle(&request, publisher.public().to_peer_id(), keeper, at) {
        Ok(response) => matches!(response.body, ResponseBody::Stored { .. }),
        // The SQLite page limit can be reached before the byte quota.
        Err(error) => {
            println!("keeper error instead of an answer: {error:#}");
            false
        }
    }
}

#[test]
fn strangers_cannot_fill_the_inbox_of_one_person() {
    let dir = tempfile::tempdir().unwrap();
    let keeper = Keypair::generate_ed25519();
    let mut store = KeeperStore::open(dir.path(), [5; 32], keeper.public().to_peer_id()).unwrap();
    let victim = Keypair::generate_ed25519().public().to_peer_id();
    let at = now();
    let (identities, drops) = flood(&mut store, &keeper, || victim, 40, at);
    let friend = Keypair::generate_ed25519();
    let record = big_drop(&friend, victim, 0, at);
    let stored = put(&mut store, &keeper, &friend, record, at);
    println!("R8-F05 inbox: {identities} identities, {drops} drops, friend stored: {stored}");
    assert!(stored, "a friend can no longer leave an offline message");
}

#[test]
fn strangers_cannot_fill_the_whole_keeper() {
    let dir = tempfile::tempdir().unwrap();
    let keeper = Keypair::generate_ed25519();
    let mut store = KeeperStore::open(dir.path(), [5; 32], keeper.public().to_peer_id()).unwrap();
    let at = now();
    let started = std::time::Instant::now();
    let (identities, drops) = flood(
        &mut store,
        &keeper,
        || Keypair::generate_ed25519().public().to_peer_id(),
        200,
        at,
    );
    let took = started.elapsed();
    let (friend, somebody) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let record = big_drop(&friend, somebody.public().to_peer_id(), 0, at);
    let stored = put(&mut store, &keeper, &friend, record, at);
    println!("R8-F05 keeper: {identities} identities, {drops} drops in {took:?}, stored: {stored}");
    assert!(stored, "nobody can leave an offline message any more");
}

/// F06: `List` returns short index rows but decrypts, parses and verifies the
/// complete records, on the thread that drives the whole node.
#[test]
fn listing_an_inbox_is_cheap_for_the_keeper() {
    let dir = tempfile::tempdir().unwrap();
    let keeper = Keypair::generate_ed25519();
    let mut store = KeeperStore::open(dir.path(), [5; 32], keeper.public().to_peer_id()).unwrap();
    let owner = Keypair::generate_ed25519();
    let at = now();
    let me = owner.public().to_peer_id();
    let (_, drops) = flood(&mut store, &keeper, || me, 40, at);
    let request = MailboxRequest::new(
        keeper.public().to_peer_id().to_bytes(),
        RequestBody::List {
            recipient: me.to_bytes(),
            after: 0,
            upper: None,
            limit: MAX_PAGE as u16,
        },
        &owner,
        at,
    )
    .unwrap();
    let started = std::time::Instant::now();
    let response = store.handle(&request, me, &keeper, at).unwrap();
    let took = started.elapsed();
    let entries = match response.body {
        ResponseBody::Page { page } => page.entries.len(),
        other => panic!("unexpected answer {other:?}"),
    };
    println!("R8-F06 one List: {drops} drops, {entries} index rows, {took:?}");
    assert!(took < Duration::from_millis(100), "one List took {took:?}");
}

/// F07: requests about groups that do not exist occupy the places reserved for
/// members. Sixteen free identities repeat it every two minutes.
#[test]
fn strangers_cannot_block_group_recovery_for_members() {
    use ME55_messenger::{
        protocol::group_recovery::{RecoveryNeed, RecoveryRequest, RecoveryStatus},
        storage::MessageStore,
    };
    let dir = tempfile::tempdir().unwrap();
    let store = MessageStore::open(dir.path(), [6; 32]).unwrap();
    let (founder, member) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (me, friend) = (
        founder.public().to_peer_id().to_bytes(),
        member.public().to_peer_id().to_bytes(),
    );
    let group = [7; 32];
    store
        .group_create_atomic(&group, "group", &me, &[me.clone(), friend.clone()], 0)
        .unwrap();
    let ask = |key: &Keypair, group| {
        let request = RecoveryRequest::new(
            group,
            me.clone(),
            RecoveryNeed::Roster { known_epoch: None },
            key,
            now(),
        )
        .unwrap();
        store.answer_group_recovery(
            &request,
            &key.public().to_peer_id().to_bytes(),
            &me,
            &founder,
        )
    };
    assert!(matches!(
        ask(&member, group),
        Ok(RecoveryStatus::Queued { .. })
    ));
    let mut taken = 0;
    for _ in 0..16 {
        let stranger = Keypair::generate_ed25519();
        for _ in 0..16 {
            taken += usize::from(ask(&stranger, [9; 32]).is_ok());
        }
    }
    let answer = ask(&member, group);
    println!(
        "R8-F07 places taken by strangers: {taken}; member: {:?}",
        answer
            .as_ref()
            .map(|_| "answered")
            .map_err(|e| e.to_string())
    );
    assert!(answer.is_ok(), "a member of the group is refused");
}

/// F08, found by fuzzing: the length limit is applied to the text as typed, but
/// caches store the canonical text, where a space becomes `%20`.
#[test]
fn canonical_text_of_an_accepted_seed_address_is_accepted() {
    use ME55_messenger::network::bootstrap::seed_address;
    let peer = Keypair::generate_ed25519().public().to_peer_id();
    let typed = format!(
        "/ip4/127.0.0.1/tcp/1/x-parity-ws/{}/p2p/{peer}",
        " ".repeat(200)
    );
    let canonical = seed_address(&typed).expect("accepted as typed").to_string();
    println!(
        "R8-F08 typed: {} bytes, canonical: {} bytes",
        typed.len(),
        canonical.len()
    );
    assert!(seed_address(&canonical).is_ok());
}
