//! Voice messages between real nodes. Everything stays on localhost: built-in
//! bootstraps and mDNS are off, and every address comes from the test itself.
//! ME55_TEST_VOICE_WSS=1 runs the same scenarios under HttpsOnly (TLS/WSS).
use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use std::time::{Duration, Instant};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};
use ME55_messenger::{
    core::voice_api::{
        VoiceBlob, VoiceChat, VoiceDeliveryDto, VoiceDeliveryState as State, VoiceDto, VoiceSend,
    },
    core::{GuiEvent, MessageDto},
    crypto::keyring::DekSource,
    protocol::{voice::VoiceCodec, GroupId},
    Config, Identity, NodeCommand, P2PNode, ProfileLock,
};

const STUB: &str = "Чтобы его прослушать, обновите ME55.";

fn use_wss() -> bool {
    let selected = std::env::var("ME55_TEST_VOICE_WSS").as_deref() == Ok("1");
    assert!(
        !selected || cfg!(feature = "https-transport"),
        "WSS test mode requires https-transport; no raw fallback"
    );
    selected
}

#[cfg(feature = "https-transport")]
fn strict_wss(config: &mut Config) {
    static TLS: std::sync::OnceLock<[Vec<u8>; 3]> = std::sync::OnceLock::new();
    let [ca, cert, key] = TLS.get_or_init(|| {
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        [ca.der().to_vec(), cert.der().to_vec(), key.serialize_der()]
    });
    config.transport_policy = ME55_messenger::network::TransportPolicy::HttpsOnly;
    config.https_lab_ports = true;
    config.https_lab_trust_ders = vec![ca.clone()];
    config.https_lab_server_cert_key = Some((cert.clone(), key.clone()));
}

struct Node {
    dir: tempfile::TempDir,
    identity: Identity,
    keeper: bool,
    keepers: Vec<String>,
    /// A client from before voice messages, see `Config::voice_lab_disabled`.
    old: bool,
    port: u16,
    tx: mpsc::Sender<NodeCommand>,
    events: mpsc::Receiver<GuiEvent>,
    task: tokio::task::JoinHandle<()>,
}
impl Node {
    async fn new() -> Self {
        Self::start(false, vec![], false).await
    }
    async fn start(keeper: bool, keepers: Vec<String>, old: bool) -> Self {
        let mut node = Self {
            dir: tempfile::tempdir().unwrap(),
            identity: Identity::generate(),
            keeper,
            keepers,
            old,
            port: 0,
            tx: mpsc::channel(1).0,
            events: mpsc::channel(1).1,
            task: tokio::spawn(async {}),
        };
        node.restart().await;
        node
    }
    async fn restart(&mut self) {
        self.stop().await;
        let lock = ProfileLock::acquire(self.dir.path()).unwrap();
        if self.dir.path().join("identity.json").exists() {
            self.identity = Identity::load_or_create(&lock).unwrap();
        } else {
            self.identity.save(&lock).unwrap();
        }
        #[allow(unused_mut)]
        let mut config = Config {
            profile: "voice-test".into(),
            data_dir: self.dir.path().to_owned(),
            use_default_bootstraps: false,
            disable_mdns: true,
            enable_mailbox_keeper: self.keeper,
            mailbox_keepers: self.keepers.clone(),
            listen_port: self.port,
            voice_lab_disabled: self.old,
            ..Config::default()
        };
        #[cfg(feature = "https-transport")]
        if use_wss() {
            strict_wss(&mut config);
        }
        assert_eq!(config.transport_policy.requires_wss(), use_wss());
        let identity = self.identity.clone();
        let mut node = P2PNode::new(config, identity, [77; 32], DekSource::Ephemeral, lock)
            .await
            .unwrap();
        let (events, received) = mpsc::channel(1024);
        node.set_gui_event_sender(events);
        node.start().await.unwrap();
        let (tx, rx) = mpsc::channel(32);
        self.tx = tx;
        self.events = received;
        self.task = tokio::spawn(async move { node.run_with_commands(rx).await.unwrap() });
        self.port = self.listen_port().await;
    }
    async fn stop(&mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
        self.task = tokio::spawn(async {});
    }
    fn peer(&self) -> PeerId {
        self.identity.peer_id()
    }
    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> NodeCommand) -> T {
        let (tx, rx) = oneshot::channel();
        self.tx.send(command(tx)).await.unwrap();
        timeout(Duration::from_secs(10), rx).await.unwrap().unwrap()
    }
    async fn listen_port(&self) -> u16 {
        timeout(Duration::from_secs(5), async {
            loop {
                let addresses = self.ask(NodeCommand::QueryListenAddrs).await;
                for part in addresses.iter().flat_map(|address| address.iter()) {
                    if let Protocol::Tcp(port) = part {
                        return port;
                    }
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap()
    }
    fn address(&self) -> Multiaddr {
        let route = if use_wss() {
            format!("/dns4/localhost/tcp/{}/wss", self.port)
                .parse::<Multiaddr>()
                .unwrap()
                .into_iter()
                .map(|part| match part {
                    Protocol::Wss(_) => Protocol::Wss("/me55/transport/v1".into()),
                    part => part,
                })
                .collect()
        } else {
            format!("/ip4/127.0.0.1/tcp/{}", self.port)
                .parse::<Multiaddr>()
                .unwrap()
        };
        route.with(Protocol::P2p(self.peer()))
    }
    async fn connect(&self, other: &Node) {
        self.tx
            .send(NodeCommand::Connect(other.address()))
            .await
            .unwrap();
        timeout(Duration::from_secs(10), async {
            while !self
                .ask(NodeCommand::QueryConnectedPeers)
                .await
                .contains(&other.peer())
            {
                sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("peers did not connect");
    }
    async fn send_voice(&self, chat: VoiceChat, id: u8, bytes: &[u8]) -> i64 {
        let voice = VoiceSend {
            chat,
            client_id: [id; 16],
            codec: VoiceCodec::OpusWebm,
            duration_ms: 42_000,
            bytes: bytes.to_vec(),
        };
        self.ask(|tx| NodeCommand::SendVoiceStored(voice, tx))
            .await
            .unwrap()
    }
    async fn send_text(&self, peer: PeerId, text: &str) {
        self.ask(|tx| NodeCommand::SendStored(peer, text.into(), tx))
            .await
            .unwrap();
    }
    async fn messages(&self, peer: PeerId) -> Vec<MessageDto> {
        self.ask(|tx| NodeCommand::QueryMessagePage(peer, None, tx))
            .await
            .unwrap()
    }
    /// Every voice row of a chat.
    async fn voices(&self, chat: VoiceChat) -> Vec<VoiceDto> {
        match chat {
            VoiceChat::Direct(peer) => {
                let rows = self.messages(peer).await;
                rows.into_iter().filter_map(|m| m.voice).collect()
            }
            VoiceChat::Group(group) => {
                let rows = self
                    .ask(|tx| NodeCommand::QueryGroupMessagePage(group, None, tx))
                    .await
                    .unwrap();
                rows.into_iter().filter_map(|m| m.voice).collect()
            }
        }
    }
    async fn blob(&self, voice: &VoiceDto) -> VoiceBlob {
        let id = voice.voice_id.parse().unwrap();
        self.ask(|tx| NodeCommand::QueryVoiceBlob(id, tx))
            .await
            .unwrap()
    }
    async fn delivery(&self, chat: VoiceChat) -> VoiceDeliveryDto {
        let mut voices = self.voices(chat).await;
        assert_eq!(voices.len(), 1);
        voices.remove(0).delivery.unwrap()
    }
    async fn until(
        &self,
        chat: VoiceChat,
        seconds: u64,
        done: impl Fn(&VoiceDeliveryDto) -> bool,
    ) -> VoiceDeliveryDto {
        let started = Instant::now();
        loop {
            let delivery = self.delivery(chat).await;
            if done(&delivery) {
                return delivery;
            }
            assert!(
                started.elapsed() < Duration::from_secs(seconds),
                "delivery did not get there: {delivery:?}"
            );
            sleep(Duration::from_millis(50)).await;
        }
    }
    /// Exactly one recording has arrived, whole and unchanged.
    async fn received(&self, chat: VoiceChat, seconds: u64, expected: &[u8]) {
        let started = Instant::now();
        let voice = loop {
            let mut voices = self.voices(chat).await;
            if let Some(voice) = voices.pop() {
                assert!(voices.is_empty(), "the recording was shown twice");
                break voice;
            }
            assert!(
                started.elapsed() < Duration::from_secs(seconds),
                "no recording after {seconds} s"
            );
            sleep(Duration::from_millis(50)).await;
        };
        assert!(voice.ready && voice.delivery.is_none());
        assert_eq!(voice.duration_ms, 42_000);
        assert!(self.blob(&voice).await.bytes == expected);
    }
    fn drain_events(&mut self) -> Vec<GuiEvent> {
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
    /// The last progress event is that of the whole delivery. The node stores a
    /// state first and reports it at the end of its next voice round, so a query
    /// may be answered in between.
    async fn reported_whole(&mut self, total: u32) {
        let mut seen = Vec::new();
        let started = Instant::now();
        while !seen.contains(&(total, total)) {
            assert!(started.elapsed() < Duration::from_secs(10), "{seen:?}");
            sleep(Duration::from_millis(20)).await;
            seen.extend(progress(&self.drain_events()));
        }
        assert_eq!(seen.last(), Some(&(total, total)), "{seen:?}");
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn recording(len: usize) -> Vec<u8> {
    let mut file: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
    file[..4].copy_from_slice(&[0x1a, 0x45, 0xdf, 0xa3]);
    file
}

/// A text both ways: keys, sessions and each other's voice support are known.
async fn acquaint(a: &Node, b: &Node) {
    a.connect(b).await;
    a.send_text(b.peer(), "hello").await;
    b.send_text(a.peer(), "hello yourself").await;
    timeout(Duration::from_secs(20), async {
        while a.messages(b.peer()).await.len() < 2 || b.messages(a.peer()).await.len() < 2 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("texts did not arrive");
}

fn progress(events: &[GuiEvent]) -> Vec<(u32, u32)> {
    events
        .iter()
        .filter_map(|event| match event {
            GuiEvent::VoiceProgress {
                client_id,
                sent_parts,
                total_parts,
                ..
            } => {
                assert_eq!(client_id, &"01".repeat(16));
                Some((*sent_parts, *total_parts))
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_recording_reaches_an_online_contact_and_texts_do_not_wait_for_it() {
    let mut alice = Node::new().await;
    let mut bob = Node::new().await;
    alice.connect(&bob).await;
    bob.drain_events();
    // Voice is the very first message: it also opens the session.
    let file = recording(5 * 89_146 - 10);
    let chat = VoiceChat::Direct(bob.peer());
    let history = alice.send_voice(chat, 1, &file).await;
    assert_eq!(alice.send_voice(chat, 1, &file).await, history);
    alice.until(chat, 30, |d| d.sent_parts >= 1).await;
    let first_part = Instant::now();
    // A text sent in the middle overtakes the remaining parts.
    let started = Instant::now();
    alice.send_text(bob.peer(), "urgent").await;
    while bob.messages(alice.peer()).await.is_empty() {
        assert!(started.elapsed() < Duration::from_secs(5));
        sleep(Duration::from_millis(20)).await;
    }
    let text_delay = started.elapsed();
    assert!(
        alice.delivery(chat).await.state == State::Sending,
        "the text arrived only after the whole recording"
    );
    let done = alice
        .until(chat, 60, |d| d.state == State::Acknowledged)
        .await;
    assert_eq!((done.sent_parts, done.total_parts), (5, 5));
    // Four more parts, each after a pause of at least a second.
    assert!(first_part.elapsed() > Duration::from_millis(3900));
    assert_eq!((done.delivered_to, done.recipients), (1, 1));
    bob.received(VoiceChat::Direct(alice.peer()), 1, &file)
        .await;
    eprintln!("text during a 5-part recording: {text_delay:?}");

    let sent = progress(&alice.drain_events());
    assert!(sent.windows(2).all(|w| w[0].0 <= w[1].0), "{sent:?}");
    assert_eq!(sent.last(), Some(&(5, 5)));
    // Bob hears about the text and the whole recording, not about its parts.
    let received = bob.drain_events();
    let count = received
        .iter()
        .filter(|e| matches!(e, GuiEvent::DmReceived { .. }))
        .count();
    assert_eq!(count, 2, "{received:?}");
}

#[tokio::test]
async fn an_offline_contact_gets_the_recording_from_a_keeper() {
    let keeper = Node::start(true, vec![], false).await;
    let keepers = vec![keeper.address().to_string()];
    let mut alice = Node::start(false, keepers.clone(), false).await;
    let mut bob = Node::start(false, keepers, false).await;
    acquaint(&alice, &bob).await;
    bob.stop().await;
    let file = recording(3 * 89_146);
    let chat = VoiceChat::Direct(bob.peer());
    alice.drain_events();
    alice.send_voice(chat, 1, &file).await;
    let stored = alice.until(chat, 60, |d| d.state == State::InMailbox).await;
    assert_eq!((stored.sent_parts, stored.delivered_to), (3, 0));
    alice.reported_whole(3).await;
    // No second copy for the same keeper while nobody picks it up.
    let puts = count(&keeper, "SELECT count(*) FROM keeper_records");
    alice.stop().await;
    bob.restart().await;
    timeout(Duration::from_secs(40), async {
        while count(&bob, "SELECT count(*) FROM voice_chunks") == 0 {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("nothing was downloaded");
    let first_part = Instant::now();
    bob.received(VoiceChat::Direct(alice.peer()), 60, &file)
        .await;
    // The recipient does not pull the whole recording in one burst either.
    assert!(first_part.elapsed() > Duration::from_millis(3600));
    assert_eq!(count(&keeper, "SELECT count(*) FROM keeper_records"), puts);
    // The receipts wait for the sender as well.
    alice.restart().await;
    let done = alice
        .until(chat, 120, |d| d.state == State::Acknowledged)
        .await;
    assert_eq!(done.delivered_to, 1);
    let left = count(&alice, "SELECT count(*) FROM outbox WHERE kind>2");
    assert_eq!(left, 0);
}

/// The first message ever is a recording, and a text follows at once. The text
/// must not go ahead of the part that opens the session, nor fail because of it.
#[tokio::test]
async fn a_text_right_after_a_first_contact_by_voice_arrives() {
    let alice = Node::new().await;
    let bob = Node::new().await;
    alice.connect(&bob).await;
    let file = recording(3 * 89_146);
    let chat = VoiceChat::Direct(bob.peer());
    alice.send_voice(chat, 1, &file).await;
    alice.send_text(bob.peer(), "right after").await;
    let from = VoiceChat::Direct(alice.peer());
    bob.received(from, 40, &file).await;
    let texts = |rows: Vec<MessageDto>| rows.iter().filter(|m| m.voice.is_none()).count();
    assert_eq!(texts(bob.messages(alice.peer()).await), 1);
    let done = alice
        .until(chat, 20, |d| d.state == State::Acknowledged)
        .await;
    assert_eq!(done.delivered_to, 1);
    bob.send_text(alice.peer(), "answer").await;
    timeout(Duration::from_secs(10), async {
        while alice.messages(bob.peer()).await.len() < 3 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no answer");
    let refused = "SELECT count(*) FROM dm_deliveries WHERE state!='acknowledged' OR attempts>1";
    assert_eq!(count(&alice, refused), 0);
}

/// The same while the other side is away: both wait in a keeper.
#[tokio::test]
async fn a_first_contact_by_voice_and_a_text_wait_in_a_keeper() {
    let keeper = Node::start(true, vec![], false).await;
    let keepers = vec![keeper.address().to_string()];
    let mut alice = Node::start(false, keepers.clone(), false).await;
    let mut bob = Node::start(false, keepers, false).await;
    alice.connect(&bob).await;
    let fetch = NodeCommand::FetchPrekey(bob.peer());
    alice.tx.send(fetch).await.unwrap();
    timeout(Duration::from_secs(10), async {
        while count(&alice, "SELECT count(*) FROM prekey_bundle_cache") == 0 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("no keys");
    sleep(Duration::from_millis(500)).await; // What Bob supports.
    bob.stop().await;
    let file = recording(2 * 89_146);
    let chat = VoiceChat::Direct(bob.peer());
    alice.send_voice(chat, 1, &file).await;
    alice.send_text(bob.peer(), "right after").await;
    alice.until(chat, 60, |d| d.state == State::InMailbox).await;
    timeout(Duration::from_secs(40), async {
        while count(&keeper, "SELECT count(*) FROM keeper_records") < 3 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the text was not stored");
    alice.stop().await;
    bob.restart().await;
    bob.received(VoiceChat::Direct(alice.peer()), 60, &file)
        .await;
    timeout(Duration::from_secs(40), async {
        while bob.messages(alice.peer()).await.len() < 2 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the text did not arrive");
}

fn count(node: &Node, query: &str) -> i64 {
    let file = if node.keeper && query.contains("keeper_records") {
        "keeper.db"
    } else {
        "messages.db"
    };
    rusqlite::Connection::open(node.dir.path().join(file))
        .unwrap()
        .query_row(query, [], |r| r.get(0))
        .unwrap()
}

#[tokio::test]
async fn a_group_of_three_with_one_member_offline_gets_the_same_recording() {
    let keeper = Node::start(true, vec![], false).await;
    let keepers = vec![keeper.address().to_string()];
    let mut alice = Node::start(false, keepers.clone(), false).await;
    let bob = Node::start(false, keepers.clone(), false).await;
    let mut carol = Node::start(false, keepers, false).await;
    acquaint(&alice, &bob).await;
    acquaint(&alice, &carol).await;
    let members = vec![bob.peer(), carol.peer()];
    alice
        .ask(|tx| NodeCommand::GroupCreateStored("Трое".into(), members, tx))
        .await
        .unwrap();
    let group = alice.ask(NodeCommand::QueryGroups).await.remove(0);
    let group: GroupId = hex::decode(group.group_id).unwrap().try_into().unwrap();
    for node in [&bob, &carol] {
        timeout(Duration::from_secs(20), async {
            while node.ask(NodeCommand::QueryGroups).await.is_empty() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the invitation did not arrive");
    }
    carol.stop().await;
    let chat = VoiceChat::Group(group);
    let file = recording(2 * 89_146 + 4000);
    alice.drain_events();
    alice.send_voice(chat, 1, &file).await;
    bob.received(chat, 60, &file).await;
    let mailbox = alice
        .until(chat, 90, |d| d.sent_parts == d.total_parts)
        .await;
    assert_eq!((mailbox.recipients, mailbox.total_parts), (2, 6));
    alice.reported_whole(6).await;
    carol.restart().await;
    carol.received(chat, 90, &file).await;
    let done = alice
        .until(chat, 120, |d| d.state == State::Acknowledged)
        .await;
    assert_eq!(done.delivered_to, 2);
    // Texts of the group still work after the voice indexes.
    alice
        .ask(|tx| NodeCommand::GroupSendStored(group, "after voice".into(), tx))
        .await
        .unwrap();
    for node in [&bob, &carol] {
        timeout(Duration::from_secs(40), async {
            loop {
                let rows = node
                    .ask(|tx| NodeCommand::QueryGroupMessagePage(group, None, tx))
                    .await
                    .unwrap();
                if rows.iter().any(|m| m.content == "after voice") {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("a group text after voice did not arrive");
    }
}

#[tokio::test]
async fn a_sender_restarted_in_the_middle_finishes_the_same_recording() {
    let mut alice = Node::new().await;
    let mut bob = Node::new().await;
    acquaint(&alice, &bob).await;
    let file = recording(4 * 89_146);
    let chat = VoiceChat::Direct(bob.peer());
    let history = alice.send_voice(chat, 1, &file).await;
    alice.until(chat, 30, |d| d.sent_parts >= 1).await;
    alice.stop().await;
    let half = count(&bob, "SELECT count(*) FROM voice_chunks");
    assert!((1..4).contains(&half), "restarted too late: {half}");
    assert!(bob.voices(VoiceChat::Direct(alice.peer())).await.is_empty());
    // The receiver restarts as well: its half of the recording is durable.
    bob.restart().await;
    alice.restart().await;
    assert_eq!(alice.send_voice(chat, 1, &file).await, history);
    alice.connect(&bob).await;
    alice
        .until(chat, 60, |d| d.state == State::Acknowledged)
        .await;
    bob.received(VoiceChat::Direct(alice.peer()), 1, &file)
        .await;
    assert_eq!(count(&bob, "SELECT count(*) FROM voice_files"), 1);
}

#[tokio::test]
async fn a_client_without_voice_gets_one_text_and_the_recording_after_its_update() {
    let mut alice = Node::new().await;
    let mut bob = Node::start(false, vec![], true).await;
    acquaint(&alice, &bob).await;
    let file = recording(89_146 + 100);
    let chat = VoiceChat::Direct(bob.peer());
    alice.send_voice(chat, 1, &file).await;
    let stubs = |rows: Vec<MessageDto>| rows.iter().filter(|m| m.content.contains(STUB)).count();
    timeout(Duration::from_secs(20), async {
        while stubs(bob.messages(alice.peer()).await) == 0 {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the old client got nothing");
    let waiting = alice
        .until(chat, 10, |d| d.state == State::NeedsUpdate)
        .await;
    assert_eq!(waiting.sent_parts, 0);
    // Neither a restart, a repeated command nor a reconnect sends another one.
    alice.restart().await;
    alice.send_voice(chat, 1, &file).await;
    alice.connect(&bob).await;
    alice.send_text(bob.peer(), "marker").await;
    timeout(Duration::from_secs(20), async {
        while !bob
            .messages(alice.peer())
            .await
            .iter()
            .any(|m| m.content == "marker")
        {
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("text to the old client stopped");
    sleep(Duration::from_secs(6)).await; // one full round of both timers
    assert_eq!(stubs(bob.messages(alice.peer()).await), 1);
    assert_eq!(stubs(alice.messages(bob.peer()).await), 0);
    assert_eq!(count(&bob, "SELECT count(*) FROM voice_files"), 0);
    // The owner updates: the same recording arrives by itself.
    bob.old = false;
    bob.restart().await;
    alice.connect(&bob).await;
    alice
        .until(chat, 60, |d| d.state == State::Acknowledged)
        .await;
    bob.received(VoiceChat::Direct(alice.peer()), 1, &file)
        .await;
    assert_eq!(stubs(bob.messages(alice.peer()).await), 1);
}

/// Numbers for the report: what the interface waits for with the largest file.
#[tokio::test]
async fn the_largest_recording_is_stored_and_read_well_within_five_seconds() {
    let alice = Node::new().await;
    let file = recording(1024 * 1024);
    let chat = VoiceChat::Direct(PeerId::random());
    let started = Instant::now();
    alice.send_voice(chat, 1, &file).await;
    let stored = started.elapsed();
    let started = Instant::now();
    alice.send_voice(chat, 1, &file).await;
    let repeated = started.elapsed();
    let voice = alice.voices(chat).await.remove(0);
    let started = Instant::now();
    assert!(alice.blob(&voice).await.bytes == file);
    let read = started.elapsed();
    eprintln!("1 MiB: store {stored:?}, repeat {repeated:?}, read {read:?}");
    assert!(stored.max(repeated).max(read) < Duration::from_secs(2));
}

// ---------------------------------------------------------------- update of a
// real profile. The fixtures come from the last commit before voice messages:
//   git worktree add <old> 1afeb86
//   copy tests/support/schema10_profiles.rs to <old>/tests/
//   in <old>: ME55_SCHEMA10_DIR=<empty dir> cargo test --test schema10_profiles -- --ignored --exact make
// Then here, with ME55_SCHEMA10_DIR and ME55_OLD_PEER_EXE (the test program
// built above): cargo test --test voice_e2e -- --ignored updated_
// The fixtures themselves are only copied, never opened.

fn schema10(profile: &str) -> tempfile::TempDir {
    let root = std::env::var_os("ME55_SCHEMA10_DIR").expect("set ME55_SCHEMA10_DIR");
    let copy = tempfile::tempdir().unwrap();
    for file in std::fs::read_dir(std::path::Path::new(&root).join(profile)).unwrap() {
        let file = file.unwrap();
        std::fs::copy(file.path(), copy.path().join(file.file_name())).unwrap();
    }
    copy
}

fn files(dir: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|file| file.unwrap())
        .map(|file| {
            let name = file.file_name().to_string_lossy().into_owned();
            (name, std::fs::read(file.path()).unwrap())
        })
        .collect()
}

type Table = (Vec<String>, Vec<Vec<rusqlite::types::Value>>);

/// Every row of every table, read without changing the file.
fn tables(dir: &std::path::Path) -> std::collections::BTreeMap<String, Table> {
    let db = rusqlite::Connection::open(dir.join("messages.db")).unwrap();
    let names: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let mut select = db.prepare(&format!("SELECT * FROM \"{name}\"")).unwrap();
            let columns: Vec<String> = select.column_names().iter().map(|c| c.to_string()).collect();
            let rows = select
                .query_map([], |r| (0..columns.len()).map(|i| r.get(i)).collect())
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (name, (columns, rows))
        })
        .collect()
}

impl Node {
    async fn updated(dir: tempfile::TempDir) -> Self {
        let mut node = Self {
            dir,
            identity: Identity::generate(), // replaced by the one in the profile
            keeper: false,
            keepers: vec![],
            old: false,
            port: 0,
            tx: mpsc::channel(1).0,
            events: mpsc::channel(1).1,
            task: tokio::spawn(async {}),
        };
        node.restart().await;
        node
    }
    async fn texts(&self, peer: PeerId) -> Vec<String> {
        let rows = self.messages(peer).await;
        rows.into_iter().map(|m| m.content).collect()
    }
    async fn group_texts(&self, group: GroupId) -> Vec<String> {
        let rows = self
            .ask(|tx| NodeCommand::QueryGroupMessagePage(group, None, tx))
            .await
            .unwrap();
        rows.into_iter().map(|m| m.content).collect()
    }
    async fn group(&self) -> GroupId {
        let mut groups = self.ask(NodeCommand::QueryGroups).await;
        assert_eq!(groups.len(), 1);
        assert_eq!((groups[0].name.as_str(), groups[0].member_count), ("Старая группа", 3));
        hex::decode(groups.remove(0).group_id).unwrap().try_into().unwrap()
    }
}

fn times(texts: &[String], text: &str) -> usize {
    texts.iter().filter(|t| t.as_str() == text).count()
}

#[test]
#[ignore = "needs profiles of the previous release: set ME55_SCHEMA10_DIR"]
fn updated_schema_10_keeps_every_row_and_a_wrong_key_changes_nothing() {
    use ME55_messenger::storage::MessageStore;
    for profile in ["alice", "bob", "carol"] {
        let dir = schema10(profile);
        let path = dir.path();
        for fingerprint in [true, false] {
            if !fingerprint {
                // A database from before the key fingerprint: the data itself proves the key.
                let db = rusqlite::Connection::open(path.join("messages.db")).unwrap();
                db.execute("DELETE FROM dek_fingerprint", []).unwrap();
            }
            let before = files(path);
            for source in [DekSource::Keyring, DekSource::AndroidKeystore, DekSource::PlainFile] {
                assert!(MessageStore::open_with_source(path, [78; 32], source).is_err());
            }
            assert!(files(path) == before, "{profile}: a wrong key changed the profile");
        }

        let dir = schema10(profile);
        let path = dir.path();
        let before = tables(path);
        assert!(!before.contains_key("voice_files"));
        drop(MessageStore::open_with_source(path, [77; 32], DekSource::PlainFile).unwrap());
        let after = tables(path);
        let mut rows = 0;
        for (name, (columns, old)) in &before {
            let (new_columns, new) = &after[name];
            assert_eq!(&new_columns[..columns.len()], &columns[..], "{profile}.{name}");
            if name == "sqlite_sequence" {
                assert!(old.iter().all(|row| new.contains(row)), "{profile}: ids start over");
                continue;
            }
            let new: Vec<_> = new.iter().map(|row| row[..columns.len()].to_vec()).collect();
            assert!(&new == old, "{profile}.{name} changed");
            rows += old.len();
        }
        let db = rusqlite::Connection::open(path.join("messages.db")).unwrap();
        let one = |query: &str| db.query_row(query, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(one("SELECT cast(user_version AS TEXT) FROM pragma_user_version"), "11");
        assert_eq!(one("PRAGMA integrity_check"), "ok");
        assert_eq!(one("SELECT cast(count(*) AS TEXT) FROM pragma_foreign_key_check"), "0");
        drop(db);
        // The second start finds nothing to do.
        drop(MessageStore::open_with_source(path, [77; 32], DekSource::PlainFile).unwrap());
        assert!(tables(path) == after, "{profile}: the update ran twice");
        eprintln!("{profile}: {} tables, {rows} rows unchanged", before.len());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "needs profiles of the previous release: set ME55_SCHEMA10_DIR"]
async fn updated_profiles_deliver_their_queue_and_exchange_voice() {
    let alice = Node::updated(schema10("alice")).await;
    let bob = Node::updated(schema10("bob")).await;
    let carol = Node::updated(schema10("carol")).await;
    let group = alice.group().await;
    assert_eq!(bob.group().await, group);
    for text in ["привет, Боб", "Боб на связи", "из очереди 1", "из очереди 2"] {
        assert_eq!(times(&alice.texts(bob.peer()).await, text), 1, "{text}");
    }
    for text in ["в группе от Алисы", "в группе от Кэрол", "группа из очереди"] {
        assert_eq!(times(&alice.group_texts(group).await, text), 1, "{text}");
    }
    assert_eq!(bob.texts(alice.peer()).await.len(), 2);

    // The queue written by the old release arrives once, over the old sessions.
    let sessions = count(&alice, "SELECT count(*) FROM ratchet_sessions");
    assert_eq!(sessions, 2);
    alice.connect(&bob).await;
    alice.connect(&carol).await;
    let started = Instant::now();
    while count(&alice, "SELECT count(*) FROM outbox") > 1 {
        assert!(started.elapsed() < Duration::from_secs(60), "the queue did not drain");
        sleep(Duration::from_millis(50)).await;
    }
    let received = bob.texts(alice.peer()).await;
    assert_eq!(received.len(), 4, "{received:?}");
    assert_eq!(times(&received, "из очереди 1") + times(&received, "из очереди 2"), 2);
    assert_eq!(times(&bob.group_texts(group).await, "группа из очереди"), 1);

    let file = recording(89_146 + 5000);
    let chat = VoiceChat::Direct(bob.peer());
    alice.send_voice(chat, 1, &file).await;
    bob.received(VoiceChat::Direct(alice.peer()), 60, &file).await;
    alice.until(chat, 10, |d| d.state == State::Acknowledged).await;
    let back = recording(4000);
    bob.send_voice(VoiceChat::Group(group), 2, &back).await;
    alice.received(VoiceChat::Group(group), 60, &back).await;
    alice.send_text(bob.peer(), "после обновления").await;
    bob.send_text(alice.peer(), "ответ после обновления").await;
    let started = Instant::now();
    while times(&alice.texts(bob.peer()).await, "ответ после обновления") == 0
        || times(&bob.texts(alice.peer()).await, "после обновления") == 0
    {
        assert!(started.elapsed() < Duration::from_secs(20), "texts stopped");
        sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(count(&alice, "SELECT count(*) FROM ratchet_sessions"), sessions);
}

/// Alice has updated, Bob still runs the previous release as its own program.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "needs the previous release: set ME55_SCHEMA10_DIR and ME55_OLD_PEER_EXE"]
async fn updated_client_and_the_previous_release_understand_each_other() {
    let exe = std::env::var_os("ME55_OLD_PEER_EXE").expect("set ME55_OLD_PEER_EXE");
    let old = |test: &str, dir: &std::path::Path| {
        let mut command = std::process::Command::new(&exe);
        command.args([test, "--ignored", "--exact"]);
        command.env("ME55_SCHEMA10_DIR", dir);
        command
    };
    let mut alice = Node::updated(schema10("alice")).await;
    let profile = schema10("bob");
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("bob");
    std::fs::rename(profile.path(), &dir).unwrap();
    let mut process = old("serve", &dir).spawn().unwrap();
    let address: Multiaddr = timeout(Duration::from_secs(30), async {
        loop {
            if let Ok(address) = std::fs::read_to_string(dir.with_extension("address")) {
                return address.parse().unwrap();
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the previous release did not start");
    let Some(Protocol::P2p(bob)) = address.iter().last() else {
        panic!("no peer id")
    };
    alice.tx.send(NodeCommand::Connect(address)).await.unwrap();

    let file = recording(89_146 + 100);
    let chat = VoiceChat::Direct(bob);
    alice.send_voice(chat, 1, &file).await;
    let waiting = alice.until(chat, 60, |d| d.state == State::NeedsUpdate).await;
    assert_eq!(waiting.sent_parts, 0);
    alice.send_text(bob, "после голосового").await;
    // Everything but the message to a stranger is confirmed by the old client.
    let started = Instant::now();
    while count(&alice, "SELECT count(*) FROM outbox") > 1 {
        assert!(started.elapsed() < Duration::from_secs(60), "the old client refused something");
        sleep(Duration::from_millis(50)).await;
    }
    std::fs::write(dir.with_extension("stop"), "").unwrap();
    assert!(process.wait().unwrap().success());

    // Bob updates too: his history is whole, the recording arrives by itself.
    std::fs::rename(&dir, profile.path()).unwrap();
    let mut bob = Node::updated(profile).await;
    let texts = bob.texts(alice.peer()).await;
    assert_eq!(texts.iter().filter(|t| t.contains(STUB)).count(), 1, "{texts:?}");
    for text in ["из очереди 1", "из очереди 2", "после голосового"] {
        assert_eq!(times(&texts, text), 1, "{texts:?}");
    }
    assert_eq!(texts.len(), 6, "{texts:?}");
    alice.connect(&bob).await;
    bob.received(VoiceChat::Direct(alice.peer()), 60, &file).await;

    // There is no way back: the old release refuses the profile, and leaves it alone.
    bob.stop().await;
    alice.stop().await;
    let before = files(bob.dir.path());
    let refused = old("refuses_the_updated_profile", bob.dir.path()).status().unwrap();
    assert!(refused.success());
    assert!(files(bob.dir.path()) == before);
}
