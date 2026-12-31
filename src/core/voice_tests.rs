use super::super::pending_delivery_tests::{cache_otpk, cache_prekey, established_pair, node};
use super::*;
use crate::network::DirectMessageResponse as Answer;
use crate::protocol::voice::{VoiceCodec, VoiceInfo, PART_DATA, TIERS};

fn recording(len: usize) -> Vec<u8> {
    let mut file: Vec<u8> = (0..len).map(|i| (i * 13 % 251) as u8).collect();
    file[..4].copy_from_slice(&[0x1a, 0x45, 0xdf, 0xa3]);
    file
}
fn voice(chat: VoiceChat, id: u8, bytes: &[u8]) -> VoiceSend {
    VoiceSend {
        chat,
        client_id: [id; 16],
        codec: VoiceCodec::OpusWebm,
        duration_ms: 1000,
        bytes: bytes.to_vec(),
    }
}
fn store(node: &P2PNode) -> &MessageStore {
    node.message_store.as_ref().unwrap()
}
fn events(node: &mut P2PNode) -> mpsc::Receiver<GuiEvent> {
    let (tx, rx) = mpsc::channel(64);
    node.set_gui_event_sender(tx);
    rx
}
fn rejected(reason: RejectionReason) -> Answer {
    Answer::Rejected { reason }
}
/// Queue a recording and return what the scheduler would work on.
fn queue(node: &P2PNode, peer: PeerId, id: u8, bytes: &[u8]) -> VoiceTarget {
    let me = node.peer_id().to_bytes();
    let expires_at = unix_seconds_now() + LIFETIME_SECS;
    let voice = voice(VoiceChat::Direct(peer), id, bytes);
    store(node)
        .voice_set_capability(&peer.to_bytes(), true)
        .unwrap();
    store(node).voice_queue(&me, &voice, expires_at).unwrap();
    target(node, id)
}
fn target(node: &P2PNode, id: u8) -> VoiceTarget {
    store(node)
        .voice_due_targets(unix_seconds_now(), 0)
        .unwrap()
        .into_iter()
        .find(|t| t.info.voice_id == [id; 16])
        .unwrap()
}
fn part(node: &mut P2PNode, peer: PeerId, target: &VoiceTarget, index: u16) -> LivePart {
    part_and_wire(node, peer, target, index).0
}
fn part_and_wire(
    node: &mut P2PNode,
    peer: PeerId,
    target: &VoiceTarget,
    index: u16,
) -> (LivePart, Vec<u8>) {
    let mut swarm = node.swarm.take().unwrap();
    let made = node
        .voice_wire(&mut swarm, peer, target, index, true)
        .unwrap();
    node.swarm = Some(swarm);
    let (part, wire) = made.expect("no prepared part");
    (LivePart { peer, part }, wire)
}
fn receive(node: &mut P2PNode, from: PeerId, wire: &[u8]) -> Answer {
    let mut swarm = node.swarm.take().unwrap();
    let answer = node.process_incoming_dm(&mut swarm, from, wire);
    node.swarm = Some(swarm);
    answer
}
fn delivery(node: &P2PNode, target: &VoiceTarget) -> VoiceDeliveryDto {
    store(node)
        .voice_delivery_of(target.file_id)
        .unwrap()
        .unwrap()
}

#[test]
fn pacing_and_wire_format_use_the_same_sizes() {
    assert_eq!(VOICE.ladder.len(), TIERS.len());
    for (rung, tier) in VOICE.ladder.iter().zip(&TIERS) {
        assert_eq!((rung.frame, rung.wire), (tier.frame, tier.wire));
        assert_eq!(rung.frame - VOICE.header, tier.data());
    }
    assert_eq!(VOICE.max_parts, usize::from(wire::MAX_PARTS));
    for len in [
        1,
        9274,
        9275,
        33_850,
        PART_DATA,
        PART_DATA + 1,
        wire::MAX_VOICE_BYTES,
    ] {
        let info = VoiceInfo::for_file([0; 16], VoiceCodec::OpusWebm, 1, &recording(len.max(4)));
        let info = VoiceInfo {
            file_len: len as u32,
            ..info.unwrap()
        };
        let parts = VOICE.split(len).unwrap();
        assert_eq!(parts.len(), usize::from(info.total()), "{len}");
        for part in parts {
            assert_eq!(part.len, info.part_len(part.index as u16).unwrap(), "{len}");
        }
    }
}

#[tokio::test]
async fn parts_travel_through_the_ratchet_and_only_the_whole_recording_is_announced() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let mut heard = events(&mut b);
    let file = recording(PART_DATA + 50);
    let target = queue(&a, bp, 1, &file);
    let (_, first) = part_and_wire(&mut a, bp, &target, 0);
    let (_, second) = part_and_wire(&mut a, bp, &target, 1);
    assert!(TIERS.iter().any(|t| t.wire == first.len()));
    // Asking again repeats the prepared bytes.
    assert!(part_and_wire(&mut a, bp, &target, 0).1 == first);
    assert!(receive(&mut b, ap, &second).is_applied());
    assert!(receive(&mut b, ap, &second).is_applied(), "lost ACK");
    assert!(heard.try_recv().is_err());
    assert!(receive(&mut b, ap, &first).is_applied());
    assert!(matches!(heard.try_recv(), Ok(GuiEvent::DmReceived { .. })));
    // Android plays this one aloud, so it has to be the recording just completed.
    let Ok(GuiEvent::VoiceReceived { peer, voice_id }) = heard.try_recv() else {
        panic!("no voice event");
    };
    assert_eq!(peer, ap.to_base58());
    assert!(b.query_voice_blob(voice_id).unwrap().bytes == file);
    assert!(receive(&mut b, ap, &first).is_applied());
    assert!(heard.try_recv().is_err(), "announced twice");
    let row = store(&b)
        .get_conversation(&bp.to_bytes(), &ap.to_bytes(), 1)
        .unwrap()
        .remove(0);
    let dto = store(&b).voice_for_history(false, row.id).unwrap().unwrap();
    assert!(
        b.query_voice_blob(dto.voice_id.parse().unwrap())
            .unwrap()
            .bytes
            == file
    );
    // The session goes on with ordinary texts in both directions.
    let text = a.try_encrypt_offline(bp, "after voice").unwrap();
    assert!(receive(&mut b, ap, &text).is_applied());
    let text = b.try_encrypt_offline(ap, "answer").unwrap();
    assert!(receive(&mut a, bp, &text).is_applied());
}

#[tokio::test]
async fn a_voice_part_can_open_the_session_and_is_repeated_until_confirmed() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let (hello, first) = part_and_wire(&mut a, bp, &target, 0);
    let (_, second) = part_and_wire(&mut a, bp, &target, 1);
    let opening = store(&a).voice_pending_hello(&bp.to_bytes()).unwrap();
    assert!(opening.unwrap() == hello.part);
    // Without the opening a part is not buffered and not accepted.
    assert_eq!(receive(&mut b, ap, &second), Answer::rejected());
    assert!(b.pending_recvs.is_empty());
    assert!(receive(&mut b, ap, &first).is_applied());
    a.live_answer(&hello, Answer::Applied).unwrap();
    assert!(store(&a)
        .voice_pending_hello(&bp.to_bytes())
        .unwrap()
        .is_none());
    assert!(receive(&mut b, ap, &second).is_applied());
    assert_eq!(delivery(&a, &target).sent_parts, 1);
}

/// Kinds 3 and 4 outside the voice envelope: an old-style JSON message with a
/// perfectly valid ciphertext must not reach the recording store.
#[tokio::test]
async fn voice_kinds_in_the_text_envelope_are_refused_before_decryption() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let target = queue(&a, bp, 1, &recording(100));
    let (_, wire) = part_and_wire(&mut a, bp, &target, 0);
    let (envelope, payload) = wire::decode_wire(&wire).unwrap();
    let before = b.sessions[&ap].to_json().unwrap();
    for kind in [wire::KIND_VOICE_DM, wire::KIND_VOICE_GROUP, 9] {
        let json = ProtocolMessage::new_v2_expiring(
            crate::protocol::EnvelopeV2 {
                recipient: bp.to_bytes(),
                recipient_prekey: payload.recipient_prekey,
                timestamp: envelope.timestamp,
                expires_at: envelope.timestamp + envelope.ttl,
                deniable: false,
            },
            EncryptedPayload {
                kind,
                ..payload.clone()
            }
            .to_bytes()
            .unwrap(),
            a.identity.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        assert_eq!(
            receive(&mut b, ap, &json),
            rejected(RejectionReason::InvalidContent)
        );
    }
    assert_eq!(b.sessions[&ap].to_json().unwrap(), before);
    // Any change of the voice envelope is refused as well.
    let mut damaged = wire.clone();
    let last = damaged.len() - 1;
    damaged[last] = b'x';
    assert_eq!(
        receive(&mut b, ap, &damaged),
        rejected(RejectionReason::InvalidContent)
    );
    assert!(
        receive(&mut b, ap, &wire).is_applied(),
        "the original is fine"
    );
}

#[tokio::test]
async fn answers_decide_between_a_retry_a_new_encryption_and_a_failure() {
    let (_ad, mut a, _bd, b) = established_pair().await;
    let bp = b.peer_id();
    let next = |a: &mut P2PNode, target: &VoiceTarget| {
        let parts = vec![PartState::default(); usize::from(target.info.total())];
        a.voice.lanes.remove(&bp);
        let now = Instant::now();
        a.voice.next_part(bp, target.file_id, parts, now).unwrap();
    };
    // Busy: the same bytes again, and after three refusals others go first.
    let busy = queue(&a, bp, 1, &recording(100));
    next(&mut a, &busy);
    for round in 1..=3 {
        let (sent, wire) = part_and_wire(&mut a, bp, &busy, 0);
        a.live_answer(&sent, Answer::rejected()).unwrap();
        assert_eq!(delivery(&a, &busy).state, VoiceDeliveryState::Sending);
        assert!(part_and_wire(&mut a, bp, &busy, 0).1 == wire);
        assert_eq!(a.voice.held.contains_key(&(bp, busy.file_id)), round == 3);
    }
    // A replaced session: new bytes, no error for the user.
    let (sent, wire) = part_and_wire(&mut a, bp, &busy, 0);
    a.live_answer(&sent, rejected(RejectionReason::SessionReplaced))
        .unwrap();
    store(&a).voice_reset_stale().unwrap();
    assert!(part_and_wire(&mut a, bp, &busy, 0).1 != wire);
    assert_eq!(delivery(&a, &busy).error_code, None);
    // Refused content fails at once, and the same stored audio can be retried.
    let sent = part(&mut a, bp, &busy, 0);
    a.live_answer(&sent, rejected(RejectionReason::InvalidContent))
        .unwrap();
    let failed = delivery(&a, &busy);
    assert_eq!(failed.state, VoiceDeliveryState::Failed);
    assert_eq!(failed.error_code.as_deref(), Some("invalid_content"));
    a.retry_voice(busy.file_id).unwrap();
    assert_eq!(delivery(&a, &busy).state, VoiceDeliveryState::Sending);
    assert!(a.retry_voice(busy.file_id).is_err(), "nothing failed now");
    // A roster that differs for a moment is not an error, a lasting one is.
    next(&mut a, &busy);
    for round in 1..=3 {
        let sent = part(&mut a, bp, &busy, 0);
        a.live_answer(&sent, rejected(RejectionReason::NotAuthorized))
            .unwrap();
        let now = delivery(&a, &busy);
        assert_eq!(now.state == VoiceDeliveryState::Failed, round == 3);
        assert_eq!(now.error_code.is_some(), round == 3);
    }
    assert_eq!(
        delivery(&a, &busy).error_code.as_deref(),
        Some("membership_changed")
    );
}

#[tokio::test]
async fn every_change_of_state_is_announced_with_counts_over_all_recipients() {
    let (_ad, mut a, _bd, b) = established_pair().await;
    let bp = b.peer_id();
    let mut heard = events(&mut a);
    a.report_voice_changes().unwrap();
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let mut next = |a: &mut P2PNode| {
        a.report_voice_changes().unwrap();
        let mut last = None;
        while let Ok(event) = heard.try_recv() {
            let GuiEvent::VoiceProgress {
                client_id,
                voice_id,
                sent_parts,
                total_parts,
            } = event
            else {
                panic!("{event:?}");
            };
            assert!(last.is_none(), "one change, one event");
            assert_eq!(
                (client_id, voice_id),
                ("01".repeat(16), target.file_id.to_string())
            );
            last = Some((sent_parts, total_parts));
        }
        last
    };
    assert_eq!(next(&mut a), Some((0, 2)));
    assert_eq!(next(&mut a), None);
    let sent = part(&mut a, bp, &target, 0);
    store(&a).voice_mark_stored(sent.part.outbox_id, 1).unwrap();
    assert_eq!(next(&mut a), Some((1, 2)), "left with a keeper");
    store(&a)
        .voice_fail(target.file_id, &target.peer, "x")
        .unwrap();
    assert_eq!(next(&mut a), Some((0, 2)), "failed");
    a.retry_voice(target.file_id).unwrap();
    assert_eq!(next(&mut a), Some((0, 2)));
    for index in 0..2 {
        let sent = part(&mut a, bp, &target, index);
        a.live_answer(&sent, Answer::Applied).unwrap();
        assert_eq!(next(&mut a), Some((u32::from(index) + 1, 2)));
    }
    assert_eq!(
        delivery(&a, &target).state,
        VoiceDeliveryState::Acknowledged
    );
    assert_eq!(next(&mut a), None);
}

#[tokio::test]
async fn texts_go_first_and_a_held_recording_lets_the_next_one_pass() {
    let (_ad, mut a, _bd, b) = established_pair().await;
    let bp = b.peer_id();
    let now = Instant::now();
    let first = queue(&a, bp, 1, &recording(100));
    let second = queue(&a, bp, 2, &recording(200));
    let choose = |a: &mut P2PNode| {
        let swarm = a.swarm.take().unwrap();
        let targets = store(a).voice_due_targets(unix_seconds_now(), 0).unwrap();
        let choice = a.choose_voice(&swarm, bp, targets, true, now).unwrap();
        a.swarm = Some(swarm);
        choice.map(|c| (c.target.file_id, c.live))
    };
    let keeper_route = |id| Some((id, false)); // Bob is not connected here.
    assert_eq!(choose(&mut a), keeper_route(first.file_id));
    let me = a.peer_id().to_bytes();
    let text = store(&a)
        .queue_dm(&me, &bp.to_bytes(), b"text", 600)
        .unwrap();
    assert_eq!(choose(&mut a), None, "an unencrypted text waits");
    store(&a).acknowledge_outbox_dm(text).unwrap();
    a.voice.hold(bp, first.file_id);
    assert_eq!(choose(&mut a), keeper_route(second.file_id));
    a.retry_voice(first.file_id).unwrap_err();
    a.voice
        .connection_open(ConnectionId::new_unchecked(1), bp, false);
    assert_eq!(
        choose(&mut a),
        keeper_route(first.file_id),
        "a new connection"
    );
}

#[test]
fn every_circuit_has_its_own_budget_and_all_messages_count() {
    let mut voice = VoiceRuntime::new();
    let (peer, other) = (PeerId::random(), PeerId::random());
    let now = Instant::now();
    let id = ConnectionId::new_unchecked;
    let parts = |n: usize| VOICE.split(n * PART_DATA).unwrap();
    let routed = |voice: &VoiceRuntime, n| route(&VOICE, &parts(n), voice.link(&peer, true, now));
    assert_eq!(
        routed(&voice, 12),
        Route::Live,
        "a direct connection has no limit"
    );
    assert_eq!(
        route(&VOICE, &parts(1), voice.link(&peer, false, now)),
        Route::Keeper
    );
    voice.connection_open(id(1), peer, true);
    assert_eq!(routed(&voice, 2), Route::Live);
    assert_eq!(routed(&voice, 4), Route::Keeper);
    voice.charge(&other, 400_000);
    assert_eq!(routed(&voice, 2), Route::Live);
    voice.charge(&peer, 200_000);
    assert_eq!(routed(&voice, 2), Route::Keeper);
    // A direct connection next to it does not help: either may carry the part.
    voice.connection_open(id(2), peer, false);
    assert_eq!(routed(&voice, 2), Route::Keeper);
    voice.connection_closed(id(1));
    assert_eq!(routed(&voice, 12), Route::Live);
    voice.connection_open(id(3), peer, true);
    assert_eq!(
        routed(&voice, 2),
        Route::Live,
        "a new circuit starts from zero"
    );
}

/// Voice has no dialling of its own: with no permitted route it opens nothing.
#[cfg(feature = "https-transport")]
#[tokio::test]
async fn https_only_voice_opens_no_raw_connection() {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().into(),
        use_default_bootstraps: false,
        disable_mdns: true,
        transport_policy: crate::network::TransportPolicy::HttpsOnly,
        ..Config::default()
    };
    let lock = ProfileLock::acquire(&config.data_dir).unwrap();
    let source = crate::crypto::keyring::DekSource::Ephemeral;
    let mut node = P2PNode::new(config, Identity::generate(), [0; 32], source, lock)
        .await
        .unwrap();
    node.start().await.unwrap();
    let remote = Identity::generate();
    cache_prekey(&node, &remote);
    let peer = remote.peer_id();
    let mut swarm = node.swarm.take().unwrap();
    // A raw address the peer once had must not become a fallback.
    swarm.add_peer_address(peer, "/ip4/127.0.0.1/tcp/9".parse().unwrap());
    let raw = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    raw.set_nonblocking(true).unwrap();
    let port = raw.local_addr().unwrap().port();
    swarm.add_peer_address(peer, format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap());
    store(&node)
        .voice_set_capability(&peer.to_bytes(), true)
        .unwrap();
    node.send_voice_stored(
        &mut swarm,
        voice(VoiceChat::Direct(peer), 1, &recording(100)),
    )
    .unwrap();
    for _ in 0..3 {
        node.run_voice(&mut swarm);
        node.retry_pending_connections(&mut swarm);
        let _ = tokio::time::timeout(Duration::from_millis(200), swarm.select_next_some()).await;
    }
    assert!(swarm.listeners().next().is_none());
    assert_eq!(swarm.network_info().num_peers(), 0);
    assert!(raw.accept().is_err(), "a raw socket was opened");
}

/// A hostile contact leaves a correctly encrypted but malformed recording with
/// a keeper. It must not be fetched and tried again for the rest of the week.
#[tokio::test]
async fn a_refused_keeper_record_is_final_and_waits_apart_from_texts() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let now = unix_seconds_now();
    let garbage = vec![7; TIERS[0].frame];
    let kind = wire::KIND_VOICE_DM;
    let (bad, _) = a
        .ratchet_encrypt_and_wrap_bytes_expiring(bp, &garbage, None, kind, now + 600)
        .unwrap();
    let text = a.try_encrypt_offline(bp, "text").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let keeper = Identity::generate();
    let keeper_id = keeper.peer_id().to_bytes();
    let mut box_ =
        crate::storage::KeeperStore::open(dir.path(), [0; 32], keeper.peer_id()).unwrap();
    for wire in [bad, text] {
        let key = a.identity.keypair();
        let record =
            crate::protocol::mailbox::MailboxRecord::with_deadline(wire, key, now, now + 500);
        let record = record.unwrap();
        let body = RequestBody::Put { record };
        let request = MailboxRequest::new(keeper_id.clone(), body, key, now).unwrap();
        let answer = box_.handle(&request, ap, keeper.keypair(), now).unwrap();
        assert!(matches!(answer.body, ResponseBody::Stored { .. }));
    }
    let body = RequestBody::List {
        recipient: bp.to_bytes(),
        after: 0,
        upper: None,
        limit: 128,
    };
    let request = MailboxRequest::new(keeper_id.clone(), body, b.identity.keypair(), now).unwrap();
    let page = box_.handle(&request, bp, keeper.keypair(), now).unwrap();
    store(&b).mailbox_commit_page(&request, &page, now).unwrap();
    let due = |b: &P2PNode, bulk, now| {
        store(b)
            .mailbox_due_fetches_of(&b.peer_id().to_bytes(), now, 16, Some(bulk))
            .unwrap()
    };
    assert_eq!(
        (due(&b, true, now).len(), due(&b, false, now).len()),
        (1, 1)
    );
    for bulk in [true, false] {
        let task = due(&b, bulk, now).remove(0);
        let body = RequestBody::Get {
            locator: task.entry.locator(&bp.to_bytes()),
        };
        let request =
            MailboxRequest::new(keeper_id.clone(), body, b.identity.keypair(), now).unwrap();
        let answer = box_.handle(&request, bp, keeper.keypair(), now).unwrap();
        let ResponseBody::Record { record } = answer.body else {
            panic!("no record");
        };
        store(&b)
            .mailbox_save_fetched(&task.key, record.clone(), now)
            .unwrap();
        let mut swarm = b.swarm.take().unwrap();
        b.apply_mailbox_record(&mut swarm, &task.key, &record);
        b.swarm = Some(swarm);
    }
    assert!(
        due(&b, true, now + 400).is_empty(),
        "the refused record came back"
    );
    let rows = store(&b)
        .get_conversation(&bp.to_bytes(), &ap.to_bytes(), 9)
        .unwrap();
    assert!(rows.iter().any(|m| m.ciphertext == b"text"));
}

#[tokio::test]
async fn the_lab_client_without_voice_behaves_like_an_old_one() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    b.config.voice_lab_disabled = true;
    let target = queue(&a, bp, 1, &recording(100));
    let (_, wire) = part_and_wire(&mut a, bp, &target, 0);
    assert!(!receive(&mut b, ap, &wire).is_durable());
    let me = b.peer_id().to_bytes();
    let rows = store(&b).get_conversation(&me, &ap.to_bytes(), 9).unwrap();
    assert_eq!(rows.len(), 1, "only the greeting of the pair");
    let mut swarm = b.swarm.take().unwrap();
    let file = voice(VoiceChat::Direct(ap), 2, &recording(100));
    assert!(b.send_voice_stored(&mut swarm, file).is_err());
}

// ------------------------------------------- findings of the review of V6

/// A real keeper store on disk. Every question opens it anew, so the rate limit
/// of the server does not slow the tests down; its quotas stay in force.
struct Keeper {
    dir: tempfile::TempDir,
    identity: Identity,
}
impl Keeper {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            identity: Identity::generate(),
        }
    }
    fn peer(&self) -> PeerId {
        self.identity.peer_id()
    }
    fn trusted_by(&self, node: &mut P2PNode) {
        node.mailbox_routes
            .push(format!("/ip4/127.0.0.1/tcp/4001/p2p/{}", self.peer()));
    }
    fn answer(
        &self,
        request: &MailboxRequest,
        from: PeerId,
    ) -> crate::protocol::mailbox::MailboxResponse {
        let now = unix_seconds_now();
        crate::storage::KeeperStore::open(self.dir.path(), [0; 32], self.peer())
            .unwrap()
            .handle(request, from, self.identity.keypair(), now)
            .unwrap()
    }
    fn ask(&self, node: &P2PNode, body: RequestBody) -> ResponseBody {
        let key = node.identity.keypair();
        let request =
            MailboxRequest::new(self.peer().to_bytes(), body, key, unix_seconds_now()).unwrap();
        self.answer(&request, node.peer_id()).body
    }
    fn put(&self, node: &P2PNode, wire: Vec<u8>) -> ResponseBody {
        let now = unix_seconds_now();
        let key = node.identity.keypair();
        let record = crate::protocol::mailbox::MailboxRecord::new(wire, key, now).unwrap();
        self.ask(node, RequestBody::Put { record })
    }
    /// The list of records reaches the recipient.
    fn list(&self, node: &P2PNode) {
        for _ in 0..4 {
            self.list_page(node);
        }
    }
    fn list_page(&self, node: &P2PNode) {
        let now = unix_seconds_now();
        let cursor = store(node)
            .mailbox_cursor(&self.peer().to_bytes(), &node.peer_id().to_bytes())
            .unwrap();
        let body = RequestBody::List {
            recipient: node.peer_id().to_bytes(),
            after: cursor.after,
            upper: cursor.upper,
            limit: 128,
        };
        let key = node.identity.keypair();
        let request = MailboxRequest::new(self.peer().to_bytes(), body, key, now).unwrap();
        let page = self.answer(&request, node.peer_id());
        store(node)
            .mailbox_commit_page(&request, &page, now)
            .unwrap();
    }
    /// Run `rounds` download rounds and answer their requests.
    fn download(&self, node: &mut P2PNode, rounds: usize) {
        let mut swarm = node.swarm.take().unwrap();
        for _ in 0..rounds {
            node.voice.fetch_next = Instant::now();
            node.voice.allowance.clear(); // As if a minute had passed.
            node.voice_fetch_round(&mut swarm, Instant::now()).unwrap();
            node.maintain_mailbox_receiver(&mut swarm); // Receipts.
            for (_, rpc) in std::mem::take(&mut node.inflight_mailbox) {
                let answer = self.answer(&rpc.request, node.peer_id());
                if matches!(rpc.work, MailboxWork::VoiceFetch(_) | MailboxWork::Ack(_)) {
                    let peer = self.peer();
                    node.accept_mailbox_receive_response(
                        &mut swarm,
                        peer,
                        rpc.work,
                        &rpc.request,
                        answer,
                    );
                }
            }
        }
        node.swarm = Some(swarm);
    }
}

fn history(node: &P2PNode, peer: PeerId) -> Vec<Vec<u8>> {
    let rows = store(node)
        .get_conversation(&node.peer_id().to_bytes(), &peer.to_bytes(), 99)
        .unwrap();
    rows.into_iter().map(|row| row.ciphertext).collect()
}
fn recordings(node: &P2PNode, peer: PeerId) -> usize {
    let rows = store(node)
        .get_conversation(&node.peer_id().to_bytes(), &peer.to_bytes(), 99)
        .unwrap();
    rows.iter()
        .filter(|row| {
            store(node)
                .voice_for_history(false, row.id)
                .unwrap()
                .is_some()
        })
        .count()
}
fn cache_classical_prekey(node: &P2PNode, identity: &Identity) {
    let mut bundle = PrekeyResponse {
        prekey: None,
        x25519_public: *identity.x25519_public().as_bytes(),
        signature: identity.x25519_signature().to_bytes(),
        otpk: None,
        pq_prekey: None,
        suites: crate::core::identity::SUITE_CLASSICAL,
        capability_sig: None,
    };
    identity.attest_prekey_bundle(&mut bundle).unwrap();
    node.verify_and_store_prekey(identity.peer_id(), &bundle)
        .unwrap();
}

/// Finding 1, scenario A: records nobody can open, then an honest one.
#[tokio::test]
async fn a_hostile_sender_cannot_stop_the_download_of_voice_from_others() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let keeper = Keeper::new();
    keeper.trusted_by(&mut b);
    // Several identities, each with more than the window of one round: they
    // must not take the common room either.
    for _ in 0..5 {
        let (_ed, mut eve) = node().await;
        cache_prekey(&eve, &b.identity);
        // The opening of the session is never sent.
        let _ = eve.try_encrypt_offline(bp, "lost").unwrap();
        let until = unix_seconds_now() + 6 * 24 * 3600;
        for _ in 0..16 {
            let big = vec![7; TIERS[2].frame];
            let (wire, _) = eve
                .ratchet_encrypt_and_wrap_bytes_expiring(bp, &big, None, wire::KIND_VOICE_DM, until)
                .unwrap();
            let stored = keeper.put(&eve, wire);
            assert!(matches!(stored, ResponseBody::Stored { .. }));
        }
    }
    for (id, rounds) in [(1, 45), (2, 10)] {
        let target = queue(&a, bp, id, &recording(PART_DATA + 50));
        for index in 0..2 {
            let (_, wire) = part_and_wire(&mut a, bp, &target, index);
            assert!(matches!(keeper.put(&a, wire), ResponseBody::Stored { .. }));
        }
        keeper.list(&b);
        keeper.download(&mut b, rounds);
        let got = recordings(&b, ap);
        assert_eq!(got, usize::from(id), "the honest recording is stuck");
        // Now the common room is full of records refused many times.
        store(&b).voice_refuse_often_for_test();
    }
}

/// Finding 1, scenario B: parts of a replaced session must not hold the room
/// that the same recording, encrypted again, needs.
#[tokio::test]
async fn parts_of_a_replaced_session_do_not_hold_the_room_for_downloads() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let keeper = Keeper::new();
    keeper.trusted_by(&mut b);
    let old = queue(&a, bp, 1, &recording(10 * PART_DATA));
    for index in 0..10 {
        let (_, wire) = part_and_wire(&mut a, bp, &old, index);
        assert!(matches!(keeper.put(&a, wire), ResponseBody::Stored { .. }));
    }
    keeper.list(&b);
    // Both sides have agreed on a new session.
    for (node, peer) in [(&a, bp), (&b, ap)] {
        store(node).set_repair_tag_for_test(&peer.to_bytes(), [9; 32]);
    }
    keeper.download(&mut b, 20);
    let new = queue(&a, bp, 2, &recording(PART_DATA + 50));
    for index in 0..2 {
        let (_, wire) = part_and_wire(&mut a, bp, &new, index);
        assert!(matches!(keeper.put(&a, wire), ResponseBody::Stored { .. }));
    }
    keeper.list(&b);
    keeper.download(&mut b, 40);
    assert_eq!(recordings(&b, ap), 1, "the new recording is stuck");
}

/// Fill every place for unfinished recordings of strangers.
fn fill_pending(node: &P2PNode) {
    let file = recording(PART_DATA + 500);
    for sender in 0..8 {
        let sender = [sender; 32];
        for id in 0..4 {
            let info = VoiceInfo::for_file([id; 16], VoiceCodec::OpusWebm, 1, &file).unwrap();
            let commit = store(node).commit_received_voice(
                VoiceReceived {
                    sender: &sender,
                    recipient: &node.peer_id().to_bytes(),
                    payload: &[sender[0], id],
                    content: &info.encode_part(&file, 0).unwrap(),
                    kind: wire::KIND_VOICE_DM,
                    state: None,
                    otpk_id: None,
                    expires_at: unix_seconds_now() + 600,
                },
                node.identity.keypair(),
            );
            commit.unwrap();
        }
    }
}

const KEPT: Answer = Answer::Deferred { retry_after: 5 };
/// The session of a node with a peer, in memory and on disk.
fn session(node: &P2PNode, peer: PeerId) -> (Option<String>, Option<Vec<u8>>) {
    let memory = node.sessions.get(&peer).map(|s| s.to_json().unwrap());
    (memory, store(node).load_session(&peer.to_bytes()).unwrap())
}

/// Finding 2: the recipient has no room for the recording that opens the
/// session. The session opens all the same, in both directions.
#[tokio::test]
async fn a_recipient_without_room_for_the_recording_still_opens_the_session() {
    for with_otpk in [false, true] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        if with_otpk {
            let otpk = b.pop_one_otpk_bundle().unwrap();
            let remote = b.identity.clone();
            cache_otpk(&mut a, &remote, otpk);
        }
        let (ap, bp) = (a.peer_id(), b.peer_id());
        fill_pending(&b);
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (_, first) = part_and_wire(&mut a, bp, &target, 0);
        let (_, second) = part_and_wire(&mut a, bp, &target, 1);
        let text = a.try_encrypt_offline(bp, "after voice").unwrap();
        // The session and the part are kept together, the one-time key is spent.
        assert_eq!(receive(&mut b, ap, &first), KEPT);
        assert_eq!(store(&b).kept_openings_for_test().0, 1);
        // The same bytes are known before decryption, and nothing is written.
        for restarted in [false, true] {
            if restarted {
                b.sessions.clear();
            }
            let (session, changes) = (session(&b, ap), store(&b).changes_for_test());
            assert_eq!(receive(&mut b, ap, &first), KEPT);
            assert_eq!(store(&b).changes_for_test(), changes);
            assert_eq!(self::session(&b, ap), session);
        }
        assert!(receive(&mut b, ap, &text).is_applied(), "otpk {with_otpk}");
        assert_eq!(history(&b, ap), [b"after voice".to_vec()]);
        let reply = b.try_encrypt_offline(ap, "reply").unwrap();
        assert!(receive(&mut a, bp, &reply).is_applied());
        // Room again: the same bytes complete the recording.
        store(&b).drop_unfinished_voice_for_test();
        assert!(receive(&mut b, ap, &first).is_applied());
        assert_eq!(store(&b).kept_openings_for_test(), (0, 0));
        assert!(receive(&mut b, ap, &first).is_applied(), "lost answer");
        assert!(receive(&mut b, ap, &second).is_applied());
        assert_eq!(recordings(&b, ap), 1);
    }
}

/// Finding 2: while the opening is on its way over a slow link, the next texts
/// neither go out nor spend their attempts.
#[tokio::test]
async fn texts_wait_for_an_unanswered_session_opening_without_spending_attempts() {
    let (_ad, mut a) = node().await;
    let (_bd, b) = node().await;
    cache_prekey(&a, &b.identity);
    let bp = b.peer_id();
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let (hello, _) = part_and_wire(&mut a, bp, &target, 0);
    let mut swarm = a.swarm.take().unwrap();
    let id = a
        .try_send_or_queue(&mut swarm, bp, "after voice".into())
        .unwrap();
    for _ in 0..10 {
        a.drain_outbox_for(&mut swarm, bp);
    }
    let row = |a: &P2PNode| store(a).outbox_get_for(&bp.to_bytes()).unwrap().remove(0);
    assert_eq!((row(&a).0, row(&a).2), (id, false), "encrypted too early");
    let state = store(&a).delivery_for_outbox(id).unwrap().unwrap();
    assert_eq!(state.attempts, 0);
    // `RetryLater` says nothing about the session. Only several in a row let the
    // text go, which then counts its own attempts.
    for round in 1..=3 {
        assert!(!row(&a).2, "{round}");
        let parts = vec![PartState::default(); usize::from(target.info.total())];
        let now = Instant::now();
        a.voice.next_part(bp, target.file_id, parts, now);
        a.live_answer(&hello, Answer::rejected()).unwrap();
        assert_eq!(a.texts_wait_for_opening(bp, true), round < 3);
        assert!(!store(&a)
            .voice_opening_answered(hello.part.outbox_id)
            .unwrap());
        a.drain_outbox_for(&mut swarm, bp);
    }
    assert!(row(&a).2, "the text is prepared");
    // Nothing shows that the recipient has the session: it may be replaced.
    assert!(a.forget_unconfirmed_opening(bp));
}

/// Finding 2: the recipient went back to a version without voice before the
/// opening reached it. The next text opens a session of its own.
#[tokio::test]
async fn a_downgraded_recipient_gets_a_new_session_opening_with_the_text() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    b.config.voice_lab_disabled = true;
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    part_and_wire(&mut a, bp, &target, 0);
    let mut swarm = a.swarm.take().unwrap();
    a.note_voice_support(&mut swarm, bp, false);
    a.try_send_or_queue(&mut swarm, bp, "text".into()).unwrap();
    a.drain_outbox_for(&mut swarm, bp);
    let rows = store(&a).outbox_get_for(&bp.to_bytes()).unwrap();
    assert_eq!(rows.len(), 2, "the stub and the text");
    for (_, wire, prepared) in rows {
        assert!(prepared);
        assert!(receive(&mut b, ap, &wire).is_applied());
    }
    assert_eq!(history(&b, ap).len(), 2);
    let reply = b.try_encrypt_offline(ap, "reply").unwrap();
    a.swarm = Some(swarm);
    assert!(receive(&mut a, bp, &reply).is_applied());
}

/// Finding 7: voice prepared before hybrid keys became mandatory stays here.
#[tokio::test]
async fn prepared_classical_voice_does_not_bypass_the_pq_policy() {
    let (_ad, mut a) = node().await;
    let (_bd, b) = node().await;
    a.config.pq_mandatory = false;
    cache_classical_prekey(&a, &b.identity);
    let bp = b.peer_id();
    let keeper = Keeper::new();
    keeper.trusted_by(&mut a);
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let (hello, wire) = part_and_wire(&mut a, bp, &target, 0);
    let now = unix_seconds_now();
    let job = store(&a)
        .voice_mailbox_job(hello.part.outbox_id, &wire, a.identity.keypair(), now)
        .unwrap();
    drop(job);
    store(&a)
        .voice_mark_stored(hello.part.outbox_id, now)
        .unwrap();
    a.config.pq_mandatory = true;
    let mut swarm = a.swarm.take().unwrap();
    a.resend_opening(&mut swarm, bp, &hello.part, Instant::now())
        .unwrap();
    assert!(a.voice.live.is_empty(), "repeated to the recipient");
    let keepers = a.trusted_mailbox_peers().unwrap();
    let sent = a.replicate_voice(&mut swarm, &keepers, Instant::now());
    assert!(
        !sent.unwrap() && a.inflight_mailbox.is_empty(),
        "copied to a keeper"
    );
}

impl Keeper {
    /// Run `rounds` rounds of the sender without its pauses.
    fn upload(&self, node: &mut P2PNode, rounds: usize) {
        let mut swarm = node.swarm.take().unwrap();
        for _ in 0..rounds {
            let now = Instant::now();
            node.voice.keeper_next = now;
            node.voice.allowance.clear();
            node.voice.lanes.clear();
            node.voice_round(&mut swarm, now).unwrap();
            for (_, rpc) in std::mem::take(&mut node.inflight_mailbox) {
                let body = Some(self.answer(&rpc.request, node.peer_id()).body);
                match rpc.work {
                    MailboxWork::Voice(rpc) => {
                        node.voice_keeper_answer(&mut swarm, self.peer(), rpc, body)
                    }
                    MailboxWork::VoiceRoom(job) => node.voice_room_answer(self.peer(), job, body),
                    _ => {}
                }
            }
        }
        node.swarm = Some(swarm);
    }
}

/// Finding 5: long recordings for people who are away leave room in the keeper
/// for texts, to them and to others. Real quotas of a real keeper store.
#[tokio::test]
async fn voice_for_absent_people_leaves_room_for_texts() {
    let (_ad, mut a) = node().await;
    let keeper = Keeper::new();
    keeper.trusted_by(&mut a);
    let people: Vec<_> = (0..5).map(|_| Identity::generate()).collect();
    let mut targets = Vec::new();
    for person in &people {
        cache_prekey(&a, person);
    }
    for (i, person) in people[..4].iter().enumerate() {
        for id in 0..2 {
            let id = (i * 2 + id) as u8;
            targets.push(queue(
                &a,
                person.peer_id(),
                id,
                &recording(wire::MAX_VOICE_BYTES),
            ));
        }
    }
    keeper.upload(&mut a, 50);
    let sent: Vec<_> = targets.iter().map(|t| delivery(&a, t).sent_parts).collect();
    assert!(sent.iter().sum::<u32>() >= 20, "voice is stored: {sent:?}");
    assert!(
        sent.iter().sum::<u32>() < 12 * 8,
        "and has to wait: {sent:?}"
    );
    assert!(sent[0] == 12, "one whole recording fits: {sent:?}");
    let waiting = targets.iter().map(|t| delivery(&a, t)).filter(|d| {
        d.state == VoiceDeliveryState::Sending && d.error_code.as_deref() == Some("mailbox_full")
    });
    assert!(waiting.count() >= 1, "the reason is shown");
    for person in &people {
        let text = a.try_encrypt_offline(person.peer_id(), "text").unwrap();
        let stored = keeper.put(&a, text);
        assert!(
            matches!(stored, ResponseBody::Stored { .. }),
            "no room for a text"
        );
    }
}

/// Finding 6: parts encrypted anew wait for the room that their old copies
/// hold, and go on as soon as the recipient has fetched those.
#[tokio::test]
async fn parts_encrypted_anew_get_the_room_of_their_old_copies() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let keeper = Keeper::new();
    keeper.trusted_by(&mut a);
    keeper.trusted_by(&mut b);
    let target = queue(&a, bp, 1, &recording(wire::MAX_VOICE_BYTES));
    // Receipts that are due take rounds of their own, whatever the machine's
    // speed: twelve rounds are then too few for twelve parts.
    keeper.upload(&mut a, 6);
    store(&a).voice_receipts_due_for_test();
    keeper.upload(&mut a, 6);
    let sent = delivery(&a, &target).sent_parts;
    assert!((9..12).contains(&sent), "{sent}");
    keeper.upload(&mut a, 12);
    assert_eq!(delivery(&a, &target).state, VoiceDeliveryState::InMailbox);
    for index in 0..12 {
        let row = store(&a).voice_part_row(&target, index).unwrap().unwrap();
        store(&a).voice_reset_part(row.outbox_id).unwrap();
    }
    keeper.upload(&mut a, 5);
    let state = delivery(&a, &target);
    assert!(state.sent_parts < 12);
    assert_eq!(state.error_code.as_deref(), Some("mailbox_full"));
    keeper.list(&b);
    keeper.download(&mut b, 30);
    assert_eq!(recordings(&b, ap), 1);
    store(&a).voice_ask_again_for_test(); // As if the pauses had passed.
    keeper.upload(&mut a, 40);
    let state = delivery(&a, &target);
    assert_eq!((state.sent_parts, state.error_code), (12, None));
}

/// Finding 9: a silent keeper holds the slot of a text request as short as
/// before, only a voice record gets more time.
#[tokio::test]
async fn a_silent_keeper_frees_the_slots_of_texts_after_fifteen_seconds() {
    let (_ad, mut a) = node().await;
    let keeper = Keeper::new();
    keeper.trusted_by(&mut a);
    let (peer, address) = a.trusted_mailbox_peers().unwrap().remove(0);
    let mut swarm = a.swarm.take().unwrap();
    for work in [MailboxWork::Sender(1), MailboxWork::VoiceRoom(2)] {
        let locator = DropLocator {
            sender: a.peer_id().to_bytes(),
            recipient: peer.to_bytes(),
            drop_id: [1; 32],
        };
        let body = RequestBody::GetAck { locator };
        a.voice_rpc(&mut swarm, &(peer, address.clone()), body, work)
            .unwrap();
    }
    let (hello, _) = {
        a.swarm = Some(swarm);
        let other = Identity::generate();
        cache_prekey(&a, &other);
        let target = queue(&a, other.peer_id(), 1, &recording(100));
        let made = part_and_wire(&mut a, other.peer_id(), &target, 0);
        swarm = a.swarm.take().unwrap();
        made
    };
    let rpc = VoiceRpc {
        peer: hello.peer,
        part: hello.part,
        job_id: 3,
        op: KeeperOp::Store,
        wire_len: 0,
    };
    let locator = DropLocator {
        sender: a.peer_id().to_bytes(),
        recipient: peer.to_bytes(),
        drop_id: [2; 32],
    };
    let body = RequestBody::GetAck { locator };
    a.voice_rpc(&mut swarm, &(peer, address), body, MailboxWork::Voice(rpc))
        .unwrap();
    a.expire_mailbox_requests();
    assert_eq!(a.inflight_mailbox.len(), 3);
    for rpc in a.inflight_mailbox.values_mut() {
        rpc.sent -= Duration::from_secs(16);
    }
    a.expire_mailbox_requests();
    let left: Vec<_> = a.inflight_mailbox.values().collect();
    assert!(left.len() == 1 && matches!(left[0].work, MailboxWork::Voice(_)));
}

/// Finding 10: voice in both directions as fast as its budget allows, texts in
/// between, against the rate limit of a real keeper store.
#[tokio::test]
async fn voice_requests_never_use_up_the_rate_that_texts_need() {
    let (_ad, mut a) = node().await;
    let keeper = Keeper::new();
    let start = unix_seconds_now();
    let mut server =
        crate::storage::KeeperStore::open(keeper.dir.path(), [0; 32], keeper.peer()).unwrap();
    let begin = Instant::now();
    let (mut voice, mut text) = (0, 0);
    for tenth in 0..1200u64 {
        let at = begin + Duration::from_millis(100 * tenth);
        // Two texts every five seconds do not ask for permission.
        let texts = if tenth % 50 == 0 { 2 } else { 0 };
        let parts = usize::from(a.voice.keeper_spares(&keeper.peer(), at));
        for _ in 0..texts + parts {
            a.voice.keeper_asked_at(keeper.peer(), at);
            let now = start + (tenth / 10) as i64;
            let body = RequestBody::GetAck {
                locator: DropLocator {
                    sender: a.peer_id().to_bytes(),
                    recipient: keeper.peer().to_bytes(),
                    drop_id: [0; 32],
                },
            };
            let key = a.identity.keypair();
            let request = MailboxRequest::new(keeper.peer().to_bytes(), body, key, now).unwrap();
            let answer = server
                .handle(&request, a.peer_id(), keeper.identity.keypair(), now)
                .unwrap();
            assert!(
                matches!(answer.body, ResponseBody::NotFound),
                "{tenth}: refused"
            );
        }
        voice += parts;
        text += texts;
    }
    assert!(voice > 60 && text == 48, "{voice} {text}");
}

/// Finding 2: an outdated key in the opening. The same recording goes out again
/// in another session instead of repeating bytes nobody can open.
#[tokio::test]
async fn an_opening_with_an_outdated_key_starts_another_session() {
    for (reason, failed) in [
        (RejectionReason::UnknownPrekeyGeneration, false),
        (RejectionReason::PqRequired, true),
    ] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        let (ap, bp) = (a.peer_id(), b.peer_id());
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (hello, old) = part_and_wire(&mut a, bp, &target, 0);
        a.live_answer(&hello, rejected(reason)).unwrap();
        assert!(!a.sessions.contains_key(&bp));
        assert_eq!(
            delivery(&a, &target).state == VoiceDeliveryState::Failed,
            failed
        );
        // Nothing is encrypted for the old key, whatever is sent next.
        assert_eq!(a.cached_prekey(&bp).is_none(), !failed);
        let mut swarm = a.swarm.take().unwrap();
        let text = a.try_send_or_queue(&mut swarm, bp, "text".into()).unwrap();
        a.drain_outbox_for(&mut swarm, bp);
        a.swarm = Some(swarm);
        let rows = store(&a).outbox_get_for(&bp.to_bytes()).unwrap();
        assert!(rows.iter().all(|row| row.0 != text || row.2 == failed));
        assert!(failed || !a.sessions.contains_key(&bp));
        if failed {
            let wire = rows.iter().find(|row| row.0 == text).unwrap().1.clone();
            assert!(receive(&mut b, ap, &wire).is_applied());
            a.retry_voice(target.file_id).unwrap();
        }
        cache_prekey(&a, &b.identity);
        for index in 0..2 {
            let (_, wire) = part_and_wire(&mut a, bp, &target, index);
            assert!(wire != old);
            assert!(receive(&mut b, ap, &wire).is_applied());
        }
        assert_eq!(recordings(&b, ap), 1);
    }
}

/// Finding 2: a recording that fails for good, or whose group changes, does not
/// take the session opening with it.
#[tokio::test]
async fn a_failed_recording_leaves_its_session_opening_in_the_queue() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let (hello, wire) = part_and_wire(&mut a, bp, &target, 0);
    store(&a)
        .voice_fail(target.file_id, &bp.to_bytes(), "prepare_failed")
        .unwrap();
    assert_eq!(delivery(&a, &target).state, VoiceDeliveryState::Failed);
    let (opening, stored) = a.unanswered_opening(bp).unwrap().expect("opening lost");
    assert!(opening.outbox_id == hello.part.outbox_id && !stored);
    assert!(opening.file_id != target.file_id);
    assert!(store(&a).voice_outbox_content(opening.outbox_id).unwrap().0 == wire);
    assert!(receive(&mut b, ap, &wire).is_applied());
    a.live_answer(
        &LivePart {
            peer: bp,
            part: opening,
        },
        Answer::Applied,
    )
    .unwrap();
    assert!(a.unanswered_opening(bp).unwrap().is_none());
    let text = a.try_encrypt_offline(bp, "text").unwrap();
    assert!(receive(&mut b, ap, &text).is_applied());
}

/// The recipient has the session although the answer to its opening says
/// otherwise or is lost: the session stays, and texts do not wait.
#[tokio::test]
async fn a_session_the_recipient_has_is_never_dropped() {
    #[derive(Clone, Copy, PartialEq)]
    enum Sign {
        Refusal,
        Text,
        Reply,
    }
    for sign in [Sign::Refusal, Sign::Text, Sign::Reply] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        let (ap, bp) = (a.peer_id(), b.peer_id());
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (hello, wire) = part_and_wire(&mut a, bp, &target, 0);
        if sign == Sign::Refusal {
            fill_pending(&b);
        }
        let answer = receive(&mut b, ap, &wire);
        assert_eq!(answer.is_applied(), sign != Sign::Refusal);
        assert!(a.texts_wait_for_opening(bp, true));
        match sign {
            Sign::Refusal => a.live_answer(&hello, answer).unwrap(),
            Sign::Text => {
                // The keeper had the opening, so the text was not held back.
                let mut swarm = a.swarm.take().unwrap();
                store(&a)
                    .voice_mark_stored(hello.part.outbox_id, 1)
                    .unwrap();
                let id = a.try_send_or_queue(&mut swarm, bp, "text".into()).unwrap();
                a.drain_outbox_for(&mut swarm, bp);
                a.swarm = Some(swarm);
                store(&a).acknowledge_outbox_dm(id).unwrap();
            }
            Sign::Reply => {
                let reply = b.try_encrypt_offline(ap, "reply").unwrap();
                assert!(receive(&mut a, bp, &reply).is_applied());
            }
        }
        assert!(!a.texts_wait_for_opening(bp, true));
        a.sessions.clear(); // Also after a restart.
        a.restore_session_if_persisted(&bp);
        let mut swarm = a.swarm.take().unwrap();
        a.note_voice_support(&mut swarm, bp, false);
        a.swarm = Some(swarm);
        assert!(a.sessions.contains_key(&bp));
        let text = a.try_encrypt_offline(bp, "later").unwrap();
        assert!(receive(&mut b, ap, &text).is_applied());
    }
}

/// The PQ policy forbids a prepared classical opening. Its session goes with it
/// only if the recipient cannot have it.
#[tokio::test]
async fn a_forbidden_opening_takes_its_session_along_unless_it_was_sent() {
    for sent in [false, true] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        a.config.pq_mandatory = false;
        cache_classical_prekey(&a, &b.identity);
        let (ap, bp) = (a.peer_id(), b.peer_id());
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (hello, wire) = part_and_wire(&mut a, bp, &target, 0);
        let id = hello.part.outbox_id;
        if sent {
            assert!(a.voice_suite_allowed(bp, id, &wire).unwrap());
        }
        a.config.pq_mandatory = true;
        assert!(!a.voice_suite_allowed(bp, id, &wire).unwrap());
        assert_eq!(a.sessions.contains_key(&bp), sent);
        if !sent {
            cache_prekey(&a, &b.identity);
            let text = a.try_encrypt_offline(bp, "text").unwrap();
            assert!(receive(&mut b, ap, &text).is_applied());
        }
    }
}

/// Not even room for the part itself: the session stays, texts pass, and the
/// sender encrypts the part again instead of believing that it has arrived.
#[tokio::test]
async fn an_opening_without_any_room_is_encrypted_again_and_never_looks_delivered() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    fill_pending(&b);
    store(&b).fill_kept_openings_for_test(true);
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    let (hello, first) = part_and_wire(&mut a, bp, &target, 0);
    let answer = receive(&mut b, ap, &first);
    assert_eq!(answer, rejected(RejectionReason::SessionReplaced));
    let changes = store(&b).changes_for_test();
    assert_eq!(receive(&mut b, ap, &first), answer, "a lost answer");
    assert_eq!(store(&b).changes_for_test(), changes);
    a.live_answer(&hello, answer).unwrap();
    assert!(!a.texts_wait_for_opening(bp, true));
    let text = a.try_encrypt_offline(bp, "text").unwrap();
    assert!(receive(&mut b, ap, &text).is_applied());
    store(&a).voice_reset_stale().unwrap();
    let state = delivery(&a, &target);
    assert_eq!(
        (state.state, state.sent_parts, state.error_code),
        (VoiceDeliveryState::Sending, 0, None)
    );
    let (_, again) = part_and_wire(&mut a, bp, &target, 0);
    assert!(again != first);
    assert_eq!(receive(&mut b, ap, &again), Answer::rejected(), "busy");
    store(&b).drop_unfinished_voice_for_test();
    assert!(receive(&mut b, ap, &again).is_applied());
    let (_, second) = part_and_wire(&mut a, bp, &target, 1);
    assert!(receive(&mut b, ap, &second).is_applied());
    assert_eq!(recordings(&b, ap), 1);
}

/// Both sides open a session by voice at the same time, and neither has room.
#[tokio::test]
async fn refused_openings_of_both_sides_at_once_lose_nothing() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    cache_prekey(&b, &a.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let file = recording(100);
    let wires = [(&mut a, bp), (&mut b, ap)].map(|(node, peer)| {
        // Both parts of a pending recording, so that it can be refused.
        let target = queue(node, peer, 1, &recording(PART_DATA + file.len()));
        [0, 1].map(|index| part_and_wire(node, peer, &target, index).1)
    });
    for node in [&a, &b] {
        // Contacts fill what strangers may not take.
        for sender in 4..8 {
            let id = [sender; 32];
            store(node).add_contact(&id, &id, Some("Friend")).unwrap();
        }
        fill_pending(node);
    }
    let own = [session(&a, bp), session(&b, ap)];
    assert_eq!(receive(&mut b, ap, &wires[0][0]), KEPT);
    assert_eq!(receive(&mut a, bp, &wires[1][0]), KEPT);
    // The one that wins the tie-break goes on with its own session.
    let kept = [session(&a, bp) == own[0], session(&b, ap) == own[1]];
    assert_eq!(
        kept,
        [ap.to_bytes() < bp.to_bytes(), bp.to_bytes() < ap.to_bytes()]
    );
    assert_eq!((recordings(&a, bp), recordings(&b, ap)), (1, 1));
    for node in [&mut a, &mut b] {
        node.sessions.clear();
        store(node).drop_unfinished_voice_for_test();
    }
    let [from_a, from_b] = &wires;
    for (to_b, to_a) in from_a.iter().zip(from_b) {
        assert!(receive(&mut b, ap, to_b).is_applied());
        assert!(receive(&mut a, bp, to_a).is_applied());
    }
    // The own recording and that of the other side.
    assert_eq!((recordings(&a, bp), recordings(&b, ap)), (2, 2));
    for _ in 0..2 {
        let text = a.try_encrypt_offline(bp, "from a").unwrap();
        assert!(receive(&mut b, ap, &text).is_applied());
        let text = b.try_encrypt_offline(ap, "from b").unwrap();
        assert!(receive(&mut a, bp, &text).is_applied());
    }
}

/// A write that fails anywhere leaves neither half a session on disk nor another
/// one in memory, and the same bytes open it later.
#[tokio::test]
async fn a_failed_write_of_a_refused_opening_changes_nothing() {
    for table in [
        "voice_kept_openings",
        "ratchet_sessions",
        "session_anchors",
        "prekey_generation_floor",
    ] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        let (ap, bp) = (a.peer_id(), b.peer_id());
        let otpk = b.pop_one_otpk_bundle().unwrap();
        cache_otpk(&mut a, &b.identity.clone(), otpk);
        fill_pending(&b);
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (_, first) = part_and_wire(&mut a, bp, &target, 0);
        let keys = store(&b).otpks_for_test();
        store(&b).fail_inserts_for_test(table, true);
        assert_eq!(receive(&mut b, ap, &first), Answer::rejected(), "{table}");
        assert_eq!(session(&b, ap), (None, None), "{table}");
        assert_eq!(store(&b).kept_openings_for_test().0, 0, "{table}");
        assert_eq!(store(&b).otpks_for_test(), keys, "{table}");
        store(&b).fail_inserts_for_test(table, false);
        assert_eq!(receive(&mut b, ap, &first), KEPT, "{table}");
        assert_eq!(store(&b).otpks_for_test(), keys - 1, "{table}");
        let (memory, disk) = session(&b, ap);
        assert!(memory.map(String::into_bytes) == disk && disk.is_some());
    }
}

/// The opening is not the first message of its chain.
#[tokio::test]
async fn a_refused_opening_with_a_gap_before_it_keeps_the_session() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    fill_pending(&b);
    let file = recording(PART_DATA + 50);
    let info = VoiceInfo::for_file([1; 16], VoiceCodec::OpusWebm, 1, &file).unwrap();
    let frame = info.encode_part(&file, 0).unwrap();
    let key = a.cached_prekey(&bp).unwrap();
    let hello = a.build_x3dh_hello(bp, key).unwrap();
    a.sessions
        .get_mut(&bp)
        .unwrap()
        .encrypt(b"lost", b"")
        .unwrap();
    let until = unix_seconds_now() + 600;
    let (wire, _) = a
        .ratchet_encrypt_and_wrap_bytes_expiring(
            bp,
            &frame,
            Some(hello),
            wire::KIND_VOICE_DM,
            until,
        )
        .unwrap();
    let (_, payload) = b.open_incoming(&wire).unwrap();
    assert!(payload.n == 1 && payload.x3dh_eph.is_some());
    assert_eq!(receive(&mut b, ap, &wire), KEPT);
    assert_eq!(receive(&mut b, ap, &wire), KEPT);
    assert!(a.persist_session(&bp));
    let text = a.try_encrypt_offline(bp, "text").unwrap();
    assert!(receive(&mut b, ap, &text).is_applied());
    store(&b).drop_unfinished_voice_for_test();
    assert!(receive(&mut b, ap, &wire).is_applied());
}

/// An opening whose content is refused for good, at once or after it waited.
#[tokio::test]
async fn a_worthless_opening_is_refused_by_its_tag_and_keeps_the_session() {
    for waited in [false, true] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        cache_prekey(&a, &b.identity);
        let (ap, bp) = (a.peer_id(), b.peer_id());
        let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
        let (hello, wire) = part_and_wire(&mut a, bp, &target, 0);
        if waited {
            fill_pending(&b);
            assert_eq!(receive(&mut b, ap, &wire), KEPT);
            store(&b).delete_contact(&ap.to_bytes()).unwrap();
            assert_eq!(store(&b).kept_openings_for_test(), (0, 0));
        } else {
            // Another recording already has this name.
            let file = recording(PART_DATA + 99);
            let info = VoiceInfo::for_file([1; 16], VoiceCodec::OpusWebm, 1, &file).unwrap();
            let part = VoiceReceived {
                sender: &ap.to_bytes(),
                recipient: &bp.to_bytes(),
                payload: b"other",
                content: &info.encode_part(&file, 0).unwrap(),
                kind: wire::KIND_VOICE_DM,
                state: None,
                otpk_id: None,
                expires_at: unix_seconds_now() + 600,
            };
            store(&b)
                .commit_received_voice(part, b.identity.keypair())
                .unwrap();
        }
        let refused = rejected(RejectionReason::InvalidContent);
        assert_eq!(receive(&mut b, ap, &wire), refused, "waited {waited}");
        let changes = store(&b).changes_for_test();
        assert_eq!(receive(&mut b, ap, &wire), refused);
        assert_eq!(store(&b).changes_for_test(), changes);
        a.live_answer(&hello, refused).unwrap();
        assert_eq!(delivery(&a, &target).state, VoiceDeliveryState::Failed);
        if !waited {
            let text = a.try_encrypt_offline(bp, "text").unwrap();
            assert!(receive(&mut b, ap, &text).is_applied());
        }
    }
}

/// The opening comes from a keeper while there is no room. It is acknowledged
/// only after the recording has taken the part.
#[tokio::test]
async fn a_refused_opening_from_a_keeper_is_acknowledged_after_it_is_stored() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    cache_prekey(&a, &b.identity);
    let (ap, bp) = (a.peer_id(), b.peer_id());
    let keeper = Keeper::new();
    keeper.trusted_by(&mut b);
    fill_pending(&b);
    let target = queue(&a, bp, 1, &recording(PART_DATA + 50));
    for index in 0..2 {
        let (_, wire) = part_and_wire(&mut a, bp, &target, index);
        assert!(matches!(keeper.put(&a, wire), ResponseBody::Stored { .. }));
    }
    let text = a.try_encrypt_offline(bp, "text").unwrap();
    keeper.list(&b);
    keeper.download(&mut b, 3);
    assert_eq!(store(&b).kept_openings_for_test().0, 1);
    let me = bp.to_bytes();
    let acks = store(&b).mailbox_due_acks(&me, unix_seconds_now(), 9);
    let acks = acks.unwrap();
    assert!(acks.is_empty(), "false receipt");
    assert!(receive(&mut b, ap, &text).is_applied());
    store(&b).drop_unfinished_voice_for_test();
    store(&b).voice_retry_fetches_for_test();
    keeper.download(&mut b, 4);
    assert_eq!(recordings(&b, ap), 1);
    assert_eq!(store(&b).kept_openings_for_test(), (0, 0));
}
