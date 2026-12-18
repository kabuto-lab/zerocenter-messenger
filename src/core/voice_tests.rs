use super::super::pending_delivery_tests::{cache_prekey, established_pair, node};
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
    let made = node.voice_wire(&mut swarm, peer, target, index).unwrap();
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
