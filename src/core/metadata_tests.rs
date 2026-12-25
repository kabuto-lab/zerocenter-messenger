use super::super::pending_delivery_tests::established_pair_with;
use super::*;
use crate::core::MetadataPrivacy;
use crate::network::{DirectMessageResponse as Answer, RejectionReason};
use crate::protocol::metadata::{is_padded_wire, LEGACY_STEPS, STEPS};

const ALL: MetadataPrivacy = MetadataPrivacy {
    accept: true,
    sealed_mailbox: true,
    padding: true,
    jitter: true,
};
const ACCEPT: MetadataPrivacy = MetadataPrivacy {
    accept: true,
    sealed_mailbox: false,
    padding: false,
    jitter: false,
};

/// Two nodes with everything off, as the last release was.
async fn previous_release() -> (tempfile::TempDir, P2PNode, tempfile::TempDir, P2PNode) {
    established_pair_with(MetadataPrivacy::OFF).await
}
fn store(node: &P2PNode) -> &MessageStore {
    node.message_store.as_ref().unwrap()
}
fn send(node: &mut P2PNode, to: PeerId, text: &str) -> Vec<u8> {
    node.ratchet_encrypt_and_wrap(to, text, None).unwrap().0
}
fn receive(node: &mut P2PNode, from: PeerId, wire: &[u8]) -> Answer {
    let mut swarm = node.swarm.take().unwrap();
    let answer = node.process_incoming_dm(&mut swarm, from, wire);
    node.swarm = Some(swarm);
    answer
}
fn texts(node: &P2PNode, peer: PeerId) -> Vec<String> {
    store(node)
        .get_conversation(&node.peer_id().to_bytes(), &peer.to_bytes(), 50)
        .unwrap()
        .into_iter()
        .map(|row| String::from_utf8(row.ciphertext).unwrap())
        .collect()
}

#[tokio::test]
async fn switched_off_the_wire_and_the_announced_protocols_are_those_of_the_last_release() {
    let (_ad, mut a, _bd, b) = previous_release().await;
    // Even if the database remembers that the peer supports everything.
    store(&a)
        .metadata_note_support(&b.peer_id().to_bytes(), true, 1)
        .unwrap();
    assert!(!a.peer_accepts_metadata(&b.peer_id()));
    for text in ["ok", &"long ".repeat(300)] {
        let wire = send(&mut a, b.peer_id(), text);
        // Byte for byte what the released serializer writes: no spaces, no
        // announcement, no new kind, the exact length of the text.
        let envelope = ProtocolMessage::from_bytes(&wire).unwrap();
        assert_eq!(envelope.to_bytes().unwrap(), wire);
        let payload = EncryptedPayload::from_bytes(&envelope.payload).unwrap();
        assert_eq!(payload.to_bytes().unwrap(), envelope.payload);
        assert_eq!((payload.kind, payload.ct.len()), (0, text.len() + 16));
        let now = unix_seconds_now();
        let record = store(&a)
            .mailbox_sign_record(
                wire.clone(),
                a.identity.keypair(),
                now,
                envelope.timestamp + envelope.ttl,
                a.config.metadata.sealed_mailbox,
            )
            .unwrap();
        assert_eq!(
            record,
            crate::protocol::mailbox::MailboxRecord::with_deadline(
                wire,
                a.identity.keypair(),
                now,
                envelope.timestamp + envelope.ttl,
            )
            .unwrap()
        );
    }
    let behaviour = a.swarm.as_ref().unwrap().behaviour();
    assert!(behaviour.ping.as_ref().is_some());
    assert!(behaviour.jitter_ping.as_ref().is_none() && behaviour.metadata.as_ref().is_none());
    assert_eq!((a.mailbox_list_pause(), a.jittered_retry()), (15, None));
}

#[tokio::test]
async fn support_is_learned_from_a_signed_message_and_then_sizes_are_fixed() {
    let (_ad, mut a, _bd, mut b) = previous_release().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    a.config.metadata = ALL;
    b.config.metadata = ALL;
    // Nothing is known about B yet: an ordinary envelope in a coarse size.
    let first = send(&mut a, bp, "first");
    assert!(LEGACY_STEPS.contains(&first.len()) && !is_padded_wire(&first));
    assert!(receive(&mut b, ap, &first).is_applied());
    assert!(b.peer_accepts_metadata(&ap) && !a.peer_accepts_metadata(&bp));

    let answer = send(&mut b, ap, "ok");
    assert!(is_padded_wire(&answer) && answer.len() == STEPS[0]);
    assert!(receive(&mut a, bp, &answer).is_applied());
    assert!(receive(&mut a, bp, &answer).is_applied(), "lost ACK");
    assert!(a.peer_accepts_metadata(&bp), "a padded message is a proof too");

    let long = "x".repeat(1500);
    let wires: Vec<_> = ["", "yes", &long]
        .iter()
        .map(|text| send(&mut a, bp, text))
        .collect();
    assert!(wires.iter().all(|wire| wire.len() == STEPS[0]));
    for wire in wires.iter().rev() {
        assert!(receive(&mut b, ap, wire).is_applied());
    }
    let got = texts(&b, ap);
    for text in ["first", "", "yes", &long] {
        assert_eq!(got.iter().filter(|t| *t == text).count(), 1, "{text:?}");
    }
    assert_eq!(texts(&a, bp).iter().filter(|t| *t == "ok").count(), 1);
}

#[tokio::test]
async fn an_old_client_reads_what_a_new_one_sends_and_refuses_the_rest_without_harm() {
    let (_ad, mut a, _bd, mut b) = previous_release().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    a.config.metadata = ALL;
    let wire = send(&mut a, bp, "to an old client");
    assert!(receive(&mut b, ap, &wire).is_applied());
    let reply = send(&mut b, ap, "from an old client");
    assert!(receive(&mut a, bp, &reply).is_applied());
    assert!(!a.peer_accepts_metadata(&bp), "it never said it does");

    // Prepared while B supported it, delivered after B went back.
    a.note_metadata_support(bp, true, unix_seconds_now());
    let padded = send(&mut a, bp, "too new");
    assert!(is_padded_wire(&padded));
    // A released client finds that the seal does not cover an empty payload.
    let refused = Answer::Rejected {
        reason: RejectionReason::InvalidContent,
    };
    for _ in 0..3 {
        // Never acknowledged: the sender shows the message as failed at once.
        assert_eq!(receive(&mut b, ap, &padded), refused);
    }
    // Later messages pass, and after an update the old one is still readable.
    a.config.metadata.padding = false;
    let next = send(&mut a, bp, "next");
    assert!(receive(&mut b, ap, &next).is_applied());
    b.config.metadata = ACCEPT;
    assert!(receive(&mut b, ap, &padded).is_applied());
    let got = texts(&b, ap);
    for text in ["to an old client", "next", "too new"] {
        assert_eq!(got.iter().filter(|t| *t == text).count(), 1, "{text}");
    }
}

#[tokio::test]
async fn only_the_peer_itself_can_withdraw_support() {
    let (_ad, mut a, _bd, mut b) = previous_release().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    a.config.metadata = ALL;
    b.config.metadata = ACCEPT;
    // Without a signature anybody in the middle could have written the field.
    b.config.deniable_dm = true;
    let unsigned = send(&mut b, ap, "deniable");
    assert!(receive(&mut a, bp, &unsigned).is_applied());
    assert!(!a.peer_accepts_metadata(&bp));
    b.config.deniable_dm = false;
    let signed = send(&mut b, ap, "signed");
    // A keeper that cuts the announcement out destroys the message instead.
    let mut envelope = ProtocolMessage::from_bytes(&signed).unwrap();
    let payload = EncryptedPayload::from_bytes(&envelope.payload).unwrap();
    envelope.payload = payload.to_bytes().unwrap();
    assert!(!receive(&mut a, bp, &envelope.to_bytes().unwrap()).is_applied());
    assert!(!a.peer_accepts_metadata(&bp));
    assert!(receive(&mut a, bp, &signed).is_applied());
    assert!(a.peer_accepts_metadata(&bp));

    // An old version of B, seen in its own Identify.
    let late = send(&mut b, ap, "written before the withdrawal");
    a.note_metadata_support(bp, false, unix_seconds_now() + 1);
    assert_eq!(
        store(&a).metadata_support(&bp.to_bytes()).unwrap(),
        Some(false),
        "the interface can show it"
    );
    assert!(!is_padded_wire(&send(&mut a, bp, "old format again")));
    assert!(receive(&mut a, bp, &late).is_applied());
    assert!(!a.peer_accepts_metadata(&bp));
}

fn seal_with_dirty_padding() -> Vec<u8> {
    let mut frame = metadata::seal_frame(0, b"text", false).unwrap();
    *frame.last_mut().unwrap() = 1;
    frame
}
/// What a broken or hostile contact could encrypt: any frame of a valid length.
fn padded_wire(node: &mut P2PNode, to: PeerId, frame: &[u8]) -> Vec<u8> {
    let (at, prekey) = (unix_seconds_now(), node.reply_prekey(&to).unwrap());
    let anchor = store(node).session_anchor(&to.to_bytes()).unwrap();
    let mut payload = EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(at),
        recipient_prekey: Some(prekey),
        x3dh_identity: None,
        x3dh_responder: None,
        dh: [0; 32],
        pn: 0,
        n: 0,
        ct: Vec::new(),
        x3dh_eph: None,
        otpk_id: None,
        kind: metadata::KIND_PADDED,
        ml_kem_ct: None,
        repair_tag: anchor.and_then(|a| a.repair_tag),
    };
    assert!(payload.repair_tag.is_none());
    let base = P2PNode::ratchet_ad(&node.peer_id(), &to);
    let ad = payload.associated_data_v2(&base, at + 600).unwrap();
    let sealed = node.sessions.get_mut(&to).unwrap().encrypt(frame, &ad);
    let sealed = sealed.unwrap();
    (payload.dh, payload.pn, payload.n) = (sealed.header.dh, sealed.header.pn, sealed.header.n);
    payload.ct = sealed.ciphertext;
    let envelope = ProtocolMessage::new_v2_expiring(
        crate::protocol::EnvelopeV2 {
            recipient: to.to_bytes(),
            recipient_prekey: Some(prekey),
            timestamp: at,
            expires_at: at + 600,
            deniable: false,
        },
        metadata::encode_payload(&payload).unwrap(),
        node.identity.keypair(),
    );
    metadata::encode_wire(&envelope.unwrap()).unwrap()
}

#[tokio::test]
async fn an_authentic_but_malformed_frame_is_refused_and_not_stored() {
    let (_ad, mut a, _bd, mut b) = previous_release().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    b.config.metadata = ACCEPT;
    let before = texts(&b, ap);
    for frame in [vec![0xff; seal_with_dirty_padding().len()], seal_with_dirty_padding()] {
        let wire = padded_wire(&mut a, bp, &frame);
        assert!(is_padded_wire(&wire));
        for _ in 0..2 {
            let answer = receive(&mut b, ap, &wire);
            let reason = RejectionReason::InvalidContent;
            assert_eq!(answer, Answer::Rejected { reason });
        }
    }
    assert_eq!(texts(&b, ap), before);
    let next = send(&mut a, bp, "still fine");
    assert!(receive(&mut b, ap, &next).is_applied());
}

#[test]
fn options_are_the_decided_ones_by_default_and_a_sender_must_accept() {
    let parse = |s: &str| s.parse::<MetadataPrivacy>();
    let decided = parse("accept,jitter").unwrap();
    assert_eq!(MetadataPrivacy::default(), decided);
    assert!(!decided.sealed_mailbox && !decided.padding);
    assert_eq!(parse("off").unwrap(), MetadataPrivacy::OFF);
    assert_eq!(parse("all").unwrap(), ALL);
    assert_eq!(parse("accept").unwrap(), ACCEPT);
    assert!(parse("jitter").is_ok());
    for bad in ["padding", "sealed-mailbox", "", "accept,unknown"] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    // A configuration saved by an older version has no such section.
    let mut saved = serde_json::to_value(crate::core::Config::default()).unwrap();
    saved.as_object_mut().unwrap().remove("metadata");
    let config: crate::core::Config = serde_json::from_value(saved).unwrap();
    assert_eq!(config.metadata, decided);
}
