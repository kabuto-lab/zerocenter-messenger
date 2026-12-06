use super::pending_delivery_tests::{cache_prekey, established_pair, node};
use super::*;
use crate::protocol::EnvelopeV2;

#[tokio::test]
async fn last_valid_send_second_full_seven_day_ttl_arrives_near_original_accept_boundary() {
    use crate::protocol::prekey::{MAX_ENVELOPE_LIFETIME as TTL, PREKEY_PERIOD};
    for deniable in [false, true] {
        let (_ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        // A real, almost-seven-day-old envelope with a full original TTL.
        // Its prekey's fixed accept deadline is one minute from now.
        let issued = unix_seconds_now() - PREKEY_PERIOD - TTL + 60;
        a.identity.prekey_issued_at_fixture(issued);
        b.identity.prekey_issued_at_fixture(issued);
        let responder = b.identity.prekey_locator();
        let timestamp = responder.send_until;
        let expiry = timestamp + TTL;
        let (pq_ct, pq_ss) = x3dh::pq_encapsulate(b.identity.ml_kem_ek_bytes()).unwrap();
        let pq_ss = zeroize::Zeroizing::new(pq_ss);
        let (eph, root) = x3dh::initiator_derive_hybrid(
            a.identity.x25519_secret(),
            b.identity.x25519_public(),
            &pq_ss,
        );
        let mut state = RatchetState::new_initiator(root, *b.identity.x25519_public());
        let mut payload = EncryptedPayload {
            ad_ver: 2,
            authored_at: Some(timestamp),
            recipient_prekey: Some(responder),
            x3dh_identity: Some(a.identity.signed_prekey_ref().unwrap()),
            x3dh_responder: Some(responder),
            dh: [0; 32],
            pn: 0,
            n: 0,
            ct: vec![],
            x3dh_eph: Some(*eph.as_bytes()),
            otpk_id: None,
            kind: 0,
            ml_kem_ct: Some(pq_ct),
            repair_tag: None,
        };
        let ad = payload
            .associated_data_v2(&P2PNode::ratchet_ad(&a.peer_id(), &b.peer_id()), expiry)
            .unwrap();
        let packet = state.encrypt(b"last valid send", &ad).unwrap();
        payload.dh = packet.header.dh;
        payload.pn = packet.header.pn;
        payload.n = packet.header.n;
        payload.ct = packet.ciphertext;
        let wire = ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: b.peer_id().to_bytes(),
                recipient_prekey: Some(responder),
                timestamp,
                expires_at: expiry,
                deniable,
            },
            payload.to_bytes().unwrap(),
            a.identity.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        a.identity.rotate_signed_prekey().unwrap();
        b.identity.rotate_signed_prekey().unwrap();
        assert!(b.identity.secret_for_locator(&responder, expiry).is_ok());
        assert!(b
            .identity
            .secret_for_locator(&responder, expiry + 1)
            .is_err());
        let mut sw = b.swarm.take().unwrap();
        assert!(b
            .process_incoming_dm(&mut sw, a.peer_id(), &wire)
            .is_applied());
        assert_eq!(
            b.message_store
                .as_ref()
                .unwrap()
                .get_conversation(&a.peer_id().to_bytes(), &b.peer_id().to_bytes(), 10)
                .unwrap()
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn rotated_both_sides_delayed_first_sealed_and_stale_cache_keep_exact_operands() {
    for deniable in [false, true] {
        for rotate_initiator in [false, true] {
            let (_ad, mut a) = node().await;
            let (_bd, mut b) = node().await;
            cache_prekey(&a, &b.identity);
            cache_prekey(&b, &a.identity);
            a.config.deniable_dm = deniable;
            b.config.deniable_dm = deniable;
            if rotate_initiator {
                a.identity.rotate_signed_prekey().unwrap();
            }
            let original_a = a.identity.prekey_locator();
            let original_b = b.identity.prekey_locator();
            let wire = a
                .try_encrypt_offline(b.peer_id(), "delayed first across rotations")
                .unwrap();
            let snapshot = wire.clone();
            for _ in 0..3 {
                a.identity.rotate_signed_prekey().unwrap();
                b.identity.rotate_signed_prekey().unwrap();
            }
            let envelope = ProtocolMessage::from_bytes(&wire).unwrap();
            let payload = EncryptedPayload::from_bytes(&envelope.payload).unwrap();
            assert_eq!(payload.x3dh_identity.as_ref().unwrap().locator, original_a);
            assert_eq!(payload.x3dh_responder, Some(original_b));
            let mut bs = b.swarm.take().unwrap();
            assert!(b
                .process_incoming_dm(&mut bs, a.peer_id(), &wire)
                .is_applied());
            assert!(b
                .process_incoming_dm(&mut bs, a.peer_id(), &wire)
                .is_applied());
            assert_eq!(wire, snapshot);
            let reply = b
                .try_encrypt_offline(a.peer_id(), "reply via retained seal key")
                .unwrap();
            let mut asw = a.swarm.take().unwrap();
            assert!(a
                .process_incoming_dm(&mut asw, b.peer_id(), &reply)
                .is_applied());
            let next = a
                .try_encrypt_offline(b.peer_id(), "active after rotations")
                .unwrap();
            assert!(b
                .process_incoming_dm(&mut bs, a.peer_id(), &next)
                .is_applied());
            assert_eq!(
                b.message_store
                    .as_ref()
                    .unwrap()
                    .get_conversation(&a.peer_id().to_bytes(), &b.peer_id().to_bytes(), 10)
                    .unwrap()
                    .len(),
                2
            );
        }
    }
}

#[tokio::test]
async fn deniable_v2_expiry_kind_and_valid_new_selector_tampering_never_changes_session() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    a.config.deniable_dm = true;
    let expiry = unix_seconds_now() + 600;
    let (wire, _) = a
        .ratchet_encrypt_and_wrap_bytes_expiring(b.peer_id(), b"bound metadata", None, 0, expiry)
        .unwrap();
    let original = ProtocolMessage::from_bytes(&wire).unwrap();
    let payload = EncryptedPayload::from_bytes(&original.payload).unwrap();
    b.identity.rotate_signed_prekey().unwrap();
    let selector = b.identity.prekey_locator();
    let before = b
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&a.peer_id().to_bytes())
        .unwrap()
        .unwrap();
    let mut sw = b.swarm.take().unwrap();
    for case in 0..4 {
        let mut changed = payload.clone();
        let mut expires_at = expiry;
        match case {
            0 => expires_at += 1,
            1 => changed.kind = 1,
            2 => changed.recipient_prekey = Some(selector),
            _ => changed.authored_at = Some(changed.authored_at.unwrap() + 1),
        }
        let forged = ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: b.peer_id().to_bytes(),
                recipient_prekey: changed.recipient_prekey,
                timestamp: changed.authored_at.unwrap(),
                expires_at,
                deniable: true,
            },
            changed.to_bytes().unwrap(),
            a.identity.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        assert!(
            !b.process_incoming_dm(&mut sw, a.peer_id(), &forged)
                .is_applied(),
            "case {case}"
        );
        assert_eq!(
            b.message_store
                .as_ref()
                .unwrap()
                .load_session(&a.peer_id().to_bytes())
                .unwrap()
                .unwrap(),
            before
        );
    }
    assert!(b
        .process_incoming_dm(&mut sw, a.peer_id(), &wire)
        .is_applied());
}

#[tokio::test]
async fn repair_uses_own_offer_and_challenge_keys_after_both_rotate() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let (lower, upper) = if a.wins_initiator_tiebreak(&b.peer_id()) {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    let lp = lower.peer_id();
    let up = upper.peer_id();
    lower.sessions.remove(&up);
    lower
        .message_store
        .as_ref()
        .unwrap()
        .delete_session(&up.to_bytes())
        .unwrap();
    lower.start_session_repair(up).unwrap();
    let offer = lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&up.to_bytes())
        .unwrap()
        .unwrap()
        .outgoing
        .clone();
    lower.identity.rotate_signed_prekey().unwrap();
    let challenge = upper.process_session_repair(lp, &offer).unwrap().unwrap();
    upper.identity.rotate_signed_prekey().unwrap();
    // Newer signed announcements must not force an in-flight exchange to use different operands.
    cache_prekey(lower, &upper.identity);
    cache_prekey(upper, &lower.identity);
    let commit = lower
        .process_session_repair(up, &challenge)
        .unwrap()
        .unwrap();
    let ack = upper.process_session_repair(lp, &commit).unwrap().unwrap();
    lower.process_session_repair(up, &ack).unwrap();
    let wire = upper
        .try_encrypt_offline(lp, "repaired after two rotations")
        .unwrap();
    let mut sw = lower.swarm.take().unwrap();
    assert!(lower.process_incoming_dm(&mut sw, up, &wire).is_applied());
    assert_eq!(
        lower
            .message_store
            .as_ref()
            .unwrap()
            .load_verified_prekey_bundle(&up.to_bytes())
            .unwrap()
            .unwrap()
            .prekey
            .unwrap()
            .locator,
        upper.identity.prekey_locator()
    );
}

#[tokio::test]
async fn immutable_legacy_active_packet_is_accepted_without_legacy_bootstrap_fallback() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let peer = b.peer_id();
    let packet = a
        .sessions
        .get_mut(&peer)
        .unwrap()
        .encrypt(
            b"old prepared active",
            &P2PNode::ratchet_ad(&a.identity.peer_id(), &peer),
        )
        .unwrap();
    let payload = EncryptedPayload {
        ad_ver: 1,
        authored_at: None,
        recipient_prekey: None,
        x3dh_identity: None,
        x3dh_responder: None,
        dh: packet.header.dh,
        pn: packet.header.pn,
        n: packet.header.n,
        ct: packet.ciphertext,
        x3dh_eph: None,
        otpk_id: None,
        kind: 0,
        ml_kem_ct: None,
        repair_tag: None,
    };
    let wire = ProtocolMessage::new_dm_expiring(
        peer.to_bytes(),
        a.peer_id().to_bytes(),
        payload.to_bytes().unwrap(),
        a.identity.keypair(),
        Some(b.identity.x25519_public().as_bytes()),
        false,
        unix_seconds_now() + 600,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    b.identity.rotate_signed_prekey().unwrap();
    let mut sw = b.swarm.take().unwrap();
    assert!(b
        .process_incoming_dm(&mut sw, a.peer_id(), &wire)
        .is_applied());
    let mut malformed = payload;
    malformed.x3dh_eph = Some([7; 32]);
    let wire = ProtocolMessage::new_dm_expiring(
        peer.to_bytes(),
        a.peer_id().to_bytes(),
        malformed.to_bytes().unwrap(),
        a.identity.keypair(),
        None,
        false,
        unix_seconds_now() + 600,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let state = b
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&a.peer_id().to_bytes())
        .unwrap()
        .unwrap();
    assert!(!b
        .process_incoming_dm(&mut sw, a.peer_id(), &wire)
        .is_applied());
    assert_eq!(
        b.message_store
            .as_ref()
            .unwrap()
            .load_session(&a.peer_id().to_bytes())
            .unwrap()
            .unwrap(),
        state
    );
}
