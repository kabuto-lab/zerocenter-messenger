use super::*;
use crate::core::node::pending_delivery_tests::{cache_otpk, cache_prekey, node};
use crate::protocol::{
    session_repair::{RepairBody, RepairCause, RepairContext, RepairFrame},
    EnvelopeV2,
};

fn response(remote: &Identity, pq: bool, otpk: Option<OneTimePrekey>) -> PrekeyResponse {
    let mut r = PrekeyResponse {
        prekey: None,
        x25519_public: *remote.x25519_public().as_bytes(),
        signature: remote.x25519_signature().to_bytes(),
        suites: crate::core::identity::SUITE_CLASSICAL
            | if pq {
                crate::core::identity::SUITE_PQ
            } else {
                0
            }
            | if otpk.is_some() {
                crate::core::identity::SUITE_OTPK
            } else {
                0
            },
        otpk,
        pq_prekey: pq.then(|| crate::network::MlKemPrekey {
            ek: remote.ml_kem_ek_bytes().to_vec(),
            signature: remote.ml_kem_signature().to_bytes(),
        }),
        capability_sig: None,
    };
    remote.attest_prekey_bundle(&mut r).unwrap();
    r
}
fn stored(node: &P2PNode, peer: PeerId) -> Option<Vec<u8>> {
    node.message_store
        .as_ref()
        .unwrap()
        .load_session(&peer.to_bytes())
        .unwrap()
}

#[tokio::test]
async fn mandatory_optional_matrix_checks_both_directions_cache_restart_and_otpk() {
    for sending_required in [false, true] {
        for receiving_required in [false, true] {
            for pq in [false, true] {
                for otp in [false, true] {
                    let (_ad, mut a) = node().await;
                    let (bd, mut b) = node().await;
                    a.config.pq_mandatory = sending_required;
                    b.config.pq_mandatory = receiving_required;
                    let otpk = otp.then(|| b.pop_one_otpk_bundle().unwrap());
                    let id = otpk.as_ref().map(|o| o.id);
                    let bundle = response(&b.identity, pq, otpk);
                    let result = a.verify_and_store_prekey(b.peer_id(), &bundle);
                    if sending_required && !pq {
                        assert!(matches!(
                            result.unwrap_err().downcast_ref::<PqPolicyError>(),
                            Some(PqPolicyError::Required)
                        ));
                        assert!(a.sessions.is_empty());
                        assert!(stored(&b, a.peer_id()).is_none());
                        continue;
                    }
                    result.unwrap();
                    let wire = a.try_encrypt_offline(b.peer_id(), "suite matrix").unwrap();
                    let expected = if pq {
                        Suite::HybridX25519MlKem768
                    } else {
                        Suite::ClassicalX25519
                    };
                    assert_eq!(a.sessions[&b.peer_id()].establishment_suite(), expected);
                    let mut sw = b.swarm.take().unwrap();
                    let accepted = b.process_incoming_dm(&mut sw, a.peer_id(), &wire);
                    if receiving_required && !pq {
                        assert_eq!(
                            accepted,
                            DirectMessageResponse::Rejected {
                                reason: crate::network::RejectionReason::PqRequired
                            }
                        );
                        assert!(stored(&b, a.peer_id()).is_none());
                        assert!(b.sessions.is_empty());
                        if let Some(id) = id {
                            assert!(b
                                .message_store
                                .as_ref()
                                .unwrap()
                                .load_otpk_private(id)
                                .unwrap()
                                .is_some());
                        }
                        continue;
                    }
                    assert!(accepted.is_applied());
                    assert_eq!(b.sessions[&a.peer_id()].establishment_suite(), expected);
                    if let Some(id) = id {
                        assert!(b
                            .message_store
                            .as_ref()
                            .unwrap()
                            .load_otpk_private(id)
                            .unwrap()
                            .is_none());
                    }
                    b.sessions.clear();
                    b.message_store.take();
                    b.message_store = Some(MessageStore::open(bd.path(), [0; 32]).unwrap());
                    assert!(b.restore_session_if_persisted(&a.peer_id()));
                    assert_eq!(b.sessions[&a.peer_id()].establishment_suite(), expected);
                    let reply_bundle = response(&a.identity, pq, None);
                    b.verify_and_store_prekey(a.peer_id(), &reply_bundle)
                        .unwrap();
                    let reply = b.try_encrypt_offline(a.peer_id(), "matrix reply").unwrap();
                    let mut asw = a.swarm.take().unwrap();
                    assert!(a
                        .process_incoming_dm(&mut asw, b.peer_id(), &reply)
                        .is_applied());
                }
            }
        }
    }
}

#[tokio::test]
async fn offered_pq_failure_never_falls_back_and_in_memory_cache_cannot_replace_snapshot() {
    for mandatory in [false, true] {
        let (ad, mut a) = node().await;
        let (_bd, mut b) = node().await;
        a.config.pq_mandatory = mandatory;
        cache_prekey(&a, &b.identity);
        let otp = b.pop_one_otpk_bundle().unwrap();
        let otp_id = otp.id;
        cache_otpk(&mut a, &b.identity, otp);
        let id = a
            .message_store
            .as_ref()
            .unwrap()
            .queue_dm(
                &a.peer_id().to_bytes(),
                &b.peer_id().to_bytes(),
                b"kept history",
                600,
            )
            .unwrap();
        a.force_pq_encapsulation_failure = true;
        let mut sw = a.swarm.take().unwrap();
        assert!(a
            .prepare_queued_dm(&mut sw, b.peer_id(), id, b"kept history")
            .is_none());
        assert!(a.sessions.is_empty());
        assert!(stored(&a, b.peer_id()).is_none());
        let status = a
            .message_store
            .as_ref()
            .unwrap()
            .delivery_for_outbox(id)
            .unwrap()
            .unwrap();
        assert_eq!(
            status.error_code.as_deref(),
            Some("pq_encapsulation_failed")
        );
        assert!(
            !a.message_store
                .as_ref()
                .unwrap()
                .outbox_get_for(&b.peer_id().to_bytes())
                .unwrap()[0]
                .2
        );
        assert!(b
            .message_store
            .as_ref()
            .unwrap()
            .load_otpk_private(otp_id)
            .unwrap()
            .is_some());
        a.force_pq_encapsulation_failure = false;
        a.cached_pq_prekeys.insert(b.peer_id(), vec![0; 1184]);
        a.cached_otpks.clear();
        // The persisted, signed snapshot survives a store reopen; stale RAM is irrelevant.
        a.message_store.take();
        a.message_store = Some(MessageStore::open(ad.path(), [0; 32]).unwrap());
        let wire = a
            .try_encrypt_offline(b.peer_id(), "verified snapshot")
            .unwrap();
        let m = ProtocolMessage::from_bytes(&wire).unwrap();
        let p = EncryptedPayload::from_bytes(&m.payload).unwrap();
        assert_eq!(p.otpk_id, Some(otp_id));
        assert!(p.ml_kem_ct.is_some());
        let mut bs = b.swarm.take().unwrap();
        assert!(b
            .process_incoming_dm(&mut bs, a.peer_id(), &wire)
            .is_applied());
    }
}

#[tokio::test]
async fn stripped_fields_and_validly_signed_classical_hello_cannot_bypass_mandatory() {
    let (_ad, mut a) = node().await;
    let (_bd, mut b) = node().await;
    let otp = b.pop_one_otpk_bundle().unwrap();
    let id = otp.id;
    let bundle = response(&b.identity, true, Some(otp));
    for case in 0..4 {
        let mut bad = bundle.clone();
        match case {
            0 => bad.pq_prekey = None,
            1 => bad.capability_sig = None,
            2 => bad.prekey.as_mut().unwrap().signature[0] ^= 1,
            _ => {
                let pq = bad.pq_prekey.as_mut().unwrap();
                pq.ek.pop();
                pq.signature = b
                    .identity
                    .sign(&crate::core::identity::ml_kem_prekey_signing_bytes(&pq.ek))
                    .to_bytes();
                b.identity.attest_prekey_bundle(&mut bad).unwrap();
            }
        };
        assert!(a.verify_and_store_prekey(b.peer_id(), &bad).is_err());
        assert!(a
            .message_store
            .as_ref()
            .unwrap()
            .load_verified_prekey_bundle(&b.peer_id().to_bytes())
            .unwrap()
            .is_none());
    }
    a.verify_and_store_prekey(b.peer_id(), &bundle).unwrap();
    let wire = a.try_encrypt_offline(b.peer_id(), "bound PQ").unwrap();
    let envelope = ProtocolMessage::from_bytes(&wire).unwrap();
    let mut p = EncryptedPayload::from_bytes(&envelope.payload).unwrap();
    let mut bs = b.swarm.take().unwrap();
    for malformed in [false, true] {
        p.ml_kem_ct = if malformed { Some(vec![0; 3]) } else { None };
        let forged = ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: b.peer_id().to_bytes(),
                recipient_prekey: envelope.recipient_prekey,
                timestamp: envelope.timestamp,
                expires_at: envelope.timestamp + envelope.ttl,
                deniable: false,
            },
            p.to_bytes().unwrap(),
            a.identity.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        let rejected = b.process_incoming_dm(&mut bs, a.peer_id(), &forged);
        assert!(!rejected.is_durable());
        assert!(b.sessions.is_empty());
        assert!(stored(&b, a.peer_id()).is_none());
        assert!(b
            .message_store
            .as_ref()
            .unwrap()
            .load_otpk_private(id)
            .unwrap()
            .is_some());
    }
    assert!(b
        .process_incoming_dm(&mut bs, a.peer_id(), &wire)
        .is_applied());
}

#[tokio::test]
async fn optional_pq_pin_rejects_signed_downgrade_and_missing_policy_table_fails_closed() {
    let (ad, mut a) = node().await;
    let (_bd, b) = node().await;
    a.config.pq_mandatory = false;
    assert!(a.check_session_suite(b.peer_id(), Suite::Unknown).is_ok());
    let hybrid = response(&b.identity, true, None);
    a.verify_and_store_prekey(b.peer_id(), &hybrid).unwrap();
    assert!(a.check_session_suite(b.peer_id(), Suite::Unknown).is_err());
    assert!(a
        .check_session_suite(b.peer_id(), Suite::ClassicalX25519)
        .is_err());
    assert!(a
        .check_session_suite(b.peer_id(), Suite::HybridX25519MlKem768)
        .is_ok());
    assert!(a
        .verify_and_store_prekey(b.peer_id(), &response(&b.identity, false, None))
        .is_err());
    let db = rusqlite::Connection::open(ad.path().join("messages.db")).unwrap();
    db.execute_batch("DROP TABLE pq_peer_watermarks").unwrap();
    assert!(a
        .check_session_suite(Identity::generate().peer_id(), Suite::Unknown)
        .is_err());
}

#[test]
fn pq_default_and_explicit_optional_are_preserved_across_config_and_cli() {
    use clap::Parser;
    assert!(Config::default().pq_mandatory);
    let mut value = serde_json::to_value(Config::default()).unwrap();
    value.as_object_mut().unwrap().remove("pq_mandatory");
    assert!(
        serde_json::from_value::<Config>(value.clone())
            .unwrap()
            .pq_mandatory
    );
    value["pq_mandatory"] = false.into();
    assert!(
        !serde_json::from_value::<Config>(value)
            .unwrap()
            .pq_mandatory
    );
    assert!(
        !crate::cli::Cli::try_parse_from(["me55"])
            .unwrap()
            .allow_classical
    );
    assert!(
        crate::cli::Cli::try_parse_from(["me55", "--allow-classical"])
            .unwrap()
            .allow_classical
    );
    assert!(
        crate::cli::Cli::try_parse_from(["me55", "--allow-classical", "--pq-mandatory"]).is_err()
    );
}

#[tokio::test]
async fn repair_encapsulation_failure_keeps_old_anchor_and_cannot_make_classical_candidate() {
    use crate::core::node::pending_delivery_tests::established_pair;
    for mandatory in [false, true] {
        let (_ad, mut a, _bd, mut b) = established_pair().await;
        let (lower, upper) = if a.wins_initiator_tiebreak(&b.peer_id()) {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let lp = lower.peer_id();
        let up = upper.peer_id();
        lower.config.pq_mandatory = mandatory;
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
        let old_upper = stored(upper, lp).unwrap();
        let challenge = upper.process_session_repair(lp, &offer).unwrap().unwrap();
        lower.force_pq_encapsulation_failure = true;
        let error = lower.process_session_repair(up, &challenge).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<PqPolicyError>(),
            Some(PqPolicyError::EncapsulationFailed)
        ));
        let pending = lower
            .message_store
            .as_ref()
            .unwrap()
            .pending_repair(&up.to_bytes())
            .unwrap()
            .unwrap();
        assert!(pending.commit.is_none() && pending.candidate.is_none());
        assert_eq!(pending.outgoing, offer);
        assert_eq!(stored(upper, lp).unwrap(), old_upper);
        lower.force_pq_encapsulation_failure = false;
        let commit = lower
            .process_session_repair(up, &challenge)
            .unwrap()
            .unwrap();
        let ack = upper.process_session_repair(lp, &commit).unwrap().unwrap();
        lower.process_session_repair(up, &ack).unwrap();
        assert_eq!(
            lower.sessions[&up].establishment_suite(),
            Suite::HybridX25519MlKem768
        );
    }
}

#[tokio::test]
async fn policy_upgrade_keeps_classical_until_commit_survives_lost_ack_and_resumes_hybrid() {
    for lose_lower in [false, true] {
        let (ad, mut a) = node().await;
        let (bd, mut b) = node().await;
        a.config.pq_mandatory = false;
        b.config.pq_mandatory = false;
        a.verify_and_store_prekey(b.peer_id(), &response(&b.identity, false, None))
            .unwrap();
        b.verify_and_store_prekey(a.peer_id(), &response(&a.identity, false, None))
            .unwrap();
        let first = a.try_encrypt_offline(b.peer_id(), "old classical").unwrap();
        let mut bs = b.swarm.take().unwrap();
        assert!(b
            .process_incoming_dm(&mut bs, a.peer_id(), &first)
            .is_applied());
        b.swarm = Some(bs);
        let reply = b
            .try_encrypt_offline(a.peer_id(), "classical reply")
            .unwrap();
        let mut asw = a.swarm.take().unwrap();
        assert!(a
            .process_incoming_dm(&mut asw, b.peer_id(), &reply)
            .is_applied());
        a.swarm = Some(asw);
        let (ld, lower, ud, upper) = if a.wins_initiator_tiebreak(&b.peer_id()) {
            (&ad, &mut a, &bd, &mut b)
        } else {
            (&bd, &mut b, &ad, &mut a)
        };
        let lp = lower.peer_id();
        let up = upper.peer_id();
        // Unknown is never guessed from the peer cache. Both kinds need real upgrade.
        if lose_lower {
            let mut json: serde_json::Value =
                serde_json::from_str(&lower.sessions[&up].to_json().unwrap()).unwrap();
            json.as_object_mut().unwrap().remove("establishment_suite");
            let old = RatchetState::from_json(&json.to_string()).unwrap();
            assert_eq!(old.establishment_suite(), Suite::Unknown);
            lower.sessions.insert(up, old.clone());
            lower
                .message_store
                .as_ref()
                .unwrap()
                .save_session(&up.to_bytes(), old.to_json().unwrap().as_bytes())
                .unwrap();
        }
        let old_lower = stored(lower, up).unwrap();
        let old_upper = stored(upper, lp).unwrap();
        if lose_lower {
            lower.config.pq_mandatory = true;
            lower.start_session_repair(up).unwrap();
        } else {
            upper.config.pq_mandatory = true;
            upper.start_session_repair(lp).unwrap();
            let probe = upper
                .message_store
                .as_ref()
                .unwrap()
                .pending_repair(&lp.to_bytes())
                .unwrap()
                .unwrap()
                .outgoing
                .clone();
            assert_eq!(probe.cause, RepairCause::PolicyUpgrade);
            lower.process_session_repair(up, &probe).unwrap();
        }
        let offer = lower
            .message_store
            .as_ref()
            .unwrap()
            .pending_repair(&up.to_bytes())
            .unwrap()
            .unwrap()
            .outgoing
            .clone();
        assert_eq!(offer.cause, RepairCause::PolicyUpgrade);
        let challenge = upper.process_session_repair(lp, &offer).unwrap().unwrap();
        let commit = lower
            .process_session_repair(up, &challenge)
            .unwrap()
            .unwrap();
        assert_eq!(stored(lower, up).unwrap(), old_lower);
        assert_eq!(stored(upper, lp).unwrap(), old_upper);
        let context = RepairContext {
            cause: RepairCause::StateLoss,
            recipient: up.to_bytes(),
            old_commitment: commit.old_commitment,
            generation: commit.generation,
            nonce_a: commit.nonce_a,
            nonce_b: commit.nonce_b,
            expires_at: commit.expires_at,
        };
        let forged =
            RepairFrame::new(context, commit.body.clone(), lower.identity.keypair()).unwrap();
        assert!(upper.process_session_repair(lp, &forged).is_err());
        assert_eq!(stored(upper, lp).unwrap(), old_upper);
        let ack = upper.process_session_repair(lp, &commit).unwrap().unwrap();
        assert!(matches!(ack.body, RepairBody::Ack { .. }));
        assert_eq!(
            upper.sessions[&lp].establishment_suite(),
            Suite::HybridX25519MlKem768
        );
        lower.message_store.take();
        lower.message_store = Some(MessageStore::open(ld.path(), [0; 32]).unwrap());
        upper.message_store.take();
        upper.message_store = Some(MessageStore::open(ud.path(), [0; 32]).unwrap());
        let repeated = upper.process_session_repair(lp, &commit).unwrap().unwrap();
        lower.process_session_repair(up, &repeated).unwrap();
        assert_eq!(
            lower.sessions[&up].establishment_suite(),
            Suite::HybridX25519MlKem768
        );
        let packet = lower
            .try_encrypt_offline(up, "hybrid after policy upgrade")
            .unwrap();
        let mut us = upper.swarm.take().unwrap();
        assert!(upper.process_incoming_dm(&mut us, lp, &packet).is_applied());
    }
}
