use super::*;
use crate::{
    crypto::megolm::{ReceiverChain, SenderChain},
    protocol::group::build_group_ad_v2,
};

fn pid(k: &Keypair) -> Vec<u8> {
    k.public().to_peer_id().to_bytes()
}

#[test]
fn request_binds_every_field_transport_target_and_lifetime() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let r = RecoveryRequest::new(
        [1; 32],
        pid(&b),
        RecoveryNeed::Key {
            epoch: 4,
            sender: pid(&b),
            generation: 3,
            verify_pub: [2; 32],
            index: 8,
        },
        &a,
        1000,
    )
    .unwrap();
    r.verify(&pid(&a), &pid(&b), 1000).unwrap();
    assert!(r.verify(&pid(&b), &pid(&b), 1000).is_err());
    assert!(r.verify(&pid(&a), &pid(&a), 1000).is_err());
    assert!(r.verify(&pid(&a), &pid(&b), 1120).is_err());
    assert!(r.verify(&pid(&a), &pid(&b), 999).is_err());
    for i in 0..10 {
        let mut bad = r.clone();
        match i {
            0 => bad.ver += 1,
            1 => bad.group_id[0] ^= 1,
            2 => bad.nonce[0] ^= 1,
            3 => bad.expires_at -= 1,
            4 => bad.requester = pid(&b),
            5 => bad.responder = pid(&a),
            _ => {
                if let RecoveryNeed::Key {
                    epoch,
                    generation,
                    verify_pub,
                    index,
                    ..
                } = &mut bad.need
                {
                    match i {
                        6 => *epoch += 1,
                        7 => *generation += 1,
                        8 => verify_pub[0] ^= 1,
                        _ => *index += 1,
                    }
                }
            }
        }
        assert!(bad.verify(&pid(&a), &pid(&b), 1000).is_err(), "field {i}");
    }
}

#[test]
fn response_requires_live_request_and_exact_inner_bytes() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let r = RecoveryRequest::new(
        [3; 32],
        pid(&b),
        RecoveryNeed::Roster {
            known_epoch: Some(2),
        },
        &a,
        1000,
    )
    .unwrap();
    let c = GroupControl::new_membership_snapshot(
        [3; 32],
        "Команда".into(),
        pid(&b),
        vec![pid(&a), pid(&b)],
        3,
        pid(&a),
        &b,
    )
    .unwrap();
    let reply = RecoveryResponse::new(&r, 3, &c, &b).unwrap();
    reply.verify(&r, &pid(&b), &pid(&a), 1000).unwrap();
    for i in 0..9 {
        let mut bad = reply.clone();
        match i {
            0 => bad.ver += 1,
            1 => bad.nonce[0] ^= 1,
            2 => bad.group_id[0] ^= 1,
            3 => bad.epoch += 1,
            4 => bad.sender = pid(&a),
            5 => bad.recipient = pid(&b),
            6 => bad.expires_at -= 1,
            7 => bad.control.push(b' '),
            _ => bad.signature.clear(),
        }
        assert!(
            bad.verify(&r, &pid(&b), &pid(&a), 1000).is_err(),
            "field {i}"
        );
    }
    let other = RecoveryRequest::new([3; 32], pid(&b), r.need.clone(), &a, 1000).unwrap();
    assert!(reply.verify(&other, &pid(&b), &pid(&a), 1000).is_err());
    assert!(reply.verify(&r, &pid(&b), &pid(&a), 1120).is_err());
    assert_eq!(founder_hint(&c, &[3; 32]).unwrap(), pid(&b));
    assert!(founder_hint(&c, &[4; 32]).is_err());
    assert!(
        c.verify_snapshot(&pid(&b), &pid(&b)).is_err(),
        "forwarded proof is never installation authority"
    );
}

#[test]
fn v2_chain_signature_and_aead_bind_epoch_generation_and_identity() {
    let a = Keypair::generate_ed25519();
    let mut sender = SenderChain::new();
    let bundle = sender.current_bundle();
    let ad = build_group_ad_v2(&[5; 32], &pid(&a), 7, bundle.gen, &bundle.verify_pub);
    let msg = sender.encrypt_v2(b"private text", &ad);
    let receiver = ReceiverChain::from_bundle(&bundle);
    assert_eq!(
        receiver.clone().decrypt_v2(&msg, &ad).unwrap(),
        b"private text"
    );
    assert!(
        receiver.clone().decrypt(&msg, &ad).is_err(),
        "v2 cannot transplant into v1"
    );
    let mut legacy = SenderChain::from_json(&sender.to_json().unwrap()).unwrap();
    let legacy_msg = legacy.encrypt(b"legacy", &ad);
    assert!(receiver.clone().decrypt_v2(&legacy_msg, &ad).is_err());
    for bad in [
        build_group_ad_v2(&[6; 32], &pid(&a), 7, 0, &bundle.verify_pub),
        build_group_ad_v2(&[5; 32], &pid(&a), 8, 0, &bundle.verify_pub),
        build_group_ad_v2(&[5; 32], &pid(&a), 7, 1, &bundle.verify_pub),
        build_group_ad_v2(&[5; 32], &pid(&a), 7, 0, &[8; 32]),
    ] {
        assert!(receiver.clone().decrypt_v2(&msg, &bad).is_err());
    }
    let json = String::from_utf8(serde_json::to_vec(&bundle).unwrap()).unwrap();
    assert!(
        !json.contains("sign_priv"),
        "distributed keys never contain signing seeds"
    );
}
