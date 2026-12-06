use super::*;
use crate::protocol::EnvelopeV2;
use std::collections::HashSet;

fn record(sender: &Keypair, recipient: &Keypair, index: u8) -> MailboxRecord {
    let wire = ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: recipient.public().to_peer_id().to_bytes(),
            recipient_prekey: None,
            expires_at: 1060,
            timestamp: 1000,
            deniable: false,
        },
        vec![index; 32],
        sender,
    )
    .unwrap();
    MailboxRecord::new(serde_json::to_vec(&wire).unwrap(), sender, 1000).unwrap()
}

#[test]
fn twenty_records_each_direction_in_one_slot_have_immutable_independent_keys() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let mut keys = HashSet::new();
    for i in 0..20 {
        for (s, r) in [(&a, &b), (&b, &a)] {
            let drop = record(s, r, i);
            let original = drop.wire.clone();
            drop.validate(1000, Some(&s.public().to_peer_id().to_bytes()))
                .unwrap();
            assert!(keys.insert(drop.record_key()));
            let retry = drop.clone();
            assert_eq!(retry.record_key(), drop.record_key());
            assert_eq!(retry.wire, original);
            assert_eq!(retry.expires_at, 1060);
            assert!(drop.validate(1060, None).is_err());
        }
    }
    assert_eq!(keys.len(), 40);
}

#[test]
fn signed_record_rejects_tuple_expiry_wire_and_publisher_substitution() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let c = Keypair::generate_ed25519();
    let original = record(&a, &b, 1);
    assert!(original
        .validate(1000, Some(&b.public().to_peer_id().to_bytes()))
        .is_err());
    for case in 0..8 {
        let mut bad = original.clone();
        match case {
            0 => bad.version = 2,
            1 => bad.expires_at += 1,
            2 => bad.authored_at -= 1,
            3 => bad.drop_id[0] ^= 1,
            4 => bad.wire.push(b' '),
            5 => bad.recipient = c.public().to_peer_id().to_bytes(),
            6 => bad.sender = c.public().to_peer_id().to_bytes(),
            _ => bad.signature[0] ^= 1,
        }
        if case != 7 {
            bad.signature = sign(&a, &bad.signing_bytes()).unwrap();
        }
        assert!(bad.validate(1000, None).is_err(), "case {case}");
    }
    let mut unknown = original.clone();
    unknown.wire = vec![0; MAX_WIRE + 1];
    assert!(serde_json::to_vec(&unknown).is_err());
    let mut value = serde_json::to_value(&original).unwrap();
    value["sender"] = serde_json::json!(vec![0; 81]);
    assert!(serde_json::from_value::<MailboxRecord>(value).is_err());
}

#[test]
fn applied_ack_and_keeper_storage_receipt_have_disjoint_authority_and_exact_binding() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let keeper = Keypair::generate_ed25519();
    let first = record(&a, &b, 1);
    let second = record(&a, &b, 2);
    let ack = RecipientAck::applied(&first, &b).unwrap();
    ack.verify(&first).unwrap();
    assert!(ack.verify(&second).is_err());
    assert!(RecipientAck::applied(&first, &keeper).is_err());
    for case in 0..5 {
        let mut bad = ack.clone();
        match case {
            0 => bad.version = 1,
            1 => bad.applied = 0,
            2 => bad.expires_at += 1,
            3 => bad.drop_id = second.drop_id,
            _ => std::mem::swap(&mut bad.sender, &mut bad.recipient),
        }
        bad.signature = sign(&b, &bad.signing_bytes()).unwrap();
        assert!(bad.verify(&first).is_err());
    }
    let receipt = StoreReceipt::committed(&first, &keeper, 1000).unwrap();
    let expected = keeper.public().to_peer_id().to_bytes();
    receipt.verify(&first, &expected, 1000).unwrap();
    assert!(receipt.verify(&second, &expected, 1000).is_err());
    assert!(receipt
        .verify(&first, &b.public().to_peer_id().to_bytes(), 1000)
        .is_err());
    let mut forged = receipt.clone();
    forged.expires_at += 1;
    forged.signature = sign(&keeper, &forged.signing_bytes()).unwrap();
    assert!(forged.verify(&first, &expected, 1000).is_err());
    let mut wrong_ack = ack;
    wrong_ack.signature = receipt.signature;
    assert!(wrong_ack.verify(&first).is_err());
}

#[test]
fn mailbox_rpc_binds_noise_peer_keeper_operation_nonce_and_request_bytes() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let keeper = Keypair::generate_ed25519();
    let ap = a.public().to_peer_id().to_bytes();
    let bp = b.public().to_peer_id().to_bytes();
    let kp = keeper.public().to_peer_id().to_bytes();
    let drop = record(&a, &b, 1);
    let request = MailboxRequest::new(
        kp.clone(),
        RequestBody::Put {
            record: drop.clone(),
        },
        &a,
        1000,
    )
    .unwrap();
    request.verify(&ap, &kp, 1000).unwrap();
    assert!(request.verify(&bp, &kp, 1000).is_err());
    assert!(request.verify(&ap, &bp, 1000).is_err());
    assert!(request.verify(&ap, &kp, 1120).is_err());
    assert!(MailboxRequest::new(kp.clone(), request.body.clone(), &b, 1000).is_err());
    let locator = DropLocator::for_record(&drop);
    assert!(MailboxRequest::new(
        kp.clone(),
        RequestBody::Get {
            locator: locator.clone()
        },
        &keeper,
        1000
    )
    .is_err());
    for case in 0..5 {
        let mut bad = request.clone();
        match case {
            0 => bad.nonce = [0; 32],
            1 => bad.expires_at = 1121,
            2 => bad.version = 2,
            3 => {
                bad.body = RequestBody::Get {
                    locator: locator.clone(),
                }
            }
            _ => bad.nonce[0] ^= 1,
        }
        if case < 3 {
            bad.signature = sign(&a, &bad.signing_bytes()).unwrap();
        }
        assert!(bad.verify(&ap, &kp, 1000).is_err(), "request case {case}");
    }
    let response = MailboxResponse::new(
        &request,
        ResponseBody::Stored {
            receipt: StoreReceipt::committed(&drop, &keeper, 1000).unwrap(),
        },
        &keeper,
        1000,
    )
    .unwrap();
    response.verify(&request, &kp, 1000).unwrap();
    assert!(response.verify(&request, &bp, 1000).is_err());
    let retry = MailboxRequest::new(kp.clone(), request.body.clone(), &a, 1000).unwrap();
    assert!(response.verify(&retry, &kp, 1000).is_err());
    for case in 0..5 {
        let mut bad = response.clone();
        match case {
            0 => bad.version = 2,
            1 => bad.operation = 4,
            2 => bad.nonce[0] ^= 1,
            3 => bad.request_hash[0] ^= 1,
            _ => bad.body = ResponseBody::NotFound,
        }
        // Even a keeper signature cannot authorize a response for another operation.
        bad.signature = sign(&keeper, &bad.signing_bytes()).unwrap();
        assert!(
            bad.verify(&request, &kp, 1000).is_err(),
            "response case {case}"
        );
    }
}

#[test]
fn mailbox_signed_pages_are_private_bounded_ordered_and_fixed_to_snapshot() {
    let a = Keypair::generate_ed25519();
    let b = Keypair::generate_ed25519();
    let keeper = Keypair::generate_ed25519();
    let bp = b.public().to_peer_id().to_bytes();
    let kp = keeper.public().to_peer_id().to_bytes();
    let body = RequestBody::List {
        recipient: bp.clone(),
        after: 3,
        upper: Some(7),
        limit: 2,
    };
    assert!(MailboxRequest::new(kp.clone(), body.clone(), &a, 1000).is_err());
    let request = MailboxRequest::new(kp.clone(), body, &b, 1000).unwrap();
    for (after, upper, limit) in [
        (3, Some(2), 2),
        (0, None, 0),
        (0, None, 129),
        (u64::MAX, None, 2),
    ] {
        assert!(MailboxRequest::new(
            kp.clone(),
            RequestBody::List {
                recipient: bp.clone(),
                after,
                upper,
                limit
            },
            &b,
            1000
        )
        .is_err());
    }
    let entries = (0..2)
        .map(|i| {
            let drop = record(&a, &b, i);
            IndexEntry {
                sequence: 4 + u64::from(i),
                sender: drop.sender.clone(),
                drop_id: drop.drop_id,
                record_key: drop.record_key(),
                expires_at: drop.expires_at,
                wire_len: drop.wire.len() as u32,
            }
        })
        .collect();
    let page = ListPage {
        db_epoch: [1; 32],
        after: 3,
        upper: 7,
        entries,
    };
    let response =
        MailboxResponse::new(&request, ResponseBody::Page { page }, &keeper, 1000).unwrap();
    response.verify(&request, &kp, 1000).unwrap();
    for case in 0..9 {
        let mut bad = response.clone();
        let ResponseBody::Page { page } = &mut bad.body else {
            unreachable!()
        };
        match case {
            0 => page.entries.swap(0, 1),
            1 => page.entries[1].sequence = page.entries[0].sequence,
            2 => page.entries[1].sequence = 8,
            3 => page.entries[0].record_key[0] ^= 1,
            4 => page.upper += 1,
            5 => page.after -= 1,
            6 => page.db_epoch = [0; 32],
            7 => page.entries[0].wire_len = MAX_WIRE as u32 + 1,
            _ => page.entries.push(page.entries[1].clone()),
        }
        bad.signature = sign(&keeper, &bad.signing_bytes()).unwrap();
        assert!(bad.verify(&request, &kp, 1000).is_err(), "page case {case}");
    }
}
