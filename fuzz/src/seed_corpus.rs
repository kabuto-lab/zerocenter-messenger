//! `cargo run --bin seed_corpus -- <corpus dir>`: one valid example of every
//! format, made of synthetic keys and texts only.
use libp2p::identity::Keypair;
use me55_fuzz::{key, peer, NOW};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use ME55_messenger::core::Identity;
use ME55_messenger::crypto::{
    megolm::{EncryptedGroupMessage, SenderKeyBundle},
    ratchet::{Header, RatchetMessage},
    x3dh,
};
use ME55_messenger::network::{
    DirectMessageRequest, DirectMessageResponse, MlKemPrekey, OneTimePrekey, PrekeyRequest,
    PrekeyResponse, RejectionReason,
};
use ME55_messenger::protocol::{
    group_recovery::*, mailbox::*, prekey::*, session_repair::*, voice::*, EncryptedPayload,
    EnvelopeV2, GroupControl, GroupMessageEnvelope, ProtocolMessage,
};

struct Out(PathBuf);
impl Out {
    fn put(&self, target: &str, name: &str, mode: Option<u8>, data: &[u8]) {
        let dir = self.0.join(target);
        std::fs::create_dir_all(&dir).unwrap();
        let mut bytes: Vec<u8> = mode.into_iter().collect();
        bytes.extend_from_slice(data);
        std::fs::write(dir.join(format!("seed-{name}")), bytes).unwrap();
    }
}
fn cbor<T: serde::Serialize>(value: &T) -> Vec<u8> {
    cbor4ii::serde::to_vec(Vec::new(), value).unwrap()
}
fn json<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn payload(id: &Identity, hello: bool, kind: u8, ct: usize) -> EncryptedPayload {
    let locator = id.prekey_locator();
    EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(locator.issued_at),
        recipient_prekey: hello.then_some(locator),
        x3dh_identity: hello.then(|| id.signed_prekey_ref().unwrap()),
        x3dh_responder: hello.then_some(locator),
        dh: [9; 32],
        pn: 1,
        n: 2,
        ct: vec![0x5a; ct],
        x3dh_eph: hello.then_some([7; 32]),
        otpk_id: hello.then_some(5),
        kind,
        ml_kem_ct: hello.then(|| vec![1; x3dh::ML_KEM_CT_LEN]),
        repair_tag: hello.then_some([4; 32]),
    }
}
fn envelope(
    id: &Identity,
    k: &Keypair,
    to: Vec<u8>,
    body: Vec<u8>,
    sealed: bool,
    at: i64,
) -> ProtocolMessage {
    ProtocolMessage::new_v2_expiring(
        EnvelopeV2 {
            recipient: to,
            recipient_prekey: sealed.then(|| id.prekey_locator()),
            timestamp: at,
            expires_at: at + 3600,
            deniable: false,
        },
        body,
        k,
    )
    .unwrap()
}

fn main() {
    let out = Out(std::env::args_os().nth(1).expect("corpus directory").into());
    let id = Identity::generate();
    let at = id.prekey_locator().issued_at;
    let (a, b) = (key(1), peer(2));

    // envelope
    for (name, hello) in [("plain", false), ("hello", true)] {
        let p = payload(&id, hello, 0, 48);
        out.put(
            "envelope",
            &format!("payload-{name}"),
            Some(1),
            &p.to_bytes().unwrap(),
        );
        for sealed in [false, true] {
            let m = envelope(&id, &a, b.clone(), p.to_bytes().unwrap(), sealed, at);
            out.put(
                "envelope",
                &format!("message-{name}-{sealed}"),
                Some(0),
                &m.to_bytes().unwrap(),
            );
        }
    }
    let mut cert = Vec::new();
    for field in [peer(1), vec![3; 64]] {
        cert.extend_from_slice(&(field.len() as u32).to_be_bytes());
        cert.extend_from_slice(&field);
    }
    out.put("envelope", "cert", Some(3), &cert);
    out.put("envelope", "seal", Some(2), &[5; 140]);

    // group control
    let g = [3; 32];
    let bundle = SenderKeyBundle {
        chain_key: [1; 32],
        index: 0,
        verify_pub: [2; 32],
        gen: 1,
    };
    let members = vec![peer(1), peer(2), peer(3)];
    let create =
        GroupControl::new_create_group(g, "g".into(), peer(1), members.clone(), 1, &a).unwrap();
    let snapshot =
        GroupControl::new_membership_snapshot(g, "g".into(), peer(1), members, 2, b.clone(), &a)
            .unwrap();
    let skd = GroupControl::new_sender_key_distribution_signed(g, bundle, 2, &peer(1), &a).unwrap();
    let request = RecoveryRequest::new(
        g,
        peer(1),
        RecoveryNeed::Roster {
            known_epoch: Some(1),
        },
        &key(2),
        NOW,
    )
    .unwrap();
    let recovery = GroupControl::RecoveryResponse {
        response: RecoveryResponse::new(&request, 2, &snapshot, &a).unwrap(),
    };
    for (name, control) in [
        ("create", &create),
        ("snapshot", &snapshot),
        ("skd", &skd),
        ("recovery", &recovery),
        (
            "update",
            &GroupControl::new_membership_update(g, vec![peer(3)], vec![b.clone()], 2, &a).unwrap(),
        ),
        (
            "leave",
            &GroupControl::new_leave(g, peer(1), 2, &a).unwrap(),
        ),
    ] {
        out.put("group_control", name, Some(0), &control.to_bytes().unwrap());
    }
    let group_message = GroupMessageEnvelope {
        ver: 2,
        group_id: g,
        epoch: 2,
        generation: 1,
        verify_pub: [2; 32],
        msg: EncryptedGroupMessage {
            index: 0,
            ciphertext: vec![1; 24],
            signature: vec![2; 64],
        },
    };
    out.put(
        "group_control",
        "message",
        Some(1),
        &group_message.to_bytes().unwrap(),
    );
    out.put("group_control", "request", Some(2), &json(&request));
    out.put(
        "group_control",
        "hint",
        Some(3),
        &json(&RecoveryStatus::FounderHint {
            nonce: [1; 32],
            proof: Box::new(create),
        }),
    );
    out.put(
        "group_control",
        "unavailable",
        Some(3),
        &json(&RecoveryStatus::Unavailable {
            nonce: [1; 32],
            reason: RecoveryFailure::Busy,
            available_index: Some(1),
        }),
    );
    out.put("group_control", "response-roster", Some(4), &json(&json!({ "need": RecoveryNeed::Roster { known_epoch: None }, "control": snapshot, "epoch": 2 })));
    out.put("group_control", "response-key", Some(4), &json(&json!({ "need": RecoveryNeed::Key { epoch: 2, sender: peer(1), generation: 1, verify_pub: [2; 32], index: 3 }, "control": skd, "epoch": 2 })));

    // mailbox, on the fixed clock
    let mut wire = envelope(&id, &a, b.clone(), vec![1; 16], false, at);
    wire.timestamp = NOW - 10;
    let wire = wire.to_bytes().unwrap();
    out.put("mailbox", "wire", Some(4), &wire);
    let record = MailboxRecord::new(wire, &a, NOW).unwrap();
    let ack = RecipientAck::applied(&record, &key(2)).unwrap();
    let locator = DropLocator::for_record(&record);
    for (name, body, who) in [
        (
            "put",
            RequestBody::Put {
                record: record.clone(),
            },
            &a,
        ),
        (
            "list",
            RequestBody::List {
                recipient: peer(1),
                after: 1,
                upper: Some(9),
                limit: 8,
            },
            &a,
        ),
        (
            "get",
            RequestBody::Get {
                locator: locator.clone(),
            },
            &a,
        ),
        ("ack", RequestBody::Ack { ack: ack.clone() }, &key(2)),
        ("getack", RequestBody::GetAck { locator }, &a),
    ] {
        let bytes = cbor(&MailboxRequest::new(peer(4), body, who, NOW).unwrap());
        out.put("mailbox", name, Some(0), &bytes);
        let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        if name == "get" {
            out.put("mailbox", "raw", Some(2), &framed);
        }
    }
    let q = MailboxRequest::new(
        peer(4),
        RequestBody::Put {
            record: record.clone(),
        },
        &a,
        NOW,
    )
    .unwrap();
    let receipt = StoreReceipt::committed(&record, &key(4), NOW).unwrap();
    let stored = MailboxResponse::new(
        &q,
        ResponseBody::Stored {
            receipt: receipt.clone(),
        },
        &key(4),
        NOW,
    )
    .unwrap();
    let drop_id: [u8; 32] = Sha256::digest(b"drop").into();
    let entry = IndexEntry {
        sequence: 1,
        sender: peer(3),
        drop_id,
        record_key: record_key(&peer(3), &peer(1), &drop_id),
        expires_at: NOW,
        wire_len: 10,
    };
    for (name, body) in [
        ("stored", ResponseBody::Stored { receipt }),
        (
            "page",
            ResponseBody::Page {
                page: ListPage {
                    db_epoch: [1; 32],
                    after: 0,
                    upper: 1,
                    entries: vec![entry],
                },
            },
        ),
        ("record", ResponseBody::Record { record }),
        ("ack-r", ResponseBody::Ack { ack }),
        ("ackstored", ResponseBody::AckStored { ack_hash: [1; 32] }),
        ("notfound", ResponseBody::NotFound),
        (
            "rejected",
            ResponseBody::Rejected {
                code: RejectCode::RateLimited,
            },
        ),
    ] {
        out.put(
            "mailbox",
            name,
            Some(1),
            &cbor(&MailboxResponse {
                body,
                ..stored.clone()
            }),
        );
    }

    // prekey bundle and session repair
    let mut bundle = PrekeyResponse {
        prekey: None,
        x25519_public: *id.x25519_public().as_bytes(),
        signature: id.x25519_signature().to_bytes(),
        otpk: Some(OneTimePrekey {
            id: 1,
            x25519_public: [9; 32],
            signature: [1; 64],
        }),
        pq_prekey: Some(MlKemPrekey {
            ek: id.ml_kem_ek_bytes().to_vec(),
            signature: id.ml_kem_signature().to_bytes(),
        }),
        suites: 7,
        capability_sig: None,
    };
    id.attest_prekey_bundle(&mut bundle).unwrap();
    let mut small = bundle.clone();
    small.otpk = None;
    small.pq_prekey = None;
    small.suites = 1;
    for (name, b) in [("full", &bundle), ("small", &small)] {
        out.put("prekey_bundle", name, Some(0), &cbor(b));
        out.put("prekey_bundle", &format!("{name}-json"), Some(4), &json(b));
    }
    out.put("prekey_bundle", "request", Some(1), &cbor(&PrekeyRequest));
    out.put(
        "prekey_bundle",
        "rejected",
        Some(2),
        &cbor(&DirectMessageResponse::Rejected {
            reason: RejectionReason::Expired,
        }),
    );
    out.put(
        "prekey_bundle",
        "deferred",
        Some(2),
        &cbor(&DirectMessageResponse::Deferred { retry_after: 5 }),
    );
    out.put(
        "prekey_bundle",
        "dm",
        Some(3),
        &cbor(&DirectMessageRequest(vec![1, 200, 3])),
    );

    let frame = |body, k: &Keypair, to| {
        RepairFrame::new(
            RepairContext {
                cause: RepairCause::StateLoss,
                recipient: to,
                old_commitment: [1; 32],
                generation: 1,
                nonce_a: [2; 32],
                nonce_b: [3; 32],
                expires_at: NOW + 60,
            },
            body,
            k,
        )
        .unwrap()
    };
    let offer = frame(
        RepairBody::Offer {
            bundle: small.clone(),
        },
        &a,
        b.clone(),
    );
    let challenge = frame(
        RepairBody::Challenge {
            offer_hash: offer.hash().unwrap(),
            bundle: small,
        },
        &key(2),
        peer(1),
    );
    for (name, body) in [
        ("probe", RepairBody::Probe),
        ("offer", RepairBody::Offer { bundle }),
        ("unavailable", RepairBody::Unavailable),
        (
            "commit",
            RepairBody::Commit {
                offer: Box::new(offer),
                challenge: Box::new(challenge),
                ephemeral: [5; 32],
                otpk_id: Some(1),
                pq_ciphertext: Some(vec![1; 8]),
                transcript: [6; 32],
                confirmation: [7; 32],
                ratchet_init: RatchetMessage {
                    header: Header {
                        dh: [8; 32],
                        pn: 0,
                        n: 0,
                    },
                    ciphertext: vec![1; 16],
                },
            },
        ),
        (
            "ack",
            RepairBody::Ack {
                commit_hash: [1; 32],
                transcript: [2; 32],
                confirmation: [3; 32],
            },
        ),
        (
            "status",
            RepairBody::Status {
                commit_hash: [1; 32],
            },
        ),
        (
            "result",
            RepairBody::StatusResult {
                query_nonce: [1; 32],
                commit_hash: [2; 32],
                transcript: Some([3; 32]),
                confirmation: None,
            },
        ),
    ] {
        out.put(
            "session_repair",
            name,
            None,
            &json(&frame(body, &a, b.clone())),
        );
    }

    // voice: only headers, the target pads them to a tier
    let file = [&b"OggS"[..], &[1; 60]].concat();
    let info = VoiceInfo::for_file([1; 16], VoiceCodec::OpusOgg, 1500, &file).unwrap();
    let part = info.encode_part(&file, 0).unwrap();
    out.put("voice", "part", Some(1), &part[..70 + file.len()]);
    let long = VoiceInfo {
        file_len: 1_000_000,
        ..info
    };
    let frame = long.encode_frame(0, &vec![0; PART_DATA]).unwrap();
    out.put("voice", "part-large", Some(17), &frame[..70]);
    let mut big = group_message.clone();
    big.msg.ciphertext = vec![0; TIERS[0].frame + 16];
    out.put(
        "voice",
        "group",
        Some(3),
        &encode_group_body(&big).unwrap()[..157],
    );
    for (name, hello, kind) in [
        ("dm", false, KIND_VOICE_DM),
        ("dm-hello", true, KIND_VOICE_DM),
        ("group-hello", true, KIND_VOICE_GROUP),
    ] {
        let ct = TIERS[0].frame
            + 16
            + if kind == KIND_VOICE_GROUP {
                157 + 16
            } else {
                0
            };
        let bytes = encode_payload(&payload(&id, hello, kind, ct)).unwrap();
        out.put(
            "voice",
            &format!("payload-{name}"),
            Some(5),
            &bytes[..bytes.len() - ct - 4],
        );
        let wire = encode_wire(&envelope(&id, &a, b.clone(), bytes, hello, at)).unwrap();
        out.put(
            "voice",
            &format!("wire-{name}"),
            Some(7),
            wire.trim_ascii_end(),
        );
    }

    // manifest
    let p = key(1).public().to_peer_id().to_string();
    let manifest = json!({ "version": 1, "issued_at": NOW - 100, "expires_at": NOW + 1000, "min_client_version": "0.1.0",
        "bootstraps": [{ "multiaddr": format!("/dns4/a.example/tcp/443/p2p/{p}"), "regions": ["XX"], "added_at": 1 }],
        "roles": [{ "multiaddr": format!("/dns4/a.example/tcp/443/p2p/{p}"), "protocol": "/ME55/mailbox/1.0.0", "max_record_bytes": MAX_WIRE, "max_retention_secs": MAX_ENVELOPE_LIFETIME }],
        "https_endpoints": [{ "peer_id": p, "host": "a.example", "port": 443, "path": "/me55/transport/v1", "roles": ["relay", "mailbox"], "fallback_ipv4": ["8.8.8.8"] }] });
    out.put("manifest", "full", Some(0), &json(&manifest));
    out.put("manifest", "badsig", Some(2), &[7; 80]);
    let wss = format!("/dns4/a.example/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/{p}");
    out.put(
        "manifest",
        "tcp",
        Some(3),
        format!("/ip4/192.0.2.1/tcp/4001/p2p/{p}").as_bytes(),
    );
    out.put("manifest", "wss", Some(3), wss.as_bytes());

    // transport settings
    for (name, policy) in [("legacy", "legacy"), ("https", "https_only")] {
        out.put("transport_settings", name, None, &json(&json!({ "version": 1, "policy": policy, "bootstraps": [wss], "relays": [wss], "mailbox_keepers": [] })));
    }
    out.put(
        "transport_settings",
        "real",
        None,
        &json(&ME55_messenger::core::transport_settings::TransportSettings::default()),
    );

    // webbridge: one frame per method, then a complete voice upload
    let group = "03".repeat(32);
    let cid = "ab".repeat(16);
    let call = |method: &str, params: serde_json::Value| {
        json(&json!({ "id": 1, "method": method, "params": params }))
    };
    for (method, params) in [
        ("get_peer_id", json!({})),
        ("get_delivery_status", json!({ "historyId": 1 })),
        ("retry_message", json!({ "history_id": 1 })),
        (
            "get_message_page",
            json!({ "contact": p, "beforeTimestamp": 1, "beforeId": 2 }),
        ),
        ("get_messages", json!({ "peerId": p })),
        ("get_group_message_page", json!({ "groupId": group })),
        ("send_message", json!({ "recipient": p, "content": "x" })),
        (
            "send_group_message",
            json!({ "groupId": group, "content": "x" }),
        ),
        ("get_voice_blob", json!({ "voiceId": "1" })),
        ("retry_voice", json!({ "voice_id": "1" })),
        ("add_contact", json!({ "peerId": p, "alias": "x" })),
        ("delete_contact", json!({ "peer_id": p })),
        ("create_group", json!({ "name": "x", "members": [p] })),
        ("add_group_member", json!({ "groupId": group, "peerId": p })),
        ("leave_group", json!({ "group_id": group })),
    ] {
        out.put("webbridge", method, Some(0), &call(method, params));
    }
    let upload = [
        call("voice_upload_begin", json!({ "chat": { "kind": "direct", "id": p }, "client_id": cid, "mime": "audio/ogg;codecs=opus", "duration_ms": 1000, "size": 3 })),
        call("voice_upload_part", json!({ "client_id": cid, "index": 0, "bytes_b64": "AAAA" })),
        call("voice_upload_finish", json!({ "client_id": cid })),
    ].join(&0x1e);
    out.put("webbridge", "upload", Some(0), &upload);
    out.put(
        "webbridge",
        "auth",
        Some(255),
        b"{\"type\":\"authenticate\",\"token\":\"00\"}",
    );
}
