use super::*;
use crate::core::identity::Identity;
use crate::network::{mailbox_codec, DirectMessageRequest};
use crate::protocol::group::build_group_ad_v2;
use crate::protocol::mailbox::{
    MailboxRecord, MailboxRequest, RequestBody, ResponseBody, MAX_FRAME, MAX_WIRE,
};
use crate::protocol::EnvelopeV2;
use crate::storage::KeeperStore;
use libp2p::identity::Keypair;
use rand::RngCore;

const ID: [u8; 16] = [7; 16];

fn file(len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let magic = [0x1a, 0x45, 0xdf, 0xa3];
    let n = len.min(4);
    bytes[..n].copy_from_slice(&magic[..n]);
    bytes
}
fn info(bytes: &[u8]) -> VoiceInfo {
    VoiceInfo::for_file(ID, VoiceCodec::OpusWebm, 60_000, bytes).unwrap()
}
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Byte offsets inside the 70-byte part header.
const AT_VERSION: usize = 4;
const AT_CODEC: usize = 5;
const AT_INDEX: usize = 6;
const AT_TOTAL: usize = 8;
const AT_DURATION: usize = 10;
const AT_FILE_LEN: usize = 14;
const AT_DATA_LEN: usize = 18;

fn patched(frame: &[u8], at: usize, value: &[u8]) -> Vec<u8> {
    let mut out = frame.to_vec();
    out[at..at + value.len()].copy_from_slice(value);
    out
}

#[test]
fn files_of_every_boundary_size_roundtrip_in_any_order() {
    for len in [
        5,
        TIERS[0].data(),
        TIERS[0].data() + 1,
        TIERS[1].data(),
        TIERS[1].data() + 1,
        PART_DATA,
        PART_DATA + 1,
        2 * PART_DATA,
        MAX_VOICE_BYTES,
    ] {
        let source = file(len);
        let info = info(&source);
        let mut state = VoiceAssembly::new(info).unwrap();
        let mut output = vec![0; len];
        for index in (0..info.total()).rev() {
            let frame = info.encode_part(&source, index).unwrap();
            assert!(TIERS.iter().any(|tier| tier.frame == frame.len()));
            assert_eq!(frame, info.encode_part(&source, index).unwrap());
            assert_eq!(state.finish(&source), Err(VoiceError::Incomplete));
            let part = VoicePart::decode(&frame).unwrap();
            assert!(state.accept(&part).unwrap());
            assert!(!state.accept(&part).unwrap(), "duplicate must be reported");
            output[part.offset()..part.offset() + part.data.len()].copy_from_slice(part.data);
        }
        assert_eq!(output, source);
        state.finish(&output).unwrap();
    }
}

#[test]
fn truncated_extended_and_dirty_padding_frames_are_rejected() {
    let source = file(1000);
    let frame = info(&source).encode_part(&source, 0).unwrap();
    for len in (0..PART_HEADER + 1000).chain([frame.len() - 1]) {
        assert_eq!(
            VoicePart::decode(&frame[..len]),
            Err(VoiceError::Truncated),
            "length {len}"
        );
    }
    let mut longer = frame.clone();
    longer.push(0);
    assert_eq!(VoicePart::decode(&longer), Err(VoiceError::Trailing));
    // A valid frame padded to a larger, otherwise legal step is a second spelling.
    longer.resize(TIERS[1].frame, 0);
    assert_eq!(VoicePart::decode(&longer), Err(VoiceError::Trailing));
    let mut dirty = frame.clone();
    *dirty.last_mut().unwrap() = 1;
    assert_eq!(VoicePart::decode(&dirty), Err(VoiceError::Trailing));
}

#[test]
fn hostile_headers_are_rejected_before_any_data_is_touched() {
    let source = file(PART_DATA + 100);
    let good = info(&source).encode_part(&source, 0).unwrap();
    let cases: &[(usize, Vec<u8>, VoiceError)] = &[
        (0, b"XXXX".to_vec(), VoiceError::BadMagic),
        (AT_VERSION, vec![2], VoiceError::UnsupportedVersion),
        (AT_CODEC, vec![0], VoiceError::UnsupportedCodec),
        (AT_CODEC, vec![3], VoiceError::UnsupportedCodec),
        (AT_INDEX, vec![0, 2], VoiceError::BadIndex),
        (AT_INDEX, vec![0xff, 0xff], VoiceError::BadIndex),
        // Index 1 is legal, but the last part must have the last part's length.
        (AT_INDEX, vec![0, 1], VoiceError::BadPartLength),
        (AT_TOTAL, vec![0, 0], VoiceError::BadTotal),
        (AT_TOTAL, vec![0, 1], VoiceError::BadTotal),
        (AT_TOTAL, vec![0, 3], VoiceError::BadTotal),
        (AT_TOTAL, vec![0xff, 0xff], VoiceError::BadTotal),
        (AT_DURATION, vec![0; 4], VoiceError::BadDuration),
        (
            AT_DURATION,
            (MAX_DURATION_MS + 1).to_be_bytes().to_vec(),
            VoiceError::BadDuration,
        ),
        (AT_FILE_LEN, vec![0; 4], VoiceError::BadSize),
        (
            AT_FILE_LEN,
            (MAX_VOICE_BYTES as u32 + 1).to_be_bytes().to_vec(),
            VoiceError::BadSize,
        ),
        (AT_FILE_LEN, vec![0xff; 4], VoiceError::BadSize),
        (AT_DATA_LEN, vec![0; 4], VoiceError::BadPartLength),
        (AT_DATA_LEN, vec![0xff; 4], VoiceError::BadPartLength),
    ];
    VoicePart::decode(&good).unwrap();
    for (at, value, expected) in cases {
        assert_eq!(
            VoicePart::decode(&patched(&good, *at, value)).as_ref(),
            Err(expected),
            "offset {at}, value {value:?}"
        );
    }
    // The header alone is enough to refuse an absurd size.
    let header = patched(&good, AT_FILE_LEN, &[0xff; 4]);
    assert_eq!(
        VoicePart::decode(&header[..PART_HEADER]),
        Err(VoiceError::BadSize)
    );
}

#[test]
fn foreign_parts_swapped_bytes_and_wrong_hash_are_rejected() {
    let source = file(PART_DATA + 100);
    let ours = info(&source);
    let mut state = VoiceAssembly::new(ours).unwrap();
    for changed in [
        VoiceInfo {
            voice_id: [8; 16],
            ..ours
        },
        VoiceInfo {
            sha256: [0; 32],
            ..ours
        },
        VoiceInfo {
            duration_ms: 1,
            ..ours
        },
        VoiceInfo {
            codec: VoiceCodec::OpusOgg,
            ..ours
        },
    ] {
        let frame = changed.encode_part(&source, 0).unwrap();
        assert_eq!(
            state.accept(&VoicePart::decode(&frame).unwrap()),
            Err(VoiceError::MetadataMismatch)
        );
    }
    assert_eq!(state.received(), 0);
    for index in 0..2 {
        let frame = ours.encode_part(&source, index).unwrap();
        state.accept(&VoicePart::decode(&frame).unwrap()).unwrap();
    }
    let mut corrupt = source.clone();
    corrupt[PART_DATA] ^= 1;
    assert_eq!(state.finish(&corrupt), Err(VoiceError::HashMismatch));
    corrupt.pop();
    assert_eq!(state.finish(&corrupt), Err(VoiceError::BadSize));
    state.finish(&source).unwrap();
}

#[test]
fn sender_side_bounds_and_container_check() {
    let make = |codec, ms, bytes: &[u8]| VoiceInfo::for_file(ID, codec, ms, bytes);
    let webm = VoiceCodec::OpusWebm;
    assert_eq!(make(webm, 1, &[]), Err(VoiceError::BadSize));
    assert_eq!(
        make(webm, 1, &file(MAX_VOICE_BYTES + 1)),
        Err(VoiceError::BadSize)
    );
    assert_eq!(make(webm, 0, &file(9)), Err(VoiceError::BadDuration));
    assert_eq!(
        make(webm, MAX_DURATION_MS + 1, &file(9)),
        Err(VoiceError::BadDuration)
    );
    assert_eq!(
        make(VoiceCodec::OpusOgg, 1, &file(9)),
        Err(VoiceError::ContainerMismatch)
    );
    assert_eq!(
        make(webm, 1, b"<script>"),
        Err(VoiceError::ContainerMismatch)
    );
    let ogg = make(VoiceCodec::OpusOgg, MAX_DURATION_MS, b"OggS....").unwrap();
    assert_eq!(ogg.encode_part(b"OggS", 0), Err(VoiceError::BadSize));
    assert_eq!(ogg.encode_part(b"OggS....", 1), Err(VoiceError::BadIndex));
    // A hostile sender can hash a non-audio file honestly; assembly refuses it.
    let text = b"<html>";
    let lie = VoiceInfo {
        file_len: 6,
        sha256: Sha256::digest(text).into(),
        ..ogg
    };
    assert_eq!(lie.verify_file(text), Err(VoiceError::ContainerMismatch));
    for codec in [webm, VoiceCodec::OpusOgg] {
        let json = serde_json::to_string(&codec).unwrap();
        assert_eq!(json, format!("\"{}\"", codec.as_str()));
    }
}

#[test]
fn stub_is_an_ordinary_sendable_text() {
    let ms = |duration_ms| VoiceInfo {
        duration_ms,
        ..info(&file(9))
    };
    assert_eq!(
        ms(41_001).stub_text(None),
        "Голосовое сообщение (0:42). Чтобы его прослушать, обновите ME55."
    );
    let group = ms(300_000).stub_text(Some(&"я".repeat(512)));
    assert!(group.contains("в группе «я") && group.contains("(5:00)"));
    assert!(group.len() <= 16_000);
}

#[test]
fn base64_matches_rfc4648_and_has_one_spelling() {
    for (plain, text) in [
        ("", ""),
        ("f", "Zg"),
        ("fo", "Zm8"),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg"),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64_encode(plain.as_bytes()), text);
        assert_eq!(base64_decode(text).unwrap(), plain.as_bytes());
    }
    for bad in ["Z", "Zh", "Zm9", "Zg==", "Zm9vY", "Zm 9", "Zm-_", "Zм"] {
        assert!(base64_decode(bad).is_err(), "{bad}");
    }
    for len in 0..300 {
        let bytes = file(len);
        assert_eq!(base64_decode(&base64_encode(&bytes)).unwrap(), bytes);
    }
}

struct Pair {
    alice: Identity,
    bob: Identity,
}
impl Pair {
    fn new() -> Self {
        Self {
            alice: Identity::generate(),
            bob: Identity::generate(),
        }
    }
    /// `EncryptedPayload` as the node builds it. Ratchet output is uniformly
    /// random, so random bytes of the right length measure the same size.
    fn payload(&self, kind: u8, plaintext_len: usize, hello: bool) -> EncryptedPayload {
        let random32 = || -> [u8; 32] { file(32).try_into().unwrap() };
        EncryptedPayload {
            ad_ver: 2,
            authored_at: Some(now()),
            recipient_prekey: Some(self.bob.prekey_locator()),
            x3dh_identity: hello.then(|| {
                SignedPrekeyRef::new(self.alice.prekey_locator(), self.alice.keypair()).unwrap()
            }),
            x3dh_responder: hello.then(|| self.bob.prekey_locator()),
            dh: random32(),
            pn: u32::MAX,
            n: u32::MAX,
            ct: file(plaintext_len + AEAD_TAG),
            x3dh_eph: hello.then(random32),
            otpk_id: hello.then_some(i64::MAX),
            kind,
            ml_kem_ct: hello.then(|| file(ML_KEM_CT)),
            repair_tag: Some(random32()),
        }
    }
    fn envelope(&self, payload: Vec<u8>, at: i64, deniable: bool) -> ProtocolMessage {
        ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: self.bob.peer_id().to_bytes(),
                recipient_prekey: Some(self.bob.prekey_locator()),
                expires_at: at + 7 * 24 * 3600,
                timestamp: at,
                deniable,
            },
            payload,
            self.alice.keypair(),
        )
        .unwrap()
    }
    fn voice_wire(&self, kind: u8, plaintext_len: usize, hello: bool) -> Vec<u8> {
        let payload = self.payload(kind, plaintext_len, hello);
        encode_wire(&self.envelope(encode_payload(&payload).unwrap(), now(), false)).unwrap()
    }
}

fn group_envelope(
    plaintext: &[u8],
) -> (GroupMessageEnvelope, crate::crypto::megolm::ReceiverChain) {
    let mut chain = crate::crypto::megolm::SenderChain::new();
    let bundle = chain.current_bundle();
    let receiver = crate::crypto::megolm::ReceiverChain::from_bundle(&bundle);
    let group_id = [9; 32];
    let msg = chain.encrypt_v2(
        plaintext,
        &build_group_ad_v2(&group_id, b"sender", 3, bundle.gen, &bundle.verify_pub),
    );
    let envelope = GroupMessageEnvelope {
        ver: 2,
        group_id,
        epoch: 3,
        generation: bundle.gen,
        verify_pub: bundle.verify_pub,
        msg,
    };
    (envelope, receiver)
}

#[test]
fn binary_group_body_keeps_signature_and_associated_data() {
    let source = file(500);
    let frame = info(&source).encode_part(&source, 0).unwrap();
    let (envelope, mut receiver) = group_envelope(&frame);
    let body = encode_group_body(&envelope).unwrap();
    assert_eq!(body.len(), GROUP_HEADER + AEAD_TAG + frame.len());
    let parsed = decode_group_body(&body).unwrap();
    let ad = build_group_ad_v2(
        &parsed.group_id,
        b"sender",
        parsed.epoch,
        parsed.generation,
        &parsed.verify_pub,
    );
    assert_eq!(receiver.decrypt_v2(&parsed.msg, &ad).unwrap(), frame);
    for len in [0, 4, GROUP_HEADER, body.len() - 1] {
        assert_eq!(
            decode_group_body(&body[..len]).err(),
            Some(VoiceError::Truncated)
        );
    }
    let mut extra = body.clone();
    extra.push(0);
    assert_eq!(decode_group_body(&extra).err(), Some(VoiceError::Trailing));
    let huge = patched(&body, GROUP_HEADER - 4, &[0xff; 4]);
    assert_eq!(
        decode_group_body(&huge).err(),
        Some(VoiceError::BadPartLength)
    );
}

#[test]
fn binary_payload_roundtrips_every_shape_and_rejects_mutations() {
    let pair = Pair::new();
    for kind in [KIND_VOICE_DM, KIND_VOICE_GROUP] {
        let inner = TIERS[0].frame
            + if kind == KIND_VOICE_GROUP {
                GROUP_HEADER + AEAD_TAG
            } else {
                0
            };
        for hello in [false, true] {
            let mut payload = pair.payload(kind, inner, hello);
            let bytes = encode_payload(&payload).unwrap();
            assert_eq!(decode_payload(&bytes).unwrap(), payload);
            assert!(EncryptedPayload::from_bytes(&bytes).is_err());
            for len in 0..bytes.len().min(1800) {
                assert!(decode_payload(&bytes[..len]).is_err());
            }
            let mut extra = bytes.clone();
            extra.push(0);
            assert_eq!(decode_payload(&extra), Err(VoiceError::Trailing));
            for flags in [32, 64, 128, 255] {
                assert!(decode_payload(&patched(&bytes, 5, &[flags])).is_err());
            }
            for other in [0, 1, 2, 5, 255] {
                assert!(decode_payload(&patched(&bytes, 6, &[other])).is_err());
            }
            payload.ct.push(0);
            assert_eq!(encode_payload(&payload), Err(VoiceError::BadPartLength));
        }
    }
    for kind in [0, 1, 2, 5] {
        let payload = pair.payload(kind, TIERS[0].frame, false);
        assert_eq!(encode_payload(&payload), Err(VoiceError::BadEnvelope));
    }
    let mut partial = pair.payload(KIND_VOICE_DM, TIERS[0].frame, true);
    partial.x3dh_responder = None;
    assert_eq!(encode_payload(&partial), Err(VoiceError::BadEnvelope));
}

/// The size promise of the ADR: each padding step lands on its exact wire size
/// with the smallest and the largest headers, in a direct chat and in a group.
#[test]
fn every_tier_has_one_wire_size_that_the_keeper_protocol_accepts() {
    let pair = Pair::new();
    for tier in TIERS {
        for (kind, extra) in [
            (KIND_VOICE_DM, 0),
            (KIND_VOICE_GROUP, GROUP_HEADER + AEAD_TAG),
        ] {
            for hello in [false, true] {
                let wire = pair.voice_wire(kind, tier.frame + extra, hello);
                assert_eq!(wire.len(), tier.wire, "kind {kind}, hello {hello}");
                assert!(is_voice_wire(&wire));
                let (message, payload) = decode_wire(&wire).unwrap();
                assert_eq!(
                    message.verify_sealed(pair.bob.x25519_secret()).unwrap(),
                    pair.alice.peer_id()
                );
                assert_eq!(payload.kind, kind);
                let record = MailboxRecord::new(wire, pair.alice.keypair(), now()).unwrap();
                record
                    .validate(now(), Some(&pair.alice.peer_id().to_bytes()))
                    .unwrap();
                let put = MailboxRequest::new(
                    Keypair::generate_ed25519().public().to_peer_id().to_bytes(),
                    RequestBody::Put { record },
                    pair.alice.keypair(),
                    now(),
                )
                .unwrap();
                let frame = mailbox_codec::encode(&put).unwrap();
                assert!(frame.len() < tier.wire + 1024 && frame.len() < MAX_FRAME);
            }
        }
    }
}

#[test]
fn wire_rejects_tampering_text_payloads_and_odd_sizes() {
    let pair = Pair::new();
    let wire = pair.voice_wire(KIND_VOICE_DM, TIERS[0].frame, true);
    for bad in [&wire[..wire.len() - 1], &[&wire[..], b" "].concat()] {
        assert_eq!(decode_wire(bad).err(), Some(VoiceError::BadSize));
        assert!(!is_voice_wire(bad));
    }
    let at = String::from_utf8(wire.clone())
        .unwrap()
        .find("voice_payload")
        .unwrap()
        + 2000;
    let mut tampered = wire.clone();
    tampered[at] = if tampered[at] == b'A' { b'B' } else { b'A' };
    // Either the structure breaks, or the envelope signature does.
    if let Ok((message, _)) = decode_wire(&tampered) {
        assert!(message.verify_sealed(pair.bob.x25519_secret()).is_err());
    }
    let mut trailing = wire.clone();
    *trailing.last_mut().unwrap() = b'x';
    assert!(decode_wire(&trailing).is_err());
    assert!(decode_wire(&vec![b' '; TIERS[0].wire]).is_err());

    let text = pair.envelope(pair.payload(0, 50, false).to_bytes().unwrap(), now(), false);
    assert_eq!(encode_wire(&text), Err(VoiceError::BadMagic));
    let mut text_wire = text.to_bytes().unwrap();
    assert!(text_wire.len() < TIERS[0].wire);
    text_wire.resize(TIERS[0].wire, b' ');
    assert!(!is_voice_wire(&text_wire));
    assert!(decode_wire(&text_wire).is_err());
}

/// What a released client sees if voice wire ever reaches its text path: an
/// envelope with an empty payload that fails authentication. Never a crash,
/// never garbage shown as text.
#[test]
fn legacy_parser_rejects_voice_wire_without_panicking() {
    let pair = Pair::new();
    for deniable in [false, true] {
        let payload = pair.payload(KIND_VOICE_DM, TIERS[0].frame, false);
        let envelope = pair.envelope(encode_payload(&payload).unwrap(), now(), deniable);
        let wire = encode_wire(&envelope).unwrap();
        let old = ProtocolMessage::from_bytes(&wire).unwrap();
        assert!(old.payload.is_empty());
        assert!(EncryptedPayload::from_bytes(&old.payload).is_err());
        assert_eq!(
            old.verify_sealed(pair.bob.x25519_secret()).is_ok(),
            deniable
        );
    }
}

/// Numbers quoted in the ADR. Run with `--nocapture` to print them.
#[test]
fn measure_legacy_expansion_and_keeper_quotas() {
    let pair = Pair::new();
    println!("| plaintext | DM wire JSON | DM stream CBOR | group body JSON | group wire JSON | group stream CBOR |");
    for size in [1_000, 8_000, 16_000, 24_000, 64 * 1024] {
        let legacy = |kind, len| {
            let payload = pair.payload(kind, len, false).to_bytes().unwrap();
            let wire = pair.envelope(payload, now(), false).to_bytes().unwrap();
            let stream =
                cbor4ii::serde::to_vec(Vec::new(), &DirectMessageRequest(wire.clone())).unwrap();
            (wire.len(), stream.len())
        };
        let (dm, dm_stream) = legacy(0, size);
        let body = group_envelope(&file(size)).0.to_bytes().unwrap().len();
        let (group, group_stream) = legacy(2, body);
        println!("| {size} | {dm} | {dm_stream} | {body} | {group} | {group_stream} |");
        assert!(dm > 10 * size && group > 35 * size);
        // 64 KiB of audio in the existing envelope would not fit a keeper record.
        assert_eq!(dm > MAX_WIRE, size > 24_000);
        assert_eq!(group > MAX_WIRE, size >= 8_000);
    }
    println!("| tier wire | frame | audio | unpadded DM | + hello | group | + hello |");
    for tier in TIERS {
        let raw = |kind, extra, hello| {
            let wire = pair.voice_wire(kind, tier.frame + extra, hello);
            String::from_utf8(wire).unwrap().trim_end().len()
        };
        println!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            tier.wire,
            tier.frame,
            tier.data(),
            raw(KIND_VOICE_DM, 0, false),
            raw(KIND_VOICE_DM, 0, true),
            raw(KIND_VOICE_GROUP, GROUP_HEADER + AEAD_TAG, false),
            raw(KIND_VOICE_GROUP, GROUP_HEADER + AEAD_TAG, true),
        );
    }

    // The real keeper backend with production quotas: one sender, one peer.
    let keeper = Keypair::generate_ed25519();
    let dir = tempfile::tempdir().unwrap();
    let mut store = KeeperStore::open(dir.path(), [5; 32], keeper.public().to_peer_id()).unwrap();
    let mut stored = 0;
    loop {
        // One second per request keeps the rate limiter out of the measurement.
        let at = now() + stored as i64;
        let payload = pair.payload(KIND_VOICE_DM, TIERS[2].frame, false);
        let mut payload = encode_payload(&payload).unwrap();
        payload[7..15].copy_from_slice(&at.to_be_bytes());
        let wire = encode_wire(&pair.envelope(payload, at, false)).unwrap();
        let record = MailboxRecord::new(wire, pair.alice.keypair(), at).unwrap();
        let request = MailboxRequest::new(
            keeper.public().to_peer_id().to_bytes(),
            RequestBody::Put { record },
            pair.alice.keypair(),
            at,
        )
        .unwrap();
        let response = store
            .handle(&request, pair.alice.peer_id(), &keeper, at)
            .unwrap();
        if !matches!(response.body, ResponseBody::Stored { .. }) {
            println!("after {stored} top-tier parts: {:?}", response.body);
            break;
        }
        stored += 1;
    }
    assert!(
        stored >= usize::from(MAX_PARTS),
        "one maximum recording fits"
    );
}
