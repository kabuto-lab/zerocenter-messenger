use super::*;
use crate::core::Identity;
use crate::protocol::mailbox::MailboxRecord;
use crate::protocol::prekey::SignedPrekeyRef;
use crate::protocol::voice::{open_wire, receipt_payload, TIERS};
use crate::protocol::EnvelopeV2;
use rand::RngCore;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
fn random(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    rand::thread_rng().fill_bytes(&mut out);
    out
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
    /// The largest payload a node builds. Ciphertext is random, so random bytes
    /// of the right length have the right size.
    fn payload(&self, kind: u8, plaintext: usize, hello: bool) -> EncryptedPayload {
        let random32 = || -> [u8; 32] { random(32).try_into().unwrap() };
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
            ct: random(plaintext + AEAD_TAG),
            x3dh_eph: hello.then(random32),
            otpk_id: hello.then_some(i64::MAX),
            kind,
            ml_kem_ct: hello.then(|| random(1088)),
            repair_tag: Some(random32()),
        }
    }
    fn envelope(&self, payload: Vec<u8>) -> ProtocolMessage {
        let at = now();
        ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: self.bob.peer_id().to_bytes(),
                recipient_prekey: Some(self.bob.prekey_locator()),
                expires_at: at + 7 * 24 * 3600,
                timestamp: at,
                deniable: false,
            },
            payload,
            self.alice.keypair(),
        )
        .unwrap()
    }
    fn padded(&self, content: usize, hello: bool) -> Vec<u8> {
        let frame = seal_frame(0, &random(content), hello).unwrap();
        let payload = self.payload(KIND_PADDED, frame.len(), hello);
        encode_wire(&self.envelope(encode_payload(&payload).unwrap())).unwrap()
    }
}

#[test]
fn frames_hide_kind_and_length_and_have_one_reading() {
    for hello in [false, true] {
        let len = seal_frame(0, b"", hello).unwrap().len();
        for (kind, content) in [(0, &b"ok"[..]), (1, b"{}"), (2, &[7; 1000])] {
            let frame = seal_frame(kind, content, hello).unwrap();
            assert_eq!(open_frame(&frame).unwrap(), (kind, content));
            if hello && content.len() > 100 {
                continue;
            }
            assert_eq!(frame.len(), len);
        }
    }
    assert!(seal_frame(3, b"", false).is_err(), "voice has its own format");
    assert!(seal_frame(0, &vec![0; 256 * 1024], false).is_err());
    let good = seal_frame(0, b"text", false).unwrap();
    let with = |at: usize, value: u8| {
        let mut bad = good.clone();
        bad[at] = value;
        bad
    };
    assert_eq!(open_frame(&with(0, 2)), Err(VoiceError::UnsupportedVersion));
    assert_eq!(open_frame(&with(1, 5)), Err(VoiceError::BadEnvelope));
    assert_eq!(open_frame(&with(2, 255)), Err(VoiceError::Truncated));
    assert_eq!(open_frame(&with(good.len() - 1, 1)), Err(VoiceError::Trailing));
    for len in 0..HEADER {
        assert!(open_frame(&good[..len]).is_err());
    }
}

#[test]
fn every_step_has_exactly_one_wire_size_and_keepers_store_it() {
    let pair = Pair::new();
    for (index, step) in STEPS.into_iter().enumerate() {
        assert!(TIERS.iter().all(|tier| tier.wire != step));
        assert!(TIERS.iter().all(|tier| tier.wire != LEGACY_STEPS[index]));
        for hello in [false, true] {
            let most = frame_len(step, hello) - HEADER;
            let least = match index {
                0 => 0,
                _ => frame_len(STEPS[index - 1], hello) - HEADER + 1,
            };
            for content in [least, most] {
                let wire = pair.padded(content, hello);
                assert_eq!(wire.len(), step, "{content} bytes, hello {hello}");
                assert!(is_padded_wire(&wire));
                let (message, payload) = open_wire(&wire).unwrap();
                assert_eq!(payload.kind, KIND_PADDED);
                assert_eq!(
                    message.verify_sealed_author(pair.bob.x25519_secret()).unwrap(),
                    (pair.alice.peer_id(), true)
                );
                assert_eq!(receipt_payload(&payload).unwrap(), message.payload);
                let record = MailboxRecord::new(wire, pair.alice.keypair(), now()).unwrap();
                record.validate(now(), None).unwrap();
            }
        }
    }
}

#[test]
fn a_released_parser_refuses_a_padded_wire_without_panicking() {
    let pair = Pair::new();
    let old = ProtocolMessage::from_bytes(&pair.padded(10, false)).unwrap();
    assert!(old.payload.is_empty());
    assert!(EncryptedPayload::from_bytes(&old.payload).is_err());
    assert!(old.verify_sealed(pair.bob.x25519_secret()).is_err());
}

#[test]
fn damaged_padded_wires_are_refused() {
    let pair = Pair::new();
    let wire = pair.padded(10, true);
    assert!(decode_wire(&wire[..wire.len() - 1]).is_err());
    let mut longer = wire.clone();
    longer.resize(STEPS[1], b' ');
    assert_eq!(decode_wire(&longer).err(), Some(VoiceError::BadPartLength));
    let mut trailing = wire.clone();
    *trailing.last_mut().unwrap() = b'x';
    assert!(decode_wire(&trailing).is_err());
    assert!(decode_wire(&[b' '; STEPS[0]]).is_err());
    for at in (0..wire.len()).step_by(97) {
        let mut bad = wire.clone();
        bad[at] ^= 1;
        if let Ok((message, _)) = decode_wire(&bad) {
            // Everything but the spaces is under the signature.
            if let Ok(author) = message.verify_sealed_author(pair.bob.x25519_secret()) {
                assert_eq!(author, (pair.alice.peer_id(), true));
                assert_eq!(decode_wire(&wire).unwrap().0.payload, message.payload);
            }
        }
    }
    // The kind exists in the padded envelope only.
    let json = pair.payload(KIND_PADDED, 10, false).to_bytes().unwrap();
    assert!(open_wire(&pair.envelope(json).to_bytes().unwrap()).is_err());
}

#[test]
fn announcement_and_spaces_are_invisible_to_a_released_parser() {
    let pair = Pair::new();
    let payload = pair.payload(0, 40, true);
    let plain = payload.to_bytes().unwrap();
    assert!(!announced(&plain));
    let mut json = plain.clone();
    announce(&mut json);
    assert!(announced(&json));
    let old = EncryptedPayload::from_bytes(&json).unwrap();
    assert_eq!(receipt_payload(&old).unwrap(), plain, "same receipt");

    let mut wire = pair.envelope(json.clone()).to_bytes().unwrap();
    let exact = wire.clone();
    pad_legacy_wire(&mut wire);
    assert!(LEGACY_STEPS.contains(&wire.len()) && wire.starts_with(&exact));
    let message = ProtocolMessage::from_bytes(&wire).unwrap();
    assert_eq!(message.payload, json);
    assert!(message.verify_sealed(pair.bob.x25519_secret()).is_ok());
    MailboxRecord::new(wire, pair.alice.keypair(), now()).unwrap();

    let mut huge = vec![b' '; LEGACY_STEPS[5] + 1];
    pad_legacy_wire(&mut huge);
    assert_eq!(huge.len(), LEGACY_STEPS[5] + 1);
    for junk in [&b""[..], b"{", b"[]", b"{\"meta\":\"1\"}", b"{\"meta\":300}"] {
        assert!(!announced(junk));
    }
    // An announcement cannot be cut out or added without breaking the signature.
    for (from, to) in [(json.clone(), plain.clone()), (plain, json)] {
        let mut message = pair.envelope(from);
        message.payload = to;
        assert!(message.verify_sealed(pair.bob.x25519_secret()).is_err());
    }
}

/// Numbers quoted in the ADR. Run with `--nocapture` to print them.
#[test]
fn padded_texts_cost_less_than_the_json_envelope() {
    let pair = Pair::new();
    for content in [2, 40, 200, 500, 1000, 3000, 16_000] {
        for hello in [false, true] {
            let mut json = pair.payload(0, content, hello).to_bytes().unwrap();
            let plain = pair.envelope(json.clone()).to_bytes().unwrap().len();
            announce(&mut json);
            let mut legacy = pair.envelope(json).to_bytes().unwrap();
            pad_legacy_wire(&mut legacy);
            let padded = pair.padded(content, hello).len();
            println!("text {content} hello {hello}: now {plain}, padded {padded}, for old peers {}", legacy.len());
            assert!(padded <= plain.max(4096) , "{content} {hello}: {padded} > {plain}");
        }
    }
}
