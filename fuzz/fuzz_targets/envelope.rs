#![no_main]
//! ProtocolMessage / EncryptedPayload: everything a peer sends before the
//! ratchet, including both signature paths, sealed sender and the DR header.
use libfuzzer_sys::fuzz_target;
use me55_fuzz::{key, peer, split};
use std::sync::OnceLock;
use x25519_dalek::{PublicKey, StaticSecret};
use ME55_messenger::crypto::ratchet::{Header, RatchetMessage, RatchetState};
use ME55_messenger::protocol::{EncryptedPayload, EnvelopeV2, ProtocolMessage};

fn receiver() -> &'static RatchetState {
    static STATE: OnceLock<RatchetState> = OnceLock::new();
    STATE.get_or_init(|| RatchetState::new_responder([9; 32], StaticSecret::from([8; 32])))
}

fn payload(bytes: &[u8]) {
    let Ok(payload) = EncryptedPayload::from_bytes(bytes) else {
        return;
    };
    let again = EncryptedPayload::from_bytes(&payload.to_bytes().unwrap()).unwrap();
    assert_eq!(payload, again);
    let _ = payload.associated_data_v2(b"base", i64::MAX);
    let mut state = receiver().clone();
    let before = state.to_json().unwrap();
    let message = RatchetMessage {
        header: Header {
            dh: payload.dh,
            pn: payload.pn,
            n: payload.n,
        },
        ciphertext: payload.ct,
    };
    // Nobody without the root key can produce a valid message; an error must
    // leave the receiver as it was.
    assert!(state.decrypt(&message, b"ad").is_err());
    assert_eq!(before, state.to_json().unwrap());
}

fn envelope(bytes: &[u8]) {
    let Ok(message) = ProtocolMessage::from_bytes(bytes) else {
        return;
    };
    let _ = message.is_expired();
    let secret = StaticSecret::from([7; 32]);
    let verified = if message.is_sealed() {
        message.verify_sealed(&secret)
    } else {
        message.verify()
    };
    if verified.is_ok() {
        let again = ProtocolMessage::from_bytes(&message.to_bytes().unwrap()).unwrap();
        let second = if again.is_sealed() {
            again.verify_sealed(&secret)
        } else {
            again.verify()
        };
        assert_eq!(verified.unwrap(), second.unwrap());
    }
    payload(&message.payload);
    let _ = ME55_messenger::protocol::voice::open_wire(bytes);
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    match mode % 4 {
        0 => envelope(data),
        1 => payload(data),
        2 => {
            // The seal itself, v1 and v2.
            let secret = StaticSecret::from([7; 32]);
            let _ = ME55_messenger::crypto::sealed::unseal_sender_cert(&secret, data);
            let _ = ME55_messenger::crypto::sealed_v2::unseal(&secret, data, b"ad");
        }
        _ => {
            // Arbitrary certificate inside a correct seal, so that the parser
            // behind the AEAD is reached.
            let Ok(mut message) = ProtocolMessage::new_v2_expiring(
                EnvelopeV2 {
                    recipient: peer(2),
                    recipient_prekey: None,
                    timestamp: 1_700_000_000,
                    expires_at: 1_700_000_100,
                    deniable: true,
                },
                Vec::new(),
                &key(1),
            ) else {
                return;
            };
            message.ver = 1;
            message.from.clear();
            let public = PublicKey::from(&StaticSecret::from([7; 32]));
            message.sealed_sender =
                ME55_messenger::crypto::sealed::seal_sender_cert(public.as_bytes(), data).unwrap();
            let _ = message.verify_sealed(&StaticSecret::from([7; 32]));
        }
    }
});
