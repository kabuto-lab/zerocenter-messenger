#![no_main]
//! Voice: padded part, group body, binary payload and the whole wire.
use libfuzzer_sys::fuzz_target;
use me55_fuzz::split;
use ME55_messenger::protocol::voice::*;

/// Fuzzers do not guess 14 KiB tier sizes; grow the input to one of them.
fn padded(data: &[u8], len: usize, fill: u8) -> Vec<u8> {
    let mut out = data.to_vec();
    if out.len() < len {
        out.resize(len, fill);
    }
    out
}
fn part(frame: &[u8]) {
    let Ok(part) = VoicePart::decode(frame) else {
        return;
    };
    // One encoding per part.
    assert_eq!(
        part.info.encode_frame(part.index, part.data).unwrap(),
        frame
    );
    assert!(part.offset() + part.data.len() <= part.info.file_len as usize);
    assert!(part.info.stored_len() >= part.info.file_len as usize);
    let mut assembly = VoiceAssembly::new(part.info).unwrap();
    assert!(assembly.accept(&part).unwrap());
    assert!(!assembly.accept(&part).unwrap());
    if part.total == 1 {
        let _ = assembly.finish(part.data);
    }
}
fn payload(bytes: &[u8]) {
    if let Ok(payload) = decode_payload(bytes) {
        assert_eq!(encode_payload(&payload).unwrap(), bytes);
        assert_eq!(receipt_payload(&payload).unwrap(), bytes);
        let _ = payload.associated_data_v2(b"base", 0);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    let tier = TIERS[usize::from(mode / 8) % 3];
    match mode % 8 {
        0 => part(data),
        1 => part(&padded(data, tier.frame, 0)),
        2 | 3 => {
            let body = if mode % 8 == 2 {
                data.to_vec()
            } else {
                padded(data, 157 + tier.frame + 16, 0)
            };
            if let Ok(envelope) = decode_group_body(&body) {
                assert_eq!(encode_group_body(&envelope).unwrap(), body);
            }
        }
        4 => payload(data),
        5 => {
            // Header from the fuzzer, then a ciphertext of the exact tier length.
            let ct = tier.frame
                + 16
                + if data.get(6) == Some(&KIND_VOICE_GROUP) {
                    157 + 16
                } else {
                    0
                };
            let mut bytes = data.to_vec();
            bytes.extend_from_slice(&(ct as u32).to_be_bytes());
            bytes.resize(bytes.len() + ct, 0x5a);
            payload(&bytes);
        }
        _ => {
            let wire = if mode % 8 == 6 {
                data.to_vec()
            } else {
                padded(data, tier.wire, b' ')
            };
            let _ = is_voice_wire(&wire);
            if let Ok((message, payload)) = decode_wire(&wire) {
                assert_eq!(encode_payload(&payload).unwrap(), message.payload);
                let _ = message.verify();
                // Re-encoding may legitimately land in another tier.
                if let Ok(again) = encode_wire(&message) {
                    let (second, _) = decode_wire(&again).unwrap();
                    assert_eq!(second.payload, message.payload);
                }
            }
            let _ = open_wire(&wire);
        }
    }
});
