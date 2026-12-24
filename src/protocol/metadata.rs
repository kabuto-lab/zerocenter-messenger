//! R4 metadata formats (`plans/RELEASE_100/reports/R4_ADR.md`): fixed message
//! sizes and the proof that a peer understands them. Types, serialization and
//! bounds only. Nothing here is used while `Config::metadata` is off.
//!
//! No primitive, KDF, signature domain or AD layout is new:
//! - *frame*: `version || inner kind || length || content || zeros`, the
//!   plaintext under the ratchet of an `EncryptedPayload` with [`KIND_PADDED`].
//!   `associated_data_v2` covers the kind, the AEAD covers the padding;
//! - *payload*: the binary encoding of `protocol::voice`;
//! - *wire*: the JSON envelope with that payload in base64, space-padded to the
//!   exact step. Released keepers accept it as they accept voice.
//!
//! A peer without support gets the ordinary JSON envelope followed by spaces,
//! which every released parser skips.
use super::message::{EncryptedPayload, MessageType, ProtocolMessage};
use super::prekey::PrekeyLocator;
use super::voice::{self, base64_decode, base64_encode, VoiceError};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

type Result<T> = std::result::Result<T, VoiceError>;

/// `EncryptedPayload.kind` of a padded message. The real kind is encrypted.
pub const KIND_PADDED: u8 = 5;
/// Last kind that may be carried inside a frame (text, group control, group text).
const MAX_INNER_KIND: u8 = 2;
/// Advertised in Identify by a client that accepts everything in this module and
/// mailbox records published under an alias.
pub const METADATA_PROTOCOL: &str = "/ME55/metadata/1.0.0";

const VERSION: u8 = 1;
const HEADER: usize = 6;
const AEAD_TAG: usize = 16;

/// Wire sizes of a padded message. None equals a voice size: the receiver
/// schedules records of those sizes differently.
pub const STEPS: [usize; 6] = [
    4 * 1024,
    8 * 1024,
    24 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
];
/// Wire sizes for a peer without support, whose envelope grows elevenfold.
pub const LEGACY_STEPS: [usize; 6] = [
    8 * 1024,
    24 * 1024,
    60 * 1024,
    100 * 1024,
    180 * 1024,
    256 * 1024,
];
const _: () = assert!(STEPS[5] <= super::mailbox::MAX_WIRE);
const _: () = assert!(LEGACY_STEPS[5] <= super::mailbox::MAX_WIRE);

/// Frame that fills one step. 1536: JSON envelope without the payload. 1792 and
/// 256: binary payload with and without the X3DH hello. 3/4: base64.
const fn frame_len(step: usize, hello: bool) -> usize {
    (step - 1536) / 4 * 3 - if hello { 1792 } else { 256 }
}

/// Wrap `content` into the smallest frame that holds it.
pub fn seal_frame(kind: u8, content: &[u8], hello: bool) -> Result<Vec<u8>> {
    if kind > MAX_INNER_KIND {
        return Err(VoiceError::BadEnvelope);
    }
    let len = STEPS
        .into_iter()
        .map(|step| frame_len(step, hello))
        .find(|len| content.len() + HEADER <= *len)
        .ok_or(VoiceError::BadSize)?;
    let mut out = Vec::with_capacity(len);
    out.push(VERSION);
    out.push(kind);
    out.extend_from_slice(&(content.len() as u32).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(len, 0);
    Ok(out)
}

/// Real kind and content of a decrypted frame.
pub fn open_frame(frame: &[u8]) -> Result<(u8, &[u8])> {
    let (header, rest) = frame
        .split_first_chunk::<HEADER>()
        .ok_or(VoiceError::Truncated)?;
    let [version, kind, len @ ..] = *header;
    if version != VERSION {
        return Err(VoiceError::UnsupportedVersion);
    }
    if kind > MAX_INNER_KIND {
        return Err(VoiceError::BadEnvelope);
    }
    let len = u32::from_be_bytes(len) as usize;
    if rest.len() < len {
        return Err(VoiceError::Truncated);
    }
    let (content, padding) = rest.split_at(len);
    if padding.iter().any(|byte| *byte != 0) {
        return Err(VoiceError::Trailing);
    }
    Ok((kind, content))
}

fn check_ct(payload: &EncryptedPayload) -> Result<usize> {
    let hello = payload.x3dh_eph.is_some();
    STEPS
        .into_iter()
        .find(|step| payload.ct.len() == frame_len(*step, hello) + AEAD_TAG)
        .ok_or(VoiceError::BadPartLength)
}

pub fn encode_payload(payload: &EncryptedPayload) -> Result<Vec<u8>> {
    if payload.kind != KIND_PADDED {
        return Err(VoiceError::BadEnvelope);
    }
    check_ct(payload)?;
    voice::encode_binary(payload)
}

/// `ProtocolMessage` JSON with an empty `payload` and the real one in base64.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PaddedWire<'a> {
    ver: u8,
    recipient_prekey: Option<PrekeyLocator>,
    to: Vec<u8>,
    from: Vec<u8>,
    sealed_sender: Vec<u8>,
    payload: [u8; 0],
    timestamp: i64,
    ttl: i64,
    msg_type: MessageType,
    signature: Vec<u8>,
    #[serde(borrow)]
    padded_payload: Cow<'a, str>,
}

/// Serialize a sealed v2 envelope whose payload came from [`encode_payload`].
pub fn encode_wire(message: &ProtocolMessage) -> Result<Vec<u8>> {
    if message.ver != 2 || message.msg_type != MessageType::Direct || !message.is_sealed() {
        return Err(VoiceError::BadEnvelope);
    }
    let mut out = serde_json::to_vec(&PaddedWire {
        ver: message.ver,
        recipient_prekey: message.recipient_prekey,
        to: message.to.clone(),
        from: message.from.clone(),
        sealed_sender: message.sealed_sender.clone(),
        payload: [],
        timestamp: message.timestamp,
        ttl: message.ttl,
        msg_type: message.msg_type,
        signature: message.signature.clone(),
        padded_payload: Cow::Owned(base64_encode(&message.payload)),
    })
    .map_err(|_| VoiceError::BadEnvelope)?;
    let step = STEPS
        .into_iter()
        .find(|step| out.len() <= *step)
        .ok_or(VoiceError::BadSize)?;
    out.resize(step, b' ');
    Ok(out)
}

/// Cheap dispatch between envelopes; the parser decides.
pub fn is_padded_wire(wire: &[u8]) -> bool {
    const MARKER: &[u8] = b",\"padded_payload\":\"";
    STEPS.contains(&wire.len())
        && wire[..wire.len().min(4096)]
            .windows(MARKER.len())
            .any(|window| window == MARKER)
}

/// Parse a padded wire. The result is NOT authenticated: the caller runs
/// `verify_sealed` and the metadata checks exactly as for text.
pub fn decode_wire(wire: &[u8]) -> Result<(ProtocolMessage, EncryptedPayload)> {
    if !STEPS.contains(&wire.len()) {
        return Err(VoiceError::BadSize);
    }
    let parsed: PaddedWire<'_> =
        serde_json::from_slice(wire).map_err(|_| VoiceError::BadEnvelope)?;
    if parsed.ver != 2
        || parsed.msg_type != MessageType::Direct
        || parsed.recipient_prekey.is_none()
        || parsed.sealed_sender.is_empty()
        || !parsed.from.is_empty()
        || !parsed.signature.is_empty()
    {
        return Err(VoiceError::BadEnvelope);
    }
    let bytes = base64_decode(&parsed.padded_payload)?;
    let payload = voice::decode_binary(&bytes, &[KIND_PADDED], |_, _| Ok(()))?;
    // One encoding per message: the ciphertext fills exactly this step.
    if check_ct(&payload)? != wire.len() {
        return Err(VoiceError::BadPartLength);
    }
    let message = ProtocolMessage {
        ver: parsed.ver,
        recipient_prekey: parsed.recipient_prekey,
        to: parsed.to,
        from: parsed.from,
        sealed_sender: parsed.sealed_sender,
        payload: bytes,
        timestamp: parsed.timestamp,
        ttl: parsed.ttl,
        msg_type: parsed.msg_type,
        signature: parsed.signature,
    };
    Ok((message, payload))
}

/// Pad an ordinary JSON envelope for a peer without support. Hides the size from
/// the network only: a keeper can strip the spaces. An envelope above the last
/// step stays as it is.
pub fn pad_legacy_wire(wire: &mut Vec<u8>) {
    if let Some(step) = LEGACY_STEPS.into_iter().find(|step| wire.len() <= *step) {
        wire.resize(step, b' ');
    }
}

#[derive(Deserialize)]
struct Announcement {
    #[serde(default)]
    meta: u8,
}

/// Add `"meta":1` to a serialized JSON `EncryptedPayload` before the envelope is
/// signed. Released clients skip the field, and it is not part of the receipt.
pub fn announce(payload_json: &mut Vec<u8>) {
    if payload_json.last() == Some(&b'}') {
        payload_json.pop();
        payload_json.extend_from_slice(b",\"meta\":1}");
    }
}

/// Whether a JSON payload carries the announcement. It proves something only if
/// the envelope around it was signed by its author.
pub fn announced(payload: &[u8]) -> bool {
    serde_json::from_slice::<Announcement>(payload).is_ok_and(|a| a.meta >= 1)
}

#[cfg(test)]
#[path = "metadata_tests.rs"]
mod tests;
