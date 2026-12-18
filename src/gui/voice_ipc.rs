//! Voice parameters as the page sends them, checked before they reach the node.
//!
//! Included by both carriers of the same commands: the Tauri handlers
//! (`gui/app.rs`) and the Ubuntu Touch bridge (`webbridge.rs`). Everything that
//! is cheap to check is checked before a recording is copied or decoded. Types
//! that hold audio have no `Debug`, and errors never repeat what was received.

use crate::core::voice_api::{VoiceChat, VoiceSend};
use crate::protocol::voice::{VoiceCodec, MAX_DURATION_MS, MAX_VOICE_BYTES};
use serde::Deserialize;
use serde_json::Value;

const BAD_PARAMS: &str = "Неверные параметры голосового сообщения.";

#[derive(Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
enum RawChat {
    Direct(String),
    Group(String),
}

#[derive(Deserialize)]
struct RawMeta {
    chat: RawChat,
    client_id: String,
    mime: String,
    duration_ms: u32,
}

/// Everything about a recording except its bytes.
pub(crate) struct VoiceMeta {
    pub chat: VoiceChat,
    pub client_id: [u8; 16],
    pub codec: VoiceCodec,
    pub duration_ms: u32,
}

impl VoiceMeta {
    pub fn parse(params: &Value) -> Result<Self, String> {
        let raw = RawMeta::deserialize(params).map_err(|_| BAD_PARAMS.to_string())?;
        let chat = match &raw.chat {
            RawChat::Direct(id) => VoiceChat::Direct(id.parse().map_err(|_| BAD_PARAMS)?),
            RawChat::Group(id) => {
                let mut group = [0; 32];
                hex::decode_to_slice(id, &mut group).map_err(|_| BAD_PARAMS)?;
                VoiceChat::Group(group)
            }
        };
        let codec = [VoiceCodec::OpusWebm, VoiceCodec::OpusOgg]
            .into_iter()
            .find(|codec| codec.mime() == raw.mime)
            .ok_or("Формат голосового не поддерживается.")?;
        if raw.duration_ms == 0 || raw.duration_ms > MAX_DURATION_MS {
            return Err("Длительность голосового вне допустимых пределов.".into());
        }
        Ok(Self {
            chat,
            client_id: parse_client_id(&raw.client_id)?,
            codec,
            duration_ms: raw.duration_ms,
        })
    }

    pub fn with_bytes(self, bytes: Vec<u8>) -> Result<VoiceSend, String> {
        check_size(bytes.len())?;
        Ok(VoiceSend {
            chat: self.chat,
            client_id: self.client_id,
            codec: self.codec,
            duration_ms: self.duration_ms,
            bytes,
        })
    }
}

/// Exactly 32 lowercase hex digits: one spelling for one recording.
pub(crate) fn parse_client_id(text: &str) -> Result<[u8; 16], String> {
    let mut id = [0; 16];
    if text.bytes().any(|b| b.is_ascii_uppercase()) || hex::decode_to_slice(text, &mut id).is_err()
    {
        return Err(BAD_PARAMS.into());
    }
    Ok(id)
}

pub(crate) fn check_size(size: usize) -> Result<(), String> {
    if size == 0 || size > MAX_VOICE_BYTES {
        return Err("Размер голосового вне допустимых пределов.".into());
    }
    Ok(())
}

/// Local key from `VoiceDto.voice_id`: a positive decimal number.
pub(crate) fn parse_voice_id(text: &str) -> Result<i64, String> {
    text.parse::<i64>()
        .ok()
        .filter(|id| *id > 0 && id.to_string() == text)
        .ok_or_else(|| "Голосовое сообщение не найдено.".into())
}

// Standard base64 with `=`, as `btoa` / `atob` speak it. The base64 crate is
// only a transitive dependency of this project.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) const fn base64_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

#[allow(dead_code)] // Tauri answers with raw bytes; only the bridge encodes.
pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(base64_len(data.len()));
    for chunk in data.chunks(3) {
        let word = u32::from(chunk[0]) << 16
            | u32::from(*chunk.get(1).unwrap_or(&0)) << 8
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                ALPHABET[(word >> (18 - 6 * i)) as usize & 63] as char
            } else {
                '='
            });
        }
    }
    out
}

/// Decode at most `max` bytes; the length is checked before anything is allocated.
pub(crate) fn base64_decode(text: &str, max: usize) -> Result<Vec<u8>, String> {
    let bad = || BAD_PARAMS.to_string();
    if text.len() > base64_len(max) {
        return Err("Размер голосового вне допустимых пределов.".into());
    }
    if !text.len().is_multiple_of(4) {
        return Err(bad());
    }
    let digits = text.strip_suffix("==").or(text.strip_suffix('=')).unwrap_or(text);
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for chunk in digits.as_bytes().chunks(4) {
        let mut word = 0u32;
        for byte in chunk {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(bad()),
            };
            word = word << 6 | u32::from(value);
        }
        word <<= 6 * (4 - chunk.len());
        let bytes = chunk.len() - 1;
        if bytes == 0 || word & (0xff_ffff >> (8 * bytes)) != 0 {
            return Err(bad());
        }
        out.extend_from_slice(&word.to_be_bytes()[1..=bytes]);
    }
    if out.len() > max {
        return Err("Размер голосового вне допустимых пределов.".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(super) fn params() -> Value {
        json!({"chat": {"kind": "group", "id": "01".repeat(32)}, "client_id": "0a".repeat(16),
            "mime": "audio/webm;codecs=opus", "duration_ms": 7300})
    }

    #[test]
    fn accepts_exactly_the_contract() {
        let meta = VoiceMeta::parse(&params()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(meta.chat, VoiceChat::Group([1; 32]));
        assert_eq!((meta.client_id, meta.codec, meta.duration_ms), ([10; 16], VoiceCodec::OpusWebm, 7300));
        let peer = libp2p::PeerId::random();
        let mut direct = params();
        direct["chat"] = json!({"kind": "direct", "id": peer.to_string()});
        direct["mime"] = json!("audio/ogg;codecs=opus");
        direct["duration_ms"] = json!(MAX_DURATION_MS);
        let meta = VoiceMeta::parse(&direct).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((meta.chat, meta.codec), (VoiceChat::Direct(peer), VoiceCodec::OpusOgg));
    }

    #[test]
    fn rejects_bad_metadata_without_repeating_it() {
        for (field, value) in [
            ("chat", json!({"kind": "direct", "id": "secret-value"})),
            ("chat", json!({"kind": "group", "id": "01".repeat(31)})),
            ("chat", json!({"kind": "secret-value", "id": "01".repeat(32)})),
            ("chat", json!("secret-value")),
            ("client_id", json!("0A".repeat(16))),
            ("client_id", json!("0a".repeat(15))),
            ("client_id", json!("0a".repeat(17))),
            ("client_id", json!("zz".repeat(16))),
            ("client_id", json!(7)),
            ("mime", json!("audio/webm")),
            ("mime", json!("audio/webm; codecs=opus")),
            ("mime", json!("text/html;secret-value")),
            ("duration_ms", json!(0)),
            ("duration_ms", json!(-1)),
            ("duration_ms", json!(1.5)),
            ("duration_ms", json!(MAX_DURATION_MS + 1)),
            ("duration_ms", Value::Null),
        ] {
            let mut bad = params();
            bad[field] = value.clone();
            let error = VoiceMeta::parse(&bad).err().unwrap_or_else(|| panic!("accepted {field}={value}"));
            assert!(!error.contains("secret-value"));
        }
        assert!(VoiceMeta::parse(&Value::Null).is_err());
    }

    #[test]
    fn sizes_and_voice_ids_are_bounded() {
        for (size, ok) in [(0, false), (1, true), (MAX_VOICE_BYTES, true), (MAX_VOICE_BYTES + 1, false)] {
            assert_eq!(check_size(size).is_ok(), ok, "{size}");
            let meta = VoiceMeta::parse(&params()).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(meta.with_bytes(vec![0; size]).is_ok(), ok, "{size}");
        }
        assert_eq!(parse_voice_id("42"), Ok(42));
        for bad in ["", "0", "-1", "+1", "01", " 1", "1.0", "x", "9223372036854775808"] {
            assert!(parse_voice_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn base64_is_strict_and_bounded() {
        for (bytes, text) in [(&b""[..], ""), (b"f", "Zg=="), (b"fo", "Zm8="), (b"foo", "Zm9v"), (b"\xff\xef\xbe\x00", "/+++AA==")] {
            assert_eq!(base64_encode(bytes), text);
            assert_eq!(base64_decode(text, bytes.len()).unwrap(), bytes);
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(base64_decode(&base64_encode(&all), 256).unwrap(), all);
        for bad in ["Z", "Zg", "Zg=", "Zh==", "Zm9=", "Zg==Zg==", "====", "Z===", "Zm 9", "Zm9v\n", "Жg="] {
            assert!(base64_decode(bad, 100).is_err(), "{bad}");
        }
        assert!(base64_decode("Zm9v", 2).is_err());
        assert!(base64_decode(&"A".repeat(400), 100).is_err());
    }
}
