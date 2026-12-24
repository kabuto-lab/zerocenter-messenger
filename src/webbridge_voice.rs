//! Voice upload over the bridge. A recording is up to 1 MiB and one request is
//! at most 64 KiB, so it arrives in parts: `voice_upload_begin`, then
//! `voice_upload_part` strictly in order, then `voice_upload_finish`.
//!
//! [`Uploads`] is a local of one authenticated connection: no other client can
//! name its uploads, and a disconnect frees them. Any mistake drops the upload;
//! the page starts again with the same `client_id`, which the node deduplicates.

use crate::voice_ipc::{base64_decode, base64_len, check_size, parse_client_id, VoiceMeta};
use super::MAX_REQUEST_BYTES;
use crate::core::voice_api::VoiceSend;
use crate::protocol::voice::MAX_VOICE_BYTES;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use tokio::time::Instant;

/// Audio bytes in every part except the last.
pub(super) const PART_BYTES: usize = 45_000;
// Room for the base64 of one part plus the JSON around it.
const _: () = assert!(PART_BYTES.is_multiple_of(3) && base64_len(PART_BYTES) + 1024 <= MAX_REQUEST_BYTES);

pub(super) const MAX_UPLOADS: usize = 4;
/// Declared sizes of all unfinished uploads together.
pub(super) const MAX_UPLOAD_TOTAL: usize = 2 * MAX_VOICE_BYTES;
pub(super) const UPLOAD_TTL: Duration = Duration::from_secs(120);

struct Upload {
    meta: VoiceMeta,
    size: usize,
    bytes: Vec<u8>,
    deadline: Instant,
}

#[derive(Default)]
pub(super) struct Uploads(HashMap<[u8; 16], Upload>);

impl Uploads {
    pub(super) fn begin(&mut self, params: &Value, now: Instant) -> Result<Value, String> {
        let meta = VoiceMeta::parse(params)?;
        let size = params.get("size").and_then(Value::as_u64).and_then(|size| usize::try_from(size).ok()).unwrap_or(0);
        check_size(size)?;
        self.expire(now);
        // The same recording again: the page lost an answer and starts over.
        self.0.remove(&meta.client_id);
        let total: usize = self.0.values().map(|upload| upload.size).sum();
        if self.0.len() >= MAX_UPLOADS || total + size > MAX_UPLOAD_TOTAL {
            return Err("Слишком много голосовых отправляется одновременно. Повторите позже.".into());
        }
        // The buffer grows with the parts received, not with the declared size.
        self.0.insert(meta.client_id, Upload { meta, size, bytes: Vec::new(), deadline: now + UPLOAD_TTL });
        Ok(json!({ "part_bytes": PART_BYTES }))
    }

    pub(super) fn part(&mut self, params: &Value, now: Instant) -> Result<Value, String> {
        let mut upload = self.take(params, now)?;
        let received = upload.bytes.len();
        let expected = PART_BYTES.min(upload.size - received);
        let index = params.get("index").and_then(Value::as_u64);
        let text = params.get("bytes_b64").and_then(Value::as_str).unwrap_or("");
        if expected == 0 || index != Some((received / PART_BYTES) as u64) || text.len() != base64_len(expected) {
            return Err(interrupted());
        }
        let bytes = base64_decode(text, expected)?;
        if bytes.len() != expected {
            return Err(interrupted());
        }
        upload.bytes.extend_from_slice(&bytes);
        self.0.insert(upload.meta.client_id, upload);
        Ok(json!({ "received": received + expected }))
    }

    /// The complete recording; the upload is gone either way.
    pub(super) fn finish(&mut self, params: &Value, now: Instant) -> Result<VoiceSend, String> {
        let upload = self.take(params, now)?;
        if upload.bytes.len() != upload.size {
            return Err(interrupted());
        }
        upload.meta.with_bytes(upload.bytes)
    }

    /// Removes the upload: it comes back only after a correct part.
    fn take(&mut self, params: &Value, now: Instant) -> Result<Upload, String> {
        self.expire(now);
        let id = parse_client_id(params.get("client_id").and_then(Value::as_str).unwrap_or(""))?;
        self.0.remove(&id).ok_or_else(interrupted)
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.0.retain(|_, upload| upload.deadline > now);
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.0.values().map(|upload| upload.deadline).min()
    }

    #[cfg(test)]
    pub(super) fn buffered(&self) -> usize {
        self.0.values().map(|upload| upload.bytes.len()).sum()
    }
}

fn interrupted() -> String {
    "Передача голосового прервана. Повторите отправку.".into()
}
