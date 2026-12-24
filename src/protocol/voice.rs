//! Voice-message contract: types, serialization and bounds only (ADR V0,
//! `plans/VOICE_MESSAGES/reports/V0_ADR.md`). Nothing here touches the node,
//! the network or the database, and nothing here changes existing wire bytes.
//!
//! Four nested layouts, all integers big-endian:
//! - [`VoicePart`]: a padded frame, the plaintext under the ratchet (kind 3)
//!   or under the group sender chain (kind 4);
//! - [`encode_group_body`]: binary `GroupMessageEnvelope`, the kind-4 DR plaintext;
//! - [`encode_payload`]: binary `EncryptedPayload`, the signed envelope payload;
//! - [`encode_wire`]: the JSON `ProtocolMessage` of a fixed, padded size.
//!
//! Every decoder checks declared sizes before it allocates or hashes anything.
use super::group::GroupMessageEnvelope;
use super::message::{EncryptedPayload, MessageType, ProtocolMessage};
use super::prekey::{PrekeyLocator, SignedPrekeyRef};
use crate::crypto::megolm::EncryptedGroupMessage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// `EncryptedPayload.kind` of one voice part in a direct chat.
pub const KIND_VOICE_DM: u8 = 3;
/// `EncryptedPayload.kind` of one voice part in a group (binary group body).
pub const KIND_VOICE_GROUP: u8 = 4;
/// Stream protocol that carries voice wire. Its presence in an authenticated
/// Identify is the capability proof; text stays on `/ME55/direct-message/8.0.0`.
pub const VOICE_PROTOCOL: &str = "/ME55/voice-message/1.0.0";

pub const MAX_DURATION_MS: u32 = 5 * 60 * 1000;
pub const MAX_VOICE_BYTES: usize = 1024 * 1024;
pub const MAX_PARTS: u16 = 12;

/// Receiver limits for recordings that are not complete yet.
pub const MAX_PENDING_PER_SENDER: usize = 4;
pub const MAX_PENDING_TOTAL: usize = 16;
/// Stored recordings, complete and partial, per profile.
pub const MAX_STORED_BYTES: u64 = 256 * 1024 * 1024;

/// Shares of these limits, so that nobody takes them from the others. A
/// *stranger* is a sender we have never written to, see `voice_knows`.
/// Received recordings leave this much for our own ones.
pub const OWN_STORED_RESERVE: u64 = 64 * 1024 * 1024;
pub const MAX_STORED_PER_SENDER: u64 = 96 * 1024 * 1024;
pub const MAX_STORED_PER_STRANGER: u64 = 8 * 1024 * 1024;
pub const MAX_STORED_STRANGERS: u64 = 64 * 1024 * 1024;
pub const MAX_PENDING_STRANGERS: usize = 8;

/// Parts that open a session and have to wait for room, kept apart from the
/// recordings: in all, of strangers, and how many of one sender.
pub const MAX_KEPT_OPENINGS: u64 = 4 * 1024 * 1024;
pub const MAX_KEPT_STRANGERS: u64 = 2 * 1024 * 1024;
pub const MAX_KEPT_PER_SENDER: usize = 2;

/// What our voice may take of a keeper, for one recipient and in all. Its
/// quotas are 2 and 4 MiB; the rest stays free for our texts.
pub const MAX_KEEPER_PER_RECIPIENT: u64 = 3 * 512 * 1024;
pub const MAX_KEEPER_IN_ALL: u64 = 3 * 1024 * 1024;
/// Signatures, receipt and encryption of one stored record.
pub const KEEPER_RECORD_OVERHEAD: u64 = 2048;

const PART_MAGIC: &[u8; 4] = b"MEVP";
const PART_HEADER: usize = 70;
const GROUP_MAGIC: &[u8; 4] = b"MEVG";
/// Everything in the group body except the sender-chain ciphertext.
const GROUP_HEADER: usize = 157;
const PAYLOAD_MAGIC: &[u8; 4] = b"MEVC";
const VERSION: u8 = 1;
const ML_KEM_CT: usize = 1088;
const AEAD_TAG: usize = 16;
/// PeerId/seal fields of the JSON envelope; real ones are far smaller.
const MAX_PEER_FIELD: usize = 80;
const MAX_SEAL_FIELD: usize = 512;

/// One padding step: exact size on the wire and the frame that fits inside it
/// with the largest hello, the group body and a sealed envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tier {
    pub wire: usize,
    pub frame: usize,
}

impl Tier {
    const fn new(wire: usize) -> Self {
        // 1536: JSON envelope without the payload. 1792: payload and group
        // headers with ML-KEM hello, plus both AEAD tags. 3/4: base64.
        Self {
            wire,
            frame: (wire - 1536) / 4 * 3 - 1792,
        }
    }
    /// Audio bytes one frame of this tier can carry.
    pub const fn data(&self) -> usize {
        self.frame - PART_HEADER
    }
}

pub const TIERS: [Tier; 3] = [
    Tier::new(16 * 1024),
    Tier::new(48 * 1024),
    Tier::new(120 * 1024),
];
/// Largest voice wire. A stream codec must check it before allocating.
pub const MAX_VOICE_WIRE: usize = TIERS[2].wire;
/// Audio bytes in every part except the last.
pub const PART_DATA: usize = TIERS[2].data();

const _: () = assert!(MAX_VOICE_WIRE <= super::mailbox::MAX_WIRE);
const _: () = assert!(PART_DATA * MAX_PARTS as usize >= MAX_VOICE_BYTES);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VoiceError {
    #[error("voice data is truncated")]
    Truncated,
    #[error("voice data has trailing or non-zero padding bytes")]
    Trailing,
    #[error("not a voice structure")]
    BadMagic,
    #[error("unsupported voice format version")]
    UnsupportedVersion,
    #[error("unsupported voice codec")]
    UnsupportedCodec,
    #[error("voice duration is out of bounds")]
    BadDuration,
    #[error("voice size is out of bounds")]
    BadSize,
    #[error("voice part count does not match the size")]
    BadTotal,
    #[error("voice part index is out of range")]
    BadIndex,
    #[error("voice part has a wrong length")]
    BadPartLength,
    #[error("voice parts describe different recordings")]
    MetadataMismatch,
    #[error("voice recording is incomplete")]
    Incomplete,
    #[error("voice hash mismatch")]
    HashMismatch,
    #[error("recording does not match the declared codec")]
    ContainerMismatch,
    #[error("invalid voice envelope")]
    BadEnvelope,
}
type Result<T> = std::result::Result<T, VoiceError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoiceCodec {
    #[serde(rename = "opus/webm")]
    OpusWebm,
    #[serde(rename = "opus/ogg")]
    OpusOgg,
}

impl VoiceCodec {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpusWebm => "opus/webm",
            Self::OpusOgg => "opus/ogg",
        }
    }
    /// Fixed MIME type for the player; never take one from the sender.
    pub const fn mime(self) -> &'static str {
        match self {
            Self::OpusWebm => "audio/webm;codecs=opus",
            Self::OpusOgg => "audio/ogg;codecs=opus",
        }
    }
    const fn id(self) -> u8 {
        match self {
            Self::OpusWebm => 1,
            Self::OpusOgg => 2,
        }
    }
    fn from_id(id: u8) -> Result<Self> {
        match id {
            1 => Ok(Self::OpusWebm),
            2 => Ok(Self::OpusOgg),
            _ => Err(VoiceError::UnsupportedCodec),
        }
    }
    fn matches_container(self, file: &[u8]) -> bool {
        file.starts_with(match self {
            Self::OpusWebm => &[0x1a, 0x45, 0xdf, 0xa3],
            Self::OpusOgg => b"OggS",
        })
    }
}

/// Description of a whole recording, repeated in every part so that parts may
/// arrive in any order. `duration_ms` is the sender's claim: a label, not a fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceInfo {
    pub voice_id: [u8; 16],
    pub codec: VoiceCodec,
    pub duration_ms: u32,
    pub file_len: u32,
    pub sha256: [u8; 32],
}

impl VoiceInfo {
    /// Describe a recording we are about to send.
    pub fn for_file(
        voice_id: [u8; 16],
        codec: VoiceCodec,
        duration_ms: u32,
        file: &[u8],
    ) -> Result<Self> {
        if file.is_empty() || file.len() > MAX_VOICE_BYTES {
            return Err(VoiceError::BadSize);
        }
        let mut info = Self {
            voice_id,
            codec,
            duration_ms,
            file_len: file.len() as u32,
            sha256: [0; 32],
        };
        info.validate()?;
        if !codec.matches_container(file) {
            return Err(VoiceError::ContainerMismatch);
        }
        info.sha256 = Sha256::digest(file).into();
        Ok(info)
    }

    pub fn validate(&self) -> Result<()> {
        if self.duration_ms == 0 || self.duration_ms > MAX_DURATION_MS {
            return Err(VoiceError::BadDuration);
        }
        if self.file_len == 0 || self.file_len as usize > MAX_VOICE_BYTES {
            return Err(VoiceError::BadSize);
        }
        Ok(())
    }

    /// The only valid number of parts for this size.
    pub fn total(&self) -> u16 {
        (self.file_len as usize).div_ceil(PART_DATA) as u16
    }

    /// The only valid audio length of part `index`.
    pub fn part_len(&self, index: u16) -> Result<usize> {
        self.validate()?;
        let total = self.total();
        if index >= total {
            return Err(VoiceError::BadIndex);
        }
        Ok(if index + 1 < total {
            PART_DATA
        } else {
            self.file_len as usize - PART_DATA * usize::from(index)
        })
    }

    /// Bytes that all frames of this recording take, padding included.
    pub fn stored_len(&self) -> usize {
        (0..self.total())
            .filter_map(|index| tier_for(self.part_len(index).ok()?).ok())
            .map(|tier| tier.frame)
            .sum()
    }

    /// Build the padded plaintext frame of part `index`. Deterministic: the
    /// same file always yields the same frame.
    pub fn encode_part(&self, file: &[u8], index: u16) -> Result<Vec<u8>> {
        if file.len() != self.file_len as usize {
            return Err(VoiceError::BadSize);
        }
        let len = self.part_len(index)?;
        let start = PART_DATA * usize::from(index);
        self.encode_frame(index, &file[start..start + len])
    }

    /// The same frame from the audio of this part alone.
    pub fn encode_frame(&self, index: u16, data: &[u8]) -> Result<Vec<u8>> {
        let len = self.part_len(index)?;
        if data.len() != len {
            return Err(VoiceError::BadPartLength);
        }
        let tier = tier_for(len)?;
        let mut out = Vec::with_capacity(tier.frame);
        out.extend_from_slice(PART_MAGIC);
        out.push(VERSION);
        out.push(self.codec.id());
        out.extend_from_slice(&index.to_be_bytes());
        out.extend_from_slice(&self.total().to_be_bytes());
        out.extend_from_slice(&self.duration_ms.to_be_bytes());
        out.extend_from_slice(&self.file_len.to_be_bytes());
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(&self.voice_id);
        out.extend_from_slice(&self.sha256);
        debug_assert_eq!(out.len(), PART_HEADER);
        out.extend_from_slice(data);
        out.resize(tier.frame, 0);
        Ok(out)
    }

    /// Final check of the assembled bytes, before they are shown or played.
    pub fn verify_file(&self, file: &[u8]) -> Result<()> {
        self.validate()?;
        if file.len() != self.file_len as usize {
            return Err(VoiceError::BadSize);
        }
        if <[u8; 32]>::from(Sha256::digest(file)) != self.sha256 {
            return Err(VoiceError::HashMismatch);
        }
        if !self.codec.matches_container(file) {
            return Err(VoiceError::ContainerMismatch);
        }
        Ok(())
    }

    fn length_label(&self) -> String {
        let seconds = self.duration_ms.div_ceil(1000);
        format!("{}:{:02}", seconds / 60, seconds % 60)
    }

    /// Text of the history row, also shown where audio cannot be.
    pub fn history_text(&self) -> String {
        format!("Голосовое сообщение ({})", self.length_label())
    }

    /// Plain text for a peer whose client has no voice support. Sent as an
    /// ordinary kind-0 message instead of the recording.
    pub fn stub_text(&self, group_name: Option<&str>) -> String {
        let length = self.length_label();
        let place = group_name.map_or(String::new(), |name| format!(" в группе «{name}»"));
        format!("Голосовое сообщение{place} ({length}). Чтобы его прослушать, обновите ME55.")
    }
}

fn tier_for(data_len: usize) -> Result<Tier> {
    TIERS
        .into_iter()
        .find(|tier| data_len <= tier.data())
        .ok_or(VoiceError::BadPartLength)
}

/// A validated part that borrows its audio from the decrypted frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoicePart<'a> {
    pub info: VoiceInfo,
    pub index: u16,
    pub total: u16,
    pub data: &'a [u8],
}

impl<'a> VoicePart<'a> {
    /// Parse an authenticated but untrusted frame. Performs no allocation.
    pub fn decode(frame: &'a [u8]) -> Result<Self> {
        let mut input = Reader(frame);
        input.magic(PART_MAGIC)?;
        let codec = VoiceCodec::from_id(input.u8()?)?;
        let index = input.u16()?;
        let total = input.u16()?;
        let duration_ms = input.u32()?;
        let file_len = input.u32()?;
        let data_len = input.u32()? as usize;
        let info = VoiceInfo {
            codec,
            duration_ms,
            file_len,
            voice_id: input.array()?,
            sha256: input.array()?,
        };
        info.validate()?;
        if total == 0 || total > MAX_PARTS || total != info.total() {
            return Err(VoiceError::BadTotal);
        }
        if data_len != info.part_len(index)? {
            return Err(VoiceError::BadPartLength);
        }
        let data = input.take(data_len)?;
        // One encoding per part: exact tier, zero padding.
        match frame.len().cmp(&tier_for(data_len)?.frame) {
            std::cmp::Ordering::Less => return Err(VoiceError::Truncated),
            std::cmp::Ordering::Greater => return Err(VoiceError::Trailing),
            std::cmp::Ordering::Equal => {}
        }
        if input.0.iter().any(|byte| *byte != 0) {
            return Err(VoiceError::Trailing);
        }
        Ok(Self {
            info,
            index,
            total,
            data,
        })
    }

    /// Byte offset of this part in the file.
    pub fn offset(&self) -> usize {
        PART_DATA * usize::from(self.index)
    }
}

/// Which parts of one recording have arrived. Holds no audio: the caller
/// stores part bytes durably and keys the state by conversation, authenticated
/// sender and `voice_id` (a bare `voice_id` is chosen by the sender).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoiceAssembly {
    info: VoiceInfo,
    received: u16,
}

impl VoiceAssembly {
    pub fn new(info: VoiceInfo) -> Result<Self> {
        info.validate()?;
        Ok(Self { info, received: 0 })
    }
    pub fn info(&self) -> &VoiceInfo {
        &self.info
    }
    /// `Ok(true)`: store the bytes. `Ok(false)`: this index is already stored,
    /// keep the first copy.
    pub fn accept(&mut self, part: &VoicePart<'_>) -> Result<bool> {
        if part.info != self.info {
            return Err(VoiceError::MetadataMismatch);
        }
        if part.index >= self.info.total() {
            return Err(VoiceError::BadIndex);
        }
        let bit = 1 << part.index;
        let new = self.received & bit == 0;
        self.received |= bit;
        Ok(new)
    }
    pub fn received(&self) -> u16 {
        self.received.count_ones() as u16
    }
    pub fn is_complete(&self) -> bool {
        self.received() == self.info.total()
    }
    pub fn finish(&self, file: &[u8]) -> Result<()> {
        if !self.is_complete() {
            return Err(VoiceError::Incomplete);
        }
        self.info.verify_file(file)
    }
}

/// Binary form of the existing v2 group envelope: same fields, same signature
/// and AD, without the fourfold growth of nested JSON arrays.
pub fn encode_group_body(envelope: &GroupMessageEnvelope) -> Result<Vec<u8>> {
    if envelope.ver != 2 || envelope.msg.signature.len() != 64 {
        return Err(VoiceError::BadEnvelope);
    }
    check_frame_ct(envelope.msg.ciphertext.len())?;
    let mut out = Vec::with_capacity(GROUP_HEADER + envelope.msg.ciphertext.len());
    out.extend_from_slice(GROUP_MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&envelope.group_id);
    out.extend_from_slice(&envelope.epoch.to_be_bytes());
    out.extend_from_slice(&envelope.generation.to_be_bytes());
    out.extend_from_slice(&envelope.verify_pub);
    out.extend_from_slice(&envelope.msg.index.to_be_bytes());
    out.extend_from_slice(&envelope.msg.signature);
    out.extend_from_slice(&(envelope.msg.ciphertext.len() as u32).to_be_bytes());
    out.extend_from_slice(&envelope.msg.ciphertext);
    Ok(out)
}

pub fn decode_group_body(body: &[u8]) -> Result<GroupMessageEnvelope> {
    let mut input = Reader(body);
    input.magic(GROUP_MAGIC)?;
    let group_id = input.array()?;
    let epoch = input.u64()?;
    let generation = input.u64()?;
    let verify_pub = input.array()?;
    let index = input.u32()?;
    let signature = input.take(64)?;
    let len = input.u32()? as usize;
    check_frame_ct(len)?;
    let ciphertext = input.take(len)?;
    input.finish()?;
    Ok(GroupMessageEnvelope {
        ver: 2,
        group_id,
        epoch,
        generation,
        verify_pub,
        msg: EncryptedGroupMessage {
            index,
            ciphertext: ciphertext.to_vec(),
            signature: signature.to_vec(),
        },
    })
}

/// A voice frame always has a tier size, so its ciphertext length is known.
fn check_frame_ct(len: usize) -> Result<()> {
    if TIERS.iter().any(|tier| len == tier.frame + AEAD_TAG) {
        Ok(())
    } else {
        Err(VoiceError::BadPartLength)
    }
}

/// The same for the outer ratchet ciphertext, checked before any ratchet work.
fn check_payload_ct(kind: u8, len: usize) -> Result<()> {
    let inner = match kind {
        KIND_VOICE_DM => len,
        KIND_VOICE_GROUP => len.saturating_sub(GROUP_HEADER + AEAD_TAG),
        _ => return Err(VoiceError::BadEnvelope),
    };
    check_frame_ct(inner)
}

const HAS_PREKEY: u8 = 1;
const HAS_HELLO: u8 = 2;
const HAS_OTPK: u8 = 4;
const HAS_ML_KEM: u8 = 8;
const HAS_REPAIR: u8 = 16;

/// Binary form of a kind-3/4 `EncryptedPayload`. These bytes are
/// `ProtocolMessage.payload`: the envelope signature covers them as usual.
pub fn encode_payload(payload: &EncryptedPayload) -> Result<Vec<u8>> {
    if payload.ad_ver != 2 {
        return Err(VoiceError::BadEnvelope);
    }
    check_payload_ct(payload.kind, payload.ct.len())?;
    encode_binary(payload)
}

/// The encoding itself. The caller has checked the kind and the size.
pub(super) fn encode_binary(payload: &EncryptedPayload) -> Result<Vec<u8>> {
    let bad = VoiceError::BadEnvelope;
    if payload.ad_ver != 2 {
        return Err(bad);
    }
    let authored_at = payload.authored_at.ok_or(bad.clone())?;
    let hello = match (
        &payload.x3dh_eph,
        &payload.x3dh_identity,
        &payload.x3dh_responder,
    ) {
        (Some(eph), Some(identity), Some(responder)) => Some((eph, identity, responder)),
        (None, None, None) if payload.otpk_id.is_none() && payload.ml_kem_ct.is_none() => None,
        _ => return Err(bad),
    };
    if payload
        .ml_kem_ct
        .as_ref()
        .is_some_and(|ct| ct.len() != ML_KEM_CT)
    {
        return Err(bad);
    }
    let mut flags = 0;
    for (present, flag) in [
        (payload.recipient_prekey.is_some(), HAS_PREKEY),
        (hello.is_some(), HAS_HELLO),
        (payload.otpk_id.is_some(), HAS_OTPK),
        (payload.ml_kem_ct.is_some(), HAS_ML_KEM),
        (payload.repair_tag.is_some(), HAS_REPAIR),
    ] {
        if present {
            flags |= flag;
        }
    }
    let mut out = Vec::with_capacity(1600 + payload.ct.len());
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.push(VERSION);
    out.push(flags);
    out.push(payload.kind);
    out.extend_from_slice(&authored_at.to_be_bytes());
    out.extend_from_slice(&payload.dh);
    out.extend_from_slice(&payload.pn.to_be_bytes());
    out.extend_from_slice(&payload.n.to_be_bytes());
    if let Some(locator) = &payload.recipient_prekey {
        out.extend_from_slice(&locator.canonical());
    }
    if let Some((eph, identity, responder)) = hello {
        out.extend_from_slice(eph);
        out.extend_from_slice(&identity.locator.canonical());
        out.extend_from_slice(&identity.signature);
        out.extend_from_slice(&responder.canonical());
    }
    if let Some(id) = payload.otpk_id {
        out.extend_from_slice(&id.to_be_bytes());
    }
    if let Some(ct) = &payload.ml_kem_ct {
        out.extend_from_slice(ct);
    }
    if let Some(tag) = &payload.repair_tag {
        out.extend_from_slice(tag);
    }
    out.extend_from_slice(&(payload.ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload.ct);
    Ok(out)
}

pub fn decode_payload(bytes: &[u8]) -> Result<EncryptedPayload> {
    if bytes.len() > MAX_VOICE_WIRE {
        return Err(VoiceError::BadSize);
    }
    decode_binary(bytes, &[KIND_VOICE_DM, KIND_VOICE_GROUP], check_payload_ct)
}

/// `check` sees the kind and the ciphertext length before anything is copied.
pub(super) fn decode_binary(
    bytes: &[u8],
    kinds: &[u8],
    check: impl Fn(u8, usize) -> Result<()>,
) -> Result<EncryptedPayload> {
    let mut input = Reader(bytes);
    input.magic(PAYLOAD_MAGIC)?;
    let flags = input.u8()?;
    let has = |flag| flags & flag != 0;
    if flags >= HAS_REPAIR * 2 || (!has(HAS_HELLO) && (has(HAS_OTPK) || has(HAS_ML_KEM))) {
        return Err(VoiceError::BadEnvelope);
    }
    let kind = input.u8()?;
    if !kinds.contains(&kind) {
        return Err(VoiceError::BadEnvelope);
    }
    let mut payload = EncryptedPayload {
        ad_ver: 2,
        authored_at: Some(input.i64()?),
        recipient_prekey: None,
        x3dh_identity: None,
        x3dh_responder: None,
        dh: input.array()?,
        pn: input.u32()?,
        n: input.u32()?,
        ct: Vec::new(),
        x3dh_eph: None,
        otpk_id: None,
        kind,
        ml_kem_ct: None,
        repair_tag: None,
    };
    if has(HAS_PREKEY) {
        payload.recipient_prekey = Some(input.locator()?);
    }
    if has(HAS_HELLO) {
        payload.x3dh_eph = Some(input.array()?);
        payload.x3dh_identity = Some(SignedPrekeyRef {
            locator: input.locator()?,
            signature: input.array()?,
        });
        payload.x3dh_responder = Some(input.locator()?);
    }
    if has(HAS_OTPK) {
        payload.otpk_id = Some(input.i64()?);
    }
    if has(HAS_ML_KEM) {
        payload.ml_kem_ct = Some(input.take(ML_KEM_CT)?.to_vec());
    }
    if has(HAS_REPAIR) {
        payload.repair_tag = Some(input.array()?);
    }
    let len = input.u32()? as usize;
    check(kind, len)?;
    let ct = input.take(len)?;
    input.finish()?;
    payload.ct = ct.to_vec();
    Ok(payload)
}

/// `ProtocolMessage` JSON with an empty `payload` and the real one in base64.
/// A released keeper ignores the unknown field and still checks routing,
/// version, lifetime, wire hash and publisher signature.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VoiceWire<'a> {
    ver: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    voice_payload: Cow<'a, str>,
}

/// Serialize an already signed v2 envelope whose payload came from
/// [`encode_payload`], space-padded to the exact tier size.
pub fn encode_wire(message: &ProtocolMessage) -> Result<Vec<u8>> {
    if message.ver != 2 || message.msg_type != MessageType::Direct {
        return Err(VoiceError::BadEnvelope);
    }
    // Reject a JSON payload: it would be unreadable for the recipient.
    Reader(&message.payload).magic(PAYLOAD_MAGIC)?;
    let mut out = serde_json::to_vec(&VoiceWire {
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
        voice_payload: Cow::Owned(base64_encode(&message.payload)),
    })
    .map_err(|_| VoiceError::BadEnvelope)?;
    let tier = TIERS
        .into_iter()
        .find(|tier| out.len() <= tier.wire)
        .ok_or(VoiceError::BadSize)?;
    out.resize(tier.wire, b' ');
    Ok(out)
}

/// Cheap dispatch for mailbox records, which hold text and voice alike. Voice
/// wire has a tier size and ends with padding or `}`; the marker decides.
pub fn is_voice_wire(wire: &[u8]) -> bool {
    const MARKER: &[u8] = b"\"payload\":[],\"timestamp\":";
    TIERS.iter().any(|tier| wire.len() == tier.wire)
        && wire[..wire.len().min(4096)]
            .windows(MARKER.len())
            .any(|window| window == MARKER)
}

/// Parse voice wire into the ordinary in-memory types. The result is NOT
/// authenticated: the caller runs `verify`/`verify_sealed` and the metadata
/// checks exactly as for text.
pub fn decode_wire(wire: &[u8]) -> Result<(ProtocolMessage, EncryptedPayload)> {
    if !TIERS.iter().any(|tier| wire.len() == tier.wire) {
        return Err(VoiceError::BadSize);
    }
    let parsed: VoiceWire<'_> =
        serde_json::from_slice(wire).map_err(|_| VoiceError::BadEnvelope)?;
    if parsed.ver != 2
        || parsed.msg_type != MessageType::Direct
        || parsed.to.len() > MAX_PEER_FIELD
        || parsed.from.len() > MAX_PEER_FIELD
        || parsed.sealed_sender.len() > MAX_SEAL_FIELD
        || parsed.signature.len() > 64
    {
        return Err(VoiceError::BadEnvelope);
    }
    let bytes = base64_decode(&parsed.voice_payload)?;
    let payload = decode_payload(&bytes)?;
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

/// Parse any direct wire, text or voice. Kinds 3 and 4 exist only in voice
/// wire: inside the ordinary JSON envelope they are refused, so one message
/// cannot have two encodings with two receipts.
pub fn open_wire(wire: &[u8]) -> anyhow::Result<(ProtocolMessage, EncryptedPayload)> {
    if is_voice_wire(wire) {
        return Ok(decode_wire(wire)?);
    }
    if super::metadata::is_padded_wire(wire) {
        return Ok(super::metadata::decode_wire(wire)?);
    }
    let message = ProtocolMessage::from_bytes(wire)?;
    let payload = EncryptedPayload::from_bytes(&message.payload)?;
    if payload.kind >= KIND_VOICE_DM {
        return Err(VoiceError::BadEnvelope.into());
    }
    Ok((message, payload))
}

/// Canonical payload bytes: the identity of a message in its receipt.
pub fn receipt_payload(payload: &EncryptedPayload) -> anyhow::Result<Vec<u8>> {
    if payload.kind == super::metadata::KIND_PADDED {
        Ok(super::metadata::encode_payload(payload)?)
    } else if payload.kind >= KIND_VOICE_DM {
        Ok(encode_payload(payload)?)
    } else {
        Ok(payload.to_bytes()?)
    }
}

/// Bounded cursor; a declared length never allocates.
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.0.len() < len {
            return Err(VoiceError::Truncated);
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("exact length"))
    }
    fn magic(&mut self, magic: &[u8; 4]) -> Result<()> {
        if self.take(4)? != magic {
            return Err(VoiceError::BadMagic);
        }
        if self.u8()? != VERSION {
            return Err(VoiceError::UnsupportedVersion);
        }
        Ok(())
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.array()?))
    }
    fn locator(&mut self) -> Result<PrekeyLocator> {
        Ok(PrekeyLocator {
            generation: self.u64()?,
            public: self.array()?,
            issued_at: self.i64()?,
            send_until: self.i64()?,
        })
    }
    fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(VoiceError::Trailing)
        }
    }
}

// Standard alphabet without `=`. The base64 crate is only a transitive
// dependency here, and the decoder must accept exactly one spelling.
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(super) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let word = chunk
            .iter()
            .fold(0u32, |word, byte| word << 8 | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(BASE64[(word >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

pub(super) fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3 + 2);
    for chunk in text.as_bytes().chunks(4) {
        let mut word = 0u32;
        for byte in chunk {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(VoiceError::BadEnvelope),
            };
            word = word << 6 | u32::from(value);
        }
        word <<= 6 * (4 - chunk.len());
        let bytes = chunk.len() - 1;
        // One leftover character or non-zero unused bits: a second spelling.
        if bytes == 0 || word & (0xff_ffff >> (8 * bytes)) != 0 {
            return Err(VoiceError::BadEnvelope);
        }
        out.extend_from_slice(&word.to_be_bytes()[1..=bytes]);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "voice_tests.rs"]
mod tests;
