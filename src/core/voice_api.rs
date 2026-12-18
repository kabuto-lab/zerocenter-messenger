//! Voice interface between the node (V4) and the GUI / webbridge (V5).
//! Types only. Audio types deliberately do not implement `Debug`: recordings
//! must never reach a log.

use crate::protocol::voice::VoiceCodec;
use crate::protocol::GroupId;
use libp2p::PeerId;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceChat {
    Direct(PeerId),
    Group(GroupId),
}

/// A finished recording to be stored and queued.
pub struct VoiceSend {
    pub chat: VoiceChat,
    /// `client_id` of the interface, 16 random bytes; it becomes the wire
    /// `voice_id`. Repeating it with the same chat and bytes returns the same
    /// history row and never creates a second message. Repeating it with other
    /// bytes is an error.
    pub client_id: [u8; 16],
    pub codec: VoiceCodec,
    pub duration_ms: u32,
    pub bytes: Vec<u8>,
}

/// A stored recording, checked against its hash.
pub struct VoiceBlob {
    pub codec: VoiceCodec,
    pub bytes: Vec<u8>,
}

/// `voice` field of a history row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoiceDto {
    /// Local key of the recording (`voice_files.id`, decimal string), unique in
    /// this database. NOT the wire `voice_id`: that one is chosen by the sender.
    pub voice_id: String,
    pub duration_ms: u32,
    /// Always `VoiceCodec::mime()`, never a string from the sender.
    pub mime: &'static str,
    pub ready: bool,
    /// Only for our own recordings.
    pub delivery: Option<VoiceDeliveryDto>,
}

/// Sender-side state, summed over all recipients. There is no "read" state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VoiceDeliveryDto {
    pub state: VoiceDeliveryState,
    /// Parts handed over (stored by a keeper or acknowledged), all recipients.
    pub sent_parts: u32,
    pub total_parts: u32,
    /// Recipients whose device confirmed the whole recording.
    pub delivered_to: u32,
    pub recipients: u32,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VoiceDeliveryState {
    /// Not yet known whether the peer supports voice, or keys are missing.
    WaitingPeer,
    /// The peer runs a version without voice; a text stub was sent.
    NeedsUpdate,
    Sending,
    /// Every part is stored by a keeper, the device has not confirmed yet.
    InMailbox,
    /// Every recipient device stored the whole, verified recording.
    Acknowledged,
    Failed,
    Expired,
}
