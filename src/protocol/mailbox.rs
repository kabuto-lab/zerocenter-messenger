//! Immutable offline transport metadata. Application ciphertext and receipt identity are unchanged.
use super::{
    prekey::{CLOCK_SKEW, MAX_ENVELOPE_LIFETIME},
    ProtocolMessage,
};
use anyhow::{ensure, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use libp2p::{identity::Keypair, PeerId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[path = "mailbox_bytes.rs"]
pub(crate) mod bytes;
#[path = "mailbox_rpc.rs"]
mod rpc;
pub use rpc::{
    DropLocator, IndexEntry, ListPage, MailboxRequest, MailboxResponse, RejectCode, RequestBody,
    ResponseBody,
};
pub const MAX_WIRE: usize = 256 * 1024;
pub const MAX_FRAME: usize = 512 * 1024;
pub const MAX_PAGE: usize = 128;

pub(crate) fn lp(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}
pub(crate) fn verify_signature(peer: &[u8], message: &[u8], signature: &[u8; 64]) -> Result<()> {
    let peer = PeerId::from_bytes(peer)?;
    let hash = peer.as_ref();
    ensure!(
        hash.code() == 0,
        "mailbox requires an inline Ed25519 identity"
    );
    let key =
        libp2p::identity::PublicKey::try_decode_protobuf(hash.digest())?.try_into_ed25519()?;
    VerifyingKey::from_bytes(&key.to_bytes())?
        .verify_strict(message, &Signature::from_bytes(signature))?;
    Ok(())
}
fn sign(key: &Keypair, message: &[u8]) -> Result<[u8; 64]> {
    key.sign(message)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("mailbox requires Ed25519 signature"))
}

pub fn record_key(sender: &[u8], recipient: &[u8], drop_id: &[u8; 32]) -> [u8; 32] {
    let mut out = b"ME55-mailbox-record-key-v2".to_vec();
    lp(&mut out, sender);
    lp(&mut out, recipient);
    out.extend_from_slice(drop_id);
    Sha256::digest(out).into()
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MailboxRecord {
    pub version: u32,
    #[serde(with = "bytes::peer")]
    pub sender: Vec<u8>,
    #[serde(with = "bytes::peer")]
    pub recipient: Vec<u8>,
    pub drop_id: [u8; 32],
    pub authored_at: i64,
    pub expires_at: i64,
    #[serde(with = "bytes::wire")]
    pub wire: Vec<u8>,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl std::fmt::Debug for MailboxRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailboxRecord")
            .field("wire_len", &self.wire.len())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
impl MailboxRecord {
    pub fn new(wire: Vec<u8>, key: &Keypair, now: i64) -> Result<Self> {
        Self::with_deadline(wire, key, now, i64::MAX)
    }
    /// Migration may retain a shorter stored deadline; it may never extend the wire TTL.
    pub fn with_deadline(wire: Vec<u8>, key: &Keypair, now: i64, deadline: i64) -> Result<Self> {
        ensure!(wire.len() <= MAX_WIRE, "offline_record_too_large");
        let envelope: ProtocolMessage = serde_json::from_slice(&wire)?;
        let mut record = Self {
            version: 1,
            sender: key.public().to_peer_id().to_bytes(),
            recipient: envelope.to.clone(),
            drop_id: Sha256::digest(&wire).into(),
            authored_at: envelope.timestamp,
            expires_at: envelope
                .timestamp
                .checked_add(envelope.ttl)
                .ok_or_else(|| anyhow::anyhow!("mailbox expiry overflow"))?
                .min(deadline),
            wire,
            signature: [0; 64],
        };
        record.validate_metadata(now)?;
        record.signature = sign(key, &record.signing_bytes())?;
        Ok(record)
    }
    fn validate_metadata(&self, now: i64) -> Result<()> {
        ensure!(
            self.version == 1 && !self.wire.is_empty() && self.wire.len() <= MAX_WIRE,
            "invalid mailbox record version/size"
        );
        ensure!(self.sender != self.recipient, "self mailbox drop");
        PeerId::from_bytes(&self.sender)?;
        PeerId::from_bytes(&self.recipient)?;
        ensure!(
            self.authored_at >= 0
                && self.authored_at <= now.saturating_add(CLOCK_SKEW)
                && self.expires_at > now
                && self.expires_at > self.authored_at
                && self
                    .expires_at
                    .checked_sub(self.authored_at)
                    .is_some_and(|ttl| ttl <= MAX_ENVELOPE_LIFETIME),
            "invalid mailbox lifetime"
        );
        ensure!(
            self.drop_id == <[u8; 32]>::from(Sha256::digest(&self.wire)),
            "mailbox wire hash mismatch"
        );
        let envelope: ProtocolMessage = serde_json::from_slice(&self.wire)?;
        ensure!(
            envelope.ver == 2
                && envelope.to == self.recipient
                && envelope.timestamp == self.authored_at
                && envelope.ttl > 0
                && envelope.ttl <= MAX_ENVELOPE_LIFETIME
                && envelope
                    .timestamp
                    .checked_add(envelope.ttl)
                    .is_some_and(|expiry| self.expires_at <= expiry),
            "mailbox/envelope binding mismatch"
        );
        ensure!(
            envelope.is_sealed() || envelope.from == self.sender,
            "mailbox sender binding mismatch"
        );
        Ok(())
    }
    pub fn validate(&self, now: i64, publisher: Option<&[u8]>) -> Result<()> {
        self.validate_metadata(now)?;
        ensure!(
            publisher.is_none_or(|p| p == self.sender),
            "mailbox publisher/Noise mismatch"
        );
        verify_signature(&self.sender, &self.signing_bytes(), &self.signature)
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"ME55-mailbox-record-signature-v2".to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        lp(&mut out, &self.sender);
        lp(&mut out, &self.recipient);
        out.extend_from_slice(&self.drop_id);
        out.extend_from_slice(&self.authored_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        lp(&mut out, &self.wire);
        out
    }
    pub fn record_key(&self) -> [u8; 32] {
        record_key(&self.sender, &self.recipient, &self.drop_id)
    }
    pub fn signed_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.signing_bytes());
        h.update(self.signature);
        h.finalize().into()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecipientAck {
    pub version: u32,
    #[serde(with = "bytes::peer")]
    pub recipient: Vec<u8>,
    #[serde(with = "bytes::peer")]
    pub sender: Vec<u8>,
    pub drop_id: [u8; 32],
    pub expires_at: i64,
    pub applied: u8,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl RecipientAck {
    pub fn signed_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.signing_bytes());
        h.update(self.signature);
        h.finalize().into()
    }
    pub fn verify_locator(&self, loc: &DropLocator) -> Result<()> {
        ensure!(
            self.version == 2
                && self.applied == 1
                && self.sender == loc.sender
                && self.recipient == loc.recipient
                && self.drop_id == loc.drop_id
                && self.expires_at > 0,
            "mailbox ACK locator mismatch"
        );
        loc.validate()?;
        verify_signature(&self.recipient, &self.signing_bytes(), &self.signature)
    }
    /// Core may call only after the existing durable application receipt committed.
    pub fn applied(record: &MailboxRecord, key: &Keypair) -> Result<Self> {
        ensure!(
            key.public().to_peer_id().to_bytes() == record.recipient,
            "mailbox ACK signer is not recipient"
        );
        let mut ack = Self {
            version: 2,
            recipient: record.recipient.clone(),
            sender: record.sender.clone(),
            drop_id: record.drop_id,
            expires_at: record.expires_at,
            applied: 1,
            signature: [0; 64],
        };
        ack.signature = sign(key, &ack.signing_bytes())?;
        Ok(ack)
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"ME55-mailbox-recipient-ack-v2".to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        lp(&mut out, &self.recipient);
        lp(&mut out, &self.sender);
        out.extend_from_slice(&self.drop_id);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.push(self.applied);
        out
    }
    pub fn verify(&self, record: &MailboxRecord) -> Result<()> {
        ensure!(
            self.version == 2
                && self.applied == 1
                && self.recipient == record.recipient
                && self.sender == record.sender
                && self.drop_id == record.drop_id
                && self.expires_at == record.expires_at,
            "mailbox ACK binding mismatch"
        );
        verify_signature(&self.recipient, &self.signing_bytes(), &self.signature)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoreReceipt {
    pub version: u32,
    #[serde(with = "bytes::peer")]
    pub keeper: Vec<u8>,
    #[serde(with = "bytes::peer")]
    pub sender: Vec<u8>,
    #[serde(with = "bytes::peer")]
    pub recipient: Vec<u8>,
    pub drop_id: [u8; 32],
    pub record_hash: [u8; 32],
    pub expires_at: i64,
    pub committed_at: i64,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl StoreReceipt {
    pub fn committed(record: &MailboxRecord, key: &Keypair, now: i64) -> Result<Self> {
        record.validate(now, None)?;
        let mut receipt = Self {
            version: 1,
            keeper: key.public().to_peer_id().to_bytes(),
            sender: record.sender.clone(),
            recipient: record.recipient.clone(),
            drop_id: record.drop_id,
            record_hash: record.signed_hash(),
            expires_at: record.expires_at,
            committed_at: now,
            signature: [0; 64],
        };
        receipt.signature = sign(key, &receipt.signing_bytes())?;
        Ok(receipt)
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"ME55-keeper-store-receipt-v1".to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        lp(&mut out, &self.keeper);
        lp(&mut out, &self.sender);
        lp(&mut out, &self.recipient);
        out.extend_from_slice(&self.drop_id);
        out.extend_from_slice(&self.record_hash);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.committed_at.to_be_bytes());
        out
    }
    pub fn verify(&self, record: &MailboxRecord, expected_keeper: &[u8], now: i64) -> Result<()> {
        ensure!(
            self.version == 1
                && self.keeper == expected_keeper
                && self.sender == record.sender
                && self.recipient == record.recipient
                && self.drop_id == record.drop_id
                && self.record_hash == record.signed_hash()
                && self.expires_at == record.expires_at
                && self.committed_at >= 0
                && self.committed_at <= now.saturating_add(CLOCK_SKEW)
                && self.committed_at < self.expires_at,
            "keeper receipt binding mismatch"
        );
        verify_signature(&self.keeper, &self.signing_bytes(), &self.signature)
    }
}

#[cfg(test)]
#[path = "mailbox_tests.rs"]
mod tests;
