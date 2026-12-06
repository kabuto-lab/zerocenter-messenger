//! P06 identity-bound, two-nonce session repair. No secret session ID on wire.
use super::message::extract_inline_pubkey;
use crate::network::PrekeyResponse;
use anyhow::{ensure, Result};
use libp2p::{identity::Keypair, PeerId};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const LIFETIME: i64 = 120;
pub const MAX_FRAME: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepairCause {
    #[default]
    StateLoss,
    PolicyUpgrade,
}
fn is_state_loss(c: &RepairCause) -> bool {
    *c == RepairCause::StateLoss
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RepairBody {
    Probe,
    Offer {
        #[serde(with = "bundle_wire")]
        bundle: PrekeyResponse,
    },
    Challenge {
        offer_hash: [u8; 32],
        #[serde(with = "bundle_wire")]
        bundle: PrekeyResponse,
    },
    Commit {
        offer: Box<RepairFrame>,
        challenge: Box<RepairFrame>,
        ephemeral: [u8; 32],
        otpk_id: Option<i64>,
        pq_ciphertext: Option<Vec<u8>>,
        transcript: [u8; 32],
        confirmation: [u8; 32],
        ratchet_init: crate::crypto::ratchet::RatchetMessage,
    },
    Ack {
        commit_hash: [u8; 32],
        transcript: [u8; 32],
        confirmation: [u8; 32],
    },
    Status {
        commit_hash: [u8; 32],
    },
    StatusResult {
        query_nonce: [u8; 32],
        commit_hash: [u8; 32],
        transcript: Option<[u8; 32]>,
        confirmation: Option<[u8; 32]>,
    },
    Unavailable,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepairFrame {
    #[serde(default, skip_serializing_if = "is_state_loss")]
    pub cause: RepairCause,
    pub ver: u32,
    pub sender: Vec<u8>,
    pub recipient: Vec<u8>,
    pub old_commitment: [u8; 32],
    pub generation: u64,
    pub nonce_a: [u8; 32],
    pub nonce_b: [u8; 32],
    pub expires_at: i64,
    pub body: RepairBody,
    pub signature: Vec<u8>,
}

pub struct RepairContext {
    pub cause: RepairCause,
    pub recipient: Vec<u8>,
    pub old_commitment: [u8; 32],
    pub generation: u64,
    pub nonce_a: [u8; 32],
    pub nonce_b: [u8; 32],
    pub expires_at: i64,
}

pub fn nonce() -> [u8; 32] {
    let mut n = [0; 32];
    OsRng.fill_bytes(&mut n);
    n
}
fn lp(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}
fn body_bytes(body: &RepairBody) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match body {
        RepairBody::Probe => out.push(0),
        RepairBody::Offer { bundle } => {
            out.push(1);
            lp(&mut out, &serde_json::to_vec(bundle)?);
        }
        RepairBody::Challenge { offer_hash, bundle } => {
            out.push(2);
            out.extend_from_slice(offer_hash);
            lp(&mut out, &serde_json::to_vec(bundle)?);
        }
        RepairBody::Commit {
            offer,
            challenge,
            ephemeral,
            otpk_id,
            pq_ciphertext,
            transcript,
            confirmation,
            ratchet_init,
        } => {
            out.push(3);
            lp(&mut out, &serde_json::to_vec(offer)?);
            lp(&mut out, &serde_json::to_vec(challenge)?);
            out.extend_from_slice(ephemeral);
            out.push(u8::from(otpk_id.is_some()));
            out.extend_from_slice(&otpk_id.unwrap_or(0).to_be_bytes());
            out.push(u8::from(pq_ciphertext.is_some()));
            lp(&mut out, pq_ciphertext.as_deref().unwrap_or_default());
            out.extend_from_slice(transcript);
            out.extend_from_slice(confirmation);
            lp(&mut out, &serde_json::to_vec(ratchet_init)?);
        }
        RepairBody::Ack {
            commit_hash,
            transcript,
            confirmation,
        } => {
            out.push(4);
            out.extend_from_slice(commit_hash);
            out.extend_from_slice(transcript);
            out.extend_from_slice(confirmation);
        }
        RepairBody::Status { commit_hash } => {
            out.push(5);
            out.extend_from_slice(commit_hash);
        }
        RepairBody::StatusResult {
            query_nonce,
            commit_hash,
            transcript,
            confirmation,
        } => {
            out.push(6);
            out.extend_from_slice(query_nonce);
            out.extend_from_slice(commit_hash);
            out.push(u8::from(transcript.is_some()));
            if let Some(tag) = transcript {
                out.extend_from_slice(tag);
            }
            out.push(u8::from(confirmation.is_some()));
            if let Some(mac) = confirmation {
                out.extend_from_slice(mac);
            }
        }
        RepairBody::Unavailable => out.push(7),
    }
    Ok(out)
}

impl RepairFrame {
    #[cfg(test)]
    pub(crate) fn sign_legacy_fixture(&mut self, key: &Keypair, version: u32) {
        assert!((1..=2).contains(&version));
        self.ver = version;
        self.cause = RepairCause::StateLoss;
        self.signature = key.sign(&self.signing_bytes().unwrap()).unwrap();
    }
    pub fn new(context: RepairContext, body: RepairBody, key: &Keypair) -> Result<Self> {
        let RepairContext {
            cause,
            recipient,
            old_commitment,
            generation,
            nonce_a,
            nonce_b,
            expires_at,
        } = context;
        let mut frame = Self {
            ver: 3,
            cause,
            sender: key.public().to_peer_id().to_bytes(),
            recipient,
            old_commitment,
            generation,
            nonce_a,
            nonce_b,
            expires_at,
            body,
            signature: vec![],
        };
        frame.signature = key.sign(&frame.signing_bytes()?)?;
        ensure!(
            serde_json::to_vec(&frame)?.len() <= MAX_FRAME,
            "repair frame too large"
        );
        Ok(frame)
    }
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            (1..=3).contains(&self.ver)
                && (self.ver == 3 || self.cause == RepairCause::StateLoss)
                && self.generation > 0
                && self.generation <= i64::MAX as u64
                && self.nonce_a != [0; 32]
                && self.old_commitment != [0; 32],
            "invalid repair header"
        );
        ensure!(self.sender != self.recipient, "repair cannot target self");
        PeerId::from_bytes(&self.sender)?;
        PeerId::from_bytes(&self.recipient)?;
        if matches!(
            self.body,
            RepairBody::Challenge { .. } | RepairBody::Commit { .. } | RepairBody::Ack { .. }
        ) {
            ensure!(self.nonce_b != [0; 32], "missing repair challenge");
        }
        let mut out = if self.ver == 3 {
            b"ME55-session-repair-v3".to_vec()
        } else if self.ver == 2 {
            b"ME55-session-repair-v2".to_vec()
        } else {
            b"ME55-session-repair-v1".to_vec()
        };
        out.extend_from_slice(&self.ver.to_be_bytes());
        if self.ver == 3 {
            out.push(match self.cause {
                RepairCause::StateLoss => 0,
                RepairCause::PolicyUpgrade => 1,
            });
        }
        lp(&mut out, &self.sender);
        lp(&mut out, &self.recipient);
        out.extend_from_slice(&self.old_commitment);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.nonce_a);
        out.extend_from_slice(&self.nonce_b);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        lp(&mut out, &body_bytes(&self.body)?);
        Ok(out)
    }
    pub fn verify(&self, peer: &[u8], me: &[u8], now: i64, require_live: bool) -> Result<()> {
        ensure!(
            self.sender == peer && self.recipient == me,
            "repair identity/Noise binding mismatch"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_FRAME,
            "repair frame too large"
        );
        if require_live {
            ensure!(
                self.expires_at > now && self.expires_at <= now.saturating_add(LIFETIME),
                "repair expired"
            );
        }
        let key = extract_inline_pubkey(&PeerId::from_bytes(peer)?)?;
        ensure!(
            self.signature.len() == 64 && key.verify(&self.signing_bytes()?, &self.signature),
            "invalid repair signature"
        );
        Ok(())
    }
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(self)?).into())
    }
    pub fn matches_exchange(&self, other: &Self) -> bool {
        self.cause == other.cause
            && self.old_commitment == other.old_commitment
            && self.generation == other.generation
            && self.nonce_a == other.nonce_a
    }
}

pub fn transcript(
    offer: &[u8],
    challenge: &[u8],
    ephemeral: &[u8; 32],
    otpk: Option<i64>,
    pq: Option<&[u8]>,
) -> [u8; 32] {
    let mut bytes = b"ME55-session-repair-v1".to_vec();
    lp(&mut bytes, offer);
    lp(&mut bytes, challenge);
    bytes.extend_from_slice(ephemeral);
    bytes.push(u8::from(otpk.is_some()));
    bytes.extend_from_slice(&otpk.unwrap_or(0).to_be_bytes());
    bytes.push(u8::from(pq.is_some()));
    lp(&mut bytes, pq.unwrap_or_default());
    Sha256::digest(bytes).into()
}

// The repair-only bundle encoding avoids JSON's 3–4 bytes per PQ key byte.
// Existing prekey protocol/at-rest layouts are unchanged. All lengths bounded.
mod bundle_wire {
    use super::*;
    use serde::{Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        bundle: &PrekeyResponse,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut out = Vec::new();
        out.extend_from_slice(&bundle.x25519_public);
        out.extend_from_slice(&bundle.signature);
        out.extend_from_slice(&bundle.suites.to_be_bytes());
        out.push(
            u8::from(bundle.capability_sig.is_some())
                | (u8::from(bundle.otpk.is_some()) << 1)
                | (u8::from(bundle.pq_prekey.is_some()) << 2)
                | (u8::from(bundle.prekey.is_some()) << 3),
        );
        if let Some(sig) = bundle.capability_sig {
            out.extend_from_slice(&sig);
        }
        if let Some(otpk) = &bundle.otpk {
            out.extend_from_slice(&otpk.id.to_be_bytes());
            out.extend_from_slice(&otpk.x25519_public);
            out.extend_from_slice(&otpk.signature);
        }
        if let Some(pq) = &bundle.pq_prekey {
            out.extend_from_slice(&(pq.ek.len() as u32).to_be_bytes());
            out.extend_from_slice(&pq.ek);
            out.extend_from_slice(&pq.signature);
        }
        if let Some(reference) = &bundle.prekey {
            out.extend_from_slice(&reference.locator.generation.to_be_bytes());
            out.extend_from_slice(&reference.locator.issued_at.to_be_bytes());
            out.extend_from_slice(&reference.locator.send_until.to_be_bytes());
            out.extend_from_slice(&reference.signature);
        }
        hex::encode(out).serialize(s)
    }
    fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
        ensure!(input.len() >= N, "truncated repair bundle");
        let (head, tail) = input.split_at(N);
        *input = tail;
        Ok(head.try_into()?)
    }
    fn decode(bytes: &[u8]) -> Result<PrekeyResponse> {
        let mut input = bytes;
        let x25519_public = take(&mut input)?;
        let signature = take(&mut input)?;
        let suites = u32::from_be_bytes(take(&mut input)?);
        let [flags] = take(&mut input)?;
        ensure!(flags & !15 == 0, "invalid repair bundle flags");
        let capability_sig = if flags & 1 != 0 {
            Some(take(&mut input)?)
        } else {
            None
        };
        let otpk = if flags & 2 != 0 {
            Some(crate::network::OneTimePrekey {
                id: i64::from_be_bytes(take(&mut input)?),
                x25519_public: take(&mut input)?,
                signature: take(&mut input)?,
            })
        } else {
            None
        };
        let pq_prekey = if flags & 4 != 0 {
            let len = u32::from_be_bytes(take(&mut input)?) as usize;
            ensure!(
                len <= 2048 && input.len() >= len,
                "invalid repair PQ key size"
            );
            let (ek, rest) = input.split_at(len);
            input = rest;
            Some(crate::network::MlKemPrekey {
                ek: ek.to_vec(),
                signature: take(&mut input)?,
            })
        } else {
            None
        };
        let prekey = if flags & 8 != 0 {
            Some(crate::protocol::prekey::SignedPrekeyRef {
                locator: crate::protocol::prekey::PrekeyLocator {
                    generation: u64::from_be_bytes(take(&mut input)?),
                    public: x25519_public,
                    issued_at: i64::from_be_bytes(take(&mut input)?),
                    send_until: i64::from_be_bytes(take(&mut input)?),
                },
                signature: take(&mut input)?,
            })
        } else {
            None
        };
        ensure!(input.is_empty(), "trailing repair bundle bytes");
        Ok(PrekeyResponse {
            prekey,
            x25519_public,
            signature,
            suites,
            capability_sig,
            otpk,
            pq_prekey,
        })
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<PrekeyResponse, D::Error> {
        let text = String::deserialize(d)?;
        if text.len() > 8192 {
            return Err(serde::de::Error::custom("repair bundle too large"));
        }
        let bytes = hex::decode(text).map_err(serde::de::Error::custom)?;
        decode(&bytes).map_err(serde::de::Error::custom)
    }
}
