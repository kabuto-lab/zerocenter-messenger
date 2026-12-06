//! P07 authenticated prekey locations and fixed validity windows.
use anyhow::{ensure, Result};
use libp2p::{identity::Keypair, PeerId};
use serde::{Deserialize, Serialize};

pub const MAX_ENVELOPE_LIFETIME: i64 = 7 * 24 * 3600;
pub const PREKEY_PERIOD: i64 = 7 * 24 * 3600;
pub const CLOCK_SKEW: i64 = 120;

#[derive(Debug, thiserror::Error)]
pub enum PrekeySelectionError {
    #[error("invalid prekey locator")]
    InvalidLocator,
    #[error("unknown prekey generation")]
    UnknownGeneration,
    #[error("expired prekey")]
    Expired,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrekeyLocator {
    pub generation: u64,
    pub public: [u8; 32],
    pub issued_at: i64,
    pub send_until: i64,
}
impl PrekeyLocator {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.generation <= i64::MAX as u64
                && self.issued_at >= 0
                && self.issued_at.checked_add(PREKEY_PERIOD) == Some(self.send_until),
            "invalid prekey generation/lifetime"
        );
        crate::crypto::session_repair::validate_public(&self.public)
    }
    pub fn valid_for_send(&self, at: i64) -> Result<()> {
        self.validate()?;
        ensure!(
            at >= self.issued_at.saturating_sub(CLOCK_SKEW) && at <= self.send_until,
            "expired/future prekey"
        );
        Ok(())
    }
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = self.generation.to_be_bytes().to_vec();
        out.extend_from_slice(&self.public);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.send_until.to_be_bytes());
        out
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPrekeyRef {
    pub locator: PrekeyLocator,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl SignedPrekeyRef {
    pub fn new(locator: PrekeyLocator, key: &Keypair) -> Result<Self> {
        locator.validate()?;
        let signature = key
            .sign(&ref_signing_bytes(&locator))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 signature length"))?;
        Ok(Self { locator, signature })
    }
    pub fn verify(&self, peer: &PeerId, at: i64) -> Result<()> {
        self.locator.valid_for_send(at)?;
        ensure!(
            super::message::extract_inline_pubkey(peer)?
                .verify(&ref_signing_bytes(&self.locator), &self.signature),
            "invalid prekey reference signature"
        );
        Ok(())
    }
}
fn ref_signing_bytes(locator: &PrekeyLocator) -> Vec<u8> {
    let mut out = b"ME55-prekey-ref-v2".to_vec();
    out.extend_from_slice(&locator.canonical());
    out
}

pub fn capability_signing_bytes(bundle: &crate::network::PrekeyResponse) -> Result<Vec<u8>> {
    let reference = bundle
        .prekey
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing v2 prekey proof"))?;
    ensure!(
        reference.locator.public == bundle.x25519_public,
        "prekey proof public mismatch"
    );
    let mut out = b"ME55-prekey-cap-v2".to_vec();
    let locator = reference.locator.canonical();
    out.extend_from_slice(&(locator.len() as u32).to_be_bytes());
    out.extend_from_slice(&locator);
    out.extend_from_slice(&reference.signature);
    let fields = crate::core::identity::prekey_capability_signing_bytes(
        bundle.suites,
        &bundle.x25519_public,
        bundle.otpk.as_ref().map(|o| o.id),
        bundle.otpk.as_ref().map(|o| &o.x25519_public),
        bundle.pq_prekey.as_ref().map(|p| p.ek.as_slice()),
    );
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    out.extend_from_slice(&fields);
    Ok(out)
}
