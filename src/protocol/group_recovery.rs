//! Signed recovery correlation. Chain secrets only travel inside pairwise DR.
use super::{message::extract_inline_pubkey, GroupControl, GroupId};
use anyhow::{ensure, Result};
use libp2p::{identity::Keypair, PeerId};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const REQUEST_DOMAIN: &[u8] = b"ME55-group-recovery-v1";
pub const RESPONSE_DOMAIN: &[u8] = b"ME55-group-recovery-response-v1";
pub const REQUEST_LIFETIME: i64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryNeed {
    Roster {
        known_epoch: Option<u64>,
    },
    Key {
        epoch: u64,
        sender: Vec<u8>,
        generation: u64,
        verify_pub: [u8; 32],
        index: u32,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryRequest {
    pub ver: u32,
    pub group_id: GroupId,
    pub requester: Vec<u8>,
    pub responder: Vec<u8>,
    pub need: RecoveryNeed,
    pub nonce: [u8; 32],
    pub expires_at: i64,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecoveryStatus {
    Queued {
        nonce: [u8; 32],
    },
    FounderHint {
        nonce: [u8; 32],
        proof: Box<GroupControl>,
    },
    Unavailable {
        nonce: [u8; 32],
        reason: RecoveryFailure,
        available_index: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryFailure {
    NotAuthorized,
    StateUnavailable,
    HistoryKeyUnavailable,
    Busy,
}

// Deliberately no Debug: inner control may contain chain secrets.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryResponse {
    pub ver: u32,
    pub nonce: [u8; 32],
    pub group_id: GroupId,
    pub epoch: u64,
    pub sender: Vec<u8>,
    pub recipient: Vec<u8>,
    pub expires_at: i64,
    pub control: Vec<u8>,
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for RecoveryResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryResponse")
            .field("ver", &self.ver)
            .finish_non_exhaustive()
    }
}

fn lp(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn verify(pid: &[u8], bytes: &[u8], sig: &[u8]) -> Result<()> {
    let peer = PeerId::from_bytes(pid)?;
    ensure!(
        sig.len() == 64 && extract_inline_pubkey(&peer)?.verify(bytes, sig),
        "invalid recovery signature"
    );
    Ok(())
}

fn valid_expiry(expires: i64, now: i64) -> Result<()> {
    ensure!(
        expires > now && expires <= now.saturating_add(REQUEST_LIFETIME),
        "invalid recovery expiry"
    );
    Ok(())
}

impl RecoveryRequest {
    pub fn new(
        group_id: GroupId,
        responder: Vec<u8>,
        need: RecoveryNeed,
        key: &Keypair,
        now: i64,
    ) -> Result<Self> {
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        let mut request = Self {
            ver: 1,
            group_id,
            requester: key.public().to_peer_id().to_bytes(),
            responder,
            need,
            nonce,
            expires_at: now + REQUEST_LIFETIME,
            signature: vec![],
        };
        request.signature = key.sign(&request.signing_bytes()?)?;
        Ok(request)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.ver == 1 && self.nonce != [0; 32],
            "invalid recovery request version/nonce"
        );
        PeerId::from_bytes(&self.requester)?;
        PeerId::from_bytes(&self.responder)?;
        let mut out = REQUEST_DOMAIN.to_vec();
        out.extend_from_slice(&self.ver.to_be_bytes());
        out.extend_from_slice(&self.group_id);
        lp(&mut out, &self.requester);
        lp(&mut out, &self.responder);
        match &self.need {
            RecoveryNeed::Roster { known_epoch } => {
                out.push(0);
                out.push(u8::from(known_epoch.is_some()));
                out.extend_from_slice(&known_epoch.unwrap_or(0).to_be_bytes());
            }
            RecoveryNeed::Key {
                epoch,
                sender,
                generation,
                verify_pub,
                index,
            } => {
                PeerId::from_bytes(sender)?;
                out.push(1);
                out.extend_from_slice(&epoch.to_be_bytes());
                lp(&mut out, sender);
                out.extend_from_slice(&generation.to_be_bytes());
                out.extend_from_slice(verify_pub);
                out.extend_from_slice(&index.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    pub fn verify(&self, transport: &[u8], me: &[u8], now: i64) -> Result<()> {
        ensure!(
            self.requester == transport && self.responder == me,
            "recovery peer binding mismatch"
        );
        valid_expiry(self.expires_at, now)?;
        verify(&self.requester, &self.signing_bytes()?, &self.signature)
    }
}

impl RecoveryResponse {
    pub fn new(
        request: &RecoveryRequest,
        epoch: u64,
        ctrl: &GroupControl,
        key: &Keypair,
    ) -> Result<Self> {
        let mut response = Self {
            ver: 1,
            nonce: request.nonce,
            group_id: request.group_id,
            epoch,
            sender: key.public().to_peer_id().to_bytes(),
            recipient: request.requester.clone(),
            expires_at: request.expires_at,
            control: ctrl.to_bytes()?,
            signature: vec![],
        };
        response.signature = key.sign(&response.signing_bytes()?)?;
        Ok(response)
    }

    fn signing_bytes(&self) -> Result<Vec<u8>> {
        ensure!(
            self.ver == 1 && self.control.len() <= 256 * 1024 && self.nonce != [0; 32],
            "invalid recovery response bounds"
        );
        let mut out = RESPONSE_DOMAIN.to_vec();
        out.extend_from_slice(&self.ver.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.group_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        lp(&mut out, &self.sender);
        lp(&mut out, &self.recipient);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&Sha256::digest(&self.control));
        Ok(out)
    }

    pub fn verify(
        &self,
        request: &RecoveryRequest,
        sender: &[u8],
        me: &[u8],
        now: i64,
    ) -> Result<GroupControl> {
        valid_expiry(self.expires_at, now)?;
        ensure!(
            self.nonce == request.nonce
                && self.group_id == request.group_id
                && self.sender == sender
                && request.responder == sender
                && self.recipient == me
                && request.requester == me
                && self.expires_at == request.expires_at,
            "unsolicited recovery response"
        );
        verify(sender, &self.signing_bytes()?, &self.signature)?;
        let ctrl = GroupControl::from_bytes(&self.control)?;
        match (&request.need, &ctrl) {
            (
                RecoveryNeed::Roster { known_epoch },
                GroupControl::MembershipSnapshot {
                    group_id, epoch, ..
                },
            ) => {
                ensure!(
                    *group_id == self.group_id
                        && *epoch == self.epoch
                        && known_epoch.is_none_or(|e| *epoch >= e),
                    "wrong recovery roster"
                );
                ctrl.verify_snapshot(sender, me)?;
            }
            (
                RecoveryNeed::Key {
                    epoch,
                    sender: owner,
                    generation,
                    verify_pub,
                    index,
                },
                GroupControl::SenderKeyDistribution {
                    group_id, bundle, ..
                },
            ) => {
                let (e, g) = ctrl.verify_skd(sender)?;
                ensure!(
                    owner == sender
                        && *group_id == self.group_id
                        && *epoch == e
                        && e == self.epoch
                        && *generation == g
                        && *verify_pub == bundle.verify_pub
                        && bundle.index <= *index,
                    "wrong recovery chain/index"
                );
            }
            _ => anyhow::bail!("wrong recovery control kind"),
        }
        Ok(ctrl)
    }
}

/// A forwarded proof supplies a route, never installation authority.
pub fn founder_hint(proof: &GroupControl, group: &GroupId) -> Result<Vec<u8>> {
    let (gid, founder) = match proof {
        GroupControl::CreateGroup {
            group_id,
            founder_pid,
            members,
            name,
            ..
        } => {
            ensure!(
                members.len() <= 256 && name.len() <= 1024,
                "oversized founder hint"
            );
            proof.verify_signature()?;
            (group_id, founder_pid)
        }
        GroupControl::MembershipSnapshot {
            group_id,
            founder_pid,
            recipient_pid,
            ..
        } => {
            proof.verify_snapshot(founder_pid, recipient_pid)?;
            (group_id, founder_pid)
        }
        _ => anyhow::bail!("not a founder proof"),
    };
    ensure!(gid == group, "wrong founder proof group");
    Ok(founder.clone())
}

#[cfg(test)]
#[path = "group_recovery_tests.rs"]
mod tests;
