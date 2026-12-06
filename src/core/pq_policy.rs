//! P08 shared decisions. Cache capability is not evidence about an old DR.
use super::*;
use zeroize::Zeroizing;
type EncapsulatedPq = (Vec<u8>, Zeroizing<[u8; 32]>);

#[derive(Debug, thiserror::Error)]
pub(super) enum PqPolicyError {
    #[error("pq_required")]
    Required,
    #[error("pq_encapsulation_failed")]
    EncapsulationFailed,
    #[error("pq_invalid_ciphertext")]
    InvalidCiphertext,
    #[error("pq_session_upgrade_required")]
    SessionUpgradeRequired,
}
impl PqPolicyError {
    pub(super) fn code(&self) -> &'static str {
        match self {
            Self::Required => "pq_required",
            Self::EncapsulationFailed => "pq_encapsulation_failed",
            Self::InvalidCiphertext => "pq_invalid_ciphertext",
            Self::SessionUpgradeRequired => "pq_session_upgrade_required",
        }
    }
}
impl P2PNode {
    pub(super) fn requires_hybrid(&self, peer: PeerId) -> Result<bool> {
        Ok(self.config.pq_mandatory
            || self
                .message_store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing policy store"))?
                .peer_requires_pq(&peer.to_bytes())?)
    }
    pub(super) fn check_session_suite(&self, peer: PeerId, suite: Suite) -> Result<()> {
        if suite != Suite::HybridX25519MlKem768 && self.requires_hybrid(peer)? {
            return Err(PqPolicyError::SessionUpgradeRequired.into());
        }
        Ok(())
    }
    pub(super) fn encapsulate_checked_bundle(
        &self,
        peer: PeerId,
        bundle: &PrekeyResponse,
    ) -> Result<Option<EncapsulatedPq>> {
        match &bundle.pq_prekey {
            Some(pq) => {
                #[cfg(test)]
                if self.force_pq_encapsulation_failure {
                    return Err(PqPolicyError::EncapsulationFailed.into());
                }
                let (ct, ss) =
                    x3dh::pq_encapsulate(&pq.ek).map_err(|_| PqPolicyError::EncapsulationFailed)?;
                Ok(Some((ct, Zeroizing::new(ss))))
            }
            None if self.requires_hybrid(peer)? => Err(PqPolicyError::Required.into()),
            None => Ok(None),
        }
    }
    pub(super) fn begin_policy_upgrade_if_required(&mut self, peer: PeerId) -> Result<bool> {
        let Some(state) = self.sessions.get(&peer) else {
            return Ok(false);
        };
        if self
            .check_session_suite(peer, state.establishment_suite())
            .is_ok()
        {
            return Ok(false);
        }
        if self.config.pq_mandatory {
            self.start_session_repair(peer)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
#[path = "pq_policy_tests.rs"]
mod tests;
