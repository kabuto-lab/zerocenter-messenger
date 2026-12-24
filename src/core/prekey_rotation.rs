//! P07 receive selection; automatic rotation is enabled only after all paths work.
use super::*;
use crate::protocol::prekey::{CLOCK_SKEW, MAX_ENVELOPE_LIFETIME};
use anyhow::ensure;

impl P2PNode {
    pub(super) fn verify_envelope_sender(&self, message: &ProtocolMessage) -> Result<PeerId> {
        self.verify_envelope_author(message).map(|(peer, _)| peer)
    }
    /// The sender, and whether it signed the envelope (deniable ones it did not).
    pub(super) fn verify_envelope_author(
        &self,
        message: &ProtocolMessage,
    ) -> Result<(PeerId, bool)> {
        let now = unix_seconds_now();
        ensure!(
            message.ttl > 0
                && message.ttl <= MAX_ENVELOPE_LIFETIME
                && message.timestamp >= 0
                && message.timestamp <= now.saturating_add(CLOCK_SKEW)
                && message.timestamp.checked_add(message.ttl).is_some(),
            "invalid envelope lifetime"
        );
        if !message.is_sealed() {
            return Ok((message.verify()?, true));
        }
        ensure!(
            message.sealed_sender.len() <= 32 + 512 + 16,
            "sender certificate too large"
        );
        match message.ver {
            2 => {
                let selector = message
                    .recipient_prekey
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing sealed prekey selector"))?;
                let secret = self.identity.secret_for_locator(selector, now)?;
                Ok(message.verify_sealed_author(secret)?)
            }
            1 => {
                for secret in self.identity.legacy_unseal_secrets(now) {
                    if let Ok(author) = message.verify_sealed_author(secret) {
                        return Ok(author);
                    }
                }
                anyhow::bail!("legacy sealed certificate has no valid retained key")
            }
            _ => anyhow::bail!("unsupported envelope version"),
        }
    }
    pub(super) fn check_payload_metadata(
        &self,
        message: &ProtocolMessage,
        payload: &EncryptedPayload,
    ) -> Result<()> {
        ensure!(
            message.ver == payload.ad_ver,
            "envelope/DR AD version mismatch"
        );
        if payload.ad_ver == 2 {
            ensure!(
                payload.authored_at == Some(message.timestamp)
                    && payload.recipient_prekey == message.recipient_prekey,
                "envelope/DR metadata mismatch"
            );
            // Shape validation also rejects fields transplanted onto a steady-state packet.
            payload.associated_data_v2(&[], message.timestamp.saturating_add(message.ttl))?;
        } else {
            ensure!(
                payload.authored_at.is_none()
                    && payload.recipient_prekey.is_none()
                    && payload.x3dh_identity.is_none()
                    && payload.x3dh_responder.is_none(),
                "legacy payload carries unauthenticated v2 fields"
            );
            ensure!(
                payload.x3dh_eph.is_none(),
                "legacy bootstrap requires explicit resend"
            );
        }
        Ok(())
    }
    pub(super) fn hello_operands(
        &self,
        peer: PeerId,
        payload: &EncryptedPayload,
        expires_at: i64,
    ) -> Result<(x25519_dalek::StaticSecret, X25519Pub)> {
        ensure!(
            payload.ad_ver == 2 && payload.x3dh_eph.is_some(),
            "unsupported bootstrap version"
        );
        let timestamp = payload
            .authored_at
            .ok_or_else(|| anyhow::anyhow!("missing bootstrap timestamp"))?;
        let initiator = payload
            .x3dh_identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing initiator operand"))?;
        let responder = payload
            .x3dh_responder
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing responder selector"))?;
        initiator.verify(&peer, timestamp)?;
        responder.valid_for_send(timestamp)?;
        ensure!(
            payload.recipient_prekey == Some(*responder)
                && expires_at <= timestamp.saturating_add(MAX_ENVELOPE_LIFETIME)
                && expires_at <= responder.send_until.saturating_add(MAX_ENVELOPE_LIFETIME),
            "invalid bootstrap lifetime/selector"
        );
        crate::crypto::session_repair::validate_public(
            payload.x3dh_eph.as_ref().expect("checked"),
        )?;
        let secret = self
            .identity
            .secret_for_locator(responder, unix_seconds_now())?;
        Ok((
            x25519_dalek::StaticSecret::from(secret.to_bytes()),
            X25519Pub::from(initiator.locator.public),
        ))
    }
}
