//! P07 envelope and DR AD binding. V1 constructors remain for immutable legacy wire.
use super::*;
use crate::protocol::prekey::{PrekeyLocator, CLOCK_SKEW, MAX_ENVELOPE_LIFETIME};

pub struct EnvelopeV2 {
    pub recipient: Vec<u8>,
    pub recipient_prekey: Option<PrekeyLocator>,
    pub expires_at: i64,
    pub timestamp: i64,
    pub deniable: bool,
}

impl ProtocolMessage {
    pub fn new_v2_expiring(
        context: EnvelopeV2,
        payload: Vec<u8>,
        key: &Keypair,
    ) -> Result<Self, ProtocolError> {
        PeerId::from_bytes(&context.recipient)
            .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;
        let sender = key.public().to_peer_id().to_bytes();
        let now = context.timestamp;
        let mut msg = Self {
            ver: 2,
            recipient_prekey: context.recipient_prekey,
            to: context.recipient,
            from: Vec::new(),
            sealed_sender: Vec::new(),
            payload,
            timestamp: now,
            ttl: context.expires_at.saturating_sub(now),
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };
        msg.validate_v2_time()?;
        if let Some(locator) = &msg.recipient_prekey {
            locator
                .valid_for_send(now)
                .map_err(|_| ProtocolError::InvalidMetadata("expired/future sealed prekey"))?;
            let sig = if context.deniable {
                Vec::new()
            } else {
                key.sign(&msg.signing_bytes_v2(true, &sender))
                    .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?
            };
            let mut cert = Vec::new();
            push_bytes(&mut cert, &sender);
            push_bytes(&mut cert, &sig);
            msg.sealed_sender =
                crate::crypto::sealed_v2::seal(&locator.public, &cert, &msg.sealed_ad_v2()?)
                    .map_err(|e| ProtocolError::SealDecryptFailed(e.to_string()))?;
        } else {
            msg.from = sender;
            if !context.deniable {
                msg.signature = key
                    .sign(&msg.signing_bytes_v2(false, &msg.from))
                    .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;
            }
        }
        Ok(msg)
    }
    pub(super) fn validate_v2_time(&self) -> Result<(), ProtocolError> {
        if self.ttl <= 0
            || self.ttl > MAX_ENVELOPE_LIFETIME
            || self.timestamp < 0
            || self.timestamp > current_timestamp().saturating_add(CLOCK_SKEW)
            || self.timestamp.checked_add(self.ttl).is_none()
        {
            return Err(ProtocolError::InvalidMetadata("invalid envelope lifetime"));
        }
        if let Some(locator) = &self.recipient_prekey {
            locator
                .valid_for_send(self.timestamp)
                .map_err(|_| ProtocolError::InvalidMetadata("invalid envelope prekey issuance"))?;
            if self.timestamp + self.ttl > locator.send_until.saturating_add(MAX_ENVELOPE_LIFETIME)
            {
                return Err(ProtocolError::InvalidMetadata(
                    "envelope outlives prekey grace",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn validate_version(&self) -> Result<(), ProtocolError> {
        match self.ver {
            1 if self.recipient_prekey.is_none() => Ok(()),
            2 => {
                self.validate_v2_time()?;
                if self.is_sealed() != self.recipient_prekey.is_some() {
                    return Err(ProtocolError::InvalidMetadata("sealed selector mismatch"));
                }
                Ok(())
            }
            _ => Err(ProtocolError::InvalidMetadata(
                "unsupported envelope version/selector",
            )),
        }
    }
    pub(super) fn sealed_ad_v2(&self) -> Result<Vec<u8>, ProtocolError> {
        let locator = self
            .recipient_prekey
            .as_ref()
            .ok_or(ProtocolError::InvalidMetadata("missing sealed selector"))?;
        let mut ad = b"ME55-sealed-selector-ad-v2".to_vec();
        push_bytes(&mut ad, &self.to);
        push_bytes(&mut ad, &locator.canonical());
        Ok(ad)
    }
    pub(super) fn signing_bytes_v2(&self, sealed: bool, sender: &[u8]) -> Vec<u8> {
        let mut bytes = if sealed {
            b"ME55-sealed-dm-v2".to_vec()
        } else {
            b"ME55-dm-v2".to_vec()
        };
        bytes.push(self.ver);
        push_bytes(&mut bytes, &self.to);
        push_bytes(&mut bytes, sender);
        push_bytes(&mut bytes, &self.payload);
        bytes.extend_from_slice(&self.timestamp.to_be_bytes());
        bytes.extend_from_slice(&self.ttl.to_be_bytes());
        bytes.push(self.msg_type as u8);
        bytes.push(u8::from(self.recipient_prekey.is_some()));
        if let Some(locator) = &self.recipient_prekey {
            push_bytes(&mut bytes, &locator.canonical());
        }
        bytes
    }
}

impl EncryptedPayload {
    /// V2 binds expiry, content kind, seal selector and both hello operands,
    /// including in deniable mode. The unchanged DR adds its own header AD.
    pub fn associated_data_v2(
        &self,
        base: &[u8],
        expires_at: i64,
    ) -> Result<Vec<u8>, ProtocolError> {
        if self.ad_ver != 2 {
            return Err(ProtocolError::InvalidMetadata("unsupported DR AD version"));
        }
        let mut out = b"ME55-dm-ad-v2".to_vec();
        push_bytes(&mut out, base);
        out.extend_from_slice(
            &self
                .authored_at
                .ok_or(ProtocolError::InvalidMetadata(
                    "missing authenticated timestamp",
                ))?
                .to_be_bytes(),
        );
        out.extend_from_slice(&expires_at.to_be_bytes());
        out.push(self.kind);
        out.push(u8::from(self.recipient_prekey.is_some()));
        if let Some(locator) = &self.recipient_prekey {
            push_bytes(&mut out, &locator.canonical());
        }
        out.push(u8::from(self.x3dh_eph.is_some()));
        match (&self.x3dh_eph, &self.x3dh_identity, &self.x3dh_responder) {
            (Some(eph), Some(identity), Some(responder)) => {
                out.extend_from_slice(b"ME55-x3dh-hello-ad-v2");
                out.extend_from_slice(eph);
                push_bytes(&mut out, &identity.locator.canonical());
                out.extend_from_slice(&identity.signature);
                push_bytes(&mut out, &responder.canonical());
                out.push(u8::from(self.otpk_id.is_some()));
                out.extend_from_slice(&self.otpk_id.unwrap_or(0).to_be_bytes());
                out.push(u8::from(self.ml_kem_ct.is_some()));
                push_bytes(&mut out, self.ml_kem_ct.as_deref().unwrap_or_default());
            }
            (None, None, None) => {
                if self.otpk_id.is_some() || self.ml_kem_ct.is_some() {
                    return Err(ProtocolError::InvalidMetadata(
                        "establishment fields without hello",
                    ));
                }
            }
            _ => return Err(ProtocolError::InvalidMetadata("incomplete hello operands")),
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::identity::Identity;
    use crate::protocol::prekey::{SignedPrekeyRef, PREKEY_PERIOD};

    #[test]
    fn v2_sealed_and_direct_signatures_bind_every_metadata_field_and_version() {
        let sender = Identity::generate();
        let receiver = Identity::generate();
        for sealed in [false, true] {
            for deniable in [false, true] {
                let timestamp = current_timestamp();
                let message = ProtocolMessage::new_v2_expiring(
                    EnvelopeV2 {
                        recipient: receiver.peer_id().to_bytes(),
                        recipient_prekey: sealed.then(|| receiver.prekey_locator()),
                        timestamp,
                        expires_at: timestamp + 600,
                        deniable,
                    },
                    b"opaque DR wire".to_vec(),
                    sender.keypair(),
                )
                .unwrap();
                let verify = |m: &ProtocolMessage| {
                    if sealed {
                        m.verify_sealed(receiver.x25519_secret())
                    } else {
                        m.verify()
                    }
                };
                assert_eq!(verify(&message).unwrap(), sender.peer_id());
                let roundtrip = ProtocolMessage::from_bytes(&message.to_bytes().unwrap()).unwrap();
                assert_eq!(roundtrip.to_bytes().unwrap(), message.to_bytes().unwrap());
                for field in 0..6 {
                    let mut forged = message.clone();
                    match field {
                        0 => forged.ver = 1,
                        1 => forged.ttl -= 1,
                        2 => forged.timestamp -= 1,
                        3 => forged.to = sender.peer_id().to_bytes(),
                        4 => forged.payload.push(1),
                        _ => forged.msg_type = MessageType::Group,
                    }
                    // Deniable identity claims get authentication only from DR AD.
                    if !deniable || (sealed && (field == 0 || field == 3)) {
                        assert!(verify(&forged).is_err(), "sealed={sealed},field={field}");
                    }
                }
            }
        }
    }

    #[test]
    fn final_send_second_full_lifetime_and_invalid_selectors() {
        let sender = Identity::generate();
        let receiver = Identity::generate();
        let at = current_timestamp();
        let mut locator = receiver.prekey_locator();
        locator.issued_at = at - PREKEY_PERIOD;
        locator.send_until = at;
        let proof = SignedPrekeyRef::new(locator, receiver.keypair()).unwrap();
        proof.verify(&receiver.peer_id(), at).unwrap();
        assert!(proof.verify(&receiver.peer_id(), at + 1).is_err());
        assert!(proof
            .verify(&receiver.peer_id(), locator.issued_at - CLOCK_SKEW - 1)
            .is_err());
        let make = |loc, time, expiry| {
            ProtocolMessage::new_v2_expiring(
                EnvelopeV2 {
                    recipient: receiver.peer_id().to_bytes(),
                    recipient_prekey: Some(loc),
                    timestamp: time,
                    expires_at: expiry,
                    deniable: false,
                },
                vec![1],
                sender.keypair(),
            )
        };
        let edge = make(locator, at, at + MAX_ENVELOPE_LIFETIME).unwrap();
        assert_eq!(
            edge.verify_sealed(receiver.x25519_secret()).unwrap(),
            sender.peer_id()
        );
        for (time, expiry) in [
            (at, at),
            (at, at + MAX_ENVELOPE_LIFETIME + 1),
            (at + 1, at + 2),
            (at + CLOCK_SKEW + 1, at + CLOCK_SKEW + 2),
            (i64::MAX, i64::MAX),
        ] {
            assert!(make(locator, time, expiry).is_err());
        }
        for kind in 0..4 {
            let mut invalid = locator;
            match kind {
                0 => invalid.public = [0; 32],
                1 => {
                    invalid.public = {
                        let mut b = [0; 32];
                        b[0] = 1;
                        b
                    }
                }
                2 => invalid.generation = u64::MAX,
                _ => invalid.send_until += 1,
            }
            assert!(make(invalid, at, at + 600).is_err());
        }
        let mut wrong = proof;
        wrong.signature[0] ^= 1;
        assert!(wrong.verify(&receiver.peer_id(), at).is_err());
    }

    #[test]
    fn legacy_default_serialization_has_no_new_fields() {
        let bytes = br#"{"dh":[1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],"pn":0,"n":0,"ct":[2]}"#;
        let payload = EncryptedPayload::from_bytes(bytes).unwrap();
        assert_eq!(payload.ad_ver, 1);
        assert_eq!(payload.to_bytes().unwrap(), bytes);
        assert!(payload.associated_data_v2(b"ad", 1).is_err());
    }
}
