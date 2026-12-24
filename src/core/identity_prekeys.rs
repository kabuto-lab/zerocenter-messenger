//! P07 fixed-window, bounded retained signed prekeys. Scheduler is wired last.
use super::*;
use crate::protocol::prekey::{
    PrekeyLocator, SignedPrekeyRef, MAX_ENVELOPE_LIFETIME, PREKEY_PERIOD,
};
use anyhow::{bail, ensure};
use zeroize::Zeroize;

pub const MAX_RETAINED_PREKEYS: usize = 8;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct PrekeyLifetime {
    pub issued_at: i64,
    pub send_until: i64,
    pub accept_until: i64,
}
impl PrekeyLifetime {
    pub(super) fn new(at: i64) -> Self {
        Self {
            issued_at: at,
            send_until: at.saturating_add(PREKEY_PERIOD),
            accept_until: at.saturating_add(PREKEY_PERIOD + MAX_ENVELOPE_LIFETIME),
        }
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            self.issued_at >= 0
                && self.issued_at.checked_add(PREKEY_PERIOD) == Some(self.send_until)
                && self.send_until.checked_add(MAX_ENVELOPE_LIFETIME) == Some(self.accept_until),
            "invalid prekey lifetime"
        );
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RetainedPrekeyFile {
    generation: u64,
    lifetime: PrekeyLifetime,
    secret: [u8; 32],
    public: [u8; 32],
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    signature: [u8; 64],
}
impl Drop for RetainedPrekeyFile {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[derive(Clone)]
pub(super) struct RetainedPrekey {
    generation: u64,
    pub(super) lifetime: PrekeyLifetime,
    pub(super) secret: X25519Secret,
    pub(super) public: X25519Public,
    signature: Signature,
}
impl RetainedPrekey {
    fn to_file(&self) -> RetainedPrekeyFile {
        RetainedPrekeyFile {
            generation: self.generation,
            lifetime: self.lifetime,
            secret: self.secret.to_bytes(),
            public: *self.public.as_bytes(),
            signature: self.signature.to_bytes(),
        }
    }
}

pub(super) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

impl Identity {
    #[cfg(test)]
    pub(crate) fn prekey_issued_at_fixture(&mut self, at: i64) {
        self.prekey_lifetime = PrekeyLifetime::new(at);
    }
    pub fn attest_prekey_bundle(&self, bundle: &mut crate::network::PrekeyResponse) -> Result<()> {
        self.prekey_locator().valid_for_send(now())?;
        ensure!(
            bundle.x25519_public == *self.x25519_public.as_bytes(),
            "cannot attest another prekey"
        );
        bundle.prekey = Some(self.signed_prekey_ref()?);
        bundle.capability_sig = Some(
            self.sign(&crate::protocol::prekey::capability_signing_bytes(bundle)?)
                .to_bytes(),
        );
        Ok(())
    }
    pub fn prekey_locator(&self) -> PrekeyLocator {
        PrekeyLocator {
            generation: self.x25519_gen,
            public: *self.x25519_public.as_bytes(),
            issued_at: self.prekey_lifetime.issued_at,
            send_until: self.prekey_lifetime.send_until,
        }
    }
    pub fn signed_prekey_ref(&self) -> Result<SignedPrekeyRef> {
        SignedPrekeyRef::new(self.prekey_locator(), self.keypair())
    }

    pub(super) fn load_prekey_ring(&mut self, file: &IdentityFile, at: i64) -> Result<()> {
        ensure!(
            file.prekey_format.unwrap_or(1) <= 2,
            "identity prekey format is newer than this client"
        );
        ensure!(
            self.x25519_gen <= i64::MAX as u64,
            "invalid prekey generation"
        );
        match (&file.prekey_lifetime, &file.retained_prekeys) {
            (Some(lifetime), Some(retained)) => {
                ensure!(
                    file.prev_x25519_private.is_none()
                        && file.prev_x25519_public.is_none()
                        && file.prev_x25519_signature.is_none(),
                    "mixed legacy/versioned prekey records"
                );
                ensure!(
                    file.prekey_format == Some(2),
                    "missing prekey format marker"
                );
                lifetime.validate()?;
                self.prekey_lifetime = *lifetime;
                ensure!(
                    retained.len() <= MAX_RETAINED_PREKEYS,
                    "retained prekey quota exceeded"
                );
                for key in retained {
                    key.lifetime.validate()?;
                    self.validate_key(&key.secret, &key.public, &key.signature)?;
                    ensure!(
                        key.generation < self.x25519_gen
                            && key.public != *self.x25519_public.as_bytes()
                            && !self
                                .retained_prekeys
                                .iter()
                                .any(|k| k.generation == key.generation
                                    || k.public.as_bytes() == &key.public),
                        "duplicate/conflicting retained prekey"
                    );
                    self.retained_prekeys.push(RetainedPrekey {
                        generation: key.generation,
                        lifetime: key.lifetime,
                        secret: X25519Secret::from(key.secret),
                        public: X25519Public::from(key.public),
                        signature: Signature::from_bytes(&key.signature),
                    });
                }
            }
            (None, None) => {
                ensure!(
                    file.prekey_format.is_none(),
                    "incomplete versioned prekey metadata"
                );
                // Legacy current remains the same key. A previous legacy key
                // can only decrypt already authored messages during fixed grace.
                self.prekey_lifetime = PrekeyLifetime::new(at);
                match (
                    file.prev_x25519_private,
                    file.prev_x25519_public,
                    file.prev_x25519_signature,
                ) {
                    (Some(secret), Some(public), Some(signature)) => {
                        self.validate_key(&secret, &public, &signature)?;
                        let generation = self.x25519_gen.checked_sub(1).ok_or_else(|| {
                            anyhow::anyhow!("legacy previous has no prior generation")
                        })?;
                        self.retained_prekeys.push(RetainedPrekey {
                            generation,
                            lifetime: PrekeyLifetime::new(at.saturating_sub(PREKEY_PERIOD)),
                            secret: X25519Secret::from(secret),
                            public: X25519Public::from(public),
                            signature: Signature::from_bytes(&signature),
                        });
                    }
                    (None, None, None) => {}
                    _ => bail!("partial legacy previous prekey"),
                }
            }
            _ => bail!("partial versioned prekey ring"),
        }
        self.retained_prekeys.sort_by_key(|k| k.generation);
        self.prune_prekeys_at(at);
        Ok(())
    }

    fn validate_key(
        &self,
        secret: &[u8; 32],
        public: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<()> {
        ensure!(
            X25519Public::from(&X25519Secret::from(*secret)).as_bytes() == public,
            "prekey public/private mismatch"
        );
        self.verifying_key
            .verify_strict(
                &prekey_signing_bytes(public),
                &Signature::from_bytes(signature),
            )
            .context("invalid signed prekey; refusing to replace identity")?;
        crate::crypto::session_repair::validate_public(public)
    }
    pub(super) fn retained_prekey_files(&self) -> Vec<RetainedPrekeyFile> {
        self.retained_prekeys
            .iter()
            .map(RetainedPrekey::to_file)
            .collect()
    }
    pub fn retained_prekey_count(&self) -> usize {
        self.retained_prekeys.len()
    }
    pub fn legacy_unseal_secrets(&self, at: i64) -> Vec<&X25519Secret> {
        let mut keys = Vec::new();
        if self.prekey_lifetime.accept_until >= at {
            keys.push(&self.x25519_secret);
        }
        keys.extend(
            self.retained_prekeys
                .iter()
                .filter(|k| k.lifetime.accept_until >= at)
                .map(|k| &k.secret),
        );
        keys
    }
    fn prune_prekeys_at(&mut self, at: i64) {
        self.retained_prekeys
            .retain(|k| k.lifetime.accept_until >= at);
    }
    pub fn secret_for_locator(
        &self,
        locator: &PrekeyLocator,
        at: i64,
    ) -> std::result::Result<&X25519Secret, crate::protocol::prekey::PrekeySelectionError> {
        use crate::protocol::prekey::PrekeySelectionError as E;
        locator.validate().map_err(|_| E::InvalidLocator)?;
        if self.prekey_locator() == *locator {
            if self.prekey_lifetime.accept_until < at {
                return Err(E::Expired);
            }
            return Ok(&self.x25519_secret);
        }
        let key = self
            .retained_prekeys
            .iter()
            .find(|k| {
                k.generation == locator.generation
                    && k.public.as_bytes() == &locator.public
                    && k.lifetime.issued_at == locator.issued_at
                    && k.lifetime.send_until == locator.send_until
            })
            .ok_or(E::UnknownGeneration)?;
        if key.lifetime.accept_until < at {
            return Err(E::Expired);
        }
        Ok(&key.secret)
    }
    pub fn rotation_due_at(&self, at: i64) -> bool {
        at >= self.prekey_lifetime.send_until
    }
    pub fn rotate_prekey_at(&mut self, at: i64) -> Result<()> {
        let lifetime = PrekeyLifetime::new(at);
        lifetime.validate()?;
        ensure!(
            at >= self.prekey_lifetime.issued_at,
            "clock moved before current prekey issuance"
        );
        let generation = self
            .x25519_gen
            .checked_add(1)
            .filter(|g| *g <= i64::MAX as u64)
            .ok_or_else(|| anyhow::anyhow!("prekey generation exhausted"))?;
        let retained_count = self
            .retained_prekeys
            .iter()
            .filter(|k| k.lifetime.accept_until >= at)
            .count();
        ensure!(
            retained_count + usize::from(self.prekey_lifetime.accept_until >= at)
                <= MAX_RETAINED_PREKEYS,
            "retained prekey quota exceeded"
        );
        let (secret, public, signature) = generate_signed_prekey(&self.signing_key);
        self.prune_prekeys_at(at);
        if self.prekey_lifetime.accept_until >= at {
            self.retained_prekeys.push(RetainedPrekey {
                generation: self.x25519_gen,
                lifetime: self.prekey_lifetime,
                secret: X25519Secret::from(self.x25519_secret.to_bytes()),
                public: self.x25519_public,
                signature: self.x25519_signature,
            });
        }
        self.x25519_secret = secret;
        self.x25519_public = public;
        self.x25519_signature = signature;
        self.x25519_gen = generation;
        self.prekey_lifetime = lifetime;
        Ok(())
    }
    /// The device we were copied from may have rotated since, and peers refuse a
    /// lower generation. Time in seconds is above any count of rotations, and
    /// above an earlier restore of the same copy. The old key stays for receipt.
    pub(super) fn renew_prekey_after_restore(&mut self, now: i64) -> Result<()> {
        let mut at = now;
        if (at..=at.saturating_add(crate::protocol::prekey::CLOCK_SKEW))
            .contains(&self.prekey_lifetime.issued_at)
        {
            at = self.prekey_lifetime.issued_at; // the other clock was slightly ahead
        }
        self.prune_prekeys_at(at);
        if self.retained_prekeys.len() >= MAX_RETAINED_PREKEYS {
            self.retained_prekeys.remove(0);
        }
        self.rotate_prekey_at(at)?;
        self.x25519_gen = self.x25519_gen.max(u64::try_from(at)?);
        Ok(())
    }
    pub fn rotate_and_save_at(&mut self, profile: &ProfileLock, at: i64) -> Result<()> {
        self.rotate_and_save_with(profile, at, |candidate, profile| candidate.save(profile))
    }
    /// Check at startup and periodically. Missed periods produce one key;
    /// deleting expired retained secrets also requires durable replacement.
    pub fn maintain_prekeys_at(&mut self, profile: &ProfileLock, at: i64) -> Result<bool> {
        if self.rotation_due_at(at) {
            self.rotate_and_save_at(profile, at)?;
            return Ok(true);
        }
        if self
            .retained_prekeys
            .iter()
            .all(|k| k.lifetime.accept_until >= at)
        {
            return Ok(false);
        }
        let mut candidate = self.clone();
        candidate.prune_prekeys_at(at);
        self.persist_prekey_candidate(candidate, profile, |candidate, profile| {
            candidate.save(profile)
        })?;
        Ok(true)
    }
    fn rotate_and_save_with(
        &mut self,
        profile: &ProfileLock,
        at: i64,
        save: impl FnOnce(&Self, &ProfileLock) -> Result<()>,
    ) -> Result<()> {
        let mut candidate = self.clone();
        candidate.rotate_prekey_at(at)?;
        self.persist_prekey_candidate(candidate, profile, save)
    }
    fn persist_prekey_candidate(
        &mut self,
        candidate: Self,
        profile: &ProfileLock,
        save: impl FnOnce(&Self, &ProfileLock) -> Result<()>,
    ) -> Result<()> {
        if let Err(error) = save(&candidate, profile) {
            // fsync can fail after atomic replacement. Reconcile RAM with the
            // complete committed file rather than using a stale prekey in RAM.
            let loaded = Self::load_with(profile, &HeldKey(self.seal.clone()), false)
                .context("rotation write failed; identity reload required")?;
            ensure!(
                loaded.peer_id() == self.peer_id(),
                "identity changed during rotation"
            );
            *self = loaded;
            return Err(error);
        }
        *self = candidate;
        Ok(())
    }
}

pub(super) fn validate_pq_pair(private: &[u8], public: &[u8]) -> Result<()> {
    use hmac::{digest::KeyInit, Hmac, Mac};
    use sha2::Sha256;
    use zeroize::Zeroizing;
    let (ct, secret) = crate::crypto::x3dh::pq_encapsulate(public)?;
    let secret = Zeroizing::new(secret);
    let decoded = Zeroizing::new(crate::crypto::x3dh::pq_decapsulate(private, &ct)?);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*secret).expect("HMAC key");
    mac.update(b"ME55-identity-pq-check-v1");
    let proof = mac.finalize().into_bytes();
    let mut check = <Hmac<Sha256> as KeyInit>::new_from_slice(&*decoded).expect("HMAC key");
    check.update(b"ME55-identity-pq-check-v1");
    check
        .verify_slice(&proof)
        .map_err(|_| anyhow::anyhow!("ML-KEM key pair mismatch; refusing replacement"))?;
    Ok(())
}

#[cfg(test)]
#[path = "identity_prekey_tests.rs"]
mod tests;
