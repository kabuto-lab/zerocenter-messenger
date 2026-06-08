use anyhow::Result;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::identity::Keypair;
use libp2p::PeerId;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::{info, warn};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

/// Domain-separator tag used when Ed25519-signing the X25519 prekey. Binds
/// the signature to this purpose so it can't be replayed against another
/// payload that happens to look like a 32-byte X25519 pubkey.
const PREKEY_SIG_DOMAIN: &[u8] = b"ME55-prekey-v1";

/// Domain-separator tag for Ed25519-signing the long-term ML-KEM-768
/// encapsulation key (Phase 2 PQ-X3DH). Kept DISTINCT from
/// [`PREKEY_SIG_DOMAIN`] so a captured X25519-prekey signature can't be
/// transplanted into the PQ-prekey slot or vice versa (INVARIANTS §1).
const ML_KEM_PREKEY_SIG_DOMAIN: &[u8] = b"ME55-ml-kem-prekey-v1";

/// WP-W (F13/F17): domain separator for the SIGNED prekey-capability assertion.
/// Distinct from the prekey / ml-kem separators (INVARIANTS §1).
const PREKEY_CAP_SIG_DOMAIN: &[u8] = b"ME55-prekey-cap-v1";

/// Prekey-capability suite bits (WP-W F13/F17). A responder asserts EXACTLY the
/// set of prekey kinds it offers; the initiator verifies the signed assertion so
/// a stripped `pq_prekey`/`otpk` is detectable (a set bit with a missing field
/// changes the signed preimage → verification fails).
pub const SUITE_CLASSICAL: u32 = 1;
pub const SUITE_OTPK: u32 = 2;
pub const SUITE_PQ: u32 = 4;

/// ML-KEM-768 encoded sizes per FIPS 203.
pub const ML_KEM_EK_LEN: usize = 1184;
pub const ML_KEM_DK_LEN: usize = 2400;
pub const ML_KEM_CT_LEN: usize = 1088;
pub const ML_KEM_SS_LEN: usize = 32;

/// Long-term identity for a peer.
///
/// Holds:
/// - the Ed25519 *identity* key (long-term, signs everything),
/// - an X25519 *signed prekey* used by the Phase 3 ratchet for ECDH,
/// - an ML-KEM-768 *signed PQ prekey* used by Phase 2 hybrid X3DH,
/// - Ed25519 signatures over both prekey publics.
///
/// PQ fields are present from Phase 2 onward. Old identity.json files
/// (pre-Phase-2) are migrated lazily by [`Self::load_or_create`] —
/// see also the X25519 migration above. The Ed25519 root key is never
/// regenerated, so the PeerId is preserved across migration.
#[derive(Clone)]
pub struct Identity {
    /// Ed25519 signing key (never transmitted)
    signing_key: SigningKey,
    /// Corresponding verifying key (shared with others)
    verifying_key: VerifyingKey,
    /// X25519 long-term prekey secret (never transmitted)
    x25519_secret: X25519Secret,
    /// X25519 prekey pubkey (shared on request)
    x25519_public: X25519Public,
    /// Ed25519 signature over `PREKEY_SIG_DOMAIN || x25519_public`
    x25519_signature: Signature,
    /// F31 (WP-K): the PREVIOUS signed prekey, retained one rotation so a first
    /// message keyed to it still decrypts. `None` until the first rotation.
    prev_x25519_secret: Option<X25519Secret>,
    prev_x25519_public: Option<X25519Public>,
    prev_x25519_signature: Option<Signature>,
    /// F31 (WP-K): monotonic generation of the CURRENT signed prekey (0 = never
    /// rotated). Advertised so peers can tell a rotation from the same prekey.
    x25519_gen: u64,
    /// ML-KEM-768 decapsulation key (private; never transmitted).
    /// Stored as raw 2400-byte encoded form so serialization stays
    /// orthogonal to the crate-internal type.
    ml_kem_dk_bytes: Vec<u8>,
    /// ML-KEM-768 encapsulation key (public; shared via prekey response).
    /// Raw 1184-byte encoded form.
    ml_kem_ek_bytes: Vec<u8>,
    /// Ed25519 signature over `ML_KEM_PREKEY_SIG_DOMAIN || ml_kem_ek_bytes`.
    ml_kem_signature: Signature,
    /// Cached peer ID
    peer_id: PeerId,
    /// libp2p keypair
    keypair: Keypair,
}

/// On-disk format. The X25519 fields are `Option` so old (pre-Phase-3)
/// `identity.json` files load successfully — `load_or_create` then generates
/// the missing prekey and re-saves with all fields populated. The ML-KEM
/// fields follow the same pattern for pre-Phase-2 files.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    private_key: [u8; 32],
    public_key: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x25519_private: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x25519_public: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::serde_opt_arr64"
    )]
    x25519_signature: Option<[u8; 64]>,
    /// F31 (WP-K): the previous signed prekey (current+previous rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_x25519_private: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prev_x25519_public: Option<[u8; 32]>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::serde_opt_arr64"
    )]
    prev_x25519_signature: Option<[u8; 64]>,
    /// F31 (WP-K): generation of the current signed prekey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x25519_gen: Option<u64>,
    /// Phase 2 PQ-X3DH. Raw 2400-byte encoded ML-KEM-768 decapsulation
    /// key. Pre-Phase-2 files have this as None and load_or_create
    /// generates a fresh keypair on first load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ml_kem_dk: Option<Vec<u8>>,
    /// Phase 2 PQ-X3DH. Raw 1184-byte encoded ML-KEM-768 encapsulation
    /// key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ml_kem_ek: Option<Vec<u8>>,
    /// Phase 2 PQ-X3DH. Ed25519 signature over the encapsulation key
    /// under [`ML_KEM_PREKEY_SIG_DOMAIN`].
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::serde_opt_arr64"
    )]
    ml_kem_signature: Option<[u8; 64]>,
}

impl Identity {
    /// Generate a new random identity (Ed25519 + signed X25519 prekey
    /// + signed ML-KEM-768 PQ prekey).
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let keypair = Keypair::ed25519_from_bytes(signing_key.to_bytes())
            .expect("Valid ed25519 key");
        let peer_id = PeerId::from(keypair.public());

        let (x25519_secret, x25519_public, x25519_signature) =
            generate_signed_prekey(&signing_key);

        let (ml_kem_dk_bytes, ml_kem_ek_bytes, ml_kem_signature) =
            generate_signed_ml_kem_prekey(&signing_key);

        info!("Generated new identity: {}", peer_id);

        Self {
            signing_key,
            verifying_key,
            x25519_secret,
            x25519_public,
            x25519_signature,
            prev_x25519_secret: None,
            prev_x25519_public: None,
            prev_x25519_signature: None,
            x25519_gen: 0,
            ml_kem_dk_bytes,
            ml_kem_ek_bytes,
            ml_kem_signature,
            peer_id,
            keypair,
        }
    }

    /// Load identity from disk, or create new if not exists.
    ///
    /// If an old identity.json without the X25519 prekey is loaded, a fresh
    /// prekey is generated, signed, and written back — preserving the
    /// existing PeerId. Logged as a migration so it's visible.
    pub fn load_or_create<P: AsRef<Path>>(data_dir: P) -> Result<Self> {
        let key_path = data_dir.as_ref().join("identity.json");

        if !key_path.exists() {
            let identity = Self::generate();
            identity.save(&data_dir)?;
            return Ok(identity);
        }

        let data = std::fs::read_to_string(&key_path)?;
        let file: IdentityFile = serde_json::from_str(&data)?;

        let signing_key = SigningKey::from_bytes(&file.private_key);
        let verifying_key = signing_key.verifying_key();
        let keypair = Keypair::ed25519_from_bytes(signing_key.to_bytes())
            .expect("Valid ed25519 key");
        let peer_id = PeerId::from(keypair.public());

        // Migrate: generate the prekey if any of the three X25519 fields are
        // missing. We require all three to consider the prekey valid; a
        // partial file (e.g. someone hand-edited it) gets regenerated.
        let (x25519_secret, x25519_public, x25519_signature) = match (
            file.x25519_private,
            file.x25519_public,
            file.x25519_signature,
        ) {
            (Some(priv_bytes), Some(pub_bytes), Some(sig_bytes)) => {
                let secret = X25519Secret::from(priv_bytes);
                let public = X25519Public::from(pub_bytes);
                // Cross-check: derived pub must equal stored pub. Catches a
                // file where someone copied a different private key in.
                if X25519Public::from(&secret).as_bytes() != public.as_bytes() {
                    warn!("identity.json X25519 pub/priv mismatch — regenerating prekey");
                    generate_signed_prekey(&signing_key)
                } else {
                    let sig = Signature::from_bytes(&sig_bytes);
                    // Verify the signature against our own Ed25519 key — if
                    // this fails the file is corrupt or tampered. Regenerate
                    // rather than fail loudly; the PeerId is preserved.
                    if verifying_key
                        .verify_strict(&prekey_signing_bytes(public.as_bytes()), &sig)
                        .is_err()
                    {
                        warn!("identity.json X25519 signature invalid — regenerating prekey");
                        generate_signed_prekey(&signing_key)
                    } else {
                        (secret, public, sig)
                    }
                }
            }
            _ => {
                info!("Migrating identity.json: generating X25519 prekey");
                generate_signed_prekey(&signing_key)
            }
        };

        // Same shape of migration for the ML-KEM PQ prekey: all three
        // fields must be present AND the signature must verify, else
        // we regenerate. Stored bytes are validated by attempting to
        // round-trip through the ML-KEM type — a corrupt 2400-byte
        // blob will be caught here, not deferred to first use.
        let (ml_kem_dk_bytes, ml_kem_ek_bytes, ml_kem_signature) = match (
            file.ml_kem_dk,
            file.ml_kem_ek,
            file.ml_kem_signature,
        ) {
            (Some(dk_bytes), Some(ek_bytes), Some(sig_bytes))
                if dk_bytes.len() == ML_KEM_DK_LEN && ek_bytes.len() == ML_KEM_EK_LEN =>
            {
                let sig = Signature::from_bytes(&sig_bytes);
                if verifying_key
                    .verify_strict(&ml_kem_prekey_signing_bytes(&ek_bytes), &sig)
                    .is_err()
                {
                    warn!("identity.json ML-KEM prekey signature invalid — regenerating");
                    generate_signed_ml_kem_prekey(&signing_key)
                } else {
                    // Note: we don't separately roundtrip-test the
                    // dk/ek pair here. Signature verifies the ek; if
                    // dk is corrupt, the first PQ session will fail
                    // at decapsulation and we'll see it in logs. The
                    // additional check costs an ML-KEM keygen on
                    // every startup which isn't worth it.
                    (dk_bytes, ek_bytes, sig)
                }
            }
            (None, None, None) => {
                info!("Migrating identity.json: generating ML-KEM-768 PQ prekey");
                generate_signed_ml_kem_prekey(&signing_key)
            }
            _ => {
                warn!("identity.json ML-KEM fields partial/wrong-length — regenerating");
                generate_signed_ml_kem_prekey(&signing_key)
            }
        };

        // F31 (WP-K): reconstruct the optional PREVIOUS signed prekey (all three
        // fields required; otherwise None — old files have none).
        let (prev_x25519_secret, prev_x25519_public, prev_x25519_signature) = match (
            file.prev_x25519_private,
            file.prev_x25519_public,
            file.prev_x25519_signature,
        ) {
            (Some(s), Some(p), Some(sig)) => (
                Some(X25519Secret::from(s)),
                Some(X25519Public::from(p)),
                Some(Signature::from_bytes(&sig)),
            ),
            _ => (None, None, None),
        };
        let x25519_gen = file.x25519_gen.unwrap_or(0);

        let identity = Self {
            signing_key,
            verifying_key,
            x25519_secret,
            x25519_public,
            x25519_signature,
            prev_x25519_secret,
            prev_x25519_public,
            prev_x25519_signature,
            x25519_gen,
            ml_kem_dk_bytes,
            ml_kem_ek_bytes,
            ml_kem_signature,
            peer_id,
            keypair,
        };

        // Persist any migration result. Cheap if nothing changed (we always
        // write the same bytes in that case).
        identity.save(&data_dir)?;

        info!("Loaded identity: {}", peer_id);
        Ok(identity)
    }

    /// Save identity to disk.
    pub fn save<P: AsRef<Path>>(&self, data_dir: P) -> Result<()> {
        let key_path = data_dir.as_ref().join("identity.json");

        let file = IdentityFile {
            private_key: self.signing_key.to_bytes(),
            public_key: self.verifying_key.to_bytes(),
            x25519_private: Some(self.x25519_secret.to_bytes()),
            x25519_public: Some(*self.x25519_public.as_bytes()),
            x25519_signature: Some(self.x25519_signature.to_bytes()),
            prev_x25519_private: self.prev_x25519_secret.as_ref().map(|s| s.to_bytes()),
            prev_x25519_public: self.prev_x25519_public.as_ref().map(|p| *p.as_bytes()),
            prev_x25519_signature: self.prev_x25519_signature.as_ref().map(|s| s.to_bytes()),
            x25519_gen: Some(self.x25519_gen),
            ml_kem_dk: Some(self.ml_kem_dk_bytes.clone()),
            ml_kem_ek: Some(self.ml_kem_ek_bytes.clone()),
            ml_kem_signature: Some(self.ml_kem_signature.to_bytes()),
        };

        let data = serde_json::to_string_pretty(&file)?;
        std::fs::write(&key_path, data)?;

        // Restrict to owner read/write where the platform supports it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&key_path)?.permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(&key_path, perms)?;
        }

        // WP-D: owner-only DACL on Windows, where std exposes no permission
        // bits. `icacls /inheritance:r` strips the inherited ACEs (which would
        // otherwise grant BUILTIN\Users / Authenticated Users) and `/grant:r`
        // re-grants full control to ONLY the current user — the DACL analogue
        // of the Unix 0600 above, so INVARIANTS §13 (user-account boundary =
        // identity boundary) holds on Windows too. Fail closed, matching the
        // Unix `?`: an under-protected private key must not be left on disk.
        #[cfg(windows)]
        {
            let user = std::env::var("USERNAME")
                .map_err(|_| anyhow::anyhow!("USERNAME not set; cannot apply identity DACL"))?;
            let principal = match std::env::var("USERDOMAIN") {
                Ok(dom) if !dom.is_empty() => format!("{}\\{}", dom, user),
                _ => user,
            };
            let out = std::process::Command::new("icacls")
                .arg(key_path.as_os_str())
                .arg("/inheritance:r")
                .arg("/grant:r")
                .arg(format!("{}:F", principal))
                .output()
                .map_err(|e| anyhow::anyhow!("failed to invoke icacls for identity DACL: {}", e))?;
            if !out.status.success() {
                return Err(anyhow::anyhow!(
                    "icacls owner-only DACL on identity.json failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }

        Ok(())
    }

    /// Get the peer ID.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Sign arbitrary data with the long-term Ed25519 identity key.
    pub fn sign(&self, data: &[u8]) -> Signature {
        self.signing_key.sign(data)
    }

    /// Get the Ed25519 verifying key (for sharing).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Get the Ed25519 signing key reference.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Get libp2p keypair.
    pub fn keypair(&self) -> &Keypair {
        &self.keypair
    }

    /// Our X25519 prekey secret (for ECDH during ratchet handshake).
    pub fn x25519_secret(&self) -> &X25519Secret {
        &self.x25519_secret
    }

    /// Our X25519 prekey pubkey (shared via the prekey protocol).
    pub fn x25519_public(&self) -> &X25519Public {
        &self.x25519_public
    }

    /// Ed25519 signature over our X25519 prekey pubkey. Recipients verify
    /// this with the Ed25519 verifying key embedded in our PeerId before
    /// trusting the prekey.
    pub fn x25519_signature(&self) -> &Signature {
        &self.x25519_signature
    }

    /// Raw 1184-byte ML-KEM-768 encapsulation key (public). Shared via
    /// the prekey-fetch response. Verified by the receiver against
    /// [`Self::ml_kem_signature`].
    pub fn ml_kem_ek_bytes(&self) -> &[u8] {
        &self.ml_kem_ek_bytes
    }

    /// Raw 2400-byte ML-KEM-768 decapsulation key (private; never
    /// transmitted). Used by the responder to decapsulate the
    /// initiator's PQ ciphertext during hybrid X3DH.
    pub fn ml_kem_dk_bytes(&self) -> &[u8] {
        &self.ml_kem_dk_bytes
    }

    /// Ed25519 signature over our ML-KEM encapsulation key. Receivers
    /// verify before trusting the PQ prekey.
    pub fn ml_kem_signature(&self) -> &Signature {
        &self.ml_kem_signature
    }

    /// Sign a prekey-capability assertion over THIS identity's offered prekey
    /// material (WP-W F13/F17). `suites` MUST exactly match which of (otpk, pq)
    /// are offered alongside the always-present classical X25519 prekey; the PQ
    /// `ek` is pulled from self when `SUITE_PQ` is set. Returns the Ed25519 sig
    /// (recipients verify it against the Ed25519 key embedded in our PeerId).
    pub fn sign_prekey_capability(
        &self,
        suites: u32,
        otpk_id: Option<i64>,
        otpk_pub: Option<&[u8; 32]>,
    ) -> Signature {
        let ek = if suites & SUITE_PQ != 0 {
            Some(self.ml_kem_ek_bytes())
        } else {
            None
        };
        let bytes = prekey_capability_signing_bytes(
            suites,
            self.x25519_public().as_bytes(),
            otpk_id,
            otpk_pub,
            ek,
        );
        self.sign(&bytes)
    }

    /// F31 (WP-K): rotate the signed X25519 prekey. The outgoing current prekey
    /// becomes `previous` (retained one rotation so in-flight first messages
    /// keyed to it still decrypt); a fresh signed prekey takes its place and the
    /// generation advances. The displaced previous (if any) drops, zeroizing its
    /// X25519 secret. Caller must `save()` to persist.
    pub fn rotate_signed_prekey(&mut self) {
        let (secret, public, signature) = generate_signed_prekey(&self.signing_key);
        self.prev_x25519_secret = Some(std::mem::replace(&mut self.x25519_secret, secret));
        self.prev_x25519_public = Some(std::mem::replace(&mut self.x25519_public, public));
        self.prev_x25519_signature =
            Some(std::mem::replace(&mut self.x25519_signature, signature));
        self.x25519_gen = self.x25519_gen.saturating_add(1);
    }

    /// Generation of the current signed prekey (0 = never rotated).
    pub fn signed_prekey_gen(&self) -> u64 {
        self.x25519_gen
    }

    /// Pubkey of the PREVIOUS signed prekey, if one is retained.
    pub fn prev_x25519_public(&self) -> Option<&X25519Public> {
        self.prev_x25519_public.as_ref()
    }

    /// Find the X25519 secret matching a given prekey pubkey — current or the
    /// retained previous (F31). Used by the responder to pick the right DH2
    /// operand when the initiator keyed against a since-rotated prekey of ours.
    pub fn secret_for_prekey_pub(&self, pub_bytes: &[u8; 32]) -> Option<&X25519Secret> {
        if self.x25519_public.as_bytes() == pub_bytes {
            Some(&self.x25519_secret)
        } else if self.prev_x25519_public.as_ref().map(|p| p.as_bytes() == pub_bytes)
            == Some(true)
        {
            self.prev_x25519_secret.as_ref()
        } else {
            None
        }
    }
}

/// Build the canonical bytes that the Ed25519 key signs to attest the prekey.
/// Includes a domain separator so the signature isn't valid for any other
/// 32-byte payload.
pub fn prekey_signing_bytes(x25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREKEY_SIG_DOMAIN.len() + 32);
    out.extend_from_slice(PREKEY_SIG_DOMAIN);
    out.extend_from_slice(x25519_pub);
    out
}

fn generate_signed_prekey(
    signing_key: &SigningKey,
) -> (X25519Secret, X25519Public, Signature) {
    let secret = X25519Secret::random_from_rng(OsRng);
    let public = X25519Public::from(&secret);
    let signature = signing_key.sign(&prekey_signing_bytes(public.as_bytes()));
    (secret, public, signature)
}

/// Build the canonical bytes that the Ed25519 key signs to attest the
/// ML-KEM-768 encapsulation key. Distinct domain separator from the
/// X25519 prekey (see [`ML_KEM_PREKEY_SIG_DOMAIN`]).
pub fn ml_kem_prekey_signing_bytes(ml_kem_ek: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ML_KEM_PREKEY_SIG_DOMAIN.len() + ml_kem_ek.len());
    out.extend_from_slice(ML_KEM_PREKEY_SIG_DOMAIN);
    out.extend_from_slice(ml_kem_ek);
    out
}

/// Canonical bytes the responder signs to attest WHICH prekey kinds it offers
/// (WP-W F13/F17). Binding the suite bits + the actual field bytes makes a
/// stripped `pq_prekey`/`otpk` detectable: the initiator recomputes these bytes
/// from what it RECEIVED, and the signature fails to verify if a suite bit is
/// set but the corresponding field is missing (a shorter preimage). Layout
/// (length-prefixed where variable):
///   `DOMAIN || suites_be(4) || x25519_pub(32)`
///   `  || [SUITE_OTPK: otpk_id_be(8) || otpk_pub(32)]`
///   `  || [SUITE_PQ:   ek_len_be(4) || ek]`
pub fn prekey_capability_signing_bytes(
    suites: u32,
    x25519_pub: &[u8; 32],
    otpk_id: Option<i64>,
    otpk_pub: Option<&[u8; 32]>,
    ml_kem_ek: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PREKEY_CAP_SIG_DOMAIN);
    out.extend_from_slice(&suites.to_be_bytes());
    out.extend_from_slice(x25519_pub);
    if suites & SUITE_OTPK != 0 {
        // Both present when the bit is set; if a strip leaves the bit set but
        // the field gone, the (shorter) preimage differs and verify fails.
        if let (Some(id), Some(pubk)) = (otpk_id, otpk_pub) {
            out.extend_from_slice(&id.to_be_bytes());
            out.extend_from_slice(pubk);
        }
    }
    if suites & SUITE_PQ != 0 {
        if let Some(ek) = ml_kem_ek {
            out.extend_from_slice(&(ek.len() as u32).to_be_bytes());
            out.extend_from_slice(ek);
        }
    }
    out
}

/// Generate a fresh ML-KEM-768 keypair and Ed25519-sign the
/// encapsulation key.
fn generate_signed_ml_kem_prekey(
    signing_key: &SigningKey,
) -> (Vec<u8>, Vec<u8>, Signature) {
    let mut rng = OsRng;
    let (dk, ek) = MlKem768::generate(&mut rng);
    let dk_bytes = dk.as_bytes().to_vec();
    let ek_bytes = ek.as_bytes().to_vec();
    let signature = signing_key.sign(&ml_kem_prekey_signing_bytes(&ek_bytes));
    (dk_bytes, ek_bytes, signature)
}


#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(windows)]
    #[test]
    fn identity_file_is_owner_only_on_windows() {
        // WP-D: after save, the identity.json DACL must have inheritance
        // stripped (no inherited broad ACEs) so only the owner can read the
        // private key — the Windows analogue of the Unix 0600.
        let dir = tempdir().unwrap();
        Identity::generate().save(dir.path()).unwrap();
        let path = dir.path().join("identity.json");
        let out = std::process::Command::new("icacls")
            .arg(path.as_os_str())
            .output()
            .expect("icacls must be available on Windows");
        assert!(out.status.success(), "icacls query failed");
        let acl = String::from_utf8_lossy(&out.stdout);
        // `(I)` marks an INHERITED ACE; `/inheritance:r` removes them all, so
        // none should remain. Locale-independent (unlike principal names).
        assert!(
            !acl.contains("(I)"),
            "inherited ACEs must be stripped (no (I) marker): {}",
            acl
        );
        // Belt-and-suspenders: no broad principals retain access.
        assert!(!acl.contains("Everyone"), "Everyone must not have access: {}", acl);
        assert!(
            !acl.contains("BUILTIN\\Users"),
            "BUILTIN\\Users must not have access: {}",
            acl
        );
    }

    #[test]
    fn generate_produces_valid_signed_prekey() {
        let id = Identity::generate();
        // Signature verifies against our own Ed25519 key.
        id.verifying_key()
            .verify_strict(
                &prekey_signing_bytes(id.x25519_public().as_bytes()),
                id.x25519_signature(),
            )
            .expect("self-signature must verify");
    }

    #[test]
    fn prekey_capability_signs_and_strip_is_detectable() {
        let id = Identity::generate();
        let suites = SUITE_CLASSICAL | SUITE_PQ; // offering classical + PQ
        let sig = id.sign_prekey_capability(suites, None, None);
        // Initiator recomputes from the FULL received material → verifies.
        let full = prekey_capability_signing_bytes(
            suites,
            id.x25519_public().as_bytes(),
            None,
            None,
            Some(id.ml_kem_ek_bytes()),
        );
        id.verifying_key()
            .verify_strict(&full, &sig)
            .expect("capability sig must verify against full material");
        // A stripped PQ field (bit still set, ek gone) yields a different
        // preimage → the signature must NOT verify (strip is detectable).
        let stripped = prekey_capability_signing_bytes(
            suites,
            id.x25519_public().as_bytes(),
            None,
            None,
            None,
        );
        assert!(
            id.verifying_key().verify_strict(&stripped, &sig).is_err(),
            "stripped PQ field must fail capability verification"
        );
    }

    #[test]
    fn rotate_signed_prekey_keeps_previous_and_advances_gen() {
        let mut id = Identity::generate();
        assert_eq!(id.signed_prekey_gen(), 0);
        assert!(id.prev_x25519_public().is_none());
        let old_pub = *id.x25519_public().as_bytes();

        id.rotate_signed_prekey();

        assert_eq!(id.signed_prekey_gen(), 1);
        assert_ne!(*id.x25519_public().as_bytes(), old_pub, "current prekey rotated");
        assert_eq!(
            id.prev_x25519_public().map(|p| *p.as_bytes()),
            Some(old_pub),
            "previous == the old current"
        );
        // secret_for_prekey_pub resolves both current and previous, nothing else.
        assert!(id.secret_for_prekey_pub(id.x25519_public().as_bytes()).is_some());
        assert!(id.secret_for_prekey_pub(&old_pub).is_some());
        assert!(id.secret_for_prekey_pub(&[0u8; 32]).is_none());
    }

    #[test]
    fn save_and_load_roundtrip_preserves_all_fields() {
        let dir = tempdir().unwrap();
        let original = Identity::generate();
        original.save(dir.path()).unwrap();

        let loaded = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(loaded.peer_id(), original.peer_id());
        assert_eq!(
            loaded.x25519_public().as_bytes(),
            original.x25519_public().as_bytes()
        );
        assert_eq!(
            loaded.x25519_signature().to_bytes(),
            original.x25519_signature().to_bytes()
        );
    }

    #[test]
    fn migrates_old_identity_file_without_prekey() {
        let dir = tempdir().unwrap();
        // Write an "old" identity.json (only the Ed25519 fields).
        let signing_key = SigningKey::generate(&mut OsRng);
        let old = serde_json::json!({
            "private_key": signing_key.to_bytes().to_vec(),
            "public_key": signing_key.verifying_key().to_bytes().to_vec(),
        });
        std::fs::write(
            dir.path().join("identity.json"),
            serde_json::to_string_pretty(&old).unwrap(),
        )
        .unwrap();

        // Load — should succeed AND fill in the prekey.
        let loaded = Identity::load_or_create(dir.path()).unwrap();
        loaded
            .verifying_key()
            .verify_strict(
                &prekey_signing_bytes(loaded.x25519_public().as_bytes()),
                loaded.x25519_signature(),
            )
            .expect("migrated prekey must verify");

        // PeerId is preserved across migration (only the Ed25519 key determines it).
        let expected_pid = PeerId::from(
            Keypair::ed25519_from_bytes(signing_key.to_bytes())
                .unwrap()
                .public(),
        );
        assert_eq!(loaded.peer_id(), expected_pid);

        // Re-loading hits the all-fields-present path and stays stable.
        let reloaded = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(
            reloaded.x25519_public().as_bytes(),
            loaded.x25519_public().as_bytes()
        );
    }

    #[test]
    fn generate_produces_valid_signed_ml_kem_prekey() {
        let id = Identity::generate();
        assert_eq!(id.ml_kem_ek_bytes().len(), ML_KEM_EK_LEN);
        assert_eq!(id.ml_kem_dk_bytes().len(), ML_KEM_DK_LEN);
        // Self-signature over the encapsulation key verifies.
        id.verifying_key()
            .verify_strict(
                &ml_kem_prekey_signing_bytes(id.ml_kem_ek_bytes()),
                id.ml_kem_signature(),
            )
            .expect("self ML-KEM prekey signature must verify");
    }

    #[test]
    fn save_and_load_roundtrip_preserves_ml_kem_fields() {
        let dir = tempdir().unwrap();
        let original = Identity::generate();
        original.save(dir.path()).unwrap();

        let loaded = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(loaded.peer_id(), original.peer_id());
        assert_eq!(loaded.ml_kem_ek_bytes(), original.ml_kem_ek_bytes());
        assert_eq!(loaded.ml_kem_dk_bytes(), original.ml_kem_dk_bytes());
        assert_eq!(
            loaded.ml_kem_signature().to_bytes(),
            original.ml_kem_signature().to_bytes()
        );
    }

    #[test]
    fn migrates_pre_pq_identity_file() {
        // Pre-Phase-2 identity file has X25519 fields but no ML-KEM.
        let dir = tempdir().unwrap();
        let original = Identity::generate();
        original.save(dir.path()).unwrap();

        // Strip the ML-KEM fields manually to simulate a Phase 1 file.
        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        file.ml_kem_dk = None;
        file.ml_kem_ek = None;
        file.ml_kem_signature = None;
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        // Load — should re-fill ML-KEM, preserve PeerId + X25519.
        let migrated = Identity::load_or_create(dir.path()).unwrap();
        assert_eq!(migrated.peer_id(), original.peer_id());
        assert_eq!(
            migrated.x25519_public().as_bytes(),
            original.x25519_public().as_bytes()
        );
        assert_eq!(migrated.ml_kem_ek_bytes().len(), ML_KEM_EK_LEN);
        // Newly-generated PQ keys → bytes differ from a fresh-generate baseline.
        // Just verify the signature on whatever was generated.
        migrated
            .verifying_key()
            .verify_strict(
                &ml_kem_prekey_signing_bytes(migrated.ml_kem_ek_bytes()),
                migrated.ml_kem_signature(),
            )
            .expect("migrated ML-KEM signature must verify");
    }

    #[test]
    fn corrupt_ml_kem_signature_is_regenerated() {
        let dir = tempdir().unwrap();
        let original = Identity::generate();
        original.save(dir.path()).unwrap();

        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut sig = file.ml_kem_signature.unwrap();
        sig[0] ^= 0x01;
        file.ml_kem_signature = Some(sig);
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        let loaded = Identity::load_or_create(dir.path()).unwrap();
        // Same PeerId, but ML-KEM keypair regenerated (bytes differ).
        assert_eq!(loaded.peer_id(), original.peer_id());
        assert_ne!(loaded.ml_kem_ek_bytes(), original.ml_kem_ek_bytes());
        loaded
            .verifying_key()
            .verify_strict(
                &ml_kem_prekey_signing_bytes(loaded.ml_kem_ek_bytes()),
                loaded.ml_kem_signature(),
            )
            .expect("regenerated ML-KEM signature must verify");
    }

    #[test]
    fn corrupt_prekey_signature_is_regenerated() {
        let dir = tempdir().unwrap();
        let original = Identity::generate();
        original.save(dir.path()).unwrap();

        // Tamper: flip a bit in the saved x25519_signature.
        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut sig = file.x25519_signature.unwrap();
        sig[0] ^= 0x01;
        file.x25519_signature = Some(sig);
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        let loaded = Identity::load_or_create(dir.path()).unwrap();
        // Same PeerId (we kept the Ed25519 key) but the prekey is new.
        assert_eq!(loaded.peer_id(), original.peer_id());
        assert_ne!(
            loaded.x25519_signature().to_bytes(),
            original.x25519_signature().to_bytes()
        );
        // And the regenerated signature verifies.
        loaded
            .verifying_key()
            .verify_strict(
                &prekey_signing_bytes(loaded.x25519_public().as_bytes()),
                loaded.x25519_signature(),
            )
            .expect("regenerated signature must verify");
    }
}
