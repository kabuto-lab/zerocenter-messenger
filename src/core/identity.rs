use super::ProfileLock;
use crate::crypto::keyring::{IdentityKeyStore, OsIdentityKeyStore, SecretKey};
use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use libp2p::identity::Keypair;
use libp2p::PeerId;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tracing::info;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

#[path = "identity_prekeys.rs"]
mod prekey_lifecycle;
use prekey_lifecycle::{PrekeyLifetime, RetainedPrekey, RetainedPrekeyFile};
#[path = "identity_seal.rs"]
mod seal;
pub(crate) use seal::{peer_id_on_disk, sealed_on_disk, would_be_sealed};
pub use seal::SEALING_ENABLED;
use seal::{HeldKey, SealedIdentity};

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
    prekey_lifetime: PrekeyLifetime,
    retained_prekeys: Vec<RetainedPrekey>,
    /// F31 (WP-K): monotonic generation of the CURRENT signed prekey (0 = never
    /// rotated). Advertised so peers can tell a rotation from the same prekey.
    x25519_gen: u64,
    /// ML-KEM-768 decapsulation key (private; never transmitted).
    /// Stored as raw 2400-byte encoded form so serialization stays
    /// orthogonal to the crate-internal type.
    ml_kem_dk_bytes: zeroize::Zeroizing<Vec<u8>>,
    /// ML-KEM-768 encapsulation key (public; shared via prekey response).
    /// Raw 1184-byte encoded form.
    ml_kem_ek_bytes: Vec<u8>,
    /// Ed25519 signature over `ML_KEM_PREKEY_SIG_DOMAIN || ml_kem_ek_bytes`.
    ml_kem_signature: Signature,
    /// Cached peer ID
    peer_id: PeerId,
    /// libp2p keypair
    keypair: Keypair,
    /// Key of the sealed file this identity lives in; `None` for an open file.
    seal: Option<SecretKey>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prekey_format: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prekey_lifetime: Option<PrekeyLifetime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retained_prekeys: Option<Vec<RetainedPrekeyFile>>,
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

impl Drop for IdentityFile {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
        self.x25519_private.zeroize();
        self.prev_x25519_private.zeroize();
        if let Some(private) = self.ml_kem_dk.as_mut() {
            private.zeroize();
        }
    }
}

impl Identity {
    /// Generate a new random identity (Ed25519 + signed X25519 prekey
    /// + signed ML-KEM-768 PQ prekey).
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        let keypair =
            Keypair::ed25519_from_bytes(signing_key.to_bytes()).expect("Valid ed25519 key");
        let peer_id = PeerId::from(keypair.public());

        let (x25519_secret, x25519_public, x25519_signature) = generate_signed_prekey(&signing_key);

        let (ml_kem_dk_bytes, ml_kem_ek_bytes, ml_kem_signature) =
            generate_signed_ml_kem_prekey(&signing_key);

        info!("Generated new identity: {}", peer_id);

        Self {
            signing_key,
            verifying_key,
            x25519_secret,
            x25519_public,
            x25519_signature,
            prekey_lifetime: PrekeyLifetime::new(prekey_lifecycle::now()),
            retained_prekeys: Vec::new(),
            x25519_gen: 0,
            ml_kem_dk_bytes,
            ml_kem_ek_bytes,
            ml_kem_signature,
            peer_id,
            keypair,
            seal: None,
        }
    }

    /// Load identity from disk, or create new if not exists.
    ///
    /// If an old identity.json without the X25519 prekey is loaded, a fresh
    /// prekey is generated, signed, and written back — preserving the
    /// existing PeerId. Logged as a migration so it's visible.
    ///
    /// A sealed file is read with its key and stays sealed; an open one stays
    /// open. Only [`Self::open_profile`] seals.
    pub fn load_or_create(profile: &ProfileLock) -> Result<Self> {
        crate::storage::backup::finish_restore(profile)?;
        Self::load_with(profile, &os_key_store(profile), false)
    }

    /// [`Self::load_or_create`] for the application: in a build with
    /// `identity-seal` it also seals a new or still open identity. Without its
    /// key store the profile does not open, the file is left as it was.
    /// `may_seal` is false for server nodes, whose scripts copy the file.
    pub fn open_profile(profile: &ProfileLock, may_seal: bool) -> Result<Self> {
        crate::storage::backup::finish_restore(profile)?;
        Self::load_with(profile, &os_key_store(profile), SEALING_ENABLED && may_seal)
    }

    fn load_with(profile: &ProfileLock, keys: &dyn IdentityKeyStore, seal: bool) -> Result<Self> {
        let sealing_key = || match keys.load()? {
            Some(key) => Ok(key),
            None => keys.create(),
        };
        let key_path = profile.directory().join("identity.json");

        match std::fs::symlink_metadata(&key_path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                profile.ensure_new_identity()?;
                let mut identity = Self::generate();
                if seal {
                    identity.seal = Some(sealing_key()?);
                }
                identity.save(profile)?;
                return Ok(identity);
            }
            Err(error) => return Err(error).context("inspect identity.json"),
        }

        // Preserve the existing owner-only permission policy on restored files
        // without truncating or rewriting their key material.
        super::profile::protect_identity_file(&key_path)?;
        let (open, key) = read_identity(&key_path, keys)?;
        let (mut identity, changed) = Self::parse(&open)?;
        let sealed = key.is_some();
        identity.seal = key;
        if seal && !sealed {
            identity.seal = Some(sealing_key()?);
            info!("Sealing identity.json with a key of the system key store");
        }
        // Only a migration/repair changes the file. An ordinary startup must
        // not rewrite long-term keys.
        if changed || identity.seal.is_some() != sealed {
            identity.save(profile)?;
        }

        info!("Loaded identity: {}", identity.peer_id);
        Ok(identity)
    }

    /// Validate an open identity document. The flag tells whether loading
    /// migrated it, so that it has to be written back.
    fn parse(data: &[u8]) -> Result<(Self, bool)> {
        let mut file: IdentityFile = serde_json::from_slice(data)
            .context("invalid identity.json; refusing to replace it")?;
        let original = zeroize::Zeroizing::new(serde_json::to_vec(&file)?);

        let signing_key = SigningKey::from_bytes(&file.private_key);
        let verifying_key = signing_key.verifying_key();
        anyhow::ensure!(
            file.public_key == verifying_key.to_bytes(),
            "identity.json Ed25519 public/private key mismatch; refusing to replace it"
        );
        let keypair =
            Keypair::ed25519_from_bytes(signing_key.to_bytes()).expect("Valid ed25519 key");
        let peer_id = PeerId::from(keypair.public());

        // Only a wholly absent legacy key can be migrated. Partial/invalid
        // current or versioned material fails closed without replacing keys.
        let (x25519_secret, x25519_public, x25519_signature) = match (
            file.x25519_private,
            file.x25519_public,
            file.x25519_signature,
        ) {
            (Some(priv_bytes), Some(pub_bytes), Some(sig_bytes)) => {
                let secret = X25519Secret::from(priv_bytes);
                let public = X25519Public::from(pub_bytes);
                anyhow::ensure!(
                    X25519Public::from(&secret).as_bytes() == public.as_bytes(),
                    "identity.json X25519 public/private mismatch; refusing replacement"
                );
                let sig = Signature::from_bytes(&sig_bytes);
                verifying_key
                    .verify_strict(&prekey_signing_bytes(public.as_bytes()), &sig)
                    .context("invalid X25519 signature; refusing replacement")?;
                (secret, public, sig)
            }
            (None, None, None) => {
                anyhow::ensure!(
                    file.prekey_format.is_none(),
                    "versioned identity missing current prekey"
                );
                info!("Migrating identity.json: generating X25519 prekey");
                generate_signed_prekey(&signing_key)
            }
            _ => anyhow::bail!("identity.json partial X25519 fields; refusing replacement"),
        };

        // Validate the signed PQ pair, including a live KEM round-trip.
        // Only complete absence in an unversioned legacy file permits migration.
        let (ml_kem_dk_bytes, ml_kem_ek_bytes, ml_kem_signature) = match (
            file.ml_kem_dk.take(),
            file.ml_kem_ek.take(),
            file.ml_kem_signature,
        ) {
            (Some(dk_bytes), Some(ek_bytes), Some(sig_bytes))
                if dk_bytes.len() == ML_KEM_DK_LEN && ek_bytes.len() == ML_KEM_EK_LEN =>
            {
                let dk_bytes = zeroize::Zeroizing::new(dk_bytes);
                let sig = Signature::from_bytes(&sig_bytes);
                verifying_key
                    .verify_strict(&ml_kem_prekey_signing_bytes(&ek_bytes), &sig)
                    .context("invalid ML-KEM signature; refusing replacement")?;
                prekey_lifecycle::validate_pq_pair(&dk_bytes, &ek_bytes)?;
                (dk_bytes, ek_bytes, sig)
            }
            (None, None, None) => {
                anyhow::ensure!(
                    file.prekey_format.is_none(),
                    "versioned identity missing PQ keys"
                );
                info!("Migrating identity.json: generating ML-KEM-768 PQ prekey");
                generate_signed_ml_kem_prekey(&signing_key)
            }
            _ => anyhow::bail!("identity.json partial/invalid ML-KEM fields; refusing replacement"),
        };

        let x25519_gen = file.x25519_gen.unwrap_or(0);

        let mut identity = Self {
            signing_key,
            verifying_key,
            x25519_secret,
            x25519_public,
            x25519_signature,
            prekey_lifetime: PrekeyLifetime::new(prekey_lifecycle::now()),
            retained_prekeys: Vec::new(),
            x25519_gen,
            ml_kem_dk_bytes,
            ml_kem_ek_bytes,
            ml_kem_signature,
            peer_id,
            keypair,
            seal: None,
        };

        identity.load_prekey_ring(&file, prekey_lifecycle::now())?;

        let current = zeroize::Zeroizing::new(serde_json::to_vec(&identity.to_file())?);
        let changed = *original != *current;
        Ok((identity, changed))
    }

    /// Atomically save identity while the caller owns the profile.
    /// A directory-sync failure can be reported AFTER replacement. On error,
    /// stop using a modified in-memory identity and reload before resuming.
    pub fn save(&self, profile: &ProfileLock) -> Result<()> {
        let mut data = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&self.to_file())?);
        if let Some(key) = &self.seal {
            data = SealedIdentity::seal(key, &self.peer_id, &data)?;
        } else if let Ok(old) = std::fs::read_to_string(profile.directory().join("identity.json")) {
            // Opening a sealed file is never a side effect of saving.
            anyhow::ensure!(
                !matches!(SealedIdentity::parse(&zeroize::Zeroizing::new(old)), Ok(Some(_)) | Err(_)),
                "refusing to replace a sealed identity.json with an open one"
            );
        }
        super::profile::write_identity(profile, &data)
    }

    /// Whether the file of this identity is encrypted.
    pub fn is_sealed(&self) -> bool {
        self.seal.is_some()
    }

    /// Write the identity back as an open file, for a return to a version that
    /// cannot read a sealed one. Only on an explicit request of the user.
    pub fn remove_seal(&mut self, profile: &ProfileLock) -> Result<()> {
        let data = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&self.to_file())?);
        super::profile::write_identity(profile, &data)?;
        self.seal = None;
        Ok(())
    }

    /// Open document of the identity in `directory` for a backup. Reads only,
    /// so a running node may own the profile: the file is replaced atomically.
    pub(crate) fn export(
        directory: &std::path::Path,
        keys: &dyn IdentityKeyStore,
    ) -> Result<(PeerId, zeroize::Zeroizing<Vec<u8>>)> {
        let (open, _) = read_identity(&directory.join("identity.json"), keys)?;
        let (identity, _) = Self::parse(&open)?;
        let data = zeroize::Zeroizing::new(serde_json::to_vec(&identity.to_file())?);
        Ok((identity.peer_id, data))
    }

    /// Identity of a backup, ready to be saved into a restored profile.
    pub(crate) fn from_backup(data: &[u8], seal: Option<SecretKey>) -> Result<Self> {
        let (mut identity, _) = Self::parse(data)?;
        identity.renew_prekey_after_restore(prekey_lifecycle::now())?;
        identity.seal = seal;
        Ok(identity)
    }

    fn to_file(&self) -> IdentityFile {
        IdentityFile {
            private_key: self.signing_key.to_bytes(),
            public_key: self.verifying_key.to_bytes(),
            x25519_private: Some(self.x25519_secret.to_bytes()),
            x25519_public: Some(*self.x25519_public.as_bytes()),
            x25519_signature: Some(self.x25519_signature.to_bytes()),
            prev_x25519_private: None,
            prev_x25519_public: None,
            prev_x25519_signature: None,
            prekey_format: Some(2),
            prekey_lifetime: Some(self.prekey_lifetime),
            retained_prekeys: Some(self.retained_prekey_files()),
            x25519_gen: Some(self.x25519_gen),
            ml_kem_dk: Some(self.ml_kem_dk_bytes.to_vec()),
            ml_kem_ek: Some(self.ml_kem_ek_bytes.clone()),
            ml_kem_signature: Some(self.ml_kem_signature.to_bytes()),
        }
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

    /// Rotate in RAM subject to the fixed grace and eight-key retained quota.
    /// Production lifecycle uses rotate_and_save_at under ProfileLock so no
    /// uncommitted candidate is published. Expired secrets zeroize on drop.
    pub fn rotate_signed_prekey(&mut self) -> Result<()> {
        self.rotate_prekey_at(prekey_lifecycle::now())
    }

    /// Generation of the current signed prekey (0 = never rotated).
    pub fn signed_prekey_gen(&self) -> u64 {
        self.x25519_gen
    }

    /// Pubkey of the PREVIOUS signed prekey, if one is retained.
    pub fn prev_x25519_public(&self) -> Option<&X25519Public> {
        self.retained_prekeys.last().map(|key| &key.public)
    }
    pub fn secret_for_prekey_pub(&self, public: &[u8; 32]) -> Option<&X25519Secret> {
        let now = prekey_lifecycle::now();
        if self.x25519_public.as_bytes() == public && self.prekey_lifetime.accept_until >= now {
            Some(&self.x25519_secret)
        } else {
            self.retained_prekeys
                .iter()
                .find(|k| k.public.as_bytes() == public && k.lifetime.accept_until >= now)
                .map(|k| &k.secret)
        }
    }
}

fn os_key_store(profile: &ProfileLock) -> OsIdentityKeyStore {
    let directory = profile.directory();
    OsIdentityKeyStore::new(&super::profile::name_of(directory), directory)
}

/// Open document in the file, and the key when the file is sealed.
fn read_identity(
    path: &std::path::Path,
    keys: &dyn IdentityKeyStore,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, Option<SecretKey>)> {
    let data = zeroize::Zeroizing::new(std::fs::read(path)?);
    let text = std::str::from_utf8(&data).context("invalid identity.json; refusing to replace it")?;
    let Some(sealed) = SealedIdentity::parse(text)? else {
        return Ok((data, None));
    };
    let key = keys
        .load()?
        .context("the identity key is missing from the system key store")?;
    Ok((sealed.open(&key)?, Some(key)))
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

fn generate_signed_prekey(signing_key: &SigningKey) -> (X25519Secret, X25519Public, Signature) {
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
) -> (zeroize::Zeroizing<Vec<u8>>, Vec<u8>, Signature) {
    let mut rng = OsRng;
    let (dk, ek) = MlKem768::generate(&mut rng);
    let dk_bytes = zeroize::Zeroizing::new(dk.as_bytes().to_vec());
    let ek_bytes = ek.as_bytes().to_vec();
    let signature = signing_key.sign(&ml_kem_prekey_signing_bytes(&ek_bytes));
    (dk_bytes, ek_bytes, signature)
}

#[cfg(test)]
mod tests {
    use super::super::profile::{write_identity_with, IdentityWriteStage};
    use super::*;
    use tempfile::tempdir;

    const WRITE_STAGES: [IdentityWriteStage; 7] = [
        IdentityWriteStage::Created,
        IdentityWriteStage::Protected,
        IdentityWriteStage::PartialWrite,
        IdentityWriteStage::Written,
        IdentityWriteStage::Synced,
        IdentityWriteStage::Replaced,
        IdentityWriteStage::DirectorySynced,
    ];

    #[test]
    fn ordinary_load_does_not_rewrite_identity() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let id = Identity::load_or_create(&profile).unwrap();
        let path = dir.path().join("identity.json");
        // A compact JSON file is semantically unchanged; formatting alone must
        // not cause migration. Pin mtime far in the past, avoiding sleep races.
        let data = serde_json::to_vec(&id.to_file()).unwrap();
        std::fs::write(&path, &data).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000))
            .unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        drop(file);
        assert_eq!(
            Identity::load_or_create(&profile).unwrap().peer_id(),
            id.peer_id()
        );
        assert!(std::fs::read(&path).unwrap() == data);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
    }

    #[test]
    fn invalid_or_missing_existing_identity_never_generates_a_replacement() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let path = dir.path().join("identity.json");
        let id = Identity::load_or_create(&profile).unwrap();
        let mut mismatch = id.to_file();
        mismatch.public_key[0] ^= 1;
        for data in [
            b"{\"private_key\":".to_vec(),
            serde_json::to_vec(&mismatch).unwrap(),
        ] {
            std::fs::write(&path, &data).unwrap();
            assert!(Identity::load_or_create(&profile).is_err());
            assert!(std::fs::read(&path).unwrap() == data);
        }
        std::fs::remove_file(&path).unwrap();
        for name in [
            "messages.db",
            "messages.db-wal",
            "messages.db-shm",
            "dek.key",
            "dek.kek",
            ".identity-interrupted.tmp",
        ] {
            let marker = dir.path().join(name);
            std::fs::write(&marker, b"interrupted").unwrap();
            assert!(
                Identity::load_or_create(&profile).is_err(),
                "must preserve {name}"
            );
            assert!(!path.exists());
            std::fs::remove_file(marker).unwrap();
        }
    }

    #[test]
    fn identity_write_failure_preserves_complete_old_or_new_keys() {
        for stage in WRITE_STAGES {
            let dir = tempdir().unwrap();
            let profile = ProfileLock::acquire(dir.path()).unwrap();
            let mut identity = Identity::load_or_create(&profile).unwrap();
            let path = dir.path().join("identity.json");
            let old = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
            identity.rotate_signed_prekey().unwrap();
            let new =
                zeroize::Zeroizing::new(serde_json::to_vec_pretty(&identity.to_file()).unwrap());
            let result = write_identity_with(&profile, &new, |at, _| {
                anyhow::ensure!(at != stage, "injected write failure at {at:?}");
                Ok(())
            });
            assert!(result.is_err());
            let installed = matches!(
                stage,
                IdentityWriteStage::Replaced | IdentityWriteStage::DirectorySynced
            );
            let expected = if installed {
                new.as_slice()
            } else {
                old.as_slice()
            };
            assert!(
                std::fs::read(&path).unwrap() == expected,
                "partial identity at {stage:?}"
            );
            let loaded = Identity::load_or_create(&profile).unwrap();
            assert_eq!(loaded.peer_id(), identity.peer_id());
            assert_eq!(loaded.signed_prekey_gen(), u64::from(installed));
            assert!(!std::fs::read_dir(dir.path()).unwrap().any(|entry| entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")));
        }
    }

    #[test]
    fn identity_crash_child() {
        let Some(directory) = std::env::var_os("ME55_TEST_IDENTITY_CRASH") else {
            return;
        };
        let stage = std::env::var("ME55_TEST_IDENTITY_STAGE").unwrap();
        let profile = ProfileLock::acquire(&directory).unwrap();
        let mut identity = Identity::load_or_create(&profile).unwrap();
        identity.rotate_signed_prekey().unwrap();
        let data = zeroize::Zeroizing::new(serde_json::to_vec_pretty(&identity.to_file()).unwrap());
        write_identity_with(&profile, &data, |at, temporary| {
            if format!("{at:?}") == stage {
                std::fs::write(
                    profile.directory().join("ready"),
                    temporary.to_string_lossy().as_bytes(),
                )
                .unwrap();
                loop {
                    std::thread::park();
                }
            }
            Ok(())
        })
        .unwrap();
        panic!("crash checkpoint was not reached");
    }

    #[test]
    fn killed_identity_writer_leaves_valid_keys_at_every_boundary() {
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};
        struct KillOnDrop(Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        for stage in WRITE_STAGES {
            let dir = tempdir().unwrap();
            let profile = ProfileLock::acquire(dir.path()).unwrap();
            let original = Identity::load_or_create(&profile).unwrap();
            drop(profile);
            let mut child = KillOnDrop(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "core::identity::tests::identity_crash_child",
                        "--nocapture",
                    ])
                    .env("ME55_TEST_IDENTITY_CRASH", dir.path())
                    .env("ME55_TEST_IDENTITY_STAGE", format!("{stage:?}"))
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap(),
            );
            let ready = dir.path().join("ready");
            let deadline = Instant::now() + Duration::from_secs(20);
            while !ready.exists() {
                assert!(
                    child.0.try_wait().unwrap().is_none(),
                    "writer exited before {stage:?}"
                );
                assert!(Instant::now() < deadline, "writer did not reach {stage:?}");
                std::thread::sleep(Duration::from_millis(25));
            }
            child.0.kill().unwrap();
            child.0.wait().unwrap();
            let profile = ProfileLock::acquire(dir.path()).unwrap();
            let path = dir.path().join("identity.json");
            let before = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
            let loaded = Identity::load_or_create(&profile).unwrap();
            assert_eq!(loaded.peer_id(), original.peer_id());
            let installed = matches!(
                stage,
                IdentityWriteStage::Replaced | IdentityWriteStage::DirectorySynced
            );
            assert_eq!(loaded.signed_prekey_gen(), u64::from(installed));
            assert!(
                std::fs::read(&path).unwrap() == *before,
                "load must not repair partial keys at {stage:?}"
            );
            if installed {
                assert_eq!(loaded.prev_x25519_public(), Some(original.x25519_public()));
            } else {
                assert_eq!(loaded.x25519_public(), original.x25519_public());
            }
            // A stale partial temporary file is never promoted over a valid
            // identity. Without the committed identity it must fail closed.
            if !installed {
                std::fs::remove_file(path).unwrap();
                assert!(Identity::load_or_create(&profile).is_err());
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn failed_windows_replacement_keeps_old_identity() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let mut identity = Identity::load_or_create(&profile).unwrap();
        let path = dir.path().join("identity.json");
        let old = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
        // Deny delete sharing so the actual OS replacement operation fails.
        let open = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        identity.rotate_signed_prekey().unwrap();
        assert!(identity.save(&profile).is_err());
        drop(open);
        assert!(std::fs::read(&path).unwrap() == *old);
        assert_eq!(
            Identity::load_or_create(&profile)
                .unwrap()
                .signed_prekey_gen(),
            0
        );
    }

    #[test]
    fn temporary_identity_is_private_before_any_secret_is_written() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        write_identity_with(&profile, b"test data", |stage, path| {
            if stage == IdentityWriteStage::Protected {
                assert_eq!(std::fs::metadata(path)?.len(), 0);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    assert_eq!(std::fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
                }
                #[cfg(windows)]
                {
                    let acl = std::process::Command::new("icacls").arg(path).output()?;
                    assert!(acl.status.success());
                    assert!(!String::from_utf8_lossy(&acl.stdout).contains("(I)"));
                }
            }
            Ok(())
        })
        .unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn identity_file_is_owner_only_on_windows() {
        // WP-D: after save, the identity.json DACL must have inheritance
        // stripped (no inherited broad ACEs) so only the owner can read the
        // private key — the Windows analogue of the Unix 0600.
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let mut identity = Identity::generate();
        identity.save(&profile).unwrap();
        identity.rotate_signed_prekey().unwrap();
        identity.save(&profile).unwrap();
        let path = dir.path().join("identity.json");
        // Restored files can inherit broad permissions again. Loading must
        // enforce the same permission policy without rewriting the identity.
        assert!(std::process::Command::new("icacls")
            .arg(&path)
            .arg("/inheritance:e")
            .output()
            .unwrap()
            .status
            .success());
        assert_eq!(
            Identity::load_or_create(&profile).unwrap().peer_id(),
            identity.peer_id()
        );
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
        assert!(
            !acl.contains("Everyone"),
            "Everyone must not have access: {}",
            acl
        );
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

        id.rotate_signed_prekey().unwrap();

        assert_eq!(id.signed_prekey_gen(), 1);
        assert_ne!(
            *id.x25519_public().as_bytes(),
            old_pub,
            "current prekey rotated"
        );
        assert_eq!(
            id.prev_x25519_public().map(|p| *p.as_bytes()),
            Some(old_pub),
            "previous == the old current"
        );
        // secret_for_prekey_pub resolves both current and previous, nothing else.
        assert!(id
            .secret_for_prekey_pub(id.x25519_public().as_bytes())
            .is_some());
        assert!(id.secret_for_prekey_pub(&old_pub).is_some());
        assert!(id.secret_for_prekey_pub(&[0u8; 32]).is_none());
    }

    #[test]
    fn save_and_load_roundtrip_preserves_all_fields() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let original = Identity::generate();
        original.save(&profile).unwrap();

        let loaded = Identity::load_or_create(&profile).unwrap();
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
        let profile = ProfileLock::acquire(dir.path()).unwrap();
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
        let loaded = Identity::load_or_create(&profile).unwrap();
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
        let reloaded = Identity::load_or_create(&profile).unwrap();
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
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let original = Identity::generate();
        original.save(&profile).unwrap();

        let loaded = Identity::load_or_create(&profile).unwrap();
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
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let original = Identity::generate();
        original.save(&profile).unwrap();

        // Strip the ML-KEM fields manually to simulate a Phase 1 file.
        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        file.prekey_format = None;
        file.prekey_lifetime = None;
        file.retained_prekeys = None;
        file.ml_kem_dk = None;
        file.ml_kem_ek = None;
        file.ml_kem_signature = None;
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        // Load — should re-fill ML-KEM, preserve PeerId + X25519.
        let migrated = Identity::load_or_create(&profile).unwrap();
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
    fn corrupt_ml_kem_signature_fails_closed_without_replacement() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let original = Identity::generate();
        original.save(&profile).unwrap();

        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut sig = file.ml_kem_signature.unwrap();
        sig[0] ^= 0x01;
        file.ml_kem_signature = Some(sig);
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        let bytes = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
        assert!(Identity::load_or_create(&profile).is_err());
        assert!(std::fs::read(path).unwrap() == *bytes);
    }

    #[test]
    fn corrupt_prekey_signature_fails_closed_without_replacement() {
        let dir = tempdir().unwrap();
        let profile = ProfileLock::acquire(dir.path()).unwrap();
        let original = Identity::generate();
        original.save(&profile).unwrap();

        // Tamper: flip a bit in the saved x25519_signature.
        let path = dir.path().join("identity.json");
        let mut file: IdentityFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut sig = file.x25519_signature.unwrap();
        sig[0] ^= 0x01;
        file.x25519_signature = Some(sig);
        std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();

        let bytes = zeroize::Zeroizing::new(std::fs::read(&path).unwrap());
        assert!(Identity::load_or_create(&profile).is_err());
        assert!(std::fs::read(path).unwrap() == *bytes);
    }
}
