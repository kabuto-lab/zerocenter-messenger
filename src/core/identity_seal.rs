//! Sealed form of `identity.json`: the same JSON, encrypted with a key of the
//! OS key store. Design and rules: plans/RELEASE_100/reports/R1_ADR.md.
use super::*;
use crate::crypto::keyring::{IdentityKeyStore, SecretKey};
use anyhow::ensure;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::RngCore;
use zeroize::Zeroizing;

/// Whether this build seals the identity of an ordinary profile. Reading a
/// sealed file and keeping it sealed do not depend on this.
pub const SEALING_ENABLED: bool = cfg!(feature = "identity-seal");

const FORMAT: &str = "ME55-identity-sealed";
const VERSION: u32 = 1;
/// Domain separator, distinct from every other one (INVARIANTS §1).
const DOMAIN: &[u8] = b"ME55-identity-seal-v1";

#[derive(Serialize, Deserialize)]
pub(super) struct SealedIdentity {
    format: String,
    version: u32,
    peer_id: String,
    nonce: String,
    ciphertext: String,
}

fn associated_data(peer_id: &str) -> Vec<u8> {
    [DOMAIN, &VERSION.to_be_bytes()[..], peer_id.as_bytes()].concat()
}

impl SealedIdentity {
    /// `None` when `data` is anything but a sealed identity: the caller then
    /// reads it as an open one and reports what is wrong with it.
    pub(super) fn parse(data: &str) -> Result<Option<Self>> {
        #[derive(Deserialize)]
        struct Probe {
            format: Option<String>,
            version: Option<u32>,
        }
        match serde_json::from_str::<Probe>(data) {
            Ok(probe) if probe.format.as_deref() == Some(FORMAT) => {
                ensure!(
                    probe.version.is_some_and(|version| version <= VERSION),
                    "identity seal format is newer than this client"
                );
                let sealed = serde_json::from_str(data)
                    .context("invalid sealed identity.json; refusing to replace it")?;
                Ok(Some(sealed))
            }
            _ => Ok(None),
        }
    }

    pub(super) fn seal(
        key: &SecretKey,
        peer_id: &PeerId,
        open: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let peer_id = peer_id.to_string();
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = ChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: open,
                    aad: &associated_data(&peer_id),
                },
            )
            .map_err(|_| anyhow::anyhow!("identity encryption failed"))?;
        let sealed = Self {
            format: FORMAT.into(),
            version: VERSION,
            peer_id,
            nonce: hex::encode(nonce),
            ciphertext: hex::encode(ciphertext),
        };
        // The open file is about to disappear: prove that this one opens.
        ensure!(
            sealed.open(key)?.as_slice() == open,
            "sealed identity does not open"
        );
        Ok(Zeroizing::new(serde_json::to_vec_pretty(&sealed)?))
    }

    pub(super) fn open(&self, key: &SecretKey) -> Result<Zeroizing<Vec<u8>>> {
        let damaged =
            "sealed identity.json does not open with the stored key; refusing to replace it";
        let nonce = hex::decode(&self.nonce).context(damaged)?;
        let ciphertext = hex::decode(&self.ciphertext).context(damaged)?;
        ensure!(nonce.len() == 12, damaged);
        ChaCha20Poly1305::new(Key::from_slice(&key[..]))
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &associated_data(&self.peer_id),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| anyhow::anyhow!(damaged))
    }

    pub(super) fn peer_id(&self) -> &str {
        &self.peer_id
    }
}

/// PeerId written in an identity file, open or sealed, without any key.
/// `None`: no file, or it cannot be read as an identity.
pub(crate) fn peer_id_on_disk(directory: &std::path::Path) -> Option<PeerId> {
    #[derive(Deserialize)]
    struct Public {
        public_key: [u8; 32],
    }
    let data = Zeroizing::new(std::fs::read_to_string(directory.join("identity.json")).ok()?);
    if let Ok(Some(sealed)) = SealedIdentity::parse(&data) {
        return sealed.peer_id().parse().ok();
    }
    let public: Public = serde_json::from_str(&data).ok()?;
    let key = libp2p::identity::ed25519::PublicKey::try_from_bytes(&public.public_key).ok()?;
    Some(PeerId::from(libp2p::identity::PublicKey::from(key)))
}

pub(crate) fn sealed_on_disk(directory: &std::path::Path) -> bool {
    std::fs::read_to_string(directory.join("identity.json"))
        .is_ok_and(|data| !matches!(SealedIdentity::parse(&Zeroizing::new(data)), Ok(None)))
}

/// Whether the application would seal the identity of an older version, which that
/// version cannot read afterwards. No file or a damaged one: nothing to lose.
pub(crate) fn would_be_sealed(directory: &std::path::Path) -> bool {
    SEALING_ENABLED && peer_id_on_disk(directory).is_some() && !sealed_on_disk(directory)
}

/// Lets a loaded identity be read again without asking the key store.
pub(super) struct HeldKey(pub Option<SecretKey>);
impl IdentityKeyStore for HeldKey {
    fn load(&self) -> Result<Option<SecretKey>> {
        Ok(self.0.clone())
    }
    fn create(&self) -> Result<SecretKey> {
        anyhow::bail!("identity key store unavailable")
    }
}

#[cfg(test)]
#[path = "identity_seal_tests.rs"]
mod tests;
