//! P07 sealed certs with an authenticated recipient prekey selector.
use anyhow::{ensure, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

fn key_nonce(shared: &[u8; 32]) -> Result<Zeroizing<[u8; 44]>> {
    let mut bytes = Zeroizing::new([0; 44]);
    Hkdf::<Sha256>::new(Some(b"ME55-sealed-sender-v2"), shared)
        .expand(b"ME55-sealed-key-nonce-v2", &mut *bytes)
        .map_err(|_| anyhow::anyhow!("invalid sealed KDF length"))?;
    Ok(bytes)
}
pub fn seal(public: &[u8; 32], cert: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    ensure!(cert.len() <= 512, "sender cert too large");
    let ephemeral = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let eph = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*public));
    ensure!(shared.was_contributory(), "low-order sealed key");
    let bytes = key_nonce(shared.as_bytes())?;
    let ct = ChaCha20Poly1305::new(Key::from_slice(&bytes[..32]))
        .encrypt(
            Nonce::from_slice(&bytes[32..]),
            Payload { msg: cert, aad: ad },
        )
        .map_err(|_| anyhow::anyhow!("sealed v2 encrypt failed"))?;
    let mut wire = eph.as_bytes().to_vec();
    wire.extend_from_slice(&ct);
    Ok(wire)
}
pub fn unseal(secret: &StaticSecret, wire: &[u8], ad: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        wire.len() >= 48 && wire.len() <= 32 + 512 + 16,
        "invalid sealed v2 cert length"
    );
    let public: [u8; 32] = wire[..32].try_into()?;
    let shared = secret.diffie_hellman(&PublicKey::from(public));
    ensure!(shared.was_contributory(), "low-order sealed ephemeral");
    let bytes = key_nonce(shared.as_bytes())?;
    ChaCha20Poly1305::new(Key::from_slice(&bytes[..32]))
        .decrypt(
            Nonce::from_slice(&bytes[32..]),
            Payload {
                msg: &wire[32..],
                aad: ad,
            },
        )
        .map_err(|_| anyhow::anyhow!("sealed v2 authentication failed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selector_ad_and_version_cannot_be_replaced() {
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = *PublicKey::from(&secret).as_bytes();
        let wire = seal(&public, b"certificate", b"recipient + generation + prekey").unwrap();
        assert_eq!(
            unseal(&secret, &wire, b"recipient + generation + prekey").unwrap(),
            b"certificate"
        );
        assert!(unseal(&secret, &wire, b"changed generation").is_err());
        assert!(crate::crypto::sealed::unseal_sender_cert(&secret, &wire).is_err());
        let old = crate::crypto::sealed::seal_sender_cert(&public, b"certificate").unwrap();
        assert!(unseal(&secret, &old, b"recipient + generation + prekey").is_err());
        assert!(seal(&[0; 32], b"certificate", b"ad").is_err());
    }
}
