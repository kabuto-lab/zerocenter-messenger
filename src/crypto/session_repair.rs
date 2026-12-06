//! Repair-specific root separation and directional key confirmation.
use anyhow::Result;
use hkdf::Hkdf;
use hmac::{digest::KeyInit, Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

pub fn root(mut x3dh: [u8; 32], transcript: &[u8; 32]) -> [u8; 32] {
    let mut root = [0; 32];
    Hkdf::<Sha256>::new(Some(transcript), &x3dh)
        .expand(b"ME55-session-repair-root-v1", &mut root)
        .expect("HKDF length");
    x3dh.zeroize();
    root
}
fn mac(key: &[u8; 32], tag: &[u8; 32], role: u8) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC key");
    mac.update(b"ME55-session-repair-confirm-v1");
    mac.update(&[role]);
    mac.update(tag);
    mac
}
pub fn confirmation(key: &[u8; 32], tag: &[u8; 32], role: u8) -> [u8; 32] {
    mac(key, tag, role).finalize().into_bytes().into()
}
pub fn verify_confirmation(
    key: &[u8; 32],
    tag: &[u8; 32],
    role: u8,
    value: &[u8; 32],
) -> Result<()> {
    mac(key, tag, role)
        .verify_slice(value)
        .map_err(|_| anyhow::anyhow!("repair key confirmation failed"))
}
pub fn associated_data(legacy: &[u8], tag: &[u8; 32]) -> Vec<u8> {
    let mut out = b"ME55-session-repair-ad-v1".to_vec();
    out.extend_from_slice(&(legacy.len() as u32).to_be_bytes());
    out.extend_from_slice(legacy);
    out.extend_from_slice(tag);
    out
}
pub fn validate_public(public: &[u8; 32]) -> Result<()> {
    // Public input validation only; this fixed scalar is not key material.
    let probe = x25519_dalek::StaticSecret::from([0x91; 32]);
    anyhow::ensure!(
        probe
            .diffie_hellman(&x25519_dalek::PublicKey::from(*public))
            .was_contributory(),
        "non-contributory X25519 input"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_confirmation_and_ad_are_transcript_and_role_bound() {
        let a = root([2; 32], &[3; 32]);
        let b = root([2; 32], &[4; 32]);
        assert_ne!(a, b);
        assert_ne!(a, [2; 32]);
        let proof = confirmation(&a, &[3; 32], 0);
        verify_confirmation(&a, &[3; 32], 0, &proof).unwrap();
        assert!(verify_confirmation(&a, &[3; 32], 1, &proof).is_err());
        assert!(verify_confirmation(&b, &[3; 32], 0, &proof).is_err());
        assert!(verify_confirmation(&a, &[4; 32], 0, &proof).is_err());
        assert_ne!(
            associated_data(b"peers", &[3; 32]),
            associated_data(b"peers", &[4; 32])
        );
    }
}
