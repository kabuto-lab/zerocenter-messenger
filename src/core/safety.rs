//! Safety number of two contact IDs (audit/CRYPTO.md §9) and what the interface
//! may say about a contact's key.
//!
//! A PeerId embeds the Ed25519 identity key that signs every prekey and message,
//! so the two IDs are the two trusted keys. A person with a new key therefore
//! arrives as a new contact, never as a silent change of the old one.
use libp2p::PeerId;
use sha2::{Digest, Sha256};

/// 40 hex digits in groups of five, the same on both devices.
pub fn safety_number(one: &PeerId, other: &PeerId) -> String {
    let mut ids = [one.to_bytes(), other.to_bytes()];
    ids.sort();
    let mut hash = Sha256::new();
    hash.update(b"ME55-safety-v1");
    for id in &ids {
        hash.update((id.len() as u32).to_be_bytes());
        hash.update(id);
    }
    let digits = hex::encode(&hash.finalize()[..20]);
    let groups: Vec<&str> = (0..8).map(|i| &digits[i * 5..i * 5 + 5]).collect();
    groups.join(" ")
}

/// What the user has established about a contact's key on this device.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    #[default]
    Unverified,
    Verified,
    /// A mark exists, but for another pair of keys: it no longer counts.
    Changed,
}

impl Verification {
    pub fn of(mark: Option<&str>, current: &str) -> Self {
        match mark {
            None => Self::Unverified,
            Some(mark) if mark == current => Self::Verified,
            Some(_) => Self::Changed,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SafetyDto {
    pub safety_number: String,
    pub verification: Verification,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_get_the_same_number_and_another_key_gets_another() {
        let [a, b, c] = [1_u8, 2, 3].map(|seed| {
            PeerId::from(
                libp2p::identity::Keypair::ed25519_from_bytes([seed; 32])
                    .unwrap()
                    .public(),
            )
        });
        let number = safety_number(&a, &b);
        assert_eq!(number, safety_number(&b, &a));
        assert_ne!(number, safety_number(&a, &c));
        assert_ne!(number, safety_number(&c, &b));
        assert_eq!(number.split(' ').map(str::len).collect::<Vec<_>>(), [5; 8]);

        // The formula written out from audit/CRYPTO.md §9, as the CLI printed it.
        let (x, y) = (a.to_bytes().min(b.to_bytes()), a.to_bytes().max(b.to_bytes()));
        let mut input = b"ME55-safety-v1".to_vec();
        for id in [x, y] {
            input.extend((id.len() as u32).to_be_bytes());
            input.extend(id);
        }
        assert_eq!(number.replace(' ', ""), hex::encode(&Sha256::digest(&input)[..20]));
    }

    #[test]
    fn a_mark_counts_only_for_the_keys_it_was_given_to() {
        assert_eq!(Verification::of(None, "new"), Verification::Unverified);
        assert_eq!(Verification::of(Some("new"), "new"), Verification::Verified);
        assert_eq!(Verification::of(Some("old"), "new"), Verification::Changed);
    }
}
