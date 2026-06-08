//! Per-profile data-encryption-key (DEK) management.
//!
//! The DEK is a 32-byte random symmetric key used to AEAD-encrypt all
//! at-rest blobs (ratchet sessions today; more later). It is **stored in
//! the OS-native secret store** so the bytes never touch disk in our
//! data directory:
//!
//! - **Windows:** Credential Manager (DPAPI-backed).
//! - **macOS:** Keychain.
//! - **Linux:** Secret Service via dbus (gnome-keyring, kwallet, ...).
//!
//! Service / account convention:
//! - service = `"ME55-messenger"` (constant)
//! - account = the profile name (e.g. `"alice"`)
//!
//! The DEK is encoded as lowercase hex (64 chars) inside the keyring.

use anyhow::{anyhow, Result};
use rand::RngCore;
use tracing::{info, warn};

const KEYRING_SERVICE: &str = "ME55-messenger";
const DEK_LEN: usize = 32;

/// Provenance of a DEK returned by [`load_or_create_dek`] (WP-K / F14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DekSource {
    /// Loaded from / freshly stored in the OS keyring — durable across restart.
    Keyring,
    /// Ephemeral fallback (keyring unreachable; only with `allow_ephemeral`).
    /// At-rest blobs written under this DEK are unrecoverable after restart, so
    /// the store skips the DEK-fingerprint gate for an explicitly-ephemeral run.
    Ephemeral,
}

/// A DEK plus its provenance. Callers use `source` to decide whether to trust
/// at-rest persistence; the store uses it to bypass the fingerprint gate for an
/// explicitly-ephemeral run.
pub struct DekHandle {
    pub dek: [u8; DEK_LEN],
    pub source: DekSource,
}

/// Look up the DEK for `profile`. If none is stored yet, generate a fresh
/// 32-byte random DEK and persist it under the OS keyring.
///
/// On a system where the OS keyring is unreachable (e.g. headless Linux
/// with no secret-service daemon), this returns the same fresh DEK but
/// **without persisting it** and emits a loud warning. The implication:
/// every restart will produce a different DEK, so any encrypted-at-rest
/// blobs become unreadable. That's a deliberate "fail loud" — silently
/// falling back to plaintext-at-rest would be worse.
pub fn load_or_create_dek(profile: &str, allow_ephemeral: bool) -> Result<DekHandle> {
    let entry = match keyring::Entry::new(KEYRING_SERVICE, profile) {
        Ok(e) => e,
        Err(e) => return ephemeral_or_fail(allow_ephemeral, format!("OS keyring unavailable: {e}")),
    };

    match entry.get_password() {
        Ok(hex_str) => {
            let bytes = hex::decode(hex_str.trim())
                .map_err(|e| anyhow!("DEK in keyring is not valid hex: {}", e))?;
            if bytes.len() != DEK_LEN {
                return Err(anyhow!(
                    "DEK in keyring has wrong length {} (expected {})",
                    bytes.len(),
                    DEK_LEN
                ));
            }
            let mut dek = [0u8; DEK_LEN];
            dek.copy_from_slice(&bytes);
            info!("Loaded DEK from OS keyring for profile '{}'", profile);
            Ok(DekHandle { dek, source: DekSource::Keyring })
        }
        Err(keyring::Error::NoEntry) => {
            let dek = random_dek();
            let encoded = hex::encode(dek);
            entry
                .set_password(&encoded)
                .map_err(|e| anyhow!("Failed to store DEK in OS keyring: {}", e))?;
            info!(
                "Generated new DEK and stored in OS keyring for profile '{}'",
                profile
            );
            Ok(DekHandle { dek, source: DekSource::Keyring })
        }
        Err(e) => ephemeral_or_fail(allow_ephemeral, format!("OS keyring read failed: {e}")),
    }
}

/// F14 (WP-K) fail-closed default: refuse to start with an ephemeral DEK unless
/// the operator explicitly opted in (`--allow-ephemeral-dek`). Silently using a
/// throwaway DEK corrupts at-rest after restart — the very bug F14 fixes.
fn ephemeral_or_fail(allow_ephemeral: bool, why: String) -> Result<DekHandle> {
    if !allow_ephemeral {
        return Err(anyhow!(
            "{why}; refusing to start with an ephemeral DEK (at-rest data would be \
             unrecoverable after restart). Pass --allow-ephemeral-dek to override."
        ));
    }
    warn!(
        "{why}; using an EPHEMERAL DEK (--allow-ephemeral-dek). At-rest blobs will \
         NOT survive restart."
    );
    Ok(DekHandle {
        dek: random_dek(),
        source: DekSource::Ephemeral,
    })
}

fn random_dek() -> [u8; DEK_LEN] {
    let mut dek = [0u8; DEK_LEN];
    rand::rngs::OsRng.fill_bytes(&mut dek);
    dek
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_fails_closed_without_flag() {
        // F14: keyring-unreachable must HARD-FAIL by default (no silent ephemeral).
        assert!(ephemeral_or_fail(false, "test".into()).is_err());
    }

    #[test]
    fn ephemeral_allowed_with_flag_is_tagged() {
        let h = ephemeral_or_fail(true, "test".into()).expect("flag permits ephemeral");
        assert_eq!(h.source, DekSource::Ephemeral);
    }
}
