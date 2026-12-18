//! Bound unconsumed prekeys without discarding keys needed by offline mail.
use super::*;
use crate::protocol::prekey::{CLOCK_SKEW, MAX_ENVELOPE_LIFETIME, PREKEY_PERIOD};

pub(super) const MAX_SERVED_OTPKS: i64 = 4096;
// A fetched key may be used until its signed-prekey send window closes; the
// resulting envelope may remain offline for a further full lifetime.
const RETENTION: i64 = PREKEY_PERIOD + MAX_ENVELOPE_LIFETIME + 2 * CLOCK_SKEW;

impl MessageStore {
    pub fn cleanup_expired_otpks(&self, now: i64) -> Result<usize> {
        Ok(self.conn.execute(
            "DELETE FROM my_otpks WHERE consumed_at IS NOT NULL OR served_at < ?1",
            [now.saturating_sub(RETENTION)],
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sybil_fetches_cannot_grow_served_pool_past_limit_or_destroy_pending_key() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
        let first = store.add_my_otpk(&[2; 32], &[3; 32], &[4; 64]).unwrap();
        let (served, ..) = store.pop_unused_otpk().unwrap().unwrap();
        assert_eq!(first, served);
        // Fill with synthetic rows without generating thousands of keypairs.
        store.conn.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?1)
            INSERT INTO my_otpks(x25519_priv,x25519_pub,signature,created_at,served_at)
            SELECT k.x25519_priv,k.x25519_pub,k.signature,k.created_at,k.served_at FROM my_otpks k,n WHERE k.id=?2",
            params![MAX_SERVED_OTPKS-1,first]).unwrap();
        store.add_my_otpk(&[5; 32], &[6; 32], &[7; 64]).unwrap();
        assert!(store.pop_unused_otpk().unwrap().is_none());
        assert_eq!(store.unused_otpk_count().unwrap(), 1);
        assert_eq!(store.load_otpk_private(first).unwrap(), Some([2; 32]));
        store.mark_otpk_consumed(first).unwrap();
        assert!(store.pop_unused_otpk().unwrap().is_some());
        assert!(store.load_otpk_private(first).unwrap().is_none());
    }

    #[test]
    fn served_key_survives_full_send_and_offline_windows_then_expires() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
        let id = store.add_my_otpk(&[2; 32], &[3; 32], &[4; 64]).unwrap();
        store.pop_unused_otpk().unwrap().unwrap();
        store
            .conn
            .execute("UPDATE my_otpks SET served_at=1000 WHERE id=?1", [id])
            .unwrap();
        assert_eq!(store.cleanup_expired_otpks(1000 + RETENTION).unwrap(), 0);
        assert_eq!(store.load_otpk_private(id).unwrap(), Some([2; 32]));
        assert_eq!(store.cleanup_expired_otpks(1001 + RETENTION).unwrap(), 1);
        assert!(store.load_otpk_private(id).unwrap().is_none());
    }
}
