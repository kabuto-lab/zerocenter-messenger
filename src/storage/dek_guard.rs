//! Read-only DEK validation, deliberately run before the first migration.
use super::*;

impl MessageStore {
    fn table_exists(&self, table: &str) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |row| row.get(0),
        )?)
    }

    pub(super) fn validate_existing_dek(
        &self,
        source: crate::crypto::keyring::DekSource,
    ) -> Result<()> {
        if self.table_exists("dek_fingerprint")? {
            let stored: Option<Vec<u8>> = self
                .conn
                .query_row("SELECT tag FROM dek_fingerprint WHERE id=0", [], |row| {
                    row.get(0)
                })
                .optional()?;
            if let Some(tag) = stored {
                anyhow::ensure!(
                    tag == dek_fingerprint_tag(&self.dek)
                        || source == crate::crypto::keyring::DekSource::Ephemeral,
                    "at-rest DEK generation mismatch: this database was written under a different DEK. Restore the original keyring DEK."
                );
                return Ok(());
            }
        }

        // All AEAD-at-rest stores, including legacy databases containing only
        // an outbox, an OTPK or group data. Names are constants, never user SQL.
        let mut populated = false;
        for (table, column) in [
            ("messages", "ciphertext"),
            ("ratchet_sessions", "state_blob"),
            ("outbox", "ciphertext"),
            ("my_otpks", "x25519_priv"),
            ("mailbox_drops", "wire_ciphertext"),
            ("group_messages", "ciphertext"),
            ("my_sender_keys", "state_blob"),
            ("their_sender_keys", "state_blob"),
            ("receive_branches", "body"),
            ("receive_branch_tombstones", "body"),
            ("session_anchors", "body"),
            ("session_repair_pending", "body"),
            ("session_repair_commits", "body"),
            ("group_dependencies", "body"),
            ("group_recovery_requests", "body"),
            ("group_recovery_seen", "body"),
            ("group_authority", "body"),
            ("mailbox_jobs", "body"),
            ("mailbox_replicas", "body"),
            ("mailbox_fetch", "body"),
            ("mailbox_ack_intents", "body"),
            ("mailbox_cursors", "body"),
            ("voice_files", "body"),
            ("voice_chunks", "body"),
            ("voice_targets", "body"),
            ("local_profile", "body"),
        ] {
            if !self.table_exists(table)? {
                continue;
            }
            let mut statement = self.conn.prepare(&format!(
                "SELECT {column} FROM {table} WHERE length({column}) > 0"
            ))?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                populated = true;
                let blob: Vec<u8> = row.get(0)?;
                if self.decrypt_at_rest(&blob).is_ok() {
                    return Ok(());
                }
            }
        }
        anyhow::ensure!(!populated,
            "at-rest DEK does not decrypt this database's existing data and no fingerprint is present — refusing to seed a wrong DEK. Restore the original keyring DEK."
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrong_key_does_not_change_legacy_outbox_or_database_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let peer = [7u8; 38];
        {
            let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
            let blob = store.encrypt_at_rest(b"unsent legacy message");
            store.conn.execute("INSERT INTO outbox(peer_id,ciphertext,created_at,ttl,is_wire_bytes) VALUES(?1,?2,?3,3600,0)", params![&peer[..],blob,chrono_time()]).unwrap();
            store
                .conn
                .execute_batch("DELETE FROM dek_fingerprint; PRAGMA user_version=0;")
                .unwrap();
        }
        let path = dir.path().join("messages.db");
        let before = std::fs::read(&path).unwrap();
        assert!(MessageStore::open(dir.path(), [2; 32]).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
        assert_eq!(
            store.outbox_get_for(&peer).unwrap()[0].1,
            b"unsent legacy message"
        );
    }

    #[test]
    fn private_otpk_alone_prevents_adopting_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        let id;
        {
            let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
            id = store.add_my_otpk(&[3; 32], &[4; 32], &[5; 64]).unwrap();
            store
                .conn
                .execute("DELETE FROM dek_fingerprint", [])
                .unwrap();
        }
        assert!(MessageStore::open(dir.path(), [2; 32]).is_err());
        let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
        assert_eq!(store.load_otpk_private(id).unwrap(), Some([3; 32]));
    }

    #[test]
    fn valid_later_blob_can_prove_key_after_corrupted_first_blob() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = MessageStore::open(dir.path(), [1; 32]).unwrap();
            store.store_message(b"a", b"b", b"first", 3600).unwrap();
            store.store_message(b"a", b"b", b"second", 3600).unwrap();
            store
                .conn
                .execute_batch(
                    "UPDATE messages SET ciphertext=X'00' WHERE id=1; DELETE FROM dek_fingerprint;",
                )
                .unwrap();
        }
        assert!(MessageStore::open(dir.path(), [1; 32]).is_ok());
    }
}
