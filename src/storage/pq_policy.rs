//! P08 monotonic capability/establishment pin and immutable prepared-suite metadata.
use super::*;
use crate::crypto::ratchet::EstablishmentSuite as Suite;
use sha2::Digest;
#[derive(Serialize, Deserialize)]
struct SuiteRecord {
    suite: Suite,
    scope: u8,
    row: i64,
    recipient: Vec<u8>,
    wire_sha256: [u8; 32],
    expires_at: i64,
    slot: Option<i64>,
}

impl MessageStore {
    pub(super) fn migrate_pq_policy(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 9 {
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        let has_column:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('outbox') WHERE name='establishment_suite')",[],|r|r.get(0))?;
        if !has_column {
            tx.execute_batch("ALTER TABLE outbox ADD COLUMN establishment_suite BLOB;")?;
        }
        let has_mail_column:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('mailbox_drops') WHERE name='establishment_suite')",[],|r|r.get(0))?;
        if !has_mail_column {
            tx.execute_batch("ALTER TABLE mailbox_drops ADD COLUMN establishment_suite BLOB;")?;
        }
        tx.execute_batch("CREATE TABLE IF NOT EXISTS pq_peer_watermarks(tag BLOB PRIMARY KEY, pq_required INTEGER NOT NULL CHECK(pq_required=1));
            DELETE FROM session_repair_pending WHERE commit_sent=0;")?;
        let peers = {
            let mut q =
                tx.prepare("SELECT peer_id FROM prekeys_seen WHERE ml_kem_ek IS NOT NULL")?;
            let rows = q
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for peer in peers {
            self.require_peer_pq_in(&tx, &peer)?;
        }
        tx.execute_batch("PRAGMA user_version=9;")?;
        tx.commit()?;
        Ok(())
    }
    pub(super) fn require_peer_pq_in(&self, tx: &Connection, peer: &[u8]) -> Result<()> {
        tx.execute("INSERT INTO pq_peer_watermarks(tag,pq_required) VALUES(?1,1) ON CONFLICT(tag) DO NOTHING",[self.repair_index(b"pq-required",peer)])?;
        Ok(())
    }
    pub fn peer_requires_pq(&self, peer: &[u8]) -> Result<bool> {
        let marked: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pq_peer_watermarks WHERE tag=?1 AND pq_required=1)",
            [self.repair_index(b"pq-required", peer)],
            |r| r.get(0),
        )?;
        Ok(marked
            || self.load_pq_prekey(peer)?.is_some()
            || self
                .session_anchor(peer)?
                .is_some_and(|a| a.establishment_suite == Suite::HybridX25519MlKem768))
    }
    pub(super) fn outbox_suite_record(
        &self,
        id: i64,
        wire: &[u8],
        state: &[u8],
    ) -> Result<Vec<u8>> {
        let (recipient, expires_at): (Vec<u8>, i64) = self.conn.query_row(
            "SELECT peer_id,created_at+ttl FROM outbox WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let suite = std::str::from_utf8(state)
            .ok()
            .and_then(|s| crate::crypto::ratchet::RatchetState::from_json(s).ok())
            .map_or(Suite::Unknown, |s| s.establishment_suite());
        Ok(self.encrypt_at_rest(&serde_json::to_vec(&SuiteRecord {
            suite,
            scope: 0,
            row: id,
            recipient,
            wire_sha256: sha2::Sha256::digest(wire).into(),
            expires_at,
            slot: None,
        })?))
    }
    pub fn outbox_suite(&self, id: i64) -> Result<Suite> {
        let (wire,meta,recipient,expires_at):(Vec<u8>,Option<Vec<u8>>,Vec<u8>,i64)=self.conn.query_row("SELECT ciphertext,establishment_suite,peer_id,created_at+ttl FROM outbox WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        self.verify_suite_record(
            meta,
            SuiteRecord {
                suite: Suite::Unknown,
                scope: 0,
                row: id,
                recipient,
                wire_sha256: sha2::Sha256::digest(self.decrypt_at_rest(&wire)?).into(),
                expires_at,
                slot: None,
            },
        )
    }
    /// SHA-256 of a prepared wire, without reading the wire itself.
    pub fn outbox_wire_digest(&self, id: i64) -> Result<Option<[u8; 32]>> {
        let meta: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT establishment_suite FROM outbox WHERE id=?1 AND is_wire_bytes=1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        let Some(meta) = meta else { return Ok(None) };
        let record: SuiteRecord = serde_json::from_slice(&self.decrypt_at_rest(&meta)?)?;
        anyhow::ensure!(
            record.scope == 0 && record.row == id,
            "prepared suite binding mismatch"
        );
        Ok(Some(record.wire_sha256))
    }
    pub fn outbox_suite_for_wire(&self, id: i64, wire: &[u8]) -> Result<Suite> {
        let suite = self.outbox_suite(id)?;
        let stored: Vec<u8> = self.conn.query_row(
            "SELECT ciphertext FROM outbox WHERE id=?1 AND is_wire_bytes=1",
            [id],
            |r| r.get(0),
        )?;
        anyhow::ensure!(
            self.decrypt_at_rest(&stored)? == wire,
            "wire differs from classified prepared message"
        );
        Ok(suite)
    }
    fn verify_suite_record(&self, blob: Option<Vec<u8>>, expected: SuiteRecord) -> Result<Suite> {
        let Some(blob) = blob else {
            return Ok(Suite::Unknown);
        };
        let proof: SuiteRecord = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
        anyhow::ensure!(
            proof.scope == expected.scope
                && proof.row == expected.row
                && proof.recipient == expected.recipient
                && proof.wire_sha256 == expected.wire_sha256
                && proof.expires_at == expected.expires_at
                && proof.slot == expected.slot,
            "prepared suite binding mismatch"
        );
        Ok(proof.suite)
    }
    pub fn mailbox_drop_record_with_suite(
        &self,
        recipient: &[u8],
        slot: i64,
        wire: &[u8],
        expires_at: i64,
        suite: Suite,
    ) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;
        let id = self.mailbox_drop_record(recipient, slot, wire, expires_at)?;
        let record = SuiteRecord {
            suite,
            scope: 1,
            row: id,
            recipient: recipient.to_vec(),
            wire_sha256: sha2::Sha256::digest(wire).into(),
            expires_at,
            slot: Some(slot),
        };
        tx.execute(
            "UPDATE mailbox_drops SET establishment_suite=?2 WHERE id=?1",
            params![id, self.encrypt_at_rest(&serde_json::to_vec(&record)?)],
        )?;
        tx.commit()?;
        Ok(id)
    }
    pub fn mailbox_drop_suite(&self, id: i64) -> Result<Suite> {
        let (wire,meta,recipient,expires_at,slot):(Vec<u8>,Option<Vec<u8>>,Vec<u8>,i64,i64)=self.conn.query_row("SELECT wire_ciphertext,establishment_suite,recipient_pid,expires_at,slot_id FROM mailbox_drops WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        self.verify_suite_record(
            meta,
            SuiteRecord {
                suite: Suite::Unknown,
                scope: 1,
                row: id,
                recipient,
                wire_sha256: sha2::Sha256::digest(self.decrypt_at_rest(&wire)?).into(),
                expires_at,
                slot: Some(slot),
            },
        )
    }
    pub fn delivery_policy_failure(&self, id: i64, code: &str) -> Result<()> {
        self.conn.execute("UPDATE dm_deliveries SET state='failed',error_code=?2 WHERE outbox_id=?1 AND state!='acknowledged'",params![id,code])?;
        Ok(())
    }
    pub fn fail_peer_policy(&self, peer: &[u8], code: &str) -> Result<()> {
        self.conn.execute("UPDATE dm_deliveries SET state='failed',error_code=?2 WHERE state='awaiting_keys' AND outbox_id IN (SELECT id FROM outbox WHERE peer_id=?1)",params![outbox_peer_tag(&self.dek,peer),code])?;
        Ok(())
    }
    pub fn delivery_wait_pq_upgrade(&self, id: i64, confirmation: bool) -> Result<()> {
        self.conn.execute("UPDATE dm_deliveries SET state='awaiting_keys',next_attempt_at=?2+5,error_code=?3 WHERE outbox_id=?1 AND state IN ('queued','awaiting_keys','sending')",
            params![id,chrono_time(),if confirmation {"awaiting_pq_upgrade_confirmation"} else {"pq_session_upgrade_required"}])?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "pq_policy_tests.rs"]
mod tests;
