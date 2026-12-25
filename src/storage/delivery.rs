//! Local delivery bookkeeping. Wire bytes and at-rest encryption are unchanged.
use super::{chrono_time, MessageStore};
use anyhow::{ensure, Result};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

pub const MAX_DELIVERY_ATTEMPTS: i64 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Queued,
    AwaitingKeys,
    Sending,
    WaitingDependency,
    Acknowledged,
    Failed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeliverySnapshot {
    pub outbox_id: i64,
    pub history_id: Option<i64>,
    pub state: DeliveryState,
    pub attempts: i64,
    pub expires_at: i64,
    pub next_attempt_at: i64,
    pub error_code: Option<String>,
}

impl MessageStore {
    pub(super) fn migrate_delivery_state(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < 4 {
            let tx = super::SchemaStep::begin(&self.conn)?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS dm_deliveries (
                    outbox_id INTEGER PRIMARY KEY,
                    history_id INTEGER UNIQUE,
                    state TEXT NOT NULL CHECK(state IN
                        ('queued','awaiting_keys','sending','acknowledged','failed','expired')),
                    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                    expires_at INTEGER NOT NULL,
                    next_attempt_at INTEGER NOT NULL DEFAULT 0,
                    error_code TEXT
                );
                INSERT OR IGNORE INTO dm_deliveries(outbox_id, history_id, state, expires_at)
                    SELECT id, NULL, 'queued', created_at + ttl FROM outbox;
                PRAGMA user_version = 4;",
            )?;
            tx.commit()?;
        }
        // An interrupted final attempt must not silently receive a new budget.
        self.conn.execute(
            "UPDATE dm_deliveries SET state = 'failed', error_code = 'retry_exhausted'
             WHERE attempts >= ?1 AND state IN ('queued','awaiting_keys','sending')",
            [MAX_DELIVERY_ATTEMPTS],
        )?;
        Ok(())
    }

    pub fn delivery_for_history(&self, history_id: i64) -> Result<Option<DeliverySnapshot>> {
        self.read_delivery("history_id", history_id)
    }

    pub fn delivery_for_outbox(&self, outbox_id: i64) -> Result<Option<DeliverySnapshot>> {
        self.read_delivery("outbox_id", outbox_id)
    }

    fn read_delivery(&self, column: &str, id: i64) -> Result<Option<DeliverySnapshot>> {
        // column is one of the two private, hard-coded call sites above.
        let sql = format!(
            "SELECT outbox_id, history_id, state, attempts, expires_at,
                    next_attempt_at, error_code FROM dm_deliveries WHERE {column} = ?1"
        );
        let row = self
            .conn
            .query_row(&sql, [id], |r| {
                let state: String = r.get(2)?;
                let expires_at: i64 = r.get(4)?;
                let state = match state.as_str() {
                    "acknowledged" => DeliveryState::Acknowledged,
                    _ if expires_at <= chrono_time() => DeliveryState::Expired,
                    "queued" => DeliveryState::Queued,
                    "awaiting_keys" => DeliveryState::AwaitingKeys,
                    "sending" => DeliveryState::Sending,
                    "waiting_dependency" => DeliveryState::WaitingDependency,
                    "failed" => DeliveryState::Failed,
                    "expired" => DeliveryState::Expired,
                    _ => return Err(rusqlite::Error::InvalidQuery),
                };
                Ok(DeliverySnapshot {
                    outbox_id: r.get(0)?,
                    history_id: r.get(1)?,
                    state,
                    attempts: r.get(3)?,
                    expires_at,
                    next_attempt_at: r.get(5)?,
                    error_code: r.get(6)?,
                })
            })
            .optional()?;
        Ok(row)
    }

    pub fn delivery_can_attempt(&self, id: i64) -> Result<bool> {
        let now = chrono_time();
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox o
             LEFT JOIN dm_deliveries d ON d.outbox_id = o.id
             WHERE o.id = ?1 AND o.created_at + o.ttl > ?2
             AND (d.outbox_id IS NULL OR (d.state IN ('queued','awaiting_keys','sending','waiting_dependency')
                  AND (d.dependency_wait=1 OR d.attempts < ?3) AND d.next_attempt_at <= ?2)))",
            params![id, now, MAX_DELIVERY_ATTEMPTS],
            |r| r.get(0),
        )?)
    }

    /// Call only after the node has checked that no request for this row is
    /// still in flight. A failed ACK/status write must not leave attempt 8
    /// indefinitely labelled "sending" once storage becomes available again.
    pub fn delivery_recover_exhausted(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE dm_deliveries SET state = 'failed', error_code = 'retry_exhausted'
             WHERE outbox_id = ?1 AND attempts >= ?2
               AND state IN ('queued','awaiting_keys','sending')",
            params![id, MAX_DELIVERY_ATTEMPTS],
        )?;
        Ok(())
    }

    pub fn delivery_awaiting_keys(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE dm_deliveries SET state = 'awaiting_keys', error_code = 'awaiting_fresh_prekey'
             WHERE outbox_id = ?1 AND state IN ('queued','awaiting_keys','sending')",
            [id],
        )?;
        Ok(())
    }

    /// Reserve an attempt durably before any transport request is emitted.
    pub fn delivery_begin_send(&self, id: i64) -> Result<bool> {
        let now = chrono_time();
        let tx = self.conn.unchecked_transaction()?;
        let live: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox WHERE id = ?1 AND created_at + ttl > ?2)",
            params![id, now],
            |r| r.get(0),
        )?;
        if !live {
            return Ok(false);
        }
        // Legacy non-DM queue rows have no history association; register them
        // without fabricating a link to an old history row or a receipt.
        tx.execute(
            "INSERT OR IGNORE INTO dm_deliveries(outbox_id, state, expires_at)
             SELECT id, 'queued', created_at + ttl FROM outbox WHERE id = ?1",
            [id],
        )?;
        let changed = tx.execute(
            "UPDATE dm_deliveries SET state = CASE WHEN dependency_wait=1 THEN 'waiting_dependency' ELSE 'sending' END,
                 attempts = attempts + CASE WHEN dependency_wait=1 THEN 0 ELSE 1 END,
                 next_attempt_at = ?2 + 5, error_code = NULL
             WHERE outbox_id = ?1 AND state IN ('queued','awaiting_keys','sending','waiting_dependency')
                 AND (dependency_wait=1 OR attempts < ?3) AND next_attempt_at <= ?2 AND expires_at > ?2",
            params![id, now, MAX_DELIVERY_ATTEMPTS],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    pub fn delivery_failed_attempt(&self, id: i64, code: &'static str) -> Result<()> {
        ensure!(
            matches!(
                code,
                "transport_failed" | "recipient_rejected" | "prekey_failed" | "prepare_failed"
            ),
            "unsupported delivery error code"
        );
        // A durable dependency poll has its own bounded schedule and original
        // expiry; a lost response must not spend the transport attempt budget.
        if self.conn.execute(
            "UPDATE dm_deliveries SET next_attempt_at=?2+30,error_code=?3
            WHERE outbox_id=?1 AND dependency_wait=1 AND state='waiting_dependency'",
            params![id, chrono_time(), code],
        )? == 1
        {
            return Ok(());
        }
        self.conn.execute(
            "UPDATE dm_deliveries SET
               attempts = attempts + CASE WHEN state != 'sending' THEN 1 ELSE 0 END,
               state = CASE WHEN attempts + CASE WHEN state != 'sending' THEN 1 ELSE 0 END >= ?3
                            THEN 'failed' ELSE 'queued' END,
               next_attempt_at = ?2 + CASE WHEN ?4 = 'recipient_rejected' THEN 5
                                     ELSE MIN(300, 5 * (1 << MIN(attempts, 6))) END,
               error_code = ?4
             WHERE outbox_id = ?1 AND state IN ('queued','awaiting_keys','sending')",
            params![id, chrono_time(), MAX_DELIVERY_ATTEMPTS, code],
        )?;
        Ok(())
    }

    /// The recipient cannot open this yet, for a reason that is not its fault:
    /// the same bytes go again, and the attempt does not count.
    pub fn delivery_postpone(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE dm_deliveries SET state='queued',attempts=MAX(0,attempts-1),
             next_attempt_at=?2+30,error_code='recipient_rejected'
             WHERE outbox_id=?1 AND state='sending'",
            params![id, chrono_time()],
        )?;
        Ok(())
    }

    pub fn delivery_prekey_result(&self, peer: &[u8], success: bool) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT d.outbox_id FROM dm_deliveries d JOIN outbox o ON o.id = d.outbox_id
             WHERE o.peer_id = ?1 AND d.state = 'awaiting_keys'",
        )?;
        let ids = stmt
            .query_map([super::outbox_peer_tag(&self.dek, peer)], |r| {
                r.get::<_, i64>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let tx = self.conn.unchecked_transaction()?;
        for id in ids {
            if success {
                self.conn.execute(
                    "UPDATE dm_deliveries SET state = 'queued', next_attempt_at = 0, error_code = NULL
                     WHERE outbox_id = ?1", [id],
                )?;
            } else {
                self.delivery_failed_attempt(id, "prekey_failed")?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Only the node's authenticated, request-bound commit ACK calls this.
    pub fn acknowledge_outbox_dm(&self, id: i64) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        if self.voice_ack_in(&tx, id)? {
            tx.commit()?;
            return Ok(());
        }
        tx.execute("UPDATE mailbox_jobs SET state='acknowledged',error_code=NULL WHERE source_kind=0 AND source_id=?1",[id])?;
        tx.execute(
            "UPDATE group_bootstrap_lane SET ready=1 WHERE outbox_id=?1",
            [id],
        )?;
        tx.execute(
            "UPDATE dm_deliveries SET state = 'acknowledged', error_code = NULL,
                 next_attempt_at = 0 WHERE outbox_id = ?1",
            [id],
        )?;
        tx.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn delivery_deferred(&self, id: i64, retry_after: u32) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE dm_deliveries SET state='waiting_dependency',dependency_wait=1,
            attempts=MAX(0,attempts-CASE WHEN dependency_wait=0 THEN 1 ELSE 0 END),
            next_attempt_at=?2,error_code='waiting_group_state'
            WHERE outbox_id=?1 AND state IN ('sending','queued','waiting_dependency')",
            params![id, chrono_time() + i64::from(retry_after.clamp(5, 300))],
        )?;
        tx.execute(
            "UPDATE group_bootstrap_lane SET ready=1 WHERE outbox_id=?1",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delivery_rejected(
        &self,
        id: i64,
        reason: crate::network::RejectionReason,
    ) -> Result<()> {
        use crate::network::RejectionReason as R;
        let code = match reason {
            R::Expired => "recipient_expired",
            R::NotAuthorized => "membership_changed",
            R::HistoryKeyUnavailable => "history_key_unavailable",
            R::SessionReplaced => "session_replaced_requires_resend",
            R::ExpiredPrekey => "expired_prekey",
            R::UnknownPrekeyGeneration => "unknown_prekey_generation",
            R::ProtocolUpgrade => "protocol_upgrade_requires_resend",
            R::PqRequired => "pq_required",
            R::PqInvalidCiphertext => "pq_invalid_ciphertext",
            R::PqSessionUpgradeRequired => "pq_session_upgrade_required",
            R::InvalidContent => "invalid_content",
            R::RetryLater => "recipient_rejected",
        };
        self.conn.execute("UPDATE dm_deliveries SET state='failed',error_code=?2 WHERE outbox_id=?1 AND state!='acknowledged'",
            params![id,code])?;
        Ok(())
    }

    pub fn retry_delivery(&self, history_id: i64) -> Result<Vec<u8>> {
        let now = chrono_time();
        let tx = self.conn.unchecked_transaction()?;
        let peer: Vec<u8> = tx.query_row(
            "SELECT m.recipient FROM messages m JOIN dm_deliveries d ON d.history_id = m.id
             WHERE m.id = ?1",
            [history_id],
            |r| r.get(0),
        )?;
        let changed = tx.execute(
            "UPDATE dm_deliveries SET state = 'queued', attempts = 0,
                 next_attempt_at = 0, error_code = NULL
             WHERE history_id = ?1 AND state = 'failed' AND expires_at > ?2
                 AND COALESCE(error_code,'') NOT IN ('protocol_upgrade_requires_resend','session_replaced_requires_resend','expired_prekey','unknown_prekey_generation','pq_policy_requires_resend')
                 AND EXISTS(SELECT 1 FROM outbox WHERE id = dm_deliveries.outbox_id)",
            params![history_id, now],
        )?;
        ensure!(changed == 1, "message is not retryable or has expired");
        tx.commit()?;
        Ok(peer)
    }
}

#[cfg(test)]
#[path = "delivery_tests.rs"]
mod tests;
