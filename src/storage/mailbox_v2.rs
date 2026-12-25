//! P11 immutable offline jobs. All bodies use the existing profile DEK AEAD.
use super::*;
use crate::crypto::ratchet::EstablishmentSuite as Suite;
use crate::network::mailbox_codec::{decode, encode};
use crate::protocol::{
    mailbox::{MailboxRecord, StoreReceipt, MAX_WIRE},
    ProtocolMessage,
};
use anyhow::ensure;
use sha2::Digest;

#[derive(Clone, Serialize, Deserialize)]
enum Content {
    Wire {
        #[serde(with = "crate::protocol::mailbox::bytes::wire")]
        wire: Vec<u8>,
    },
    Signed {
        record: MailboxRecord,
    },
    // The source row remains intact even if bytes are malformed or exceed the new cap.
    RequiresResend,
}

#[derive(Clone, Serialize, Deserialize)]
struct JobBody {
    version: u8,
    id: i64,
    source_kind: u8,
    source_id: i64,
    expires_at: i64,
    suite: Suite,
    content: Content,
}
impl JobBody {
    fn wire(&self) -> Option<&[u8]> {
        match &self.content {
            Content::Wire { wire } => Some(wire),
            Content::Signed { record } => Some(&record.wire),
            Content::RequiresResend => None,
        }
    }
}

// No Debug: never dump stored application ciphertext or suite metadata into logs.
pub struct OfflineJob {
    pub id: i64,
    pub source_kind: u8,
    pub source_id: i64,
    pub expires_at: i64,
    pub suite: Suite,
    pub record: MailboxRecord,
}

impl MessageStore {
    pub fn mailbox_import_prepared(&self, limit: usize, now: i64) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        let mut select=tx.prepare("SELECT id,ciphertext,created_at+ttl,peer_id FROM outbox o WHERE is_wire_bytes=1 AND kind<3
            AND NOT EXISTS(SELECT 1 FROM mailbox_jobs j WHERE j.source_kind=0 AND j.source_id=o.id) ORDER BY id LIMIT ?1")?;
        let rows = select
            .query_map([limit.min(128) as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(select);
        let count = rows.len();
        for (source_id, encrypted, expiry, peer) in rows {
            let parsed = (|| -> Result<(Vec<u8>, i64, Suite)> {
                let wire = self.decrypt_at_rest(&encrypted)?;
                let deadline = Self::legacy_mailbox_wire(&wire, expiry, now)?;
                let envelope: ProtocolMessage = serde_json::from_slice(&wire)?;
                ensure!(
                    outbox_peer_tag(&self.dek, &envelope.to) == peer,
                    "offline recipient mismatch"
                );
                Ok((wire, deadline, self.outbox_suite(source_id)?))
            })();
            let (content, expires_at, suite, state) = match parsed {
                Ok((wire, expiry, suite)) => (
                    Content::Wire { wire },
                    expiry,
                    suite,
                    if expiry > now { "queued" } else { "expired" },
                ),
                Err(_) => (
                    Content::RequiresResend,
                    expiry,
                    Suite::Unknown,
                    "requires_resend",
                ),
            };
            self.insert_offline_job_in(
                &tx,
                JobBody {
                    version: 1,
                    id: 0,
                    source_kind: 0,
                    source_id,
                    expires_at,
                    suite,
                    content,
                },
                state,
            )?;
        }
        tx.commit()?;
        Ok(count)
    }

    pub fn mailbox_cleanup(&self, now: i64) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM mailbox_jobs WHERE expires_at<=?1", [now])?;
        tx.execute("DELETE FROM mailbox_fetch WHERE expires_at<=?1", [now])?;
        tx.execute(
            "DELETE FROM mailbox_ack_intents WHERE expires_at<=?1",
            [now],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mailbox_replica_exists(&self, id: i64, keeper: &[u8], now: i64) -> Result<bool> {
        let body = self.load_offline_body(id)?;
        let Content::Signed { record } = &body.content else {
            return Ok(false);
        };
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM mailbox_replicas WHERE job_id=?1 AND keeper_tag=?2",
                params![id, self.repair_index(b"mailbox-v2-keeper", keeper)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(blob) = blob {
            let receipt: StoreReceipt = decode(&self.decrypt_at_rest(&blob)?)?;
            receipt.verify(record, keeper, now)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub fn mailbox_begin_attempt(&self, id: i64, now: i64) -> Result<Option<i64>> {
        self.begin_attempt(id, now, 5, 300)
    }
    /// Every attempt of an alias is a connection of its own, so they are rarer.
    pub fn mailbox_begin_alias_attempt(&self, id: i64, now: i64) -> Result<Option<i64>> {
        self.begin_attempt(id, now, 30, 1800)
    }
    fn begin_attempt(&self, id: i64, now: i64, first: i64, longest: i64) -> Result<Option<i64>> {
        let tx = self.conn.unchecked_transaction()?;
        let attempts:Option<i64>=tx.query_row("SELECT attempts FROM mailbox_jobs WHERE id=?1 AND state='queued' AND expires_at>?2 AND next_attempt<=?2",params![id,now],|r|r.get(0)).optional()?;
        let Some(attempts) = attempts else {
            return Ok(None);
        };
        let base = (first * (1i64 << attempts.min(6))).min(longest);
        let jitter = (rand::random::<u16>() as i64) % (base / 5 + 1);
        tx.execute("UPDATE mailbox_jobs SET attempts=min(attempts+1,1000000),next_attempt=min(expires_at,?2) WHERE id=?1",params![id,now.saturating_add((base+jitter).min(longest))])?;
        tx.commit()?;
        Ok(Some(attempts))
    }
    pub fn mailbox_job_error(&self, id: i64, code: &str, terminal: bool) -> Result<()> {
        self.conn.execute("UPDATE mailbox_jobs SET error_code=?2,state=CASE WHEN ?3 THEN 'requires_resend' ELSE state END WHERE id=?1 AND state='queued'",params![id,code,terminal])?;
        Ok(())
    }
    pub fn mailbox_finish_sender(
        &self,
        id: i64,
        ack: &crate::protocol::mailbox::RecipientAck,
    ) -> Result<()> {
        let body = self.load_offline_body(id)?;
        let Content::Signed { record } = &body.content else {
            anyhow::bail!("unsigned offline ACK job")
        };
        ack.verify(record)?;
        let tx = self.conn.unchecked_transaction()?;
        let mut select = tx.prepare("SELECT id FROM mailbox_jobs WHERE wire_tag=?1")?;
        let ids = select
            .query_map([self.offline_wire_tag(&record.wire)], |r| {
                r.get::<_, i64>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(select);
        for candidate in ids {
            let candidate_body = self.load_offline_body(candidate)?;
            let Content::Signed {
                record: candidate_record,
            } = &candidate_body.content
            else {
                continue;
            };
            if ack.verify(candidate_record).is_err() {
                continue;
            }
            tx.execute(
                "UPDATE mailbox_jobs SET state='acknowledged',error_code=NULL WHERE id=?1",
                [candidate],
            )?;
            let source = candidate_body.source_id;
            if candidate_body.source_kind == 0 && self.voice_ack_in(&tx, source)? {
                continue;
            }
            if candidate_body.source_kind == 1 {
                tx.execute(
                    "UPDATE mailbox_drops SET acknowledged_at=?2 WHERE id=?1",
                    params![source, chrono_time()],
                )?;
                continue;
            }
            tx.execute(
                "UPDATE group_bootstrap_lane SET ready=1 WHERE outbox_id=?1",
                [source],
            )?;
            tx.execute("UPDATE dm_deliveries SET state='acknowledged',error_code=NULL,next_attempt_at=0 WHERE outbox_id=?1",[source])?;
            tx.execute("DELETE FROM outbox WHERE id=?1", [source])?;
        }
        tx.commit()?;
        Ok(())
    }
    pub(super) fn migrate_mailbox_v2(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 10 {
            self.migrate_mailbox_fetch_identity()?;
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS mailbox_jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_kind INTEGER NOT NULL CHECK(source_kind IN (0,1)),
            source_id INTEGER NOT NULL,
            wire_tag BLOB,
            expires_at INTEGER NOT NULL,
            next_attempt INTEGER NOT NULL DEFAULT 0,
            attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
            state TEXT NOT NULL CHECK(state IN ('queued','requires_resend','acknowledged','expired')),
            error_code TEXT,
            body BLOB NOT NULL,
            UNIQUE(source_kind,source_id));
            CREATE INDEX IF NOT EXISTS mailbox_jobs_due ON mailbox_jobs(state,next_attempt,expires_at);
            CREATE INDEX IF NOT EXISTS mailbox_jobs_wire ON mailbox_jobs(wire_tag);
            CREATE TABLE IF NOT EXISTS mailbox_replicas (
                job_id INTEGER NOT NULL REFERENCES mailbox_jobs(id) ON DELETE CASCADE,
                keeper_tag BLOB NOT NULL, body BLOB NOT NULL,
                PRIMARY KEY(job_id,keeper_tag));
            CREATE TABLE IF NOT EXISTS mailbox_cursors (
                keeper_tag BLOB NOT NULL, recipient_tag BLOB NOT NULL,
                db_epoch BLOB NOT NULL CHECK(length(db_epoch)=32),
                after_seq INTEGER NOT NULL CHECK(after_seq>=0),
                upper_seq INTEGER CHECK(upper_seq>=after_seq),
                body BLOB NOT NULL, PRIMARY KEY(keeper_tag,recipient_tag));
            CREATE TABLE IF NOT EXISTS mailbox_fetch (
                keeper_tag BLOB NOT NULL, db_epoch BLOB NOT NULL CHECK(length(db_epoch)=32),
                sequence INTEGER NOT NULL CHECK(sequence>0),
                record_tag BLOB NOT NULL CHECK(length(record_tag)=32),
                expires_at INTEGER NOT NULL, next_attempt INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
                state TEXT NOT NULL CHECK(state IN ('pending','deferred','applied','rejected')),
                body BLOB NOT NULL, PRIMARY KEY(keeper_tag,db_epoch,record_tag));
            CREATE INDEX IF NOT EXISTS mailbox_fetch_due ON mailbox_fetch(state,next_attempt,expires_at);
            CREATE TABLE IF NOT EXISTS mailbox_ack_intents (
                record_tag BLOB PRIMARY KEY, expires_at INTEGER NOT NULL,
                next_attempt INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
                body BLOB NOT NULL);")?;
        let now = chrono_time();
        // Iterate sources rather than materializing the entire queue in RAM.
        for kind in [0u8, 1] {
            let query = if kind == 0 {
                "SELECT id,ciphertext,created_at+ttl,peer_id FROM outbox WHERE is_wire_bytes=1 ORDER BY id"
            } else {
                "SELECT id,wire_ciphertext,expires_at,recipient_pid FROM mailbox_drops WHERE acknowledged_at IS NULL ORDER BY id"
            };
            let mut select = tx.prepare(query)?;
            let rows = select.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                ))
            })?;
            for row in rows {
                let (id, encrypted, stored_expiry, recipient_index) = row?;
                let existing:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM mailbox_jobs WHERE source_kind=?1 AND source_id=?2)",params![kind,id],|r|r.get(0))?;
                if existing {
                    continue;
                }
                let wire = self.decrypt_at_rest(&encrypted)?;
                let suite_result = if kind == 0 {
                    self.outbox_suite(id)
                } else {
                    self.mailbox_drop_suite(id)
                };
                let prepared =
                    Self::legacy_mailbox_wire(&wire, stored_expiry, now).and_then(|expiry| {
                        let envelope: ProtocolMessage = serde_json::from_slice(&wire)?;
                        let expected = if kind == 0 {
                            outbox_peer_tag(&self.dek, &envelope.to)
                        } else {
                            envelope.to
                        };
                        ensure!(
                            expected == recipient_index,
                            "legacy mailbox recipient mismatch"
                        );
                        Ok(expiry)
                    });
                let (content, expiry, suite, state) = match (prepared, suite_result) {
                    (Ok(expiry), Ok(suite)) => (
                        Content::Wire { wire },
                        expiry,
                        suite,
                        if expiry > now { "queued" } else { "expired" },
                    ),
                    _ => (
                        Content::RequiresResend,
                        stored_expiry,
                        Suite::Unknown,
                        "requires_resend",
                    ),
                };
                self.insert_offline_job_in(
                    &tx,
                    JobBody {
                        version: 1,
                        id: 0,
                        source_kind: kind,
                        source_id: id,
                        expires_at: expiry,
                        suite,
                        content,
                    },
                    state,
                )?;
            }
        }
        tx.execute_batch("PRAGMA user_version=10;")?;
        tx.commit()?;
        Ok(())
    }

    fn legacy_mailbox_wire(wire: &[u8], stored_expiry: i64, now: i64) -> Result<i64> {
        ensure!(
            !wire.is_empty() && wire.len() <= MAX_WIRE,
            "offline_record_too_large"
        );
        let envelope: ProtocolMessage = serde_json::from_slice(wire)?;
        ensure!(
            envelope.ver == 2
                && envelope.ttl > 0
                && envelope.ttl <= crate::protocol::prekey::MAX_ENVELOPE_LIFETIME
                && envelope.timestamp >= 0
                && envelope.timestamp <= now.saturating_add(crate::protocol::prekey::CLOCK_SKEW),
            "unsupported legacy mailbox envelope"
        );
        libp2p::PeerId::from_bytes(&envelope.to)?;
        let expiry = envelope
            .timestamp
            .checked_add(envelope.ttl)
            .ok_or_else(|| anyhow!("mailbox expiry overflow"))?;
        Ok(stored_expiry.min(expiry))
    }

    fn insert_offline_job_in(
        &self,
        tx: &Connection,
        mut body: JobBody,
        state: &str,
    ) -> Result<i64> {
        tx.execute(
            "INSERT INTO mailbox_jobs(source_kind,source_id,expires_at,state,error_code,body)
            VALUES(?1,?2,?3,?4,?5,X'')",
            params![
                body.source_kind,
                body.source_id,
                body.expires_at,
                state,
                if state == "requires_resend" {
                    Some("offline_legacy_requires_resend")
                } else {
                    None
                }
            ],
        )?;
        let id = tx.last_insert_rowid();
        body.id = id;
        let tag = body.wire().map(|w| self.offline_wire_tag(w));
        tx.execute(
            "UPDATE mailbox_jobs SET body=?2,wire_tag=?3 WHERE id=?1",
            params![id, self.encrypt_at_rest(&encode(&body)?), tag],
        )?;
        Ok(id)
    }

    fn offline_wire_tag(&self, wire: &[u8]) -> Vec<u8> {
        self.repair_index(b"mailbox-v2-wire", &sha2::Sha256::digest(wire))
    }

    fn load_offline_body(&self, id: i64) -> Result<JobBody> {
        let (kind,source,expiry,tag,encrypted):(u8,i64,i64,Option<Vec<u8>>,Vec<u8>)=self.conn.query_row(
            "SELECT source_kind,source_id,expires_at,wire_tag,body FROM mailbox_jobs WHERE id=?1",[id],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        let body: JobBody = decode(&self.decrypt_at_rest(&encrypted)?)?;
        ensure!(
            body.version == 1
                && body.id == id
                && body.source_kind == kind
                && body.source_id == source
                && body.expires_at == expiry
                && tag == body.wire().map(|w| self.offline_wire_tag(w)),
            "offline job binding mismatch"
        );
        Ok(body)
    }

    /// Only a proven prepared outbox row can supply a suite for a new offline job.
    pub fn mailbox_enqueue_outbox(
        &self,
        outbox_id: i64,
        record: MailboxRecord,
        now: i64,
    ) -> Result<i64> {
        record.validate(now, Some(&record.sender))?;
        let suite = self.outbox_suite_for_wire(outbox_id, &record.wire)?;
        let (expiry, recipient): (i64, Vec<u8>) = self.conn.query_row(
            "SELECT created_at+ttl,peer_id FROM outbox WHERE id=?1",
            [outbox_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            recipient == outbox_peer_tag(&self.dek, &record.recipient),
            "offline outbox recipient mismatch"
        );
        let expiry = expiry.min(record.expires_at);
        ensure!(
            expiry > now && record.expires_at == expiry,
            "offline job expiry mismatch"
        );
        let tx = self.conn.unchecked_transaction()?;
        let old: Option<i64> = tx
            .query_row(
                "SELECT id FROM mailbox_jobs WHERE source_kind=0 AND source_id=?1",
                [outbox_id],
                |r| r.get(0),
            )
            .optional()?;
        let id = if let Some(id) = old {
            let mut body = self.load_offline_body(id)?;
            ensure!(
                body.wire() == Some(record.wire.as_slice())
                    && body.expires_at == expiry
                    && body.suite == suite,
                "immutable offline job changed"
            );
            if let Content::Signed { record: old } = &body.content {
                // The publisher chosen first stays, also when support for an
                // alias was learned or withdrawn in between.
                if old.sender != record.sender && old.drop_id == record.drop_id {
                    return Ok(id);
                }
                ensure!(old == &record, "offline signed record changed");
            }
            body.content = Content::Signed { record };
            tx.execute(
                "UPDATE mailbox_jobs SET body=?2 WHERE id=?1",
                params![id, self.encrypt_at_rest(&encode(&body)?)],
            )?;
            id
        } else {
            self.insert_offline_job_in(
                &tx,
                JobBody {
                    version: 1,
                    id: 0,
                    source_kind: 0,
                    source_id: outbox_id,
                    expires_at: expiry,
                    suite,
                    content: Content::Signed { record },
                },
                "queued",
            )?
        };
        tx.commit()?;
        Ok(id)
    }

    /// Finishes locally migrated jobs without re-encrypting or changing the envelope.
    pub fn mailbox_jobs_due(
        &self,
        key: &libp2p::identity::Keypair,
        now: i64,
        limit: usize,
    ) -> Result<Vec<OfflineJob>> {
        self.mailbox_jobs_due_as(key, now, limit, false)
    }

    /// `sealed`: records not signed yet may be signed by an alias.
    pub fn mailbox_jobs_due_as(
        &self,
        key: &libp2p::identity::Keypair,
        now: i64,
        limit: usize,
        sealed: bool,
    ) -> Result<Vec<OfflineJob>> {
        let mut select=self.conn.prepare("SELECT id FROM mailbox_jobs WHERE state='queued' AND expires_at>?1 AND next_attempt<=?1
            AND NOT EXISTS(SELECT 1 FROM voice_outbox v WHERE source_kind=0 AND v.outbox_id=source_id) ORDER BY next_attempt,id LIMIT ?2")?;
        let ids = select
            .query_map(params![now, limit.min(128) as i64], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(select);
        let mut out = Vec::new();
        for id in ids {
            match self.signed_job(id, key, now, sealed) {
                Ok(job) => out.push(job),
                Err(e) if e.downcast_ref::<rusqlite::Error>().is_some() => return Err(e),
                Err(_) => self.mailbox_job_error(id, "offline_job_invalid", true)?,
            }
        }
        Ok(out)
    }

    /// One job with its signed record, whatever its schedule.
    pub fn mailbox_signed_job(
        &self,
        id: i64,
        key: &libp2p::identity::Keypair,
        now: i64,
    ) -> Result<OfflineJob> {
        self.signed_job(id, key, now, false)
    }
    fn signed_job(
        &self,
        id: i64,
        key: &libp2p::identity::Keypair,
        now: i64,
        sealed: bool,
    ) -> Result<OfflineJob> {
        let mut body = self.load_offline_body(id)?;
        let record = match &body.content {
            Content::Signed { record } => record.clone(),
            Content::Wire { wire } => {
                self.mailbox_sign_record(wire.clone(), key, now, body.expires_at, sealed)?
            }
            Content::RequiresResend => anyhow::bail!("offline job requires resend"),
        };
        let mut publisher = key.public().to_peer_id();
        if record.sender != publisher.to_bytes() {
            // The only other valid publisher is the alias of exactly this message.
            publisher = self.mailbox_alias(&record.drop_id)?.public().to_peer_id();
        }
        record.validate(now, Some(&publisher.to_bytes()))?;
        if matches!(body.content, Content::Wire { .. }) {
            body.content = Content::Signed {
                record: record.clone(),
            };
            self.conn.execute(
                "UPDATE mailbox_jobs SET body=?2 WHERE id=?1",
                params![id, self.encrypt_at_rest(&encode(&body)?)],
            )?;
        }
        Ok(OfflineJob {
            id,
            source_kind: body.source_kind,
            source_id: body.source_id,
            expires_at: body.expires_at,
            suite: body.suite,
            record,
        })
    }

    pub fn mailbox_record_replica(
        &self,
        id: i64,
        receipt: &StoreReceipt,
        trusted_keeper: &[u8],
        now: i64,
    ) -> Result<()> {
        let body = self.load_offline_body(id)?;
        ensure!(body.expires_at > now, "offline job expired");
        let Content::Signed { record } = &body.content else {
            anyhow::bail!("offline job not signed")
        };
        receipt.verify(record, trusted_keeper, now)?;
        let tag = self.repair_index(b"mailbox-v2-keeper", trusted_keeper);
        let tx = self.conn.unchecked_transaction()?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT body FROM mailbox_replicas WHERE job_id=?1 AND keeper_tag=?2",
                params![id, tag],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(old) = old {
            let previous: StoreReceipt = decode(&self.decrypt_at_rest(&old)?)?;
            previous.verify(record, trusted_keeper, now)?;
            // A keeper may rebuild its DB after a disk restore. Refresh proof for
            // this exact record only; never move its original expiry or job TTL.
            if receipt.committed_at > previous.committed_at {
                tx.execute(
                    "UPDATE mailbox_replicas SET body=?3 WHERE job_id=?1 AND keeper_tag=?2",
                    params![id, tag, self.encrypt_at_rest(&encode(receipt)?)],
                )?;
            }
        } else {
            tx.execute(
                "INSERT INTO mailbox_replicas(job_id,keeper_tag,body) VALUES(?1,?2,?3)",
                params![id, tag, self.encrypt_at_rest(&encode(receipt)?)],
            )?;
        }
        tx.execute("UPDATE mailbox_jobs SET error_code=NULL WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "mailbox_v2_tests.rs"]
mod tests;
