//! P06 durable collision branches and session-repair anchors.
use super::*;
use crate::crypto::ratchet::{RatchetState, ReceiveOnlyChain};
use crate::protocol::session_repair::RepairFrame;
use sha2::Digest;
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub enum ReceiveState<'a> {
    Active(&'a [u8]),
    Branch(&'a [u8]),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SessionAnchor {
    #[serde(default)]
    pub return_prekey: Option<crate::protocol::prekey::SignedPrekeyRef>,
    #[serde(default)]
    pub establishment_suite: crate::crypto::ratchet::EstablishmentSuite,
    pub commitment: [u8; 32],
    pub generation: u64,
    pub repair_tag: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct BranchRecord {
    peer: Vec<u8>,
    chain: ReceiveOnlyChain,
}

// Never Debug: candidate contains a new ratchet/root, key confirms are secret
// until reduced to their directional MACs. All persistence uses existing DEK AEAD.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingRepair {
    pub peer: Vec<u8>,
    pub outgoing: RepairFrame,
    pub offer: Option<RepairFrame>,
    pub challenge: Option<RepairFrame>,
    pub commit: Option<RepairFrame>,
    pub candidate: Option<Vec<u8>>,
    pub confirmation_key: Option<[u8; 32]>,
}
impl Drop for PendingRepair {
    fn drop(&mut self) {
        if let Some(key) = self.confirmation_key.as_mut() {
            key.zeroize();
        }
        if let Some(candidate) = self.candidate.as_mut() {
            candidate.zeroize();
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RepairReceipt {
    pub commit_hash: [u8; 32],
    pub ack: RepairFrame,
}

pub fn session_commitment(session_id: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ME55-session-commitment-v1");
    hash.update(session_id);
    hash.finalize().into()
}

impl MessageStore {
    pub(super) fn repair_index(&self, purpose: &[u8], peer: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&self.dek).expect("HMAC key");
        mac.update(b"ME55-session-repair-index-v1");
        for field in [purpose, peer] {
            mac.update(&(field.len() as u32).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().to_vec()
    }

    pub(super) fn migrate_session_recovery(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 7 {
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS receive_branches (
            tag BLOB PRIMARY KEY, expires_at INTEGER NOT NULL, size INTEGER NOT NULL, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS receive_branch_tombstones (tag BLOB PRIMARY KEY,expires_at INTEGER NOT NULL,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS session_anchors (tag BLOB PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS session_repair_pending (
                tag BLOB PRIMARY KEY, expires_at INTEGER NOT NULL, commit_sent INTEGER NOT NULL DEFAULT 0,
                next_attempt INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS session_repair_commits (tag BLOB PRIMARY KEY, body BLOB NOT NULL);")?;
        let rows = {
            let mut q = tx.prepare("SELECT peer_id,state_blob FROM ratchet_sessions")?;
            let rows = q
                .query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (peer, blob) in rows {
            // An unreadable legacy blob cannot establish a trustworthy repair anchor.
            if let Ok(bytes) = self.decrypt_at_rest(&blob) {
                self.anchor_session_in(&tx, &peer, &bytes)?;
            }
        }
        tx.execute_batch("PRAGMA user_version=7;")?;
        tx.commit()?;
        Ok(())
    }

    pub fn session_anchor(&self, peer: &[u8]) -> Result<Option<SessionAnchor>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM session_anchors WHERE tag=?1",
                [self.repair_index(b"anchor", peer)],
                |r| r.get(0),
            )
            .optional()?;
        blob.map(|blob| Ok(serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?))
            .transpose()
    }
    pub fn needs_session_repair(&self, peer: &[u8]) -> Result<bool> {
        if self.session_anchor(peer)?.is_none() {
            return Ok(false);
        }
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT state_blob FROM ratchet_sessions WHERE peer_id=?1",
                [peer],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match blob {
            None => true,
            Some(blob) => self
                .decrypt_at_rest(&blob)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|text| RatchetState::from_json(&text).ok())
                .is_none(),
        })
    }

    pub fn pending_repair(&self, peer: &[u8]) -> Result<Option<PendingRepair>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM session_repair_pending WHERE tag=?1
            AND (commit_sent=1 OR expires_at>?2)",
                params![self.repair_index(b"pending", peer), chrono_time()],
                |r| r.get(0),
            )
            .optional()?;
        blob.map(|b| Ok(serde_json::from_slice(&self.decrypt_at_rest(&b)?)?))
            .transpose()
    }

    pub fn save_pending_repair(&self, pending: &PendingRepair) -> Result<()> {
        anyhow::ensure!(
            pending.peer == pending.outgoing.recipient,
            "pending repair peer mismatch"
        );
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM session_repair_pending WHERE commit_sent=0 AND expires_at<=?1",
            [chrono_time()],
        )?;
        if let Some(old) = self.pending_repair(&pending.peer)? {
            let replacing_probe = matches!(
                old.outgoing.body,
                crate::protocol::session_repair::RepairBody::Probe
            ) && old.outgoing.old_commitment
                == pending.outgoing.old_commitment
                && old.outgoing.generation == pending.outgoing.generation;
            anyhow::ensure!(
                replacing_probe || old.outgoing.matches_exchange(&pending.outgoing),
                "another repair is unresolved"
            );
            if let Some(commit) = &old.commit {
                anyhow::ensure!(
                    pending.commit.as_ref() == Some(commit),
                    "prepared repair commit cannot change"
                );
            }
        }
        let tag = self.repair_index(b"pending", &pending.peer);
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM session_repair_pending WHERE tag!=?1",
            [&tag],
            |r| r.get(0),
        )?;
        anyhow::ensure!(count < 16, "pending repair quota exceeded");
        tx.execute("INSERT INTO session_repair_pending(tag,expires_at,commit_sent,body) VALUES(?1,?2,?3,?4)
            ON CONFLICT(tag) DO UPDATE SET expires_at=excluded.expires_at,commit_sent=excluded.commit_sent,body=excluded.body,next_attempt=CASE WHEN session_repair_pending.commit_sent=1 THEN next_attempt ELSE 0 END,attempts=CASE WHEN session_repair_pending.commit_sent=1 THEN attempts ELSE 0 END",
            params![tag,pending.outgoing.expires_at,i64::from(pending.commit.is_some()),self.encrypt_at_rest(&serde_json::to_vec(pending)?)])?;
        tx.commit()?;
        Ok(())
    }

    pub fn repair_pending_capacity(&self, peer: &[u8]) -> Result<bool> {
        let tag = self.repair_index(b"pending", peer);
        let count:i64=self.conn.query_row("SELECT COUNT(*) FROM session_repair_pending WHERE tag!=?1 AND (commit_sent=1 OR expires_at>?2)",
            params![tag,chrono_time()],|r|r.get(0))?;
        Ok(count < 16)
    }

    pub fn due_session_repairs(&self) -> Result<Vec<PendingRepair>> {
        self.prune_receive_branches()?;
        self.conn.execute(
            "DELETE FROM session_repair_pending WHERE commit_sent=0 AND expires_at<=?1",
            [chrono_time()],
        )?;
        let mut q = self
            .conn
            .prepare("SELECT body FROM session_repair_pending WHERE next_attempt<=?1 LIMIT 16")?;
        let blobs = q
            .query_map([chrono_time()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        blobs
            .into_iter()
            .map(|b| Ok(serde_json::from_slice(&self.decrypt_at_rest(&b)?)?))
            .collect()
    }

    pub fn repair_attempt(&self, peer: &[u8]) -> Result<()> {
        self.conn.execute("UPDATE session_repair_pending SET next_attempt=?2+MIN(300,5*(1<<MIN(attempts,6))),attempts=MIN(30,attempts+1) WHERE tag=?1",
            params![self.repair_index(b"pending",peer),chrono_time()])?;
        Ok(())
    }

    /// The peer has just become reachable. A frame lost with a failed dial must
    /// not wait out the pause meant for a peer that does not answer.
    pub fn repair_due_now(&self, peer: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE session_repair_pending SET next_attempt=0 WHERE tag=?1",
            [self.repair_index(b"pending", peer)],
        )?;
        Ok(())
    }

    pub fn delivery_wait_session_repair(&self, id: i64, peer: &[u8]) -> Result<()> {
        let pending = self.pending_repair(peer)?;
        if let Some(p) = pending.as_ref().filter(|p| {
            p.outgoing.cause == crate::protocol::session_repair::RepairCause::PolicyUpgrade
        }) {
            return self.delivery_wait_pq_upgrade(id, p.commit.is_some());
        }
        let uncertain = pending
            .and_then(|p| p.commit.as_ref().map(|c| c.expires_at <= chrono_time()))
            .unwrap_or(false);
        self.conn.execute(
            "UPDATE dm_deliveries SET state='awaiting_keys',error_code=?3,next_attempt_at=?2+5
            WHERE outbox_id=?1 AND state IN ('queued','awaiting_keys')",
            params![
                id,
                chrono_time(),
                if uncertain {
                    "awaiting_session_repair_confirmation"
                } else {
                    "awaiting_session_repair"
                }
            ],
        )?;
        Ok(())
    }

    pub fn prune_receive_branches(&self) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.prune_receive_branches_in(&tx)?;
        tx.commit()?;
        Ok(())
    }
    fn prune_receive_branches_in(&self, tx: &Connection) -> Result<()> {
        let expired = {
            let mut q = tx
                .prepare("SELECT tag,body,expires_at FROM receive_branches WHERE expires_at<=?1")?;
            let rows = q
                .query_map([chrono_time()], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (tag, body, expiry) in expired {
            let Ok(record) = self
                .decrypt_at_rest(&body)
                .and_then(|b| Ok(serde_json::from_slice::<BranchRecord>(&b)?))
            else {
                continue;
            };
            let header = serde_json::to_vec(&record.chain.bound_header())?;
            tx.execute("INSERT OR REPLACE INTO receive_branch_tombstones(tag,expires_at,body) VALUES(?1,?2,?3)",
                params![tag,expiry.saturating_add(7*24*3600),self.encrypt_at_rest(&header)])?;
        }
        tx.execute(
            "DELETE FROM receive_branches WHERE expires_at<=?1",
            [chrono_time()],
        )?;
        tx.execute(
            "DELETE FROM receive_branch_tombstones WHERE expires_at<=?1",
            [chrono_time()],
        )?;
        tx.execute("DELETE FROM receive_branch_tombstones WHERE rowid NOT IN (SELECT rowid FROM receive_branch_tombstones ORDER BY expires_at DESC,rowid DESC LIMIT 64)",[])?;
        Ok(())
    }

    pub fn expired_branch_matches(
        &self,
        peer: &[u8],
        header: &crate::crypto::ratchet::Header,
    ) -> Result<bool> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM receive_branch_tombstones WHERE tag=?1 AND expires_at>?2",
                params![self.repair_index(b"branch", peer), chrono_time()],
                |r| r.get(0),
            )
            .optional()?;
        let old = if let Some(blob) = blob {
            serde_json::from_slice::<crate::crypto::ratchet::Header>(&self.decrypt_at_rest(&blob)?)?
        } else {
            let expired: Option<Vec<u8>> = self
                .conn
                .query_row(
                    "SELECT body FROM receive_branches WHERE tag=?1 AND expires_at<=?2",
                    params![self.repair_index(b"branch", peer), chrono_time()],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(blob) = expired else {
                return Ok(false);
            };
            let record: BranchRecord = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
            record.chain.bound_header()
        };
        Ok(header.dh == old.dh && header.pn == old.pn)
    }

    pub fn repair_receipt(&self, peer: &[u8]) -> Result<Option<RepairReceipt>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM session_repair_commits WHERE tag=?1",
                [self.repair_index(b"receipt", peer)],
                |r| r.get(0),
            )
            .optional()?;
        blob.map(|b| Ok(serde_json::from_slice(&self.decrypt_at_rest(&b)?)?))
            .transpose()
    }

    pub fn commit_session_repair(
        &self,
        peer: &[u8],
        state: &[u8],
        commit: &RepairFrame,
        ack: &RepairFrame,
        otpk: Option<i64>,
    ) -> Result<()> {
        use crate::protocol::session_repair::RepairBody;
        let RepairBody::Commit { transcript, .. } = &commit.body else {
            anyhow::bail!("not a repair commit")
        };
        let tag = *transcript;
        let tx = self.conn.unchecked_transaction()?;
        let old = self
            .session_anchor(peer)?
            .ok_or_else(|| anyhow!("no known session anchor"))?;
        anyhow::ensure!(
            commit.old_commitment == old.commitment
                && commit.generation
                    == old
                        .generation
                        .checked_add(1)
                        .ok_or_else(|| anyhow!("repair generation exhausted"))?,
            "stale repair generation/anchor"
        );
        let pending = self
            .pending_repair(peer)?
            .ok_or_else(|| anyhow!("missing durable repair challenge/candidate"))?;
        anyhow::ensure!(
            pending.outgoing.matches_exchange(commit),
            "repair commit does not match pending exchange"
        );
        self.save_session_in(&tx, peer, state)?;
        let ratchet = RatchetState::from_json(std::str::from_utf8(state)?)?;
        let anchor = SessionAnchor {
            return_prekey: None,
            establishment_suite: ratchet.establishment_suite(),
            commitment: session_commitment(&ratchet.session_id()),
            generation: commit.generation,
            repair_tag: Some(tag),
        };
        tx.execute(
            "UPDATE session_anchors SET body=?2 WHERE tag=?1",
            params![
                self.repair_index(b"anchor", peer),
                self.encrypt_at_rest(&serde_json::to_vec(&anchor)?)
            ],
        )?;
        tx.execute("INSERT INTO session_repair_commits(tag,body) VALUES(?1,?2) ON CONFLICT(tag) DO UPDATE SET body=excluded.body",
            params![self.repair_index(b"receipt",peer),self.encrypt_at_rest(&serde_json::to_vec(&RepairReceipt{commit_hash:commit.hash()?,ack:ack.clone()})?)])?;
        tx.execute("UPDATE dm_deliveries SET state='failed',error_code='session_replaced_requires_resend'
            WHERE state!='acknowledged' AND outbox_id IN (SELECT id FROM outbox WHERE peer_id=?1 AND is_wire_bytes=1)",
            [outbox_peer_tag(&self.dek,peer)])?;
        // Messages that waited for this session go with the next drain.
        tx.execute("UPDATE dm_deliveries SET next_attempt_at=0
            WHERE state='awaiting_keys' AND outbox_id IN (SELECT id FROM outbox WHERE peer_id=?1 AND is_wire_bytes=0)",
            [outbox_peer_tag(&self.dek,peer)])?;
        if let Some(id) = otpk {
            anyhow::ensure!(
                tx.execute(
                    "DELETE FROM my_otpks WHERE id=?1 AND consumed_at IS NULL",
                    [id]
                )? == 1,
                "repair OTPK missing/spent"
            );
        }
        // Preserve capability pinning across repair as part of the same commit.
        if let RepairBody::Commit {
            offer, challenge, ..
        } = &commit.body
        {
            let bundle = if commit.sender == peer {
                let RepairBody::Offer { bundle } = &offer.body else {
                    anyhow::bail!("repair offer bundle missing")
                };
                bundle
            } else {
                let RepairBody::Challenge { bundle, .. } = &challenge.body else {
                    anyhow::bail!("repair challenge bundle missing")
                };
                bundle
            };
            if bundle.prekey.is_some() {
                self.remember_repair_prekey_bundle_in(
                    &tx,
                    peer,
                    bundle,
                    offer.expires_at - crate::protocol::session_repair::LIFETIME,
                )?;
            } else {
                // A confirmed legacy candidate may finish after a v2 refresh.
                // It cannot roll back the newer cache's base public key/pin.
                let has_floor: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM prekey_generation_floor WHERE peer_id=?1)",
                    [peer],
                    |r| r.get(0),
                )?;
                if !has_floor {
                    self.save_prekey(peer, &bundle.x25519_public, &bundle.signature)?;
                    if let Some(pq) = &bundle.pq_prekey {
                        self.save_pq_prekey(peer, &pq.ek)?;
                    }
                }
            }
        }
        tx.execute(
            "DELETE FROM session_repair_pending WHERE tag=?1",
            [self.repair_index(b"pending", peer)],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn anchor_session_in(&self, tx: &Connection, peer: &[u8], bytes: &[u8]) -> Result<()> {
        let Some(state) = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| RatchetState::from_json(s).ok())
        else {
            // Storage also supports opaque synthetic session blobs in legacy fixtures.
            return Ok(());
        };
        let mut anchor = self.session_anchor(peer)?.unwrap_or(SessionAnchor {
            return_prekey: None,
            establishment_suite: crate::crypto::ratchet::EstablishmentSuite::Unknown,
            commitment: [0; 32],
            generation: 0,
            repair_tag: None,
        });
        let commitment = session_commitment(&state.session_id());
        if anchor.commitment != commitment {
            anchor.repair_tag = None;
        }
        anchor.commitment = commitment;
        anchor.establishment_suite = state.establishment_suite();
        if state.establishment_suite()
            == crate::crypto::ratchet::EstablishmentSuite::HybridX25519MlKem768
        {
            self.require_peer_pq_in(tx, peer)?;
        }
        tx.execute(
            "INSERT INTO session_anchors(tag,body) VALUES(?1,?2)
            ON CONFLICT(tag) DO UPDATE SET body=excluded.body",
            params![
                self.repair_index(b"anchor", peer),
                self.encrypt_at_rest(&serde_json::to_vec(&anchor)?)
            ],
        )?;
        Ok(())
    }

    pub(super) fn save_session_in(&self, tx: &Connection, peer: &[u8], bytes: &[u8]) -> Result<()> {
        tx.execute("INSERT OR REPLACE INTO ratchet_sessions(peer_id,state_blob,updated_at) VALUES(?1,?2,?3)",
            params![peer,self.encrypt_at_rest(bytes),chrono_time()])?;
        self.anchor_session_in(tx, peer, bytes)
    }

    pub fn load_receive_branch(&self, peer: &[u8]) -> Result<Option<(ReceiveOnlyChain, i64)>> {
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT body,expires_at FROM receive_branches WHERE tag=?1 AND expires_at>?2",
                params![self.repair_index(b"branch", peer), chrono_time()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(blob, expiry)| {
            let record: BranchRecord = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
            anyhow::ensure!(record.peer == peer, "collision branch peer mismatch");
            Ok((record.chain, expiry))
        })
        .transpose()
    }

    pub fn receive_branch_session_ids(&self) -> Result<Vec<(Vec<u8>, [u8; 32])>> {
        let mut q = self
            .conn
            .prepare("SELECT body FROM receive_branches WHERE expires_at>?1")?;
        let blobs = q
            .query_map([chrono_time()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        blobs
            .into_iter()
            .map(|blob| {
                let record: BranchRecord = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
                Ok((record.peer, record.chain.session_id()))
            })
            .collect()
    }

    pub(super) fn save_receive_state_in(
        &self,
        tx: &Connection,
        peer: &[u8],
        state: ReceiveState<'_>,
        expiry: i64,
    ) -> Result<()> {
        match state {
            ReceiveState::Active(bytes) => self.save_session_in(tx, peer, bytes),
            ReceiveState::Branch(bytes) => {
                let chain = ReceiveOnlyChain::from_json(bytes)?;
                if chain.establishment_suite()
                    == crate::crypto::ratchet::EstablishmentSuite::HybridX25519MlKem768
                {
                    self.require_peer_pq_in(tx, peer)?;
                }
                let mut expiry = expiry.min(chrono_time().saturating_add(7 * 24 * 3600));
                if let Some((old, old_expiry)) = self.load_receive_branch(peer)? {
                    anyhow::ensure!(
                        old.same_chain(&chain),
                        "unexpired collision branch cannot be replaced"
                    );
                    expiry = expiry.min(old_expiry);
                }
                anyhow::ensure!(expiry > chrono_time(), "collision branch expired");
                let body = serde_json::to_vec(&BranchRecord {
                    peer: peer.to_vec(),
                    chain,
                })?;
                let tag = self.repair_index(b"branch", peer);
                self.prune_receive_branches_in(tx)?;
                let (count, size): (i64, i64) = tx.query_row(
                    "SELECT COUNT(*),COALESCE(SUM(size),0) FROM receive_branches WHERE tag!=?1",
                    [&tag],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?;
                anyhow::ensure!(
                    count < 64 && size + body.len() as i64 <= 16 * 1024 * 1024,
                    "collision branch quota exceeded"
                );
                tx.execute("INSERT INTO receive_branches(tag,expires_at,size,body) VALUES(?1,?2,?3,?4)
                    ON CONFLICT(tag) DO UPDATE SET expires_at=excluded.expires_at,size=excluded.size,body=excluded.body",
                    params![tag,expiry,body.len() as i64,self.encrypt_at_rest(&body)])?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
#[path = "session_recovery_tests.rs"]
mod tests;
