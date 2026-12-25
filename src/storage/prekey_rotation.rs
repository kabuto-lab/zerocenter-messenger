//! P07 verified prekey cache, immutable generation floor and v8 queue migration.
use super::*;
use crate::network::PrekeyResponse;
use crate::protocol::{EncryptedPayload, ProtocolMessage};

impl MessageStore {
    /// The owner says that it no longer has this key: ask for a new one before
    /// the next X3DH. The generation floor stays.
    pub fn forget_prekey_bundle(&self, peer: &[u8]) -> Result<()> {
        self.conn
            .execute("DELETE FROM prekey_bundle_cache WHERE peer_id=?1", [peer])?;
        Ok(())
    }

    /// Remember a signed reply address from a durably accepted hello. This is
    /// not a capability bundle and cannot establish a new session or PQ suite.
    pub fn remember_return_prekey(
        &self,
        peer: &[u8],
        reference: &crate::protocol::prekey::SignedPrekeyRef,
        authored_at: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.remember_return_prekey_in(&tx, peer, reference, authored_at)?;
        tx.commit()?;
        Ok(())
    }
    pub(super) fn remember_return_prekey_in(
        &self,
        tx: &rusqlite::Connection,
        peer: &[u8],
        reference: &crate::protocol::prekey::SignedPrekeyRef,
        authored_at: i64,
    ) -> Result<()> {
        reference.verify(&libp2p::PeerId::from_bytes(peer)?, authored_at)?;
        let Some(mut anchor) = self.session_anchor(peer)? else {
            return Ok(());
        };
        let floor: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT gen,locator FROM prekey_generation_floor WHERE peer_id=?1",
                [peer],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let generation = i64::try_from(reference.locator.generation)?;
        let locator = reference.locator.canonical();
        if let Some((old, bytes)) = floor {
            if generation < old {
                return Ok(());
            }
            anyhow::ensure!(
                generation > old || locator == bytes,
                "return prekey generation conflict"
            );
            if generation > old {
                anyhow::ensure!(
                    bytes.get(8..40) != Some(&reference.locator.public[..]),
                    "return prekey reused across generations"
                );
            }
        }
        if anchor.return_prekey.as_ref() == Some(reference) {
            return Ok(());
        }
        anchor.return_prekey = Some(reference.clone());
        tx.execute("INSERT INTO prekey_generation_floor(peer_id,gen,locator) VALUES(?1,?2,?3) ON CONFLICT(peer_id) DO UPDATE SET gen=excluded.gen,locator=excluded.locator",params![peer,generation,locator])?;
        tx.execute(
            "UPDATE session_anchors SET body=?2 WHERE tag=?1",
            params![
                self.repair_index(b"anchor", peer),
                self.encrypt_at_rest(&serde_json::to_vec(&anchor)?)
            ],
        )?;
        Ok(())
    }
    pub fn return_prekey(
        &self,
        peer: &[u8],
        now: i64,
    ) -> Result<Option<crate::protocol::prekey::PrekeyLocator>> {
        let Some(reference) = self.session_anchor(peer)?.and_then(|a| a.return_prekey) else {
            return Ok(None);
        };
        reference.verify(&libp2p::PeerId::from_bytes(peer)?, now)?;
        let floor: (i64, Vec<u8>) = self.conn.query_row(
            "SELECT gen,locator FROM prekey_generation_floor WHERE peer_id=?1",
            [peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        anyhow::ensure!(
            floor.0 == i64::try_from(reference.locator.generation)?
                && floor.1 == reference.locator.canonical(),
            "return prekey differs from generation floor"
        );
        Ok(Some(reference.locator))
    }
    pub(super) fn migrate_prekey_rotation(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 8 {
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS prekey_bundle_cache(peer_id BLOB PRIMARY KEY,body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS prekey_generation_floor(peer_id BLOB PRIMARY KEY,gen INTEGER NOT NULL,locator BLOB NOT NULL);
            DELETE FROM session_repair_pending WHERE commit_sent=0;")?;
        // The old hello has no immutable identity operand/recipient selector.
        // Its bytes/history survive, but retry cannot turn it into a new hello.
        let rows = {
            let mut q = tx.prepare("SELECT id,ciphertext FROM outbox WHERE is_wire_bytes=1")?;
            let rows = q
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (id, blob) in rows {
            let hello = self
                .decrypt_at_rest(&blob)
                .ok()
                .and_then(|b| ProtocolMessage::from_bytes(&b).ok())
                .and_then(|m| EncryptedPayload::from_bytes(&m.payload).ok())
                .is_some_and(|p| p.ad_ver == 1 && p.x3dh_eph.is_some());
            if hello {
                tx.execute("UPDATE dm_deliveries SET state='failed',error_code='protocol_upgrade_requires_resend' WHERE outbox_id=?1 AND state!='acknowledged'",[id])?;
            }
        }
        tx.execute_batch("PRAGMA user_version=8;")?;
        tx.commit()?;
        Ok(())
    }

    pub fn save_verified_prekey_bundle(&self, peer: &[u8], bundle: &PrekeyResponse) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.save_verified_prekey_bundle_in(&tx, peer, bundle)?;
        tx.commit()?;
        Ok(())
    }
    pub(super) fn save_verified_prekey_bundle_in(
        &self,
        tx: &Connection,
        peer: &[u8],
        bundle: &PrekeyResponse,
    ) -> Result<()> {
        self.save_prekey_bundle_in_at(tx, peer, bundle, chrono_time(), false)
    }
    pub(super) fn remember_repair_prekey_bundle_in(
        &self,
        tx: &Connection,
        peer: &[u8],
        bundle: &PrekeyResponse,
        at: i64,
    ) -> Result<()> {
        self.save_prekey_bundle_in_at(tx, peer, bundle, at, true)
    }
    fn save_prekey_bundle_in_at(
        &self,
        tx: &Connection,
        peer: &[u8],
        bundle: &PrekeyResponse,
        at: i64,
        allow_stale: bool,
    ) -> Result<()> {
        let reference = bundle
            .prekey
            .as_ref()
            .ok_or_else(|| anyhow!("missing verified prekey metadata"))?;
        let id = libp2p::PeerId::from_bytes(peer)?;
        reference.verify(&id, at)?;
        anyhow::ensure!(
            reference.locator.public == bundle.x25519_public,
            "prekey public mismatch"
        );
        let locator = reference.locator.canonical();
        let generation = i64::try_from(reference.locator.generation)?;
        let floor: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT gen,locator FROM prekey_generation_floor WHERE peer_id=?1",
                [peer],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((old, bytes)) = floor {
            if allow_stale && generation < old {
                // A valid persisted repair exchange can span a newer cache
                // announcement. Complete it without rolling that cache back.
                if self.load_pq_prekey(peer)?.is_none() {
                    if let Some(pq) = &bundle.pq_prekey {
                        self.save_pq_prekey(peer, &pq.ek)?;
                    }
                }
                if bundle.pq_prekey.is_some() {
                    self.require_peer_pq_in(tx, peer)?;
                }
                return Ok(());
            }
            anyhow::ensure!(
                generation > old || (generation == old && locator == bytes),
                "prekey generation/validity rollback"
            );
            if generation > old {
                anyhow::ensure!(
                    bytes.get(8..40) != Some(&reference.locator.public[..]),
                    "reused prekey with new generation"
                );
            }
        }
        self.save_prekey(peer, &bundle.x25519_public, &bundle.signature)?;
        if let Some(pq) = &bundle.pq_prekey {
            self.save_pq_prekey(peer, &pq.ek)?;
            self.require_peer_pq_in(tx, peer)?;
        }
        tx.execute(
            "INSERT INTO prekey_generation_floor(peer_id,gen,locator) VALUES(?1,?2,?3)
            ON CONFLICT(peer_id) DO UPDATE SET gen=excluded.gen,locator=excluded.locator",
            params![peer, generation, locator],
        )?;
        tx.execute("INSERT INTO prekey_bundle_cache(peer_id,body) VALUES(?1,?2) ON CONFLICT(peer_id) DO UPDATE SET body=excluded.body",
            params![peer,self.encrypt_at_rest(&serde_json::to_vec(bundle)?)])?;
        Ok(())
    }

    pub fn load_verified_prekey_bundle(&self, peer: &[u8]) -> Result<Option<PrekeyResponse>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM prekey_bundle_cache WHERE peer_id=?1",
                [peer],
                |r| r.get(0),
            )
            .optional()?;
        let Some(blob) = blob else { return Ok(None) };
        let bundle: PrekeyResponse = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
        let reference = bundle
            .prekey
            .as_ref()
            .ok_or_else(|| anyhow!("cache is missing v2 prekey proof"))?;
        let floor: (i64, Vec<u8>) = self.conn.query_row(
            "SELECT gen,locator FROM prekey_generation_floor WHERE peer_id=?1",
            [peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        anyhow::ensure!(
            floor.0 == i64::try_from(reference.locator.generation)?
                && floor.1 == reference.locator.canonical(),
            "prekey cache/floor mismatch"
        );
        Ok(Some(bundle))
    }
}

#[cfg(test)]
#[path = "prekey_rotation_tests.rs"]
mod tests;
