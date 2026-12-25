//! Atomic application commits for group content carried by the existing DR wire.
use super::session_recovery::ReceiveState;
use super::{chrono_time, outbox_peer_tag, MessageStore};
use crate::crypto::megolm::{ReceiverChain, SenderChain};
use crate::protocol::{GroupControl, GroupId, GroupMessageEnvelope};
use anyhow::{bail, ensure, Result};
use libp2p::identity::Keypair;
use rusqlite::{params, Connection, OptionalExtension};

#[path = "group_dependencies.rs"]
pub mod dependencies;
#[path = "group_snapshot.rs"]
mod snapshot;

pub struct GroupReceived<'a> {
    pub sender: &'a [u8],
    pub recipient: &'a [u8],
    pub payload: &'a [u8],
    pub content: &'a [u8],
    pub kind: u8,
    pub state: Option<ReceiveState<'a>>,
    pub otpk_id: Option<i64>,
    pub expires_at: i64,
}

#[cfg(test)]
#[path = "group_delivery_tests.rs"]
mod tests;

pub struct GroupCommit {
    pub inserted: bool,
    pub message_group: Option<GroupId>,
    pub deferred: bool,
}

fn control_group(ctrl: &GroupControl) -> &GroupId {
    match ctrl {
        GroupControl::CreateGroup { group_id, .. }
        | GroupControl::MembershipUpdate { group_id, .. }
        | GroupControl::MembershipSnapshot { group_id, .. }
        | GroupControl::SenderKeyDistribution { group_id, .. }
        | GroupControl::Leave { group_id, .. } => group_id,
        GroupControl::RecoveryResponse { response } => &response.group_id,
    }
}

impl MessageStore {
    pub(super) fn group_message_until_in(
        &self,
        tx: &Connection,
        group: &GroupId,
        sender: &[u8],
        content: &[u8],
        expires_at: i64,
    ) -> Result<i64> {
        let now = chrono_time();
        ensure!(expires_at > now, "group history expired before commit");
        tx.execute(
            "INSERT INTO group_messages(group_id, sender, ciphertext, timestamp, ttl) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&group[..], sender, self.encrypt_at_rest(content), now, expires_at - now],
        )?;
        Ok(tx.last_insert_rowid())
    }
    pub(super) fn migrate_group_delivery(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 5 {
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        if let Err(e) = tx.execute("ALTER TABLE outbox ADD COLUMN kind INTEGER NOT NULL DEFAULT 0 CHECK(kind BETWEEN 0 AND 2)", []) {
            if !e.to_string().contains("duplicate column") { return Err(e.into()); }
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS group_fanout (
                outbox_id INTEGER PRIMARY KEY,
                group_id BLOB NOT NULL,
                history_id INTEGER,
                requires_membership INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_group_fanout_group ON group_fanout(group_id);
             PRAGMA user_version = 5;",
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn outbox_kind(&self, id: i64) -> Result<u8> {
        Ok(self
            .conn
            .query_row("SELECT kind FROM outbox WHERE id = ?1", [id], |r| r.get(0))?)
    }

    pub fn has_pending_outbox_for(&self, peer: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox o LEFT JOIN dm_deliveries d ON d.outbox_id = o.id
             WHERE o.peer_id = ?1 AND o.created_at + o.ttl > ?2
             AND (d.state IS NULL OR d.state IN ('queued','awaiting_keys','sending','waiting_dependency')))",
            params![outbox_peer_tag(&self.dek, peer), chrono_time()],
            |r| r.get(0),
        )?)
    }

    fn queue_group_intent_in(
        &self,
        tx: &Connection,
        peer: &[u8],
        kind: u8,
        body: &[u8],
        expires_at: i64,
        history_id: Option<i64>,
    ) -> Result<i64> {
        ensure!(body.len() <= 256 * 1024, "group envelope too large");
        let (group_id, requires_membership) = match kind {
            1 => {
                let ctrl = GroupControl::from_bytes(body)?;
                (
                    *control_group(&ctrl),
                    matches!(
                        ctrl,
                        GroupControl::SenderKeyDistribution { .. }
                            | GroupControl::RecoveryResponse { .. }
                    ),
                )
            }
            2 => (GroupMessageEnvelope::from_bytes(body)?.group_id, true),
            _ => bail!("invalid group payload kind"),
        };
        let now = chrono_time();
        ensure!(expires_at > now, "group intent already expired");
        let blob = self.encrypt_at_rest(body);
        tx.execute(
            "INSERT INTO contacts(peer_id, public_key, alias, created_at) VALUES (?1, ?1, NULL, ?2)
             ON CONFLICT(peer_id) DO NOTHING",
            params![peer, now],
        )?;
        tx.execute(
            "INSERT INTO outbox(peer_id, ciphertext, created_at, ttl, is_wire_bytes, kind)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                outbox_peer_tag(&self.dek, peer),
                blob,
                now,
                expires_at - now,
                kind
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO dm_deliveries(outbox_id, state, expires_at) VALUES (?1, 'queued', ?2)",
            params![id, expires_at],
        )?;
        tx.execute(
            "INSERT INTO group_fanout(outbox_id, group_id, history_id, requires_membership) VALUES (?1, ?2, ?3, ?4)",
            params![id, &group_id[..], history_id, requires_membership],
        )?;
        if kind == 1 {
            if let GroupControl::SenderKeyDistribution { bundle, epoch, .. } =
                GroupControl::from_bytes(body)?
            {
                tx.execute("INSERT INTO group_key_jobs(outbox_id,epoch,gen,verify_pub,start_index) VALUES(?1,?2,?3,?4,?5)",
                    params![id,epoch as i64,bundle.gen as i64,&bundle.verify_pub[..],bundle.index])?;
            }
        }
        Ok(id)
    }

    pub fn queue_group_intent(
        &self,
        peer: &[u8],
        kind: u8,
        body: &[u8],
        expires_at: i64,
    ) -> Result<i64> {
        let tx = self.conn.unchecked_transaction()?;
        let id = self.queue_group_intent_in(&tx, peer, kind, body, expires_at, None)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn group_delivery_allowed(&self, id: i64, me: &[u8], peer: &[u8]) -> Result<bool> {
        let scope: Option<(Vec<u8>, bool)> = self
            .conn
            .query_row(
                "SELECT group_id, requires_membership FROM group_fanout WHERE outbox_id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((group, true)) = scope else {
            return Ok(true);
        };
        let members: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT peer_id) FROM group_members
             WHERE group_id = ?1 AND (peer_id = ?2 OR peer_id = ?3)",
            params![group, me, peer],
            |r| r.get(0),
        )?;
        if members == 2 {
            return Ok(true);
        }
        self.conn.execute(
            "UPDATE dm_deliveries SET state = 'failed', error_code = 'membership_changed'
             WHERE outbox_id = ?1 AND state != 'acknowledged'",
            [id],
        )?;
        Ok(false)
    }

    fn queue_bundle_in(
        &self,
        tx: &Connection,
        group: &GroupId,
        me: &[u8],
        recipients: &[Vec<u8>],
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<()> {
        let members = self.group_members(group)?;
        if !members.iter().any(|m| m == me) {
            return Ok(());
        }
        let Some(blob) = self.my_sender_key_load(group)? else {
            return Ok(());
        };
        let chain = SenderChain::from_json(&blob)?;
        let row = self
            .group_get(group)?
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        let ctrl = GroupControl::new_sender_key_distribution_signed(
            *group,
            chain.current_bundle(),
            row.epoch,
            me,
            keypair,
        )?;
        let body = ctrl.to_bytes()?;
        for peer in recipients {
            if peer != me && members.contains(peer) {
                self.queue_group_intent_in(tx, peer, 1, &body, expires_at, None)?;
            }
        }
        if members
            .iter()
            .filter(|peer| peer.as_slice() != me)
            .all(|peer| recipients.contains(peer))
        {
            tx.execute(
                "INSERT INTO group_bundle_epoch(group_id,epoch,gen) VALUES(?1,?2,?3)
                ON CONFLICT(group_id) DO UPDATE SET epoch=excluded.epoch,gen=excluded.gen",
                params![&group[..], row.epoch as i64, chain.gen() as i64],
            )?;
        }
        Ok(())
    }

    fn apply_group_control_in(
        &self,
        tx: &Connection,
        sender: &[u8],
        me: &[u8],
        ctrl: &GroupControl,
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<bool> {
        match ctrl {
            GroupControl::RecoveryResponse { .. } => bail!("recovery requires request correlation"),
            GroupControl::MembershipSnapshot { .. } => {
                self.group_install_snapshot_in(tx, sender, me, ctrl, keypair, expires_at)
            }
            GroupControl::CreateGroup {
                group_id,
                name,
                founder_pid,
                members,
                epoch,
                ..
            } => {
                ctrl.verify_signature()?;
                ensure!(
                    sender == founder_pid && members.iter().any(|m| m == me),
                    "invalid group invitation authority"
                );
                ensure!(
                    members.len() <= 256 && name.len() <= 1024,
                    "group limits exceeded"
                );
                self.group_create_in(tx, group_id, name, founder_pid, members, *epoch)
            }
            GroupControl::MembershipUpdate {
                group_id,
                added,
                removed,
                ..
            } => {
                ensure!(
                    added.len() <= 256 && removed.len() <= 256,
                    "membership delta too large"
                );
                let mut next = self.group_members(group_id)?;
                next.retain(|member| !removed.contains(member));
                for member in added {
                    ensure!(
                        libp2p::PeerId::from_bytes(member).is_ok(),
                        "invalid group member ID"
                    );
                    if !next.contains(member) {
                        next.push(member.clone());
                    }
                }
                ensure!(next.len() <= 256, "group member limit exceeded");
                let changed = self.group_apply_membership_in(tx, ctrl, me)?;
                if changed {
                    let recipients = if removed.is_empty() {
                        added.clone()
                    } else {
                        self.group_members(group_id)?
                    };
                    self.queue_bundle_in(tx, group_id, me, &recipients, keypair, expires_at)?;
                }
                Ok(changed)
            }
            GroupControl::Leave {
                group_id,
                epoch,
                leaver_pid,
                ..
            } => {
                ctrl.verify_signature()?;
                ensure!(leaver_pid == sender, "leave sender mismatch");
                let row = self
                    .group_get(group_id)?
                    .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
                // A delayed self-signed withdrawal cannot evict a rejoiner.
                // It is an applied no-op under a newer founder-authorized epoch.
                if *epoch < row.epoch {
                    return Ok(false);
                }
                let changed = self.group_apply_leave_in(tx, ctrl, me)?;
                if changed {
                    self.queue_bundle_in(
                        tx,
                        group_id,
                        me,
                        &self.group_members(group_id)?,
                        keypair,
                        expires_at,
                    )?;
                }
                Ok(changed)
            }
            GroupControl::SenderKeyDistribution {
                group_id,
                bundle,
                ver,
                ..
            } => {
                let (epoch, gen) = ctrl.verify_skd(sender)?;
                ensure!(
                    *ver == crate::protocol::group::GROUP_CTRL_VER_CURRENT
                        && epoch <= i64::MAX as u64
                        && gen <= i64::MAX as u64,
                    "invalid group key version/range"
                );
                let members = self.group_members(group_id)?;
                ensure!(
                    members.iter().any(|m| m == me) && members.iter().any(|m| m == sender),
                    "group key sender/recipient is not a member"
                );
                let row = self
                    .group_get(group_id)?
                    .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
                let (wm_epoch, wm_gen, wm_key) =
                    self.their_sender_watermark_get(group_id, sender)?;
                if crate::core::skd_gate_decision(
                    epoch,
                    row.epoch,
                    gen,
                    &bundle.verify_pub,
                    wm_gen,
                    &wm_key,
                ) != crate::core::SkdGate::Accept
                {
                    // A signed distribution for a newly authorized epoch may
                    // continue an unchanged chain across an addition/snapshot.
                    // It still cannot rewind the durable index. Same-epoch
                    // missing-state repair requires the nonce-bound wrapper.
                    if epoch > wm_epoch && gen == wm_gen && bundle.verify_pub.as_slice() == wm_key {
                        let floor:Option<i64>=tx.query_row("SELECT next_index FROM their_sender_watermarks WHERE group_id=?1 AND peer_id=?2",
                            params![&group_id[..],sender],|r|r.get(0)).optional()?;
                        if floor.is_some_and(|index| index >= 0 && bundle.index as i64 >= index) {
                            if self.their_sender_key_load(group_id, sender)?.is_none() {
                                self.their_sender_key_install_in(
                                    tx,
                                    group_id,
                                    sender,
                                    &ReceiverChain::from_bundle(bundle).to_json()?,
                                    (epoch, gen, &bundle.verify_pub),
                                )?;
                            } else {
                                tx.execute("UPDATE their_sender_watermarks SET epoch=?3 WHERE group_id=?1 AND peer_id=?2",
                                    params![&group_id[..],sender,epoch as i64])?;
                            }
                            return Ok(true);
                        }
                    }
                    return Ok(false);
                }
                self.their_sender_key_install_in(
                    tx,
                    group_id,
                    sender,
                    &ReceiverChain::from_bundle(bundle).to_json()?,
                    (epoch, gen, &bundle.verify_pub),
                )?;
                Ok(true)
            }
        }
    }

    /// Application state, outer DR, OTPK, receipt and follow-up deliveries
    /// share one commit. No GUI or network side effect occurs in this method.
    pub fn commit_received_group(
        &self,
        input: GroupReceived<'_>,
        keypair: &Keypair,
    ) -> Result<GroupCommit> {
        ensure!(
            (1..=2).contains(&input.kind) && input.content.len() <= 256 * 1024,
            "invalid group content"
        );
        let now = chrono_time();
        ensure!(
            input.expires_at > now,
            "group envelope expired before commit"
        );
        if self.has_dm_receipt(input.sender, input.recipient, input.payload)? {
            return Ok(GroupCommit {
                inserted: false,
                message_group: None,
                deferred: false,
            });
        }
        let dependency = self.group_dependency(&input)?;
        let tag = self.dm_receipt_tag(input.sender, input.recipient, input.payload);
        let tx = self.conn.unchecked_transaction()?;
        if let Some(dependency) = dependency {
            self.defer_group_in(&tx, &input, &dependency.group)?;
            tx.commit()?;
            return Ok(GroupCommit {
                inserted: true,
                message_group: None,
                deferred: true,
            });
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO dm_receipts(receipt_tag, expires_at) VALUES (?1, ?2)",
            params![tag, input.expires_at],
        )?;
        if inserted == 0 {
            return Ok(GroupCommit {
                inserted: false,
                message_group: None,
                deferred: false,
            });
        }
        let message_group = if input.kind == 1 {
            let ctrl = GroupControl::from_bytes(input.content)?;
            if let GroupControl::RecoveryResponse { response } = &ctrl {
                self.apply_recovery_in(&tx, response, &input, keypair)?;
            } else {
                self.apply_group_control_in(
                    &tx,
                    input.sender,
                    input.recipient,
                    &ctrl,
                    keypair,
                    input.expires_at,
                )?;
                self.remember_group_proof(&tx, &ctrl)?;
            }
            None
        } else {
            let envelope = GroupMessageEnvelope::from_bytes(input.content)?;
            let plaintext = self.group_open_in(&tx, &envelope, input.sender, input.recipient)?;
            ensure!(
                !plaintext.is_empty() && plaintext.len() <= 16_000,
                "invalid group message size"
            );
            self.group_message_until_in(
                &tx,
                &envelope.group_id,
                input.sender,
                &plaintext,
                input.expires_at,
            )?;
            Some(envelope.group_id)
        };
        self.save_receive_transport_in(&tx, &input)?;
        tx.execute(
            "DELETE FROM group_dependencies WHERE tag=?1",
            [self.buffer_tag(&input)],
        )?;
        tx.commit()?;
        Ok(GroupCommit {
            inserted: true,
            message_group,
            deferred: false,
        })
    }

    /// Our sender chain for the current epoch, with its key on the way to every
    /// member. `voice_parts`: how many voice indexes the caller is about to use.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn group_sender_in(
        &self,
        tx: &Connection,
        group: &GroupId,
        me: &[u8],
        members: &[Vec<u8>],
        keypair: &Keypair,
        expires_at: i64,
        voice_parts: i64,
    ) -> Result<(SenderChain, u64)> {
        let stored = match self.my_sender_key_load(group)? {
            Some(_) if self.voice_rotation_due(tx, group, voice_parts)? => None,
            stored => stored,
        };
        let chain = match stored {
            Some(blob) => SenderChain::from_json(&blob)?,
            None => {
                self.group_rotate_sender_in_transaction(tx, group, me)?;
                let chain = SenderChain::from_json(
                    &self
                        .my_sender_key_load(group)?
                        .ok_or_else(|| anyhow::anyhow!("missing rotated sender"))?,
                )?;
                self.queue_bundle_in(tx, group, me, members, keypair, expires_at)?;
                chain
            }
        };
        let epoch = self
            .group_get(group)?
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?
            .epoch;
        let distributed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM group_bundle_epoch WHERE group_id=?1 AND epoch=?2 AND gen=?3)",
            params![&group[..],epoch as i64,chain.gen() as i64],|r|r.get(0))?;
        if !distributed {
            self.queue_bundle_in(tx, group, me, members, keypair, expires_at)?;
        }
        Ok((chain, epoch))
    }

    pub(super) fn group_seal(
        chain: &mut SenderChain,
        group: &GroupId,
        me: &[u8],
        epoch: u64,
        content: &[u8],
    ) -> Result<GroupMessageEnvelope> {
        let bundle = chain.current_bundle();
        ensure!(bundle.index < u32::MAX, "group chain index exhausted");
        let msg = chain.encrypt_v2(
            content,
            &crate::protocol::group::build_group_ad_v2(
                group,
                me,
                epoch,
                bundle.gen,
                &bundle.verify_pub,
            ),
        );
        Ok(GroupMessageEnvelope {
            ver: 2,
            epoch,
            generation: bundle.gen,
            verify_pub: bundle.verify_pub,
            group_id: *group,
            msg,
        })
    }

    /// Decrypt one message of a member and advance its chain in `tx`.
    pub(super) fn group_open_in(
        &self,
        tx: &Connection,
        envelope: &GroupMessageEnvelope,
        sender: &[u8],
        recipient: &[u8],
    ) -> Result<Vec<u8>> {
        let members = self.group_members(&envelope.group_id)?;
        ensure!(
            members.iter().any(|m| m == sender) && members.iter().any(|m| m == recipient),
            "group message sender/recipient is not a member"
        );
        let blob = self
            .their_sender_key_load(&envelope.group_id, sender)?
            .ok_or_else(|| anyhow::anyhow!("group sender key is missing"))?;
        let mut receiver = ReceiverChain::from_json(&blob)?;
        let plaintext = receiver.decrypt_v2(
            &envelope.msg,
            &crate::protocol::group::build_group_ad_v2(
                &envelope.group_id,
                sender,
                envelope.epoch,
                envelope.generation,
                &envelope.verify_pub,
            ),
        )?;
        self.their_sender_key_save(&envelope.group_id, sender, &receiver.to_json()?)?;
        self.advance_group_index_in(tx, envelope, sender, receiver.next_index())?;
        Ok(plaintext)
    }

    pub fn queue_group_message(
        &self,
        group: &GroupId,
        me: &[u8],
        content: &[u8],
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<i64> {
        ensure!(
            !content.is_empty() && content.len() <= 16_000,
            "group message must contain 1-16000 bytes"
        );
        let now = chrono_time();
        ensure!(expires_at > now, "group message expired");
        let tx = self.conn.unchecked_transaction()?;
        let members = self.group_members(group)?;
        ensure!(members.iter().any(|m| m == me), "not a group member");
        let (mut chain, epoch) =
            self.group_sender_in(&tx, group, me, &members, keypair, expires_at, 0)?;
        let body = Self::group_seal(&mut chain, group, me, epoch, content)?.to_bytes()?;
        self.my_sender_key_save(group, &chain.to_json()?)?;
        let history_id = self.group_message_until_in(&tx, group, me, content, expires_at)?;
        for peer in members.iter().filter(|peer| peer.as_slice() != me) {
            self.queue_group_intent_in(&tx, peer, 2, &body, expires_at, Some(history_id))?;
        }
        tx.commit()?;
        Ok(history_id)
    }

    /// Founder commands and our Leave atomically save state and every fan-out
    /// intent. Follow-up SKD jobs are committed by apply_group_control_in too.
    pub fn commit_local_group_control(
        &self,
        ctrl: &GroupControl,
        me: &[u8],
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let group = control_group(ctrl);
        let before = self.group_members(group)?;
        // A cold addressee needs the snapshot before any SKD generated by
        // apply_group_control_in. Persist both in this same transaction.
        let mut invited = Vec::new();
        if let GroupControl::MembershipUpdate {
            added,
            removed,
            epoch,
            ..
        } = ctrl
        {
            let row = self
                .group_get(group)?
                .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
            ensure!(
                row.founder_pid == me,
                "only founder can issue local membership update"
            );
            let mut members = before.clone();
            members.retain(|member| !removed.contains(member));
            for member in added {
                if !members.contains(member) {
                    members.push(member.clone());
                }
            }
            for peer in added
                .iter()
                .filter(|peer| !before.contains(peer) && peer.as_slice() != me)
            {
                let snapshot = GroupControl::new_membership_snapshot(
                    *group,
                    row.name.clone(),
                    row.founder_pid.clone(),
                    members.clone(),
                    *epoch,
                    peer.clone(),
                    keypair,
                )?;
                self.queue_group_intent_in(&tx, peer, 1, &snapshot.to_bytes()?, expires_at, None)?;
                invited.push(peer.clone());
            }
        }
        self.apply_group_control_in(&tx, me, me, ctrl, keypair, expires_at)?;
        self.remember_group_proof(&tx, ctrl)?;
        let mut recipients = if matches!(ctrl, GroupControl::Leave { .. }) {
            before
        } else {
            self.group_members(group)?
        };
        if let GroupControl::MembershipUpdate { removed, .. } = ctrl {
            // Removed peers also need the authenticated delta to retain their
            // epoch tombstone; they receive no subsequent key or chat payload.
            for peer in removed {
                if !recipients.contains(peer) {
                    recipients.push(peer.clone());
                }
            }
        }
        let body = ctrl.to_bytes()?;
        for peer in recipients
            .iter()
            .filter(|peer| peer.as_slice() != me && !invited.contains(peer))
        {
            self.queue_group_intent_in(&tx, peer, 1, &body, expires_at, None)?;
        }
        tx.commit()?;
        Ok(())
    }
}
