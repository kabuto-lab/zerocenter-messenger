//! Durable authenticated content waiting for group authority/keys.
use super::*;
use crate::protocol::group_recovery::{
    founder_hint, RecoveryFailure, RecoveryNeed, RecoveryRequest, RecoveryResponse, RecoveryStatus,
};
use hmac::{digest::KeyInit, Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const DOMAIN: &[u8] = b"ME55-group-dependency-v1";

#[derive(Clone, Serialize, Deserialize)]
pub struct BufferedGroup {
    pub sender: Vec<u8>,
    pub recipient: Vec<u8>,
    pub payload: Vec<u8>,
    pub content: Vec<u8>,
    pub kind: u8,
    pub expires_at: i64,
}

impl BufferedGroup {
    pub fn input(&self) -> GroupReceived<'_> {
        GroupReceived {
            sender: &self.sender,
            recipient: &self.recipient,
            payload: &self.payload,
            content: &self.content,
            kind: self.kind,
            expires_at: self.expires_at,
            state: None,
            otpk_id: None,
        }
    }
}

pub struct GroupDependency {
    pub group: GroupId,
    pub responder: Vec<u8>,
    pub need: RecoveryNeed,
}

impl MessageStore {
    fn dependency_tag(&self, purpose: &[u8], fields: &[&[u8]]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.dek).expect("HMAC key");
        mac.update(DOMAIN);
        for field in std::iter::once(purpose).chain(fields.iter().copied()) {
            mac.update(&(field.len() as u32).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().to_vec()
    }

    pub(crate) fn migrate_group_dependencies(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 6 {
            return Ok(());
        }
        let tx = self.conn.unchecked_transaction()?;
        // Rebuild the CHECK constraint without changing identity/history links.
        tx.execute_batch("ALTER TABLE dm_deliveries RENAME TO dm_deliveries_v5;
            CREATE TABLE dm_deliveries (
                outbox_id INTEGER PRIMARY KEY, history_id INTEGER UNIQUE,
                state TEXT NOT NULL CHECK(state IN ('queued','awaiting_keys','sending','waiting_dependency','acknowledged','failed','expired')),
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
                expires_at INTEGER NOT NULL, next_attempt_at INTEGER NOT NULL DEFAULT 0, error_code TEXT,
                priority INTEGER NOT NULL DEFAULT 0, dependency_wait INTEGER NOT NULL DEFAULT 0);
            INSERT INTO dm_deliveries(outbox_id,history_id,state,attempts,expires_at,next_attempt_at,error_code)
                SELECT outbox_id,history_id,state,attempts,expires_at,next_attempt_at,error_code FROM dm_deliveries_v5;
            DROP TABLE dm_deliveries_v5;
            CREATE TABLE IF NOT EXISTS group_dependencies (
                tag BLOB PRIMARY KEY, peer_tag BLOB NOT NULL, group_id BLOB NOT NULL,
                expires_at INTEGER NOT NULL, size INTEGER NOT NULL,
                terminal TEXT, body BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS idx_group_dependencies_group ON group_dependencies(group_id,expires_at);
            CREATE INDEX IF NOT EXISTS idx_group_dependencies_peer ON group_dependencies(peer_tag);
            CREATE TABLE IF NOT EXISTS group_recovery_requests (
                tag BLOB PRIMARY KEY, peer_tag BLOB NOT NULL, group_id BLOB NOT NULL,
                expires_at INTEGER NOT NULL, next_attempt INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS group_recovery_seen (tag BLOB PRIMARY KEY, peer_tag BLOB NOT NULL, expires_at INTEGER NOT NULL, body BLOB NOT NULL DEFAULT X'');
            CREATE TABLE IF NOT EXISTS group_authority (group_id BLOB PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS group_bootstrap_lane (peer_tag BLOB PRIMARY KEY, outbox_id INTEGER NOT NULL, ready INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS group_key_jobs (outbox_id INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, gen INTEGER NOT NULL, verify_pub BLOB NOT NULL, start_index INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS group_own_generation (group_id BLOB PRIMARY KEY, gen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS group_bundle_epoch (group_id BLOB PRIMARY KEY, epoch INTEGER NOT NULL, gen INTEGER NOT NULL);
            UPDATE dm_deliveries SET state='failed',error_code='protocol_upgrade_requires_resend'
                WHERE outbox_id IN (SELECT id FROM outbox WHERE kind=2) AND state!='acknowledged';")?;
        if let Err(e) = tx.execute(
            "ALTER TABLE their_sender_watermarks ADD COLUMN next_index INTEGER NOT NULL DEFAULT -1",
            [],
        ) {
            if !e.to_string().contains("duplicate column") {
                return Err(e.into());
            }
        }
        // Derive the index floor only from an intact, authenticated local blob.
        let rows = {
            let mut q = tx.prepare("SELECT group_id,peer_id,state_blob FROM their_sender_keys")?;
            let rows = q
                .query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (group, peer, blob) in rows {
            let Ok(chain) = self
                .decrypt_at_rest(&blob)
                .and_then(|b| Ok(ReceiverChain::from_json(&b)?))
            else {
                continue;
            };
            tx.execute(
                "UPDATE their_sender_watermarks SET next_index=MAX(next_index,?3),
                    verify_pub=CASE WHEN LENGTH(verify_pub)=0 THEN ?4 ELSE verify_pub END
                    WHERE group_id=?1 AND peer_id=?2",
                params![
                    group,
                    peer,
                    chain.next_index(),
                    &chain.verification_key()[..]
                ],
            )?;
        }
        let own = {
            let mut q = tx.prepare("SELECT group_id,state_blob FROM my_sender_keys")?;
            let rows = q
                .query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for (group, blob) in own {
            if let Ok(chain) = self
                .decrypt_at_rest(&blob)
                .and_then(|b| Ok(SenderChain::from_json(&b)?))
            {
                tx.execute(
                    "INSERT INTO group_own_generation(group_id,gen) VALUES(?1,?2)
                    ON CONFLICT(group_id) DO UPDATE SET gen=MAX(gen,excluded.gen)",
                    params![group, i64::try_from(chain.gen())?],
                )?;
            }
        }
        tx.execute_batch("PRAGMA user_version=6;")?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn buffer_tag(&self, input: &GroupReceived<'_>) -> Vec<u8> {
        self.dependency_tag(b"payload", &[input.sender, input.recipient, input.payload])
    }

    pub fn buffered_response(
        &self,
        sender: &[u8],
        recipient: &[u8],
        payload: &[u8],
    ) -> Result<Option<crate::network::DirectMessageResponse>> {
        use crate::network::{DirectMessageResponse as Ack, RejectionReason};
        let tag = self.dependency_tag(b"payload", &[sender, recipient, payload]);
        let row: Option<(i64, Option<String>)> = self
            .conn
            .query_row(
                "SELECT expires_at,terminal FROM group_dependencies WHERE tag=?1",
                [tag],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(expiry, reason)| {
            if expiry <= chrono_time() {
                Ack::Rejected {
                    reason: RejectionReason::Expired,
                }
            } else if let Some(reason) = reason {
                Ack::Rejected {
                    reason: match reason.as_str() {
                        "history_key_unavailable" => RejectionReason::HistoryKeyUnavailable,
                        "membership_changed" => RejectionReason::NotAuthorized,
                        _ => RejectionReason::InvalidContent,
                    },
                }
            } else {
                Ack::Deferred { retry_after: 5 }
            }
        }))
    }

    pub(super) fn save_receive_transport_in(
        &self,
        tx: &Connection,
        input: &GroupReceived<'_>,
    ) -> Result<()> {
        if let Some(state) = input.state {
            self.save_receive_state_in(tx, input.sender, state, input.expires_at)?;
        }
        if let Some(id) = input.otpk_id {
            ensure!(
                tx.execute(
                    "DELETE FROM my_otpks WHERE id=?1 AND consumed_at IS NULL",
                    [id]
                )? == 1,
                "group bootstrap OTPK already consumed"
            );
        }
        Ok(())
    }

    pub(super) fn defer_group_in(
        &self,
        tx: &Connection,
        input: &GroupReceived<'_>,
        group: &GroupId,
    ) -> Result<()> {
        let tag = self.buffer_tag(input);
        let peer_tag = self.dependency_tag(b"peer", &[input.sender]);
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM group_dependencies WHERE tag=?1)",
            [&tag],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(());
        }
        let buffered = BufferedGroup {
            sender: input.sender.to_vec(),
            recipient: input.recipient.to_vec(),
            payload: input.payload.to_vec(),
            content: input.content.to_vec(),
            kind: input.kind,
            expires_at: input.expires_at,
        };
        let body = serde_json::to_vec(&buffered)?;
        let (count, bytes, peer_count, peer_bytes): (i64, i64, i64, i64) = tx.query_row(
            "SELECT COUNT(*),COALESCE(SUM(size),0),COALESCE(SUM(peer_tag=?1),0),
                COALESCE(SUM(CASE WHEN peer_tag=?1 THEN size ELSE 0 END),0)
             FROM group_dependencies WHERE expires_at>?2",
            params![peer_tag, chrono_time()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        ensure!(
            count < 256
                && bytes + body.len() as i64 <= 8 * 1024 * 1024
                && peer_count < 32
                && peer_bytes + body.len() as i64 <= 1024 * 1024,
            "group dependency quota exceeded"
        );
        tx.execute("INSERT INTO group_dependencies(tag,peer_tag,group_id,expires_at,size,body) VALUES(?1,?2,?3,?4,?5,?6)",
            params![tag,peer_tag,&group[..],input.expires_at,body.len() as i64,self.encrypt_at_rest(&body)])?;
        self.save_receive_transport_in(tx, input)
    }

    pub fn buffered_groups(&self) -> Result<Vec<BufferedGroup>> {
        let mut q = self.conn.prepare("SELECT body FROM group_dependencies WHERE terminal IS NULL AND expires_at>?1 ORDER BY rowid LIMIT 256")?;
        let rows = q
            .query_map([chrono_time()], |r| r.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|blob| Ok(serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?))
            .collect()
    }

    pub fn terminal_dependency(
        &self,
        input: &GroupReceived<'_>,
        reason: &'static str,
    ) -> Result<()> {
        ensure!(
            matches!(
                reason,
                "history_key_unavailable" | "membership_changed" | "invalid_content"
            ),
            "invalid terminal reason"
        );
        self.conn.execute("UPDATE group_dependencies SET terminal=?2,body=X'',size=0 WHERE tag=?1 AND terminal IS NULL",
            params![self.buffer_tag(input),reason])?;
        Ok(())
    }

    /// Validate all available authority before distinguishing a missing dependency.
    /// Unknown deltas are authenticated by the outer DR and checked again once
    /// the founder is proven. They never mutate roster/history while buffered.
    pub fn group_dependency(&self, input: &GroupReceived<'_>) -> Result<Option<GroupDependency>> {
        use crate::protocol::voice::{decode_group_body, KIND_VOICE_GROUP};
        ensure!(
            matches!(input.kind, 1 | 2 | KIND_VOICE_GROUP) && input.content.len() <= 256 * 1024,
            "invalid group content"
        );
        let (group, epoch, key) = if input.kind == 1 {
            let ctrl = GroupControl::from_bytes(input.content)?;
            match &ctrl {
                GroupControl::RecoveryResponse { .. } => return Ok(None),
                GroupControl::MembershipSnapshot { .. } => {
                    ctrl.verify_snapshot(input.sender, input.recipient)?;
                    return Ok(None);
                }
                GroupControl::CreateGroup {
                    founder_pid,
                    members,
                    name,
                    ..
                } => {
                    ctrl.verify_signature()?;
                    ensure!(
                        founder_pid == input.sender && members.len() <= 256 && name.len() <= 1024,
                        "invalid group invitation"
                    );
                    return Ok(None);
                }
                GroupControl::SenderKeyDistribution { group_id, ver, .. } => {
                    let (epoch, generation) = ctrl.verify_skd(input.sender)?;
                    ensure!(
                        *ver == crate::protocol::group::GROUP_CTRL_VER_CURRENT
                            && epoch <= i64::MAX as u64
                            && generation <= i64::MAX as u64,
                        "invalid group key version/range"
                    );
                    (*group_id, epoch, None)
                }
                GroupControl::MembershipUpdate {
                    group_id,
                    epoch,
                    added,
                    removed,
                    ..
                } => {
                    ensure!(
                        added.len() <= 256 && removed.len() <= 256,
                        "oversized membership delta"
                    );
                    if let Some(row) = self.group_get(group_id)? {
                        ensure!(row.founder_pid == input.sender, "delta not from founder");
                        ctrl.verify_membership_update(&row.founder_pid)?;
                        if *epoch <= row.epoch.saturating_add(1) {
                            return Ok(None);
                        }
                    }
                    (*group_id, *epoch, None)
                }
                GroupControl::Leave {
                    group_id,
                    epoch,
                    leaver_pid,
                    ..
                } => {
                    ctrl.verify_signature()?;
                    ensure!(leaver_pid == input.sender, "leave sender mismatch");
                    if self
                        .group_get(group_id)?
                        .is_some_and(|row| *epoch <= row.epoch)
                    {
                        return Ok(None);
                    }
                    (*group_id, *epoch, None)
                }
            }
        } else {
            let env = if input.kind == KIND_VOICE_GROUP {
                decode_group_body(input.content)?
            } else {
                GroupMessageEnvelope::from_bytes(input.content)?
            };
            ensure!(
                env.ver == 2
                    && env.msg.index < u32::MAX
                    && env.epoch <= i64::MAX as u64
                    && env.generation <= i64::MAX as u64,
                "unsupported group message version/range"
            );
            // Authenticate even missing-key messages before allowing them to use
            // the durable quota or trigger key requests.
            crate::crypto::megolm::verify_group_message_v2(
                &env.msg,
                &crate::protocol::group::build_group_ad_v2(
                    &env.group_id,
                    input.sender,
                    env.epoch,
                    env.generation,
                    &env.verify_pub,
                ),
                &env.verify_pub,
            )?;
            let need = RecoveryNeed::Key {
                epoch: env.epoch,
                sender: input.sender.to_vec(),
                generation: env.generation,
                verify_pub: env.verify_pub,
                index: env.msg.index,
            };
            (env.group_id, env.epoch, Some(need))
        };
        let row = self.group_get(&group)?;
        let Some(row) = row else {
            return Ok(Some(GroupDependency {
                group,
                responder: input.sender.to_vec(),
                need: RecoveryNeed::Roster { known_epoch: None },
            }));
        };
        if epoch > row.epoch {
            return Ok(Some(GroupDependency {
                group,
                responder: row.founder_pid,
                need: RecoveryNeed::Roster {
                    known_epoch: Some(row.epoch),
                },
            }));
        }
        let members = self.group_members(&group)?;
        ensure!(
            members.iter().any(|p| p == input.sender)
                && members.iter().any(|p| p == input.recipient),
            "group sender/recipient removed"
        );
        if let Some(need) = key {
            ensure!(epoch == row.epoch, "obsolete group message epoch");
            let (_, generation, verify_key) =
                self.their_sender_watermark_get(&group, input.sender)?;
            let receiver = self.valid_group_receiver(&group, input.sender)?;
            if receiver.is_none()
                || match &need {
                    RecoveryNeed::Key {
                        generation: g,
                        verify_pub,
                        ..
                    } => *g != generation || verify_pub.as_slice() != verify_key,
                    _ => false,
                }
            {
                return Ok(Some(GroupDependency {
                    group,
                    responder: input.sender.to_vec(),
                    need,
                }));
            }
        }
        Ok(None)
    }

    pub fn remember_group_proof(&self, tx: &Connection, ctrl: &GroupControl) -> Result<()> {
        if matches!(
            ctrl,
            GroupControl::CreateGroup { .. } | GroupControl::MembershipSnapshot { .. }
        ) {
            tx.execute("INSERT INTO group_authority(group_id,body) VALUES(?1,?2) ON CONFLICT(group_id) DO UPDATE SET body=excluded.body",
                params![&control_group(ctrl)[..],self.encrypt_at_rest(&ctrl.to_bytes()?)])?;
        }
        Ok(())
    }

    pub fn group_founder_proof(&self, group: &GroupId) -> Result<Option<GroupControl>> {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM group_authority WHERE group_id=?1",
                params![&group[..]],
                |r| r.get(0),
            )
            .optional()?;
        blob.map(|b| Ok(GroupControl::from_bytes(&self.decrypt_at_rest(&b)?)?))
            .transpose()
    }

    pub fn ensure_recovery_request(&self, dep: GroupDependency, key: &Keypair) -> Result<()> {
        let now = chrono_time();
        self.prune_group_dependencies()?;
        let body = serde_json::to_vec(&dep.need)?;
        let tag = self.dependency_tag(b"request", &[&dep.group, &dep.responder, &body]);
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM group_recovery_requests WHERE tag=?1)",
            [&tag],
            |r| r.get(0),
        )?;
        if exists {
            return Ok(());
        }
        let peer = self.dependency_tag(b"peer", &[&dep.responder]);
        let (all, per_peer): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*),COALESCE(SUM(peer_tag=?1),0) FROM group_recovery_requests",
            [&peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(all < 16 && per_peer < 4, "recovery request quota exceeded");
        let request = RecoveryRequest::new(dep.group, dep.responder, dep.need, key, now)?;
        self.conn.execute("INSERT INTO group_recovery_requests(tag,peer_tag,group_id,expires_at,body) VALUES(?1,?2,?3,?4,?5)",
            params![tag,peer,&request.group_id[..],request.expires_at,self.encrypt_at_rest(&serde_json::to_vec(&request)?)])?;
        Ok(())
    }

    pub fn due_recovery_requests(&self) -> Result<Vec<RecoveryRequest>> {
        let mut q=self.conn.prepare("SELECT tag,body,attempts FROM group_recovery_requests WHERE expires_at>?1 AND next_attempt<=?1 LIMIT 4")?;
        let rows = q
            .query_map([chrono_time()], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut out = vec![];
        for (tag, body, attempt) in rows {
            let request = serde_json::from_slice(&self.decrypt_at_rest(&body)?)?;
            self.conn.execute("UPDATE group_recovery_requests SET attempts=attempts+1,next_attempt=?2 WHERE tag=?1",
                params![tag,chrono_time()+(5_i64*(1_i64<<attempt.min(5))).min(60)])?;
            out.push(request);
        }
        Ok(out)
    }

    fn matching_recovery_request(
        &self,
        response: &RecoveryResponse,
    ) -> Result<(Vec<u8>, RecoveryRequest)> {
        let mut q=self.conn.prepare("SELECT tag,body FROM group_recovery_requests WHERE group_id=?1 AND expires_at>?2 LIMIT 16")?;
        let rows = q
            .query_map(params![&response.group_id[..], chrono_time()], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (tag, body) in rows {
            let request: RecoveryRequest = serde_json::from_slice(&self.decrypt_at_rest(&body)?)?;
            if request.nonce == response.nonce {
                return Ok((tag, request));
            }
        }
        bail!("unsolicited or expired group recovery response")
    }

    pub(super) fn apply_recovery_in(
        &self,
        tx: &Connection,
        response: &RecoveryResponse,
        input: &GroupReceived<'_>,
        key: &Keypair,
    ) -> Result<bool> {
        let (tag, request) = self.matching_recovery_request(response)?;
        let ctrl = response.verify(&request, input.sender, input.recipient, chrono_time())?;
        let changed = if let GroupControl::SenderKeyDistribution {
            group_id,
            bundle,
            epoch,
            ..
        } = &ctrl
        {
            let row = self
                .group_get(group_id)?
                .ok_or_else(|| anyhow::anyhow!("unknown recovered group"))?;
            let members = self.group_members(group_id)?;
            ensure!(
                *epoch == row.epoch
                    && members.iter().any(|p| p == input.sender)
                    && members.iter().any(|p| p == input.recipient),
                "recovered key membership changed"
            );
            let (old_epoch, old_gen, old_key) =
                self.their_sender_watermark_get(group_id, input.sender)?;
            let floor: Option<i64>=tx.query_row("SELECT next_index FROM their_sender_watermarks WHERE group_id=?1 AND peer_id=?2",
                params![&group_id[..],input.sender],|r|r.get(0)).optional()?;
            if old_key == bundle.verify_pub {
                ensure!(
                    old_epoch <= *epoch
                        && old_gen == bundle.gen
                        && floor.is_some_and(|i| i >= 0 && bundle.index as i64 >= i),
                    "recovered key would rewind index"
                );
                // Do not discard skipped keys from an intact current receiver.
                if self.valid_group_receiver(group_id, input.sender)?.is_none() {
                    self.their_sender_key_install_in(
                        tx,
                        group_id,
                        input.sender,
                        &ReceiverChain::from_bundle(bundle).to_json()?,
                        (*epoch, bundle.gen, &bundle.verify_pub),
                    )?;
                }
            } else {
                ensure!(
                    crate::core::skd_gate_decision(
                        *epoch,
                        row.epoch,
                        bundle.gen,
                        &bundle.verify_pub,
                        old_gen,
                        &old_key
                    ) == crate::core::SkdGate::Accept,
                    "recovered key would rewind generation"
                );
                self.their_sender_key_install_in(
                    tx,
                    group_id,
                    input.sender,
                    &ReceiverChain::from_bundle(bundle).to_json()?,
                    (*epoch, bundle.gen, &bundle.verify_pub),
                )?;
            }
            true
        } else {
            let changed = self.apply_group_control_in(
                tx,
                input.sender,
                input.recipient,
                &ctrl,
                key,
                input.expires_at,
            )?;
            self.remember_group_proof(tx, &ctrl)?;
            changed
        };
        let nonce = self.dependency_tag(b"response-nonce", &[&response.nonce]);
        let peer_tag = self.dependency_tag(b"peer", &[input.sender]);
        let (all, per_peer): (i64, i64) = tx.query_row(
            "SELECT COUNT(*),COALESCE(SUM(peer_tag=?1),0) FROM group_recovery_seen",
            [&peer_tag],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            all < 256 && per_peer < 16,
            "recovery nonce ledger quota exceeded"
        );
        tx.execute(
            "INSERT INTO group_recovery_seen(tag,peer_tag,expires_at) VALUES(?1,?2,?3)",
            params![nonce, peer_tag, response.expires_at],
        )?;
        tx.execute("DELETE FROM group_recovery_requests WHERE tag=?1", [tag])?;
        Ok(changed)
    }

    pub fn prune_group_dependencies(&self) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let now = chrono_time();
        tx.execute("DELETE FROM group_dependencies WHERE expires_at<=?1", [now])?;
        tx.execute(
            "DELETE FROM group_recovery_requests WHERE expires_at<=?1",
            [now],
        )?;
        tx.execute(
            "DELETE FROM group_recovery_seen WHERE expires_at<=?1",
            [now],
        )?;
        tx.execute(
            "DELETE FROM group_key_jobs WHERE NOT EXISTS(SELECT 1 FROM outbox WHERE id=outbox_id)",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn advance_group_index_in(
        &self,
        tx: &Connection,
        env: &GroupMessageEnvelope,
        sender: &[u8],
        index: u32,
    ) -> Result<()> {
        let changed = tx.execute(
            "UPDATE their_sender_watermarks SET epoch=?3,next_index=MAX(next_index,?6)
            WHERE group_id=?1 AND peer_id=?2 AND epoch<=?3 AND gen=?4 AND verify_pub=?5",
            params![
                &env.group_id[..],
                sender,
                env.epoch as i64,
                env.generation as i64,
                &env.verify_pub[..],
                index
            ],
        )?;
        ensure!(changed == 1, "missing or conflicting group index watermark");
        Ok(())
    }

    fn valid_group_receiver(
        &self,
        group: &GroupId,
        sender: &[u8],
    ) -> Result<Option<ReceiverChain>> {
        let Some(blob) = self.their_sender_key_load(group, sender)? else {
            return Ok(None);
        };
        let (_, _, key) = self.their_sender_watermark_get(group, sender)?;
        Ok(ReceiverChain::from_json(&blob)
            .ok()
            .filter(|chain| chain.verification_key().as_slice() == key))
    }

    pub fn outbox_priority(&self, id: i64) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT priority>0 FROM dm_deliveries WHERE outbox_id=?1",
            [id],
            |r| r.get(0),
        )?)
    }

    pub fn bootstrap_lane_ready(&self, peer: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT COALESCE((SELECT ready FROM group_bootstrap_lane WHERE peer_tag=?1),0)",
            [outbox_peer_tag(&self.dek, peer)],
            |r| r.get(0),
        )?)
    }

    /// Authorization, nonce ledger and priority response job share one commit.
    pub fn answer_group_recovery(
        &self,
        request: &RecoveryRequest,
        transport: &[u8],
        me: &[u8],
        key: &Keypair,
    ) -> Result<RecoveryStatus> {
        request.verify(transport, me, chrono_time())?;
        self.prune_group_dependencies()?;
        let nonce = self.dependency_tag(b"request-nonce", &[transport, &request.nonce]);
        let previous: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM group_recovery_seen WHERE tag=?1",
                [&nonce],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(blob) = previous {
            return Ok(serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?);
        }
        let peer_tag = self.dependency_tag(b"peer", &[transport]);
        let (all, per_peer): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*),COALESCE(SUM(peer_tag=?1),0) FROM group_recovery_seen",
            [&peer_tag],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            all < 256 && per_peer < 16,
            "recovery inbound quota exceeded"
        );
        let tx = self.conn.unchecked_transaction()?;
        let unavailable = |reason, available_index| RecoveryStatus::Unavailable {
            nonce: request.nonce,
            reason,
            available_index,
        };
        let row = self.group_get(&request.group_id)?;
        let members = self.group_members(&request.group_id)?;
        let status = match row {
            None => unavailable(RecoveryFailure::StateUnavailable, None),
            Some(_)
                if !members.iter().any(|p| p == transport) || !members.iter().any(|p| p == me) =>
            {
                unavailable(RecoveryFailure::NotAuthorized, None)
            }
            Some(row) => match &request.need {
                RecoveryNeed::Roster { .. } if row.founder_pid != me => {
                    match self.group_founder_proof(&request.group_id)? {
                        Some(proof) => {
                            founder_hint(&proof, &request.group_id)?;
                            RecoveryStatus::FounderHint {
                                nonce: request.nonce,
                                proof: Box::new(proof),
                            }
                        }
                        None => unavailable(RecoveryFailure::StateUnavailable, None),
                    }
                }
                RecoveryNeed::Roster { .. } => {
                    let ctrl = GroupControl::new_membership_snapshot(
                        request.group_id,
                        row.name,
                        row.founder_pid,
                        members,
                        row.epoch,
                        transport.to_vec(),
                        key,
                    )?;
                    self.queue_recovery_response_in(&tx, request, row.epoch, &ctrl, key)?;
                    RecoveryStatus::Queued {
                        nonce: request.nonce,
                    }
                }
                RecoveryNeed::Key {
                    epoch,
                    sender,
                    generation,
                    verify_pub,
                    index,
                } => {
                    if sender != me || *epoch != row.epoch {
                        unavailable(RecoveryFailure::NotAuthorized, None)
                    } else {
                        let original:Option<i64>=tx.query_row("SELECT o.id FROM outbox o JOIN group_fanout f ON f.outbox_id=o.id
                            JOIN group_key_jobs k ON k.outbox_id=o.id
                            WHERE o.peer_id=?1 AND f.group_id=?2 AND k.epoch=?3 AND k.gen=?4 AND k.verify_pub=?5
                                AND k.start_index<=?6 AND o.created_at+o.ttl>?7 ORDER BY o.id LIMIT 1",
                            params![outbox_peer_tag(&self.dek,transport),&request.group_id[..],*epoch as i64,*generation as i64,&verify_pub[..],index,chrono_time()],|r|r.get(0)).optional()?;
                        if let Some(id) = original {
                            tx.execute("UPDATE dm_deliveries SET priority=1,next_attempt_at=0,
                                state=CASE WHEN dependency_wait=1 THEN 'waiting_dependency' ELSE 'queued' END,attempts=0
                                WHERE outbox_id=?1 AND state!='acknowledged'",[id])?;
                            RecoveryStatus::Queued {
                                nonce: request.nonce,
                            }
                        } else if let Some(blob) = self.my_sender_key_load(&request.group_id)? {
                            let bundle = SenderChain::from_json(&blob)?.current_bundle();
                            if bundle.gen != *generation || bundle.verify_pub != *verify_pub {
                                unavailable(RecoveryFailure::HistoryKeyUnavailable, None)
                            } else if bundle.index > *index {
                                unavailable(
                                    RecoveryFailure::HistoryKeyUnavailable,
                                    Some(bundle.index),
                                )
                            } else {
                                let ctrl = GroupControl::new_sender_key_distribution_signed(
                                    request.group_id,
                                    bundle,
                                    row.epoch,
                                    me,
                                    key,
                                )?;
                                self.queue_recovery_response_in(
                                    &tx, request, row.epoch, &ctrl, key,
                                )?;
                                RecoveryStatus::Queued {
                                    nonce: request.nonce,
                                }
                            }
                        } else {
                            unavailable(RecoveryFailure::StateUnavailable, None)
                        }
                    }
                }
            },
        };
        tx.execute(
            "INSERT INTO group_recovery_seen(tag,peer_tag,expires_at,body) VALUES(?1,?2,?3,?4)",
            params![
                nonce,
                peer_tag,
                request.expires_at,
                self.encrypt_at_rest(&serde_json::to_vec(&status)?)
            ],
        )?;
        tx.commit()?;
        Ok(status)
    }

    fn queue_recovery_response_in(
        &self,
        tx: &Connection,
        request: &RecoveryRequest,
        epoch: u64,
        ctrl: &GroupControl,
        key: &Keypair,
    ) -> Result<()> {
        let response = RecoveryResponse::new(request, epoch, ctrl, key)?;
        let body = GroupControl::RecoveryResponse { response }.to_bytes()?;
        let id =
            self.queue_group_intent_in(tx, &request.requester, 1, &body, request.expires_at, None)?;
        tx.execute(
            "UPDATE dm_deliveries SET priority=1 WHERE outbox_id=?1",
            [id],
        )?;
        Ok(())
    }

    /// Noise peer + outbound request ID are checked by core before this method.
    fn retire_recovery_request(&self, request: &RecoveryRequest) -> Result<()> {
        let need = serde_json::to_vec(&request.need)?;
        let tag = self.dependency_tag(b"request", &[&request.group_id, &request.responder, &need]);
        // Only this persisted nonce can retire the current request. A stale
        // status from an earlier request must not delete its replacement.
        let stored: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT body FROM group_recovery_requests WHERE tag=?1",
                [&tag],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(blob) = stored {
            let current: RecoveryRequest = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
            if current.nonce == request.nonce {
                self.conn
                    .execute("DELETE FROM group_recovery_requests WHERE tag=?1", [tag])?;
            }
        }
        Ok(())
    }

    /// Noise peer + outbound request ID are checked by core before this method.
    pub fn accept_recovery_status(
        &self,
        request: &RecoveryRequest,
        status: &RecoveryStatus,
        key: &Keypair,
    ) -> Result<()> {
        let nonce = match status {
            RecoveryStatus::Queued { nonce }
            | RecoveryStatus::FounderHint { nonce, .. }
            | RecoveryStatus::Unavailable { nonce, .. } => nonce,
        };
        ensure!(
            *nonce == request.nonce && request.expires_at > chrono_time(),
            "wrong/expired recovery status"
        );
        match status {
            RecoveryStatus::FounderHint { proof, .. } => {
                let founder = founder_hint(proof, &request.group_id)?;
                if let Some(row) = self.group_get(&request.group_id)? {
                    ensure!(
                        row.founder_pid == founder,
                        "hint conflicts with pinned founder"
                    );
                }
                ensure!(
                    matches!(request.need, RecoveryNeed::Roster { .. })
                        && founder != request.requester,
                    "invalid recovery route"
                );
                self.ensure_recovery_request(
                    GroupDependency {
                        group: request.group_id,
                        responder: founder,
                        need: request.need.clone(),
                    },
                    key,
                )?;
                self.retire_recovery_request(request)?;
            }
            RecoveryStatus::Unavailable {
                reason: RecoveryFailure::HistoryKeyUnavailable,
                available_index,
                ..
            } => {
                if let RecoveryNeed::Key {
                    epoch,
                    sender,
                    generation,
                    verify_pub,
                    index,
                } = &request.need
                {
                    // Do not claim old ciphertext was delivered. A fresh nonce
                    // may install the owner's current bundle for future traffic.
                    for item in self.buffered_groups()? {
                        if item.kind != 2 {
                            continue;
                        }
                        let env = GroupMessageEnvelope::from_bytes(&item.content)?;
                        if env.group_id == request.group_id
                            && item.sender == *sender
                            && env.epoch == *epoch
                            && env.generation == *generation
                            && env.verify_pub == *verify_pub
                            && env.msg.index <= *index
                        {
                            self.terminal_dependency(&item.input(), "history_key_unavailable")?;
                        }
                    }
                    if let Some(next) = available_index.filter(|next| next > index) {
                        self.ensure_recovery_request(
                            GroupDependency {
                                group: request.group_id,
                                responder: request.responder.clone(),
                                need: RecoveryNeed::Key {
                                    epoch: *epoch,
                                    sender: sender.clone(),
                                    generation: *generation,
                                    verify_pub: *verify_pub,
                                    index: next,
                                },
                            },
                            key,
                        )?;
                    }
                    self.retire_recovery_request(request)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "group_dependency_tests.rs"]
mod tests;
