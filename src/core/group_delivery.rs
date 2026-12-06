//! Node-side entry points for the atomic group delivery store.
use super::*;

impl P2PNode {
    pub(super) fn kick_group_deliveries(&mut self, swarm: &mut Swarm<Behaviour>) {
        let Some(store) = &self.message_store else {
            return;
        };
        let peers: Vec<_> = match store.get_contacts() {
            Ok(rows) => rows
                .into_iter()
                .filter_map(|(pid, _, _)| PeerId::from_bytes(&pid).ok())
                .collect(),
            Err(e) => {
                warn!("Cannot list delivery contacts: {}", e);
                return;
            }
        };
        for peer in peers {
            if peer == self.peer_id() {
                continue;
            }
            if !matches!(
                self.message_store
                    .as_ref()
                    .map(|store| store.has_pending_outbox_for(&peer.to_bytes())),
                Some(Ok(true))
            ) {
                continue;
            }
            self.drain_outbox_for(swarm, peer);
            if !swarm.is_connected(&peer) {
                self.dial_via_relay(swarm, peer);
            }
        }
    }

    pub(super) fn durable_group_send(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group: crate::protocol::GroupId,
        content: &str,
    ) {
        let result = self
            .message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("message store unavailable"))
            .and_then(|store| {
                store.queue_group_message(
                    &group,
                    &self.peer_id().to_bytes(),
                    content.as_bytes(),
                    self.identity.keypair(),
                    unix_seconds_now() + 7 * 24 * 3600,
                )
            });
        match result {
            Ok(_) => self.kick_group_deliveries(swarm),
            Err(e) => warn!("Group send was not committed: {}", e),
        }
    }

    pub(super) fn durable_group_intent(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        peer: PeerId,
        kind: u8,
        content: &[u8],
    ) -> bool {
        let Some(store) = &self.message_store else {
            return false;
        };
        match store.queue_group_intent(
            &peer.to_bytes(),
            kind,
            content,
            unix_seconds_now() + 7 * 24 * 3600,
        ) {
            Ok(_) => {
                self.drain_outbox_for(swarm, peer);
                if !swarm.is_connected(&peer) {
                    self.dial_via_relay(swarm, peer);
                }
                true
            }
            Err(e) => {
                warn!("Group intent was not committed: {}", e);
                false
            }
        }
    }

    fn commit_group_command(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        ctrl: crate::protocol::GroupControl,
    ) -> Result<()> {
        let result = self
            .message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("message store unavailable"))
            .and_then(|store| {
                store.commit_local_group_control(
                    &ctrl,
                    &self.peer_id().to_bytes(),
                    self.identity.keypair(),
                    unix_seconds_now() + 7 * 24 * 3600,
                )
            });
        result?;
        self.kick_group_deliveries(swarm);
        Ok(())
    }

    pub(super) fn durable_group_create(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        name: String,
        mut members: Vec<PeerId>,
    ) {
        if name.trim().is_empty() || name.len() > 1024 || members.len() > 255 {
            warn!("Invalid group name or member count");
            return;
        }
        let me = self.peer_id();
        if !members.contains(&me) {
            members.push(me);
        }
        let mut member_bytes: Vec<_> = members.iter().map(|peer| peer.to_bytes()).collect();
        member_bytes.sort();
        member_bytes.dedup();
        let mut group = [0; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut group);
        match crate::protocol::GroupControl::new_create_group(
            group,
            name,
            me.to_bytes(),
            member_bytes,
            0,
            self.identity.keypair(),
        ) {
            Ok(ctrl) => {
                if let Err(e) = self.commit_group_command(swarm, ctrl) {
                    warn!("Group creation was not committed: {}", e);
                }
            }
            Err(e) => warn!("Cannot sign group invitation: {}", e),
        }
    }

    pub(super) fn durable_group_change(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group: crate::protocol::GroupId,
        peer: PeerId,
        adding: bool,
    ) -> Result<()> {
        let store = self
            .message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("message store unavailable"))?;
        let row = store
            .group_get(&group)?
            .ok_or_else(|| anyhow::anyhow!("unknown group"))?;
        let me = self.peer_id().to_bytes();
        anyhow::ensure!(
            row.founder_pid == me,
            "Only the group founder can change membership"
        );
        let epoch = row
            .epoch
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("Group epoch exhausted"))?;
        let (added, removed) = if adding {
            (vec![peer.to_bytes()], vec![])
        } else {
            (vec![], vec![peer.to_bytes()])
        };
        let ctrl = crate::protocol::GroupControl::new_membership_update(
            group,
            added,
            removed,
            epoch,
            self.identity.keypair(),
        )?;
        self.commit_group_command(swarm, ctrl)
    }

    pub(super) fn durable_group_leave(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        group: crate::protocol::GroupId,
    ) {
        let Some(store) = &self.message_store else {
            return;
        };
        let Ok(Some(row)) = store.group_get(&group) else {
            return;
        };
        match crate::protocol::GroupControl::new_leave(
            group,
            self.peer_id().to_bytes(),
            row.epoch,
            self.identity.keypair(),
        ) {
            Ok(ctrl) => {
                if let Err(e) = self.commit_group_command(swarm, ctrl) {
                    warn!("Group leave was not committed: {}", e);
                }
            }
            Err(e) => warn!("Cannot sign group leave: {}", e),
        }
        // Retain the founder/epoch tombstone: forgetting metadata would let an
        // old invitation silently undo a committed leave.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backed_off_invitation_blocks_later_bootstrap_and_group_payloads() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::with_profile("group-ordering")
            .with_data_dir(dir.path().to_path_buf())
            .with_port(0);
        config.disable_mdns = true;
        config.use_default_bootstraps = false;
        config.relay_addrs.clear();
        let identity = Identity::generate();
        let peer = Identity::generate().peer_id();
        let me = identity.peer_id().to_bytes();
        let lock = ProfileLock::acquire(dir.path()).unwrap();
        let mut node = P2PNode::new(
            config,
            identity,
            [8; 32],
            crate::crypto::keyring::DekSource::Ephemeral,
            lock,
        )
        .await
        .unwrap();
        node.start().await.unwrap();
        let group = [19; 32];
        let ctrl = crate::protocol::GroupControl::new_create_group(
            group,
            "ordered".into(),
            me.clone(),
            vec![me.clone(), peer.to_bytes()],
            0,
            node.identity.keypair(),
        )
        .unwrap();
        let store = node.message_store.as_ref().unwrap();
        store
            .commit_local_group_control(
                &ctrl,
                &me,
                node.identity.keypair(),
                unix_seconds_now() + 600,
            )
            .unwrap();
        store
            .queue_group_message(
                &group,
                &me,
                b"later payload",
                node.identity.keypair(),
                unix_seconds_now() + 600,
            )
            .unwrap();
        let rows = store.outbox_get_for(&peer.to_bytes()).unwrap();
        assert_eq!(rows.len(), 3);
        let db = rusqlite::Connection::open(dir.path().join("messages.db")).unwrap();
        db.execute(
            "UPDATE dm_deliveries SET next_attempt_at = ?1 WHERE outbox_id = ?2",
            rusqlite::params![unix_seconds_now() + 100, rows[0].0],
        )
        .unwrap();
        let mut swarm = node.swarm.take().unwrap();
        node.drain_outbox_for(&mut swarm, peer);
        assert!(
            !node.inflight_prekey_fetches.contains(&peer),
            "later SKD took the first-message bootstrap slot"
        );
        assert!(!node.sessions.contains_key(&peer));
        for (id, _, prepared) in rows {
            assert!(!prepared);
            assert_eq!(
                node.message_store
                    .as_ref()
                    .unwrap()
                    .delivery_for_outbox(id)
                    .unwrap()
                    .unwrap()
                    .state,
                crate::storage::DeliveryState::Queued
            );
        }
    }
}
