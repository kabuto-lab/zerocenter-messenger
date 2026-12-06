//! P04 snapshot install, always inside the enclosing receive transaction.
use super::*;

impl MessageStore {
    pub(super) fn group_install_snapshot_in(
        &self,
        tx: &Connection,
        sender: &[u8],
        me: &[u8],
        ctrl: &GroupControl,
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<bool> {
        ctrl.verify_snapshot(sender, me)?;
        let GroupControl::MembershipSnapshot {
            group_id,
            name,
            founder_pid,
            members,
            epoch,
            ..
        } = ctrl
        else {
            bail!("expected membership snapshot");
        };
        let next = i64::try_from(*epoch)?;
        let row = self.group_get(group_id)?;
        if let Some(row) = row {
            ensure!(
                row.founder_pid == *founder_pid,
                "snapshot conflicts with pinned founder"
            );
            ensure!(*epoch >= row.epoch, "stale membership snapshot");
            if *epoch == row.epoch {
                let mut current = self.group_members(group_id)?;
                let mut incoming = members.clone();
                current.sort();
                incoming.sort();
                ensure!(
                    row.name == *name && current == incoming,
                    "conflicting snapshot at same epoch"
                );
                return Ok(false); // Never reset keys or revive a local Leave.
            }
            tx.execute(
                "UPDATE groups SET name = ?1, epoch = ?2 WHERE group_id = ?3",
                params![name, next, &group_id[..]],
            )?;
            for member in self.group_members(group_id)? {
                if !members.contains(&member) {
                    tx.execute(
                        "DELETE FROM group_members WHERE group_id = ?1 AND peer_id = ?2",
                        params![&group_id[..], member],
                    )?;
                }
            }
            for member in members {
                tx.execute(
                    "INSERT INTO group_members(group_id, peer_id, joined_at) VALUES (?1, ?2, ?3)
                    ON CONFLICT(group_id, peer_id) DO NOTHING",
                    params![&group_id[..], member, chrono_time()],
                )?;
            }
            // A snapshot can skip a removal/rotation. Old chains cannot be
            // presented as current; watermarks stay to prevent key rewind.
            tx.execute(
                "DELETE FROM their_sender_keys WHERE group_id = ?1",
                params![&group_id[..]],
            )?;
        } else {
            ensure!(
                members.iter().any(|member| member == me),
                "snapshot does not invite this recipient"
            );
            self.group_create_in(tx, group_id, name, founder_pid, members, *epoch)?;
        }
        self.group_rotate_sender_in_transaction(tx, group_id, me)?;
        self.queue_bundle_in(tx, group_id, me, members, keypair, expires_at)?;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "group_snapshot_tests.rs"]
mod tests;
