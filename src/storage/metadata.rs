//! R4: what peers have proven about metadata formats, and one-time mailbox aliases.
//! No schema change: the support flag is a row of `voice_caps` under a tag of its
//! own, and an alias key is derived, never stored.
use super::*;
use crate::protocol::mailbox::MailboxRecord;
use libp2p::identity::Keypair;

/// How a new proof changed what we knew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportChange {
    None,
    Learned,
    /// The peer itself, over an authenticated connection, stopped supporting it.
    Withdrawn,
}

impl MessageStore {
    fn metadata_tag(&self, peer: &[u8]) -> Vec<u8> {
        self.repair_index(b"metadata-support-v1", peer)
    }

    /// `Some(false)`: the peer supported it once and then withdrew.
    /// `None`: nothing was ever proven.
    pub fn metadata_support(&self, peer: &[u8]) -> Result<Option<bool>> {
        Ok(self
            .conn
            .query_row(
                "SELECT supported FROM voice_caps WHERE peer_tag=?1",
                [self.metadata_tag(peer)],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Record a proof made at `at`. Support survives restarts and lost
    /// connections. An old message that is delivered late does not bring back
    /// support that was withdrawn after it was written.
    pub fn metadata_note_support(
        &self,
        peer: &[u8],
        supported: bool,
        at: i64,
    ) -> Result<SupportChange> {
        let tag = self.metadata_tag(peer);
        let changed = if supported {
            self.conn.execute(
                "INSERT INTO voice_caps(peer_tag,supported,checked_at) VALUES(?1,1,?2)
                 ON CONFLICT(peer_tag) DO UPDATE SET supported=1,checked_at=excluded.checked_at
                 WHERE voice_caps.supported=0 AND voice_caps.checked_at<excluded.checked_at",
                params![tag, at],
            )?
        } else {
            self.conn.execute(
                "UPDATE voice_caps SET supported=0,checked_at=?2 WHERE peer_tag=?1 AND supported=1",
                params![tag, at],
            )?
        };
        Ok(match (changed, supported) {
            (0, _) => SupportChange::None,
            (_, true) => SupportChange::Learned,
            (_, false) => SupportChange::Withdrawn,
        })
    }

    /// The identity that publishes one offline message instead of our own. A
    /// function of the message and the profile key: every retry, acknowledgement
    /// request and restart gets the same alias, another message another one.
    pub fn mailbox_alias(&self, drop_id: &[u8; 32]) -> Result<Keypair> {
        let mut seed = self.repair_index(b"mailbox-alias-v1", drop_id);
        // Clears `seed` as well.
        Ok(Keypair::ed25519_from_bytes(&mut seed)?)
    }

    /// Sign the keeper record of a prepared wire: as an alias if `sealed` is on
    /// and the recipient has proven that it accepts one, as ourselves otherwise.
    pub fn mailbox_sign_record(
        &self,
        wire: Vec<u8>,
        own: &Keypair,
        now: i64,
        deadline: i64,
        sealed: bool,
    ) -> Result<MailboxRecord> {
        let envelope: crate::protocol::ProtocolMessage = serde_json::from_slice(&wire)?;
        // Voice keeps its real publisher: recipients share their room by sender.
        if sealed
            && envelope.is_sealed()
            && !crate::protocol::voice::is_voice_wire(&wire)
            && self.metadata_support(&envelope.to)? == Some(true)
        {
            let drop_id: [u8; 32] = <Sha256 as sha2::Digest>::digest(&wire).into();
            let alias = self.mailbox_alias(&drop_id)?;
            return MailboxRecord::with_deadline(wire, &alias, now, deadline);
        }
        MailboxRecord::with_deadline(wire, own, now, deadline)
    }
}

#[cfg(test)]
#[path = "metadata_tests.rs"]
mod tests;
