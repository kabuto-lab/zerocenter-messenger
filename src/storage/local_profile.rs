//! What the owner of this device noted for themselves: their own name and which
//! contacts' keys they compared. Never sent to anyone.
use super::{outbox_peer_tag, MessageStore};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, OptionalExtension};

const NAME: &[u8] = b"name";
pub const MAX_NAME_CHARS: usize = 40;

impl MessageStore {
    /// A new table and nothing else, so `user_version` stays as it is: an older
    /// version ignores the table and can still open the profile.
    pub(super) fn migrate_local_profile(&self) -> Result<()> {
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS local_profile (tag BLOB PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
            [],
        )?;
        Ok(())
    }

    fn local_get(&self, tag: &[u8]) -> Result<Option<String>> {
        let body: Option<Vec<u8>> = self
            .conn
            .query_row("SELECT body FROM local_profile WHERE tag=?1", [tag], |r| r.get(0))
            .optional()?;
        body.map(|body| Ok(String::from_utf8(self.decrypt_at_rest(&body)?)?))
            .transpose()
    }

    fn local_set(&self, tag: &[u8], value: Option<&str>) -> Result<()> {
        match value {
            Some(value) => self.conn.execute(
                "INSERT INTO local_profile(tag,body) VALUES(?1,?2)
                 ON CONFLICT(tag) DO UPDATE SET body=excluded.body",
                params![tag, self.encrypt_at_rest(value.as_bytes())],
            )?,
            None => self.conn.execute("DELETE FROM local_profile WHERE tag=?1", [tag])?,
        };
        Ok(())
    }

    pub fn display_name(&self) -> Result<Option<String>> {
        self.local_get(NAME)
    }

    /// Returns the name as stored; an empty one removes it.
    pub fn set_display_name(&self, name: &str) -> Result<Option<String>> {
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        ensure!(
            name.chars().count() <= MAX_NAME_CHARS && !name.chars().any(char::is_control),
            "Имя должно быть не длиннее {MAX_NAME_CHARS} символов и без служебных знаков."
        );
        let name = Some(name).filter(|name| !name.is_empty());
        self.local_set(NAME, name.as_deref())?;
        Ok(name)
    }

    /// The safety number the user confirmed for this contact.
    pub fn verified_number(&self, peer: &[u8]) -> Result<Option<String>> {
        self.local_get(&outbox_peer_tag(&self.dek, peer))
    }

    pub fn set_verified_number(&self, peer: &[u8], number: Option<&str>) -> Result<()> {
        self.local_set(&outbox_peer_tag(&self.dek, peer), number)
    }

    pub(super) fn forget_verified_in(&self, tx: &Connection, peer: &[u8]) -> Result<()> {
        tx.execute(
            "DELETE FROM local_profile WHERE tag=?1",
            [outbox_peer_tag(&self.dek, peer)],
        )?;
        Ok(())
    }

    /// Our own messages, direct and group, that still wait to be sent or
    /// confirmed. Voice messages keep their own state and are not counted.
    pub fn pending_outgoing(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "WITH waiting AS (SELECT outbox_id,history_id FROM dm_deliveries WHERE expires_at>?1
                AND state IN ('queued','awaiting_keys','sending','waiting_dependency'))
             SELECT (SELECT COUNT(DISTINCT history_id) FROM waiting)
                  + (SELECT COUNT(DISTINCT g.history_id) FROM group_fanout g JOIN waiting USING(outbox_id))",
            [super::chrono_time()],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(directory: &tempfile::TempDir) -> MessageStore {
        MessageStore::open(directory.path(), [7; 32]).unwrap()
    }

    #[test]
    fn name_survives_reopening_and_is_not_readable_on_disk() {
        let directory = tempfile::tempdir().unwrap();
        let store = open(&directory);
        assert_eq!(store.display_name().unwrap(), None);
        assert_eq!(
            store.set_display_name("  Анна   Smith ").unwrap().as_deref(),
            Some("Анна Smith")
        );
        assert!(store.set_display_name(&"я".repeat(41)).is_err());
        assert!(store.set_display_name("a\u{7}b").is_err());
        drop(store);

        let store = open(&directory);
        assert_eq!(store.display_name().unwrap().as_deref(), Some("Анна Smith"));
        let body: Vec<u8> = store
            .conn
            .query_row("SELECT body FROM local_profile", [], |r| r.get(0))
            .unwrap();
        assert!(!body.windows(5).any(|part| part == b"Smith"));
        // An older version checks this number before opening the profile.
        let version: i64 = store.conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(version, 11);
        assert_eq!(store.set_display_name(" ").unwrap(), None);
        assert_eq!(store.display_name().unwrap(), None);
    }

    #[test]
    fn verification_belongs_to_one_contact_and_goes_with_it() {
        let directory = tempfile::tempdir().unwrap();
        let store = open(&directory);
        for peer in [&b"anna"[..], b"boris"] {
            store.add_contact(peer, peer, Some("name")).unwrap();
            store.set_verified_number(peer, Some("12345")).unwrap();
        }
        // Renaming replaces the contact row; the mark is about the key.
        store.add_contact(b"anna", b"anna", Some("other")).unwrap();
        assert_eq!(store.verified_number(b"anna").unwrap().as_deref(), Some("12345"));
        store.delete_contact(b"anna").unwrap();
        assert_eq!(store.verified_number(b"anna").unwrap(), None);
        assert_eq!(store.verified_number(b"boris").unwrap().as_deref(), Some("12345"));
        store.set_verified_number(b"boris", None).unwrap();
        assert_eq!(store.verified_number(b"boris").unwrap(), None);
    }

    #[test]
    fn pending_counts_messages_until_they_are_confirmed_or_given_up() {
        let directory = tempfile::tempdir().unwrap();
        let store = open(&directory);
        assert_eq!(store.pending_outgoing().unwrap(), 0);
        let first = store.queue_dm(b"me", b"anna", b"one", 3600).unwrap();
        store.queue_dm(b"me", b"anna", b"two", 3600).unwrap();
        assert_eq!(store.pending_outgoing().unwrap(), 2);
        store
            .conn
            .execute("UPDATE dm_deliveries SET state='acknowledged' WHERE outbox_id=?1", [first])
            .unwrap();
        assert_eq!(store.pending_outgoing().unwrap(), 1);
        store.conn.execute("UPDATE dm_deliveries SET expires_at=1", []).unwrap();
        assert_eq!(store.pending_outgoing().unwrap(), 0);
        // One group message to three members is one message.
        for id in 100..103 {
            store.conn.execute("INSERT INTO dm_deliveries(outbox_id,state,expires_at) VALUES(?1,'queued',?2)",
                params![id, i64::MAX]).unwrap();
            store.conn.execute("INSERT INTO group_fanout(outbox_id,group_id,history_id,requires_membership) VALUES(?1,X'01',5,1)",
                [id]).unwrap();
        }
        assert_eq!(store.pending_outgoing().unwrap(), 1);
    }
}
