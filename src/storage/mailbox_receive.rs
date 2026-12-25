//! P13 durable navigation/fetch/ACK work; application receipt identity stays unchanged.
use super::*;
use crate::network::mailbox_codec::{decode, encode};
use crate::protocol::mailbox::{
    DropLocator, IndexEntry, MailboxRecord, MailboxRequest, MailboxResponse, RecipientAck,
    RequestBody, ResponseBody,
};
use anyhow::ensure;
#[cfg(test)]
#[path = "mailbox_receive_tests.rs"]
mod tests;
#[path = "mailbox_receive_work.rs"]
mod work;

const MAX_FETCH_TASKS: i64 = 4096;
const MAX_FETCH_BYTES: i64 = 40 * 1024 * 1024;
const MAX_ACK_TASKS: i64 = 4096;
type CursorRow = (Vec<u8>, i64, Option<i64>, Vec<u8>);

#[derive(Clone, Serialize, Deserialize)]
pub struct MailboxCursor {
    pub keeper: Vec<u8>,
    pub recipient: Vec<u8>,
    pub epoch: Option<[u8; 32]>,
    pub after: u64,
    pub upper: Option<u64>,
}
#[derive(Clone)]
pub struct FetchKey {
    pub keeper: Vec<u8>,
    pub epoch: [u8; 32],
    pub tag: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
struct FetchBody {
    version: u8,
    keeper: Vec<u8>,
    recipient: Vec<u8>,
    epoch: [u8; 32],
    entry: IndexEntry,
    record: Option<MailboxRecord>,
    #[serde(default)]
    last_error: Option<String>,
}
pub struct FetchTask {
    pub key: FetchKey,
    pub entry: IndexEntry,
    pub record: Option<MailboxRecord>,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct AckTask {
    version: u8,
    pub keeper: Vec<u8>,
    pub ack: RecipientAck,
}

impl MessageStore {
    pub(super) fn migrate_mailbox_fetch_identity(&self) -> Result<()> {
        let has:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('mailbox_fetch') WHERE name='record_tag')",[],|r|r.get(0))?;
        if has {
            return Ok(());
        }
        // P11/P12 reserved this table but shipped no writer. Never discard unknown data.
        let tx = super::SchemaStep::begin(&self.conn)?;
        let count: i64 = tx.query_row("SELECT count(*) FROM mailbox_fetch", [], |r| r.get(0))?;
        ensure!(
            count == 0,
            "unsupported provisional mailbox fetch data; profile preserved"
        );
        tx.execute_batch("DROP TABLE mailbox_fetch;
            CREATE TABLE mailbox_fetch (
                keeper_tag BLOB NOT NULL,db_epoch BLOB NOT NULL CHECK(length(db_epoch)=32),
                sequence INTEGER NOT NULL CHECK(sequence>0),record_tag BLOB NOT NULL CHECK(length(record_tag)=32),
                expires_at INTEGER NOT NULL,next_attempt INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
                state TEXT NOT NULL CHECK(state IN ('pending','deferred','applied','rejected')),
                body BLOB NOT NULL,PRIMARY KEY(keeper_tag,db_epoch,record_tag));
            CREATE INDEX mailbox_fetch_due ON mailbox_fetch(state,next_attempt,expires_at);")?;
        tx.commit()?;
        Ok(())
    }
    fn keeper_index(&self, keeper: &[u8]) -> Vec<u8> {
        self.repair_index(b"mailbox-v2-keeper", keeper)
    }
    fn recipient_index(&self, recipient: &[u8]) -> Vec<u8> {
        self.repair_index(b"mailbox-v2-recipient", recipient)
    }
    fn fetch_index(&self, entry: &IndexEntry) -> Vec<u8> {
        let mut value = entry.record_key.to_vec();
        value.extend_from_slice(&entry.expires_at.to_be_bytes());
        self.repair_index(b"mailbox-v2-fetch-record", &value)
    }
    pub fn mailbox_cursor(&self, keeper: &[u8], recipient: &[u8]) -> Result<MailboxCursor> {
        let row:Option<CursorRow>=self.conn.query_row(
            "SELECT db_epoch,after_seq,upper_seq,body FROM mailbox_cursors WHERE keeper_tag=?1 AND recipient_tag=?2",
            params![self.keeper_index(keeper),self.recipient_index(recipient)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
        if let Some((epoch, after, upper, blob)) = row {
            let cursor: MailboxCursor = decode(&self.decrypt_at_rest(&blob)?)?;
            ensure!(
                cursor.keeper == keeper
                    && cursor.recipient == recipient
                    && cursor.epoch.map_or([0; 32], |e| e).as_slice() == epoch
                    && after >= 0
                    && cursor.after == after as u64
                    && cursor.upper == upper.map(|u| u as u64),
                "mailbox cursor binding mismatch"
            );
            Ok(cursor)
        } else {
            Ok(MailboxCursor {
                keeper: keeper.to_vec(),
                recipient: recipient.to_vec(),
                epoch: None,
                after: 0,
                upper: None,
            })
        }
    }
    fn save_cursor_in(&self, tx: &Connection, cursor: &MailboxCursor) -> Result<()> {
        ensure!(
            cursor.after <= i64::MAX as u64
                && cursor
                    .upper
                    .is_none_or(|u| u >= cursor.after && u <= i64::MAX as u64),
            "invalid local cursor"
        );
        tx.execute("INSERT INTO mailbox_cursors(keeper_tag,recipient_tag,db_epoch,after_seq,upper_seq,body) VALUES(?1,?2,?3,?4,?5,?6)
            ON CONFLICT(keeper_tag,recipient_tag) DO UPDATE SET db_epoch=excluded.db_epoch,after_seq=excluded.after_seq,upper_seq=excluded.upper_seq,body=excluded.body",
            params![self.keeper_index(&cursor.keeper),self.recipient_index(&cursor.recipient),&cursor.epoch.unwrap_or([0;32])[..],cursor.after as i64,cursor.upper.map(|v|v as i64),self.encrypt_at_rest(&encode(cursor)?)])?;
        Ok(())
    }
    pub fn mailbox_reset_cursor(&self, keeper: &[u8], recipient: &[u8]) -> Result<()> {
        let mut cursor = self.mailbox_cursor(keeper, recipient)?;
        cursor.after = 0;
        cursor.upper = None;
        let tx = self.conn.unchecked_transaction()?;
        self.save_cursor_in(&tx, &cursor)?;
        tx.commit()?;
        Ok(())
    }
    pub fn mailbox_commit_page(
        &self,
        request: &MailboxRequest,
        response: &MailboxResponse,
        now: i64,
    ) -> Result<()> {
        response.verify(request, &request.keeper, now)?;
        let RequestBody::List {
            recipient,
            after,
            upper,
            limit,
        } = &request.body
        else {
            anyhow::bail!("not a List request")
        };
        let ResponseBody::Page { page } = &response.body else {
            anyhow::bail!("not a List page")
        };
        let tx = self.conn.unchecked_transaction()?;
        let mut cursor = self.mailbox_cursor(&request.keeper, recipient)?;
        ensure!(
            cursor.after == *after && cursor.upper == *upper,
            "stale mailbox page"
        );
        if cursor.epoch.is_some_and(|epoch| epoch != page.db_epoch) && *after != 0 {
            cursor.epoch = Some(page.db_epoch);
            cursor.after = 0;
            cursor.upper = None;
            self.save_cursor_in(&tx, &cursor)?;
            tx.commit()?;
            return Ok(());
        }
        cursor.epoch = Some(page.db_epoch);
        for entry in &page.entries {
            self.save_fetch_entry_in(&tx, &cursor, entry, now)?;
        }
        if let Some(last) = page.entries.last() {
            cursor.after = last.sequence;
        }
        cursor.upper = if page.entries.len() == usize::from(*limit) && cursor.after < page.upper {
            Some(page.upper)
        } else {
            None
        };
        // Empty/failed pages never move after; clearing upper ends only this snapshot.
        self.save_cursor_in(&tx, &cursor)?;
        tx.commit()?;
        Ok(())
    }
    fn save_fetch_entry_in(
        &self,
        tx: &Connection,
        cursor: &MailboxCursor,
        entry: &IndexEntry,
        now: i64,
    ) -> Result<()> {
        let epoch = cursor
            .epoch
            .ok_or_else(|| anyhow!("missing mailbox epoch"))?;
        let tag = self.fetch_index(entry);
        let keeper = self.keeper_index(&cursor.keeper);
        let old:Option<Vec<u8>>=tx.query_row("SELECT body FROM mailbox_fetch WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
            params![keeper,&epoch[..],tag],|r|r.get(0)).optional()?;
        if let Some(old) = old {
            let body: FetchBody = decode(&self.decrypt_at_rest(&old)?)?;
            ensure!(
                body.version == 1
                    && body.keeper == cursor.keeper
                    && body.recipient == cursor.recipient
                    && body.epoch == epoch
                    && body.entry.record_key == entry.record_key
                    && body.entry.expires_at == entry.expires_at
                    && body.entry.sender == entry.sender
                    && body.entry.drop_id == entry.drop_id
                    && body.entry.wire_len == entry.wire_len,
                "conflicting mailbox index entry"
            );
            return Ok(());
        }
        let (count, bytes): (i64, i64) = tx.query_row(
            "SELECT count(*),coalesce(sum(length(body)),0) FROM mailbox_fetch",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let body = FetchBody {
            version: 1,
            keeper: cursor.keeper.clone(),
            recipient: cursor.recipient.clone(),
            epoch,
            entry: entry.clone(),
            record: None,
            last_error: None,
        };
        let blob = self.encrypt_at_rest(&encode(&body)?);
        ensure!(
            count < MAX_FETCH_TASKS && bytes + blob.len() as i64 <= MAX_FETCH_BYTES,
            "mailbox fetch quota exceeded"
        );
        tx.execute("INSERT INTO mailbox_fetch(keeper_tag,db_epoch,sequence,record_tag,expires_at,state,body,bulk,sender_tag) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![keeper,&epoch[..],entry.sequence as i64,tag,entry.expires_at,if entry.expires_at>now {"pending"}else{"rejected"},blob,
                crate::protocol::voice::TIERS.iter().any(|tier|tier.wire==entry.wire_len as usize),self.voice_sender_tag(&entry.sender)])?;
        Ok(())
    }
}
