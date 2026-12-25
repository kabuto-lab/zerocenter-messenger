//! Opt-in durable mailbox backend. A response is constructed only after SQLite commit.
use super::*;
use crate::network::mailbox_codec::{decode, encode};
use crate::protocol::mailbox::{
    self, DropLocator, IndexEntry, ListPage, MailboxRecord, MailboxRequest, MailboxResponse,
    RecipientAck, RejectCode, RequestBody, ResponseBody, StoreReceipt,
};
use anyhow::ensure;
use libp2p::{identity::Keypair, PeerId};
use std::{collections::HashMap, time::Duration};

#[derive(Clone, Copy)]
struct Limits {
    total: i64,
    records: i64,
    recipient: i64,
    publisher: i64,
    pair: i64,
    /// Letters of one author while there is room, see `Usage::fits`.
    letters: i64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            // Below the size of the file, so that a full keeper answers with a
            // refusal and still has room for confirmations.
            total: 104 * MIB,
            records: 16384,
            recipient: 32 * MIB,
            publisher: 4 * MIB,
            pair: 2 * MIB,
            letters: 256,
        }
    }
}
const MIB: i64 = 1024 * 1024;
/// Everything in keeper.db together. Not larger than before: an older program
/// must be able to open the file again.
const MAX_FILE: i64 = 128 * MIB;
/// People one person has written to, and people whose letters it has only taken.
/// Counted apart: letters from outside never push out somebody written to.
const WRITTEN_PER_PERSON: i64 = 256;
const TAKEN_PER_PERSON: i64 = 64;
const KNOWN_TOTAL: i64 = 65536;
const KNOWN_FOR: i64 = 30 * 24 * 3600;
/// An acquaintance made up on the spot does not get the last part of the space.
const CLOSE_AFTER: i64 = 24 * 3600;

/// What the recipient itself has shown about the author, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tie {
    Stranger,
    /// The recipient took a letter. A program does this for any valid letter,
    /// so it says little.
    Taken,
    /// The recipient wrote to the author.
    Written,
    /// Both, and the acquaintance is at least a day old.
    Close,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Took,
    Wrote,
}

/// What the store already holds, before a new record.
struct Usage {
    count: i64,
    total: i64,
    inbox: i64,
    author: i64,
    author_count: i64,
    pair: i64,
}
impl Usage {
    /// New identities cost nothing, and two of them can also make up an
    /// acquaintance. So nobody has space without a limit: the fuller the store,
    /// the less one author gets, the last quarter is closed for strangers and the
    /// last eighth for everybody but old mutual acquaintances. This raises the
    /// number of identities needed to fill the store, it does not make it impossible.
    fn fits(&self, cost: i64, tie: Tie, limits: &Limits) -> bool {
        // Eighths of the space that this record may still be put into.
        let below = |eighths: i64| {
            self.total + cost <= limits.total / 8 * eighths
                && self.count < (limits.records * eighths / 8).max(1)
        };
        let base = self.count < limits.records
            && self.total + cost <= limits.total
            && self.inbox + cost <= limits.recipient
            && self.author + cost <= limits.publisher
            && self.pair + cost <= limits.pair;
        let crowded = self.total >= limits.total / 4
            || self.count >= limits.records / 4
            || self.inbox >= limits.recipient / 3;
        let (bytes, letters, eighths) = match tie {
            // Crowded: still one message of any size, or a few short ones.
            Tie::Stranger if crowded => (320 * 1024, limits.letters / 16, 6),
            Tie::Taken | Tie::Written if crowded => (MIB, limits.letters / 4, 7),
            Tie::Stranger => (limits.publisher, limits.letters, 6),
            Tie::Taken | Tie::Written => (limits.publisher, limits.letters, 7),
            Tie::Close if below(4) => (limits.publisher, limits.letters * 4, 8),
            Tie::Close if below(7) => (MIB, limits.letters, 8),
            Tie::Close => (MIB / 2, limits.letters / 4, 8),
        };
        let inbox = if tie >= Tie::Written { 4 } else { 3 };
        base && below(eighths)
            && self.author + cost <= bytes
            && self.author_count < letters
            && self.inbox + cost <= limits.recipient / 4 * inbox
    }
}

#[derive(Serialize, Deserialize)]
enum Saved {
    Record {
        record: MailboxRecord,
        receipt: StoreReceipt,
        entry: IndexEntry,
    },
    Ack {
        ack: RecipientAck,
        receipt: StoreReceipt,
        entry: IndexEntry,
    },
}
impl Saved {
    fn receipt(&self) -> &StoreReceipt {
        match self {
            Self::Record { receipt, .. } | Self::Ack { receipt, .. } => receipt,
        }
    }
    fn entry(&self) -> &IndexEntry {
        match self {
            Self::Record { entry, .. } | Self::Ack { entry, .. } => entry,
        }
    }
    fn is_ack(&self) -> bool {
        matches!(self, Self::Ack { .. })
    }
}
struct Allowance {
    units: u64,
    updated: i64,
}
type IndexRow = (i64, Vec<u8>, Vec<u8>, i64, Option<Vec<u8>>);
type KeeperRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>, i64, i64, bool, Vec<u8>);

fn is_full(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::DiskFull
    )
}

pub struct KeeperStore {
    // Reuses exactly the existing DEK AEAD helpers, never MessageStore schema/API.
    inner: MessageStore,
    keeper: Vec<u8>,
    epoch: [u8; 32],
    limits: Limits,
    rates: HashMap<Vec<u8>, Allowance>,
    wal_path: std::path::PathBuf,
}
impl KeeperStore {
    pub fn open(directory: &Path, dek: [u8; 32], keeper: PeerId) -> Result<Self> {
        let path = directory.join("keeper.db");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(&path)?);
        let conn = Connection::open(&path)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(
            version <= 1,
            "keeper database was created by a newer client"
        );
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.busy_timeout(Duration::from_secs(1))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=128;
            PRAGMA journal_size_limit=8388608;",
        )?;
        let page_size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        let max_pages = MAX_FILE / page_size;
        conn.pragma_update(None, "max_page_count", max_pages)?;
        let page_count: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        ensure!(
            page_count <= max_pages,
            "keeper database exceeds physical size limit"
        );
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS keeper_meta (
            id INTEGER PRIMARY KEY CHECK(id=0),epoch BLOB NOT NULL CHECK(length(epoch)=32),
            keeper BLOB NOT NULL,fingerprint BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS keeper_records (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                record_tag BLOB NOT NULL UNIQUE CHECK(length(record_tag)=32),
                recipient_tag BLOB NOT NULL CHECK(length(recipient_tag)=32),
                publisher_tag BLOB NOT NULL CHECK(length(publisher_tag)=32),
                expires_at INTEGER NOT NULL, bytes INTEGER NOT NULL CHECK(bytes>=0),
                acknowledged INTEGER NOT NULL CHECK(acknowledged IN (0,1)),body BLOB NOT NULL);
            CREATE INDEX IF NOT EXISTS keeper_inbox ON keeper_records(recipient_tag,sequence);
            CREATE INDEX IF NOT EXISTS keeper_publisher ON keeper_records(publisher_tag);
            CREATE INDEX IF NOT EXISTS keeper_expiry ON keeper_records(expires_at);
            CREATE INDEX IF NOT EXISTS keeper_usage ON keeper_records(recipient_tag,publisher_tag,bytes);
            CREATE TABLE IF NOT EXISTS keeper_index (
                sequence INTEGER PRIMARY KEY, entry BLOB NOT NULL);
            CREATE TRIGGER IF NOT EXISTS keeper_index_deleted AFTER DELETE ON keeper_records
                BEGIN DELETE FROM keeper_index WHERE sequence=OLD.sequence; END;",
        )?;
        // Additions an older program does not look at, so the version stays.
        let filled: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='keeper_ties')",
            [],
            |r| r.get(0),
        )?;
        if !filled {
            // Confirmed records are what an existing keeper knows about people.
            tx.execute_batch(
                "DROP TABLE IF EXISTS keeper_known;
                CREATE TABLE keeper_ties (
                    recipient_tag BLOB NOT NULL, publisher_tag BLOB NOT NULL,
                    wrote INTEGER NOT NULL, took INTEGER NOT NULL,
                    since INTEGER NOT NULL, expires_at INTEGER NOT NULL,
                    PRIMARY KEY(recipient_tag,publisher_tag)) WITHOUT ROWID;
                CREATE INDEX keeper_ties_expiry ON keeper_ties(expires_at);",
            )?;
            tx.execute(
                "INSERT INTO keeper_ties SELECT recipient_tag,publisher_tag,0,1,0,max(expires_at)+?1
                FROM keeper_records WHERE acknowledged=1 GROUP BY 1,2 LIMIT ?2",
                [KNOWN_FOR - 7 * 24 * 3600, KNOWN_TOTAL],
            )?;
        }
        let own = keeper.to_bytes();
        let fingerprint = dek_fingerprint_tag(&dek);
        let metadata: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT epoch,keeper,fingerprint FROM keeper_meta WHERE id=0",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let epoch = if let Some((epoch, peer, fp)) = metadata {
            ensure!(
                peer == own && fp == fingerprint,
                "keeper identity/DEK mismatch"
            );
            let epoch: [u8; 32] = epoch
                .try_into()
                .map_err(|_| anyhow!("invalid keeper epoch"))?;
            ensure!(epoch != [0; 32], "invalid keeper epoch");
            epoch
        } else {
            let mut epoch = [0; 32];
            rand::rngs::OsRng.fill_bytes(&mut epoch);
            tx.execute(
                "INSERT INTO keeper_meta(id,epoch,keeper,fingerprint) VALUES(0,?1,?2,?3)",
                params![&epoch[..], own, fingerprint],
            )?;
            epoch
        };
        tx.execute_batch("PRAGMA user_version=1;")?;
        tx.commit()?;
        Ok(Self {
            inner: MessageStore { conn, dek },
            keeper: own,
            epoch,
            limits: Limits::default(),
            rates: HashMap::new(),
            wal_path: path.with_extension("db-wal"),
        })
    }

    fn index(&self, domain: &[u8], value: &[u8]) -> Vec<u8> {
        let mut mac =
            <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&self.inner.dek).expect("HMAC key");
        mac.update(domain);
        mac.update(value);
        mac.finalize().into_bytes().to_vec()
    }
    fn record_tag(&self, locator: &DropLocator) -> Vec<u8> {
        self.index(b"ME55-keeper-record-index-v1", &locator.key())
    }
    fn recipient_tag(&self, peer: &[u8]) -> Vec<u8> {
        self.index(b"ME55-keeper-recipient-index-v1", peer)
    }
    fn publisher_tag(&self, peer: &[u8]) -> Vec<u8> {
        self.index(b"ME55-keeper-publisher-index-v1", peer)
    }
    fn seal(&self, saved: &Saved) -> Result<Vec<u8>> {
        Ok(self.inner.encrypt_at_rest(&encode(saved)?))
    }
    fn cost(blob: &[u8]) -> i64 {
        blob.len() as i64 + 192
    }

    fn admit(&mut self, peer: &[u8], now: i64) -> bool {
        if self.rates.len() >= 4096 {
            self.rates.retain(|_, v| now.saturating_sub(v.updated) < 60);
            if self.rates.len() >= 4096 && !self.rates.contains_key(peer) {
                return false;
            }
        }
        let rate = self.rates.entry(peer.to_vec()).or_insert(Allowance {
            units: 16 * 60,
            updated: now,
        });
        let elapsed = now.saturating_sub(rate.updated).max(0) as u64;
        rate.units = rate
            .units
            .saturating_add(elapsed.saturating_mul(64))
            .min(16 * 60);
        rate.updated = rate.updated.max(now);
        if rate.units < 60 {
            return false;
        }
        rate.units -= 60;
        true
    }

    fn tie(&self, recipient: &[u8], publisher: &[u8], now: i64) -> Result<Tie> {
        let row: Option<(bool, bool, i64)> = self
            .inner
            .conn
            .query_row(
                "SELECT wrote,took,since FROM keeper_ties
                WHERE recipient_tag=?1 AND publisher_tag=?2 AND expires_at>?3",
                params![recipient, publisher, now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            None => Tie::Stranger,
            Some((true, true, since)) if now.saturating_sub(since) >= CLOSE_AFTER => Tie::Close,
            Some((true, _, _)) => Tie::Written,
            Some(_) => Tie::Taken,
        })
    }

    /// `recipient` itself has done something for `publisher`. What it writes can
    /// push out only acquaintances of its own, and what it merely takes only
    /// others whose letters it merely took.
    fn remember(&self, recipient: &[u8], publisher: &[u8], mark: Mark, now: i64) -> Result<()> {
        let conn = &self.inner.conn;
        let wrote = mark == Mark::Wrote;
        let until = now.saturating_add(KNOWN_FOR);
        let had: Option<bool> = conn
            .query_row(
                "SELECT wrote FROM keeper_ties WHERE recipient_tag=?1 AND publisher_tag=?2",
                params![recipient, publisher],
                |r| r.get(0),
            )
            .optional()?;
        if had.is_none() || (wrote && had == Some(false)) {
            let room = if wrote {
                WRITTEN_PER_PERSON
            } else {
                TAKEN_PER_PERSON
            };
            conn.execute(
                "DELETE FROM keeper_ties WHERE recipient_tag=?1 AND publisher_tag IN
                (SELECT publisher_tag FROM keeper_ties
                WHERE recipient_tag=?1 AND wrote=?2 AND publisher_tag<>?3
                ORDER BY took DESC,expires_at DESC LIMIT -1 OFFSET ?4)",
                params![recipient, wrote, publisher, room - 1],
            )?;
        }
        if had.is_some() {
            conn.execute(
                "UPDATE keeper_ties SET wrote=max(wrote,?3),took=max(took,?4),
                expires_at=max(expires_at,?5) WHERE recipient_tag=?1 AND publisher_tag=?2",
                params![recipient, publisher, wrote, !wrote, until],
            )?;
            return Ok(());
        }
        let total: i64 = conn.query_row("SELECT count(*) FROM keeper_ties", [], |r| r.get(0))?;
        if total >= KNOWN_TOTAL {
            // Whoever has the most gives up the weakest.
            conn.execute(
                "DELETE FROM keeper_ties WHERE (recipient_tag,publisher_tag)=
                (SELECT recipient_tag,publisher_tag FROM keeper_ties WHERE recipient_tag=
                (SELECT recipient_tag FROM keeper_ties GROUP BY 1 ORDER BY count(*) DESC LIMIT 1)
                ORDER BY wrote,took,expires_at LIMIT 1)",
                [],
            )?;
        }
        conn.execute(
            "INSERT INTO keeper_ties(recipient_tag,publisher_tag,wrote,took,since,expires_at)
            VALUES(?1,?2,?3,?4,?5,?6)",
            params![recipient, publisher, wrote, !wrote, now, until],
        )?;
        Ok(())
    }

    pub fn cleanup(&self, now: i64) -> Result<usize> {
        let mut total = 0;
        self.inner
            .conn
            .execute("DELETE FROM keeper_ties WHERE expires_at<=?1", [now])?;
        loop {
            self.bound_wal()?;
            let deleted = self.inner.conn.execute(
                "DELETE FROM keeper_records WHERE sequence IN
                (SELECT sequence FROM keeper_records WHERE expires_at<=?1 LIMIT 8)",
                [now],
            )?;
            total += deleted;
            if deleted < 8 {
                return Ok(total);
            }
        }
    }

    fn bound_wal(&self) -> Result<()> {
        if std::fs::metadata(&self.wal_path).is_ok_and(|m| m.len() > 8 * 1024 * 1024) {
            let (busy, _, _): (i64, i64, i64) =
                self.inner
                    .conn
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?;
            ensure!(
                busy == 0
                    && std::fs::metadata(&self.wal_path).is_ok_and(|m| m.len() <= 8 * 1024 * 1024),
                "keeper WAL checkpoint blocked"
            );
        }
        Ok(())
    }

    /// `noise_peer` must come from libp2p, never from request JSON/CBOR.
    pub fn handle(
        &mut self,
        request: &MailboxRequest,
        noise_peer: PeerId,
        key: &Keypair,
        now: i64,
    ) -> Result<MailboxResponse> {
        ensure!(
            key.public().to_peer_id().to_bytes() == self.keeper,
            "keeper signer changed"
        );
        request.verify(&noise_peer.to_bytes(), &self.keeper, now)?;
        let body = if !self.admit(&request.requester, now) {
            ResponseBody::Rejected {
                code: RejectCode::RateLimited,
            }
        } else {
            self.cleanup(now)?;
            match &request.body {
                RequestBody::Put { record } => match self.put(record, key, now) {
                    // The file is full before the quota is: the same refusal.
                    Err(error) if is_full(&error) => ResponseBody::Rejected {
                        code: RejectCode::QuotaExceeded,
                    },
                    result => result?,
                },
                RequestBody::List {
                    recipient,
                    after,
                    upper,
                    limit,
                } => self.list(recipient, *after, *upper, *limit, now)?,
                RequestBody::Get { locator } => match self.load(locator, now)? {
                    Some(Saved::Record { record, .. }) => ResponseBody::Record { record },
                    _ => ResponseBody::NotFound,
                },
                RequestBody::GetAck { locator } => match self.load(locator, now)? {
                    Some(Saved::Ack { ack, .. }) => ResponseBody::Ack { ack },
                    _ => ResponseBody::NotFound,
                },
                RequestBody::Ack { ack } => self.acknowledge(ack, now)?,
            }
        };
        MailboxResponse::new(request, body, key, now)
    }

    fn decode_row(&self, row: KeeperRow, now: i64) -> Result<Saved> {
        let (seq, tag, recipient, publisher, expiry, bytes, ack, blob) = row;
        let saved: Saved = decode(&self.inner.decrypt_at_rest(&blob)?)?;
        let receipt = saved.receipt();
        let entry = saved.entry();
        let locator = entry.locator(&receipt.recipient);
        ensure!(
            seq > 0
                && entry.sequence == seq as u64
                && entry.record_key == locator.key()
                && receipt.version == 1
                && receipt.keeper == self.keeper
                && receipt.sender == entry.sender
                && receipt.drop_id == entry.drop_id
                && receipt.expires_at == expiry
                && entry.expires_at == expiry
                && expiry > now
                && receipt.committed_at >= 0
                && receipt.committed_at <= now.saturating_add(crate::protocol::prekey::CLOCK_SKEW)
                && receipt.committed_at < expiry
                && tag == self.record_tag(&locator)
                && recipient == self.recipient_tag(&locator.recipient)
                && publisher == self.publisher_tag(&locator.sender)
                && bytes == Self::cost(&blob)
                && ack == saved.is_ack(),
            "keeper row binding mismatch"
        );
        mailbox::verify_signature(
            &receipt.keeper,
            &receipt.signing_bytes(),
            &receipt.signature,
        )?;
        match &saved {
            Saved::Record { record, .. } => {
                record.validate(now, None)?;
                receipt.verify(record, &self.keeper, now)?;
                ensure!(
                    entry.wire_len as usize == record.wire.len(),
                    "keeper wire length mismatch"
                );
            }
            Saved::Ack { ack, .. } => {
                ack.verify_locator(&locator)?;
                ensure!(ack.expires_at == expiry, "keeper ACK expiry mismatch");
            }
        }
        Ok(saved)
    }

    fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<KeeperRow> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
        ))
    }
    fn load(&self, locator: &DropLocator, now: i64) -> Result<Option<Saved>> {
        let row=self.inner.conn.query_row("SELECT sequence,record_tag,recipient_tag,publisher_tag,expires_at,bytes,acknowledged,body
            FROM keeper_records WHERE record_tag=?1 AND expires_at>?2",params![self.record_tag(locator),now],Self::read_row).optional()?;
        row.map(|row| self.decode_row(row, now)).transpose()
    }

    fn put(&self, record: &MailboxRecord, key: &Keypair, now: i64) -> Result<ResponseBody> {
        let locator = DropLocator::for_record(record);
        let tx = self.inner.conn.unchecked_transaction()?;
        if let Some(old) = self.load(&locator, now)? {
            old.receipt().verify(record, &self.keeper, now)?;
            let receipt = old.receipt().clone();
            tx.commit()?;
            return Ok(ResponseBody::AlreadyStored { receipt });
        }
        let recipient = self.recipient_tag(&record.recipient);
        let publisher = self.publisher_tag(&record.sender);
        let usage = tx.query_row(
            "SELECT count(*),coalesce(sum(bytes),0),coalesce(sum(CASE WHEN recipient_tag=?1 THEN bytes ELSE 0 END),0),
            coalesce(sum(CASE WHEN publisher_tag=?2 THEN bytes ELSE 0 END),0),coalesce(sum(publisher_tag=?2),0),
            coalesce(sum(CASE WHEN recipient_tag=?1 AND publisher_tag=?2 THEN bytes ELSE 0 END),0) FROM keeper_records",
            params![recipient, publisher],
            |r| {
                Ok(Usage {
                    count: r.get(0)?,
                    total: r.get(1)?,
                    inbox: r.get(2)?,
                    author: r.get(3)?,
                    author_count: r.get(4)?,
                    pair: r.get(5)?,
                })
            },
        )?;
        tx.execute("INSERT INTO keeper_records(record_tag,recipient_tag,publisher_tag,expires_at,bytes,acknowledged,body)
            VALUES(?1,?2,?3,?4,0,0,X'')",params![self.record_tag(&locator),recipient,publisher,record.expires_at])?;
        let sequence = tx.last_insert_rowid();
        ensure!(sequence > 0, "keeper index exhausted");
        let receipt = StoreReceipt::committed(record, key, now)?;
        let entry = IndexEntry {
            sequence: sequence as u64,
            sender: record.sender.clone(),
            drop_id: record.drop_id,
            record_key: record.record_key(),
            expires_at: record.expires_at,
            wire_len: record.wire.len() as u32,
        };
        let listed = self.inner.encrypt_at_rest(&encode(&entry)?);
        let blob = self.seal(&Saved::Record {
            record: record.clone(),
            receipt: receipt.clone(),
            entry,
        })?;
        let cost = Self::cost(&blob);
        let tie = self.tie(&recipient, &publisher, now)?;
        if !usage.fits(cost, tie, &self.limits) {
            return Ok(ResponseBody::Rejected {
                code: RejectCode::QuotaExceeded,
            });
        }
        tx.execute(
            "UPDATE keeper_records SET bytes=?2,body=?3 WHERE sequence=?1",
            params![sequence, cost, blob],
        )?;
        tx.execute(
            "INSERT INTO keeper_index(sequence,entry) VALUES(?1,?2)",
            params![sequence, listed],
        )?;
        // Whoever writes to a person expects an answer from them.
        self.remember(
            &self.recipient_tag(&record.sender),
            &self.publisher_tag(&record.recipient),
            Mark::Wrote,
            now,
        )?;
        tx.commit()?;
        Ok(ResponseBody::Stored { receipt })
    }

    /// The same checks of a row as for a whole record. The signatures inside the
    /// record are checked when it is read, and by the recipient.
    fn index_entry(&self, row: IndexRow, recipient: &[u8], now: i64) -> Result<IndexEntry> {
        let (sequence, tag, publisher, expiry, blob) = row;
        let Some(blob) = blob else {
            // Written by an older program. The whole record is read once.
            let row = self.inner.conn.query_row(
                "SELECT sequence,record_tag,recipient_tag,publisher_tag,expires_at,bytes,acknowledged,body
                FROM keeper_records WHERE sequence=?1",
                [sequence],
                Self::read_row,
            )?;
            let entry = self.decode_row(row, now)?.entry().clone();
            self.inner.conn.execute(
                "INSERT OR REPLACE INTO keeper_index(sequence,entry) VALUES(?1,?2)",
                params![sequence, self.inner.encrypt_at_rest(&encode(&entry)?)],
            )?;
            return Ok(entry);
        };
        let entry: IndexEntry = decode(&self.inner.decrypt_at_rest(&blob)?)?;
        let locator = entry.locator(recipient);
        ensure!(
            entry.sequence == sequence as u64
                && entry.record_key == locator.key()
                && entry.expires_at == expiry
                && tag == self.record_tag(&locator)
                && publisher == self.publisher_tag(&entry.sender),
            "keeper index binding mismatch"
        );
        Ok(entry)
    }

    fn list(
        &self,
        recipient: &[u8],
        after: u64,
        upper: Option<u64>,
        limit: u16,
        now: i64,
    ) -> Result<ResponseBody> {
        let head: i64 = self.inner.conn.query_row(
            "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='keeper_records'),0)",
            [],
            |r| r.get(0),
        )?;
        if after > head as u64 || upper.is_some_and(|u| u > head as u64) {
            return Ok(ResponseBody::Rejected {
                code: RejectCode::CursorReset,
            });
        }
        let upper = upper.unwrap_or(head as u64);
        // Only the short rows: one request must not read a page of whole messages.
        let mut select = self.inner.conn.prepare(
            "SELECT r.sequence,r.record_tag,r.publisher_tag,r.expires_at,i.entry
            FROM keeper_records r LEFT JOIN keeper_index i ON i.sequence=r.sequence
            WHERE r.recipient_tag=?1 AND r.sequence>?2 AND r.sequence<=?3 AND r.expires_at>?4
            AND r.acknowledged=0 ORDER BY r.sequence LIMIT ?5",
        )?;
        let rows = select.query_map(
            params![
                self.recipient_tag(recipient),
                after as i64,
                upper as i64,
                now,
                limit
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        let rows = rows.collect::<rusqlite::Result<Vec<IndexRow>>>()?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            entries.push(self.index_entry(row, recipient, now)?);
        }
        Ok(ResponseBody::Page {
            page: ListPage {
                db_epoch: self.epoch,
                after,
                upper,
                entries,
            },
        })
    }

    fn acknowledge(&self, ack: &RecipientAck, now: i64) -> Result<ResponseBody> {
        let locator = DropLocator {
            sender: ack.sender.clone(),
            recipient: ack.recipient.clone(),
            drop_id: ack.drop_id,
        };
        let tx = self.inner.conn.unchecked_transaction()?;
        let Some(old) = self.load(&locator, now)? else {
            return Ok(ResponseBody::Rejected {
                code: RejectCode::Invalid,
            });
        };
        ensure!(
            ack.expires_at == old.receipt().expires_at,
            "mailbox ACK changed original expiry"
        );
        if let Saved::Ack { ack: previous, .. } = &old {
            ensure!(previous == ack, "mailbox ACK changed");
        }
        let saved = Saved::Ack {
            ack: ack.clone(),
            receipt: old.receipt().clone(),
            entry: old.entry().clone(),
        };
        let blob = self.seal(&saved)?;
        let cost = Self::cost(&blob);
        tx.execute(
            "UPDATE keeper_records SET acknowledged=1,bytes=?2,body=?3 WHERE record_tag=?1",
            params![self.record_tag(&locator), cost, blob],
        )?;
        self.remember(
            &self.recipient_tag(&ack.recipient),
            &self.publisher_tag(&ack.sender),
            Mark::Took,
            now,
        )?;
        tx.commit()?;
        Ok(ResponseBody::AckStored {
            ack_hash: ack.signed_hash(),
        })
    }
}

#[cfg(test)]
#[path = "keeper_tests.rs"]
mod tests;
