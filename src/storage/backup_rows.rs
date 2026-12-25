//! What of the database goes into a profile backup, and how it is written into
//! the new database of a restored profile (R1_ADR.md sections 4 and 5).
//!
//! Nothing here may carry state that encrypts: no ratchet session, own sender
//! chain, one-time prekey or prepared message. An old copy of those would use
//! the same message keys twice.
use super::session_recovery::{RepairReceipt, SessionAnchor};
use super::*;
use crate::storage::backup::{fail, BackupError, Counts, Outcome};
use rusqlite::types::Value;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// A table copied row by row. Sealed columns are decrypted with the DEK of the
/// old profile and encrypted again with that of the new one.
struct Table {
    kind: u8,
    name: &'static str,
    columns: &'static [&'static str],
    sealed: Option<usize>,
    /// Rows past their lifetime are not worth copying.
    expires: bool,
}

const fn table(
    kind: u8,
    name: &'static str,
    columns: &'static [&'static str],
    sealed: Option<usize>,
    expires: bool,
) -> Table {
    Table {
        kind,
        name,
        columns,
        sealed,
        expires,
    }
}

/// Kinds are part of the file format: never reuse a number.
const TABLES: &[Table] = &[
    table(
        CONTACT,
        "contacts",
        &["id", "peer_id", "public_key", "alias", "created_at"],
        None,
        false,
    ),
    table(
        MESSAGE,
        "messages",
        &[
            "id",
            "sender",
            "recipient",
            "ciphertext",
            "timestamp",
            "ttl",
        ],
        Some(3),
        true,
    ),
    table(
        GROUP,
        "groups",
        &["group_id", "name", "founder_pid", "epoch", "created_at"],
        None,
        false,
    ),
    table(
        13,
        "group_members",
        &["group_id", "peer_id", "joined_at"],
        None,
        false,
    ),
    table(
        GROUP_MESSAGE,
        "group_messages",
        &["id", "group_id", "sender", "ciphertext", "timestamp", "ttl"],
        Some(3),
        true,
    ),
    table(15, "group_authority", &["group_id", "body"], Some(1), false),
    table(
        16,
        "group_leave_watermark",
        &["group_id", "member_pid", "leave_epoch", "applied_at"],
        None,
        false,
    ),
    // Chains of other people: they only decrypt.
    table(
        17,
        "their_sender_keys",
        &["group_id", "peer_id", "state_blob", "updated_at"],
        Some(2),
        false,
    ),
    table(
        18,
        "their_sender_watermarks",
        &[
            "group_id",
            "peer_id",
            "epoch",
            "gen",
            "verify_pub",
            "updated_at",
            "next_index",
        ],
        None,
        false,
    ),
    table(
        19,
        "group_own_generation",
        &["group_id", "gen"],
        None,
        false,
    ),
    table(
        20,
        "prekey_generation_floor",
        &["peer_id", "gen", "locator"],
        None,
        false,
    ),
];

const CONTACT: u8 = 10;
const MESSAGE: u8 = 11;
const GROUP: u8 = 12;
const GROUP_MESSAGE: u8 = 14;
/// history id, acknowledged, expires_at
const DELIVERY: u8 = 30;
/// peer, needs PQ, anchor JSON, repair receipt JSON
const PEER: u8 = 31;
/// id, history id, group history id, incoming, total, size, expires_at, stranger, body JSON
const VOICE: u8 = 32;
/// file id, index, frame
const VOICE_PART: u8 = 33;
/// file id, peer, acknowledged, mask of parts the peer already has
const VOICE_TARGET: u8 = 34;
/// name of the owner on this device
const OWN_NAME: u8 = 35;
/// peer, safety number that was compared
const VERIFIED: u8 = 36;

const LIVE: &str = "timestamp + ttl > ?1";
/// Known to the UI ("Нужна новая отправка") and never retried on its own.
const RESEND: &str = "session_replaced_requires_resend";

impl Counts {
    pub(in crate::storage) fn add(&mut self, kind: u8) {
        match kind {
            CONTACT => self.contacts += 1,
            MESSAGE => self.messages += 1,
            GROUP => self.groups += 1,
            GROUP_MESSAGE => self.group_messages += 1,
            VOICE => self.voice_messages += 1,
            _ => {}
        }
    }
}

type Emit<'a> = dyn FnMut(u8, &[Value]) -> Outcome<()> + 'a;

fn damaged(what: impl std::fmt::Display) -> BackupError {
    fail("backup_damaged", what.to_string())
}

impl MessageStore {
    /// Give every row of the backup to `emit`, in the order of restoring.
    /// `self` is a snapshot, not the database of a running node. Returns the
    /// number of rows left out because they cannot be read here either.
    pub(in crate::storage) fn backup_export(
        &self,
        voice: bool,
        now: i64,
        emit: &mut Emit,
    ) -> Outcome<u64> {
        let mut skipped = 0;
        for table in TABLES {
            let filter = if table.expires { LIVE } else { "?1 = ?1" };
            let mut query = self.conn.prepare(&format!(
                "SELECT {} FROM {} WHERE {filter} ORDER BY rowid",
                table.columns.join(","),
                table.name
            ))?;
            let mut rows = query.query([now])?;
            while let Some(row) = rows.next()? {
                let mut values = (0..table.columns.len())
                    .map(|column| row.get(column))
                    .collect::<rusqlite::Result<Vec<Value>>>()?;
                if let Some(column) = table.sealed {
                    let Some(open) = self.backup_open(&values[column]) else {
                        skipped += 1;
                        continue;
                    };
                    values[column] = Value::Blob(open);
                }
                emit(table.kind, &values)?;
            }
        }
        self.backup_export_deliveries(now, emit)?;
        match self.display_name() {
            Ok(Some(name)) => emit(OWN_NAME, &[Value::Text(name)])?,
            Ok(None) => {}
            Err(_) => skipped += 1,
        }
        skipped += self.backup_export_peers(emit)?;
        if voice {
            skipped += self.backup_export_voice(now, emit)?;
        }
        Ok(skipped)
    }

    fn backup_open(&self, value: &Value) -> Option<Vec<u8>> {
        match value {
            Value::Blob(blob) => self.decrypt_at_rest(blob).ok(),
            _ => None,
        }
    }

    fn backup_export_deliveries(&self, now: i64, emit: &mut Emit) -> Outcome<()> {
        let mut query = self.conn.prepare(&format!(
            "SELECT m.id, d.state='acknowledged', d.expires_at FROM dm_deliveries d
             JOIN messages m ON m.id=d.history_id WHERE {LIVE} ORDER BY m.id"
        ))?;
        let mut rows = query.query([now])?;
        while let Some(row) = rows.next()? {
            emit(DELIVERY, &[row.get(0)?, row.get(1)?, row.get(2)?])?;
        }
        Ok(())
    }

    /// Per-peer facts are stored under keyed tags, so they are looked up for
    /// every peer that appears anywhere.
    fn backup_export_peers(&self, emit: &mut Emit) -> Outcome<u64> {
        let mut peers = BTreeSet::new();
        for (table, column) in [
            ("contacts", "peer_id"),
            ("ratchet_sessions", "peer_id"),
            ("prekeys_seen", "peer_id"),
            ("prekey_generation_floor", "peer_id"),
            ("group_members", "peer_id"),
            ("messages", "sender"),
            ("messages", "recipient"),
        ] {
            let mut query = self
                .conn
                .prepare(&format!("SELECT DISTINCT {column} FROM {table}"))?;
            for peer in query.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
                peers.insert(peer?);
            }
        }
        let mut skipped = 0;
        for peer in peers {
            let mut readable = |found: Result<Option<Value>>| {
                found.unwrap_or_else(|_| {
                    skipped += 1;
                    None
                })
            };
            let anchor = readable(self.session_anchor(&peer).and_then(|a| json(a.as_ref())));
            let receipt = readable(self.repair_receipt(&peer).and_then(|r| json(r.as_ref())));
            if let Some(number) =
                readable(self.verified_number(&peer).map(|n| n.map(Value::Text)))
            {
                emit(VERIFIED, &[Value::Blob(peer.clone()), number])?;
            }
            // An unreadable anchor counts as "yes": the pin must not get lost.
            let pq = self.peer_requires_pq(&peer).unwrap_or(true);
            if pq || anchor.is_some() || receipt.is_some() {
                emit(
                    PEER,
                    &[
                        Value::Blob(peer),
                        Value::Integer(pq.into()),
                        anchor.unwrap_or(Value::Null),
                        receipt.unwrap_or(Value::Null),
                    ],
                )?;
            }
        }
        Ok(skipped)
    }

    fn backup_export_voice(&self, now: i64, emit: &mut Emit) -> Outcome<u64> {
        let mut skipped = 0;
        let mut files = self.conn.prepare(&format!(
            "SELECT id,history_id,group_history_id,incoming,total,size,expires_at,stranger,body
             FROM voice_files WHERE state='ready' AND size>0 AND expires_at>?1 AND
             (EXISTS(SELECT 1 FROM messages WHERE id=history_id AND {LIVE}) OR
              EXISTS(SELECT 1 FROM group_messages WHERE id=group_history_id AND {LIVE})) ORDER BY id"
        ))?;
        let mut chunks = self
            .conn
            .prepare("SELECT idx,body FROM voice_chunks WHERE file_id=?1 ORDER BY idx")?;
        let mut targets = self.conn.prepare(
            "SELECT body,state='acknowledged',acked FROM voice_targets WHERE file_id=?1",
        )?;
        let mut rows = files.query([now])?;
        while let Some(row) = rows.next()? {
            let mut file = (0..9)
                .map(|i| row.get(i))
                .collect::<rusqlite::Result<Vec<Value>>>()?;
            let (id, total): (i64, i64) = (row.get(0)?, row.get(4)?);
            // A recording is copied whole or not at all.
            let parts = chunks
                .query_map([id], |r| Ok((r.get::<_, Value>(0)?, r.get::<_, Value>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let parts: Vec<_> = parts
                .into_iter()
                .filter_map(|(index, body)| Some((index, self.backup_open(&body)?)))
                .collect();
            let Some(body) = self
                .backup_open(&file[8])
                .filter(|_| parts.len() as i64 == total)
            else {
                skipped += 1;
                continue;
            };
            file[8] = Value::Blob(body);
            emit(VOICE, &file)?;
            for (index, frame) in parts {
                emit(VOICE_PART, &[Value::Integer(id), index, Value::Blob(frame)])?;
            }
            let mut recipients = targets.query([id])?;
            while let Some(row) = recipients.next()? {
                match self.backup_open(&row.get(0)?) {
                    Some(peer) => emit(
                        VOICE_TARGET,
                        &[
                            Value::Integer(id),
                            Value::Blob(peer),
                            row.get(1)?,
                            row.get(2)?,
                        ],
                    )?,
                    None => skipped += 1,
                }
            }
        }
        Ok(skipped)
    }

    /// Fill this empty database with the rows that `next` returns, in one
    /// transaction. `now` is what makes our new generations newer than any the
    /// old device can have used.
    pub(in crate::storage) fn backup_import(
        &self,
        now: i64,
        next: &mut dyn FnMut() -> Outcome<Option<(u8, Vec<Value>)>>,
    ) -> Outcome<()> {
        self.backup_import_from(now, |put| {
            while let Some((kind, row)) = next()? {
                put(kind, row)?;
            }
            Ok(())
        })
    }

    /// The same with the rows of `old`, another database of this device.
    pub(in crate::storage) fn backup_import_store(&self, now: i64, old: &Self) -> Outcome<u64> {
        let mut skipped = 0;
        self.backup_import_from(now, |put| {
            skipped = old.backup_export(true, now, &mut |kind, row| put(kind, row.to_vec()))?;
            Ok(())
        })?;
        Ok(skipped)
    }

    fn backup_import_from(
        &self,
        now: i64,
        rows: impl FnOnce(&mut dyn FnMut(u8, Vec<Value>) -> Outcome<()>) -> Outcome<()>,
    ) -> Outcome<()> {
        let tx = self.conn.unchecked_transaction()?;
        let mut deliveries = 0i64;
        rows(&mut |kind, row| self.backup_import_row(&tx, kind, row, &mut deliveries))?;
        // The next own chain of every group gets a number above this one.
        tx.execute(
            "INSERT INTO group_own_generation(group_id,gen) SELECT group_id,?1 FROM groups WHERE 1
             ON CONFLICT(group_id) DO UPDATE SET gen=MAX(gen,excluded.gen)",
            [now],
        )?;
        // Ids that must not repeat: one-time prekeys known to peers, and
        // outbox rows that the deliveries above pretend to have had.
        for (table, sequence) in [("my_otpks", now), ("outbox", deliveries)] {
            tx.execute("DELETE FROM sqlite_sequence WHERE name=?1", [table])?;
            tx.execute(
                "INSERT INTO sqlite_sequence(name,seq) VALUES(?1,?2)",
                params![table, sequence],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn backup_import_row(
        &self,
        tx: &Connection,
        kind: u8,
        mut row: Vec<Value>,
        deliveries: &mut i64,
    ) -> Outcome<()> {
        if let Some(table) = TABLES.iter().find(|table| table.kind == kind) {
            if row.len() != table.columns.len() {
                return Err(damaged(format!("{} columns", table.name)));
            }
            if let Some(column) = table.sealed {
                let open = Zeroizing::new(blob(&mut row[column])?);
                row[column] = Value::Blob(self.encrypt_at_rest(&open));
            }
            let places: Vec<_> = (1..=row.len()).map(|n| format!("?{n}")).collect();
            let sql = format!(
                "INSERT INTO {}({}) VALUES({})",
                table.name,
                table.columns.join(","),
                places.join(",")
            );
            tx.prepare_cached(&sql)?
                .execute(rusqlite::params_from_iter(row))
                .map_err(rejected)?;
            return Ok(());
        }
        let wrong = || damaged(format!("row of kind {kind}"));
        match (kind, &mut row[..]) {
            (DELIVERY, [history, Value::Integer(done), expires]) => {
                *deliveries += 1;
                let (state, error) = if *done == 1 {
                    ("acknowledged", None)
                } else {
                    ("failed", Some(RESEND))
                };
                tx.execute(
                    "INSERT INTO dm_deliveries(outbox_id,history_id,state,expires_at,error_code) VALUES(?1,?2,?3,?4,?5)",
                    params![*deliveries, *history, state, *expires, error],
                )
                .map_err(rejected)?;
            }
            (PEER, [Value::Blob(peer), Value::Integer(pq), anchor, receipt]) => {
                if *pq != 0 {
                    self.require_peer_pq_in(tx, peer)?;
                }
                if !matches!(anchor, Value::Null) {
                    let bytes = blob(anchor)?;
                    serde_json::from_slice::<SessionAnchor>(&bytes).map_err(damaged)?;
                    tx.execute(
                        "INSERT INTO session_anchors(tag,body) VALUES(?1,?2)",
                        params![
                            self.repair_index(b"anchor", peer),
                            self.encrypt_at_rest(&bytes)
                        ],
                    )
                    .map_err(rejected)?;
                }
                if !matches!(receipt, Value::Null) {
                    let bytes = blob(receipt)?;
                    serde_json::from_slice::<RepairReceipt>(&bytes).map_err(damaged)?;
                    tx.execute(
                        "INSERT INTO session_repair_commits(tag,body) VALUES(?1,?2)",
                        params![
                            self.repair_index(b"receipt", peer),
                            self.encrypt_at_rest(&bytes)
                        ],
                    )
                    .map_err(rejected)?;
                }
            }
            (
                VOICE,
                [id, history, group_history, incoming, total, size, expires, stranger, body],
            ) => {
                let body = blob(body)?;
                let (voice, chat, sender) = self.voice_tags_of(&body).map_err(damaged)?;
                tx.execute(
                    "INSERT INTO voice_files(id,voice_tag,chat_tag,sender_tag,history_id,group_history_id,
                        incoming,state,total,size,expires_at,stranger,body)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,'ready',?8,?9,?10,?11,?12)",
                    params![
                        *id, voice, chat, sender, *history, *group_history, *incoming, *total, *size, *expires,
                        *stranger, self.encrypt_at_rest(&body)
                    ],
                )
                .map_err(rejected)?;
            }
            (VOICE_PART, [file, index, frame]) => {
                let frame = blob(frame)?;
                tx.execute(
                    "INSERT INTO voice_chunks(file_id,idx,body) VALUES(?1,?2,?3)",
                    params![*file, *index, self.encrypt_at_rest(&frame)],
                )
                .map_err(rejected)?;
            }
            (VOICE_TARGET, [file, Value::Blob(peer), Value::Integer(done), acked]) => {
                // "Failed" offers the user to send the missing parts again.
                let (state, error) = if *done == 1 {
                    ("acknowledged", None)
                } else {
                    ("failed", Some(RESEND))
                };
                tx.execute(
                    "INSERT INTO voice_targets(file_id,peer_tag,state,acked,error_code,body) VALUES(?1,?2,?3,?4,?5,?6)",
                    params![*file, outbox_peer_tag(&self.dek, peer), state, *acked, error, self.encrypt_at_rest(peer)],
                )
                .map_err(rejected)?;
            }
            (OWN_NAME, [Value::Text(name)]) => {
                self.set_display_name(name).map_err(damaged)?;
            }
            (VERIFIED, [Value::Blob(peer), Value::Text(number)]) => {
                self.set_verified_number(peer, Some(number.as_str()))?;
            }
            (
                DELIVERY | PEER | VOICE | VOICE_PART | VOICE_TARGET | OWN_NAME | VERIFIED,
                _,
            ) => return Err(wrong()),
            // Left out silently it would be lost silently.
            _ => {
                return Err(fail(
                    "backup_newer_format",
                    format!("unknown record kind {kind}"),
                ))
            }
        }
        Ok(())
    }
}

fn json<T: Serialize>(value: Option<&T>) -> Result<Option<Value>> {
    value
        .map(|v| Ok(Value::Blob(serde_json::to_vec(v)?)))
        .transpose()
}

fn blob(value: &mut Value) -> Outcome<Vec<u8>> {
    match std::mem::replace(value, Value::Null) {
        Value::Blob(bytes) => Ok(bytes),
        _ => Err(damaged("a blob was expected")),
    }
}

/// A row that the schema refuses is damage of the file; a full disk is not.
fn rejected(error: rusqlite::Error) -> BackupError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::ConstraintViolation | rusqlite::ErrorCode::TypeMismatch) => {
            damaged(error)
        }
        _ => error.into(),
    }
}

/// Not read-only: after a power cut SQLite has to roll back the journal before
/// anybody can read. Nothing else is written, and no file is created.
fn open_existing(database: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(conn)
}

/// State of a profile database as seen from outside, without changing it.
pub(in crate::storage) enum Inside {
    /// No contacts, messages, groups or sessions.
    Nothing,
    Data,
    Unreadable,
}

/// `dek`: the key of the profile, `None` when the key store has none.
pub(in crate::storage) fn look_inside(database: &Path, dek: Option<&[u8; 32]>) -> Outcome<Inside> {
    let checked = || -> rusqlite::Result<Inside> {
        let conn = open_existing(database)?;
        let exists = |sql: &str, name: &str| conn.query_row(sql, [name], |r| r.get::<_, bool>(0));
        let present = "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)";
        let mut data = false;
        for table in [
            "contacts",
            "messages",
            "groups",
            "group_messages",
            "ratchet_sessions",
            "session_anchors",
            "voice_files",
        ] {
            data |= exists(present, table)?
                && exists(
                    &format!("SELECT EXISTS(SELECT 1 FROM {table}) AND ?1<>''"),
                    table,
                )?;
        }
        if !data {
            return Ok(Inside::Nothing);
        }
        let Some(dek) = dek else {
            return Ok(Inside::Unreadable);
        };
        if exists(present, "dek_fingerprint")? {
            let tag: Option<Vec<u8>> = conn
                .query_row("SELECT tag FROM dek_fingerprint WHERE id=0", [], |r| {
                    r.get(0)
                })
                .optional()?;
            if tag.is_some_and(|tag| tag != dek_fingerprint_tag(dek)) {
                return Ok(Inside::Unreadable);
            }
        }
        Ok(Inside::Data)
    };
    checked().or_else(|error| match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt) => {
            Ok(Inside::Unreadable)
        }
        _ => Err(error.into()),
    })
}

/// Copy of the database of a running node, page by page: the node can commit
/// between two steps, the copy then starts again.
pub(in crate::storage) fn snapshot(from: &Path, to: &Path) -> Outcome<()> {
    use rusqlite::backup::{Backup, StepResult};
    let source = open_existing(from)?;
    let mut target = Connection::open(to)?;
    let copy = Backup::new(&source, &mut target)?;
    let started = std::time::Instant::now();
    loop {
        let pause = match copy.step(2000)? {
            StepResult::Done => return Ok(()),
            StepResult::More => 1,
            _ => 50,
        };
        if started.elapsed() > std::time::Duration::from_secs(600) {
            return Err(fail("backup_failed", "the database is too busy"));
        }
        std::thread::sleep(std::time::Duration::from_millis(pause));
    }
}
