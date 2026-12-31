//! Voice recordings (schema 11, ADR V0): sending queue and receiver assembly.
//!
//! Audio is stored as the padded frames it travels in, one DEK AEAD blob per
//! part. At-rest AEAD is not bound to a row, but every frame carries the wire
//! `voice_id`, index and whole-file hash, and all of them are checked on read.
//! A part is sent as an ordinary `outbox` row (kind 3 or 4) with immutable wire
//! bytes. Bytes of audio never reach a log.
use super::group_delivery::GroupReceived;
use super::mailbox_v2::OfflineJob;
use super::session_recovery::ReceiveState;
use super::*;
use crate::core::voice_api::{
    VoiceBlob, VoiceChat, VoiceDeliveryDto, VoiceDeliveryState, VoiceDto, VoiceSend,
};
use crate::protocol::voice::{
    self as wire, VoiceAssembly, VoiceInfo, VoicePart, KIND_VOICE_DM, KIND_VOICE_GROUP,
};
use crate::protocol::GroupId;
use anyhow::{ensure, Context};
use libp2p::identity::Keypair;

/// Voice indexes in one sender-chain generation after which the chain is
/// rotated: a member without voice support skips every one of them, and the
/// receiver refuses a gap above 1000 (`megolm::MAX_SKIP`).
const ROTATE_AFTER: i64 = 500;
const ROTATE_ALWAYS: i64 = 900;
/// Our record in a keeper: mailbox job, recipient, drop id.
type KeeperCopy = (i64, Vec<u8>, [u8; 32]);
/// Recordings of one recipient considered in one round. Those that cannot move
/// now do not stop the next ones, but a long queue is not read as a whole.
const MAX_PLANNED_PER_RECIPIENT: i64 = 16;
/// Shown for a recording that waits for free space in the mailbox.
const MAILBOX_FULL: &str = "mailbox_full";
/// Refused recordings remembered per sender, so a repeated part gets the same
/// answer instead of starting a new assembly.
const MAX_REJECTED_PER_SENDER: i64 = 32;
/// Refused session openings remembered without their content.
const MAX_OPENING_MARKS: i64 = 1024;
/// Downloaded but not yet accepted voice records. The rest of the mailbox
/// fetch quota stays free for text.
pub(super) const MAX_HELD_FETCH_BYTES: i64 = 4 * 1024 * 1024;
/// A downloaded record refused this often gives its room to others, if they
/// wait for it, and is downloaded again after the pause.
pub(super) const REFUSALS_BEFORE_PUT_BACK: i64 = 4;
pub(super) const PUT_BACK_SECS: i64 = 900;

/// Errors after which a part is encrypted again instead of failing: the
/// receiver keeps the first copy of every part, so this cannot duplicate it.
const REENCRYPT_CODES: &str = "'session_replaced_requires_resend','pq_policy_requires_resend',\
    'protocol_upgrade_requires_resend','pq_session_upgrade_required',\
    'expired_prekey','unknown_prekey_generation'";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Chat {
    Direct(Vec<u8>),
    Group(GroupId),
}
impl Chat {
    fn bytes(&self) -> Vec<u8> {
        let (kind, id): (u8, &[u8]) = match self {
            Self::Direct(peer) => (0, peer),
            Self::Group(group) => (1, group),
        };
        [&[kind], id].concat()
    }
}

#[derive(Serialize, Deserialize)]
struct FileBody {
    version: u8,
    chat: Chat,
    sender: Vec<u8>,
    info: VoiceInfo,
}

/// One recipient that still needs parts.
pub struct VoiceTarget {
    pub file_id: i64,
    pub peer: Vec<u8>,
    pub group: Option<GroupId>,
    pub info: VoiceInfo,
    /// Bit masks by part index.
    pub acked: u16,
    pub stored: u16,
    /// Stored by a keeper long ago and still not confirmed.
    pub stale: u16,
}
impl VoiceTarget {
    pub fn done(&self, index: u16) -> bool {
        (self.acked | self.stored) >> index & 1 == 1
    }
}

/// A prepared or queued part of our own recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoicePartRow {
    pub outbox_id: i64,
    pub file_id: i64,
    pub index: u16,
}

/// A part already stored by at least one keeper and not acknowledged yet.
pub struct VoiceStored {
    pub job_id: i64,
    pub part: VoicePartRow,
}

pub struct VoiceProgress {
    pub client_id: [u8; 16],
    pub sent_parts: u32,
    pub total_parts: u32,
}

#[derive(Clone, Copy)]
pub struct VoiceReceived<'a> {
    pub sender: &'a [u8],
    pub recipient: &'a [u8],
    /// `voice::encode_payload` bytes: the receipt identity of this part.
    pub payload: &'a [u8],
    pub content: &'a [u8],
    pub kind: u8,
    pub state: Option<ReceiveState<'a>>,
    pub otpk_id: Option<i64>,
    pub expires_at: i64,
}

/// A part that opened a session and was refused, by its receipt tag. The session
/// is committed, the key of the part is spent.
#[derive(Debug, PartialEq, Eq)]
pub enum KeptOpening {
    /// Its content waits here for room.
    Waiting {
        kind: u8,
        content: Vec<u8>,
        expires_at: i64,
    },
    /// No room even for that: the sender has to encrypt the part again.
    Dropped,
    /// Refused for good.
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VoiceCommit {
    /// Receipt replay: nothing changed.
    Duplicate,
    /// The part is durable. `ready` means that this commit also verified the
    /// whole recording and added its history row.
    Stored { ready: bool, group: Option<GroupId> },
    /// Nothing changed, the same bytes may succeed later.
    Busy,
    /// Nothing but a rejection mark changed; a retry gets the same answer.
    Invalid,
    /// The sender or we are no longer in the group, or its key has changed.
    NotAuthorized,
}

enum Accepted {
    Busy,
    Invalid,
    Corrupt,
    Part,
    Complete,
}

fn full_mask(total: u16) -> u16 {
    ((1u32 << total) - 1) as u16
}

impl MessageStore {
    pub(super) fn migrate_voice(&self) -> Result<()> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version >= 11 {
            return Ok(());
        }
        let tx = super::SchemaStep::begin(&self.conn)?;
        let outbox: String = tx.query_row(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='outbox'",
            [],
            |r| r.get(0),
        )?;
        if !outbox.contains("BETWEEN 0 AND 4") {
            // Ids must never repeat: dm_deliveries, mailbox_jobs and
            // group_fanout keep rows of outbox entries that are long gone, so
            // the AUTOINCREMENT counter moves to the rebuilt table.
            let sequence: i64 = tx.query_row(
                "SELECT max(coalesce((SELECT seq FROM sqlite_sequence WHERE name='outbox'),0),
                    coalesce((SELECT max(id) FROM outbox),0),
                    coalesce((SELECT max(outbox_id) FROM dm_deliveries),0))",
                [],
                |r| r.get(0),
            )?;
            tx.execute_batch(
                "CREATE TABLE outbox_v11 (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    peer_id BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    ttl INTEGER NOT NULL,
                    is_wire_bytes INTEGER NOT NULL DEFAULT 0,
                    kind INTEGER NOT NULL DEFAULT 0 CHECK(kind BETWEEN 0 AND 4),
                    establishment_suite BLOB);
                 INSERT INTO outbox_v11(id,peer_id,ciphertext,created_at,ttl,is_wire_bytes,kind,establishment_suite)
                    SELECT id,peer_id,ciphertext,created_at,ttl,is_wire_bytes,kind,establishment_suite FROM outbox;
                 DROP TABLE outbox;
                 ALTER TABLE outbox_v11 RENAME TO outbox;
                 CREATE INDEX idx_outbox_peer ON outbox(peer_id);
                 DELETE FROM sqlite_sequence WHERE name IN ('outbox','outbox_v11');",
            )?;
            tx.execute(
                "INSERT INTO sqlite_sequence(name,seq) VALUES('outbox',?1)",
                [sequence],
            )?;
        }
        let bulk: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('mailbox_fetch') WHERE name='bulk')",
            [],
            |r| r.get(0),
        )?;
        if !bulk {
            tx.execute_batch(
                "ALTER TABLE mailbox_fetch ADD COLUMN bulk INTEGER NOT NULL DEFAULT 0;
                 ALTER TABLE mailbox_fetch ADD COLUMN sender_tag BLOB;",
            )?;
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS voice_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                voice_tag BLOB NOT NULL UNIQUE CHECK(length(voice_tag)=32),
                chat_tag BLOB NOT NULL, sender_tag BLOB NOT NULL,
                history_id INTEGER UNIQUE, group_history_id INTEGER UNIQUE,
                incoming INTEGER NOT NULL CHECK(incoming IN (0,1)),
                state TEXT NOT NULL CHECK(state IN ('partial','ready','rejected')),
                total INTEGER NOT NULL CHECK(total BETWEEN 1 AND 12),
                size INTEGER NOT NULL CHECK(size>=0),
                expires_at INTEGER NOT NULL,
                group_epoch INTEGER, group_gen INTEGER,
                stranger INTEGER NOT NULL DEFAULT 0 CHECK(stranger IN (0,1)),
                body BLOB NOT NULL);
             CREATE INDEX IF NOT EXISTS voice_files_chat ON voice_files(chat_tag);
             CREATE INDEX IF NOT EXISTS voice_files_sender ON voice_files(sender_tag,state);
             CREATE INDEX IF NOT EXISTS voice_files_expiry ON voice_files(expires_at);
             CREATE TABLE IF NOT EXISTS voice_chunks (
                file_id INTEGER NOT NULL REFERENCES voice_files(id) ON DELETE CASCADE,
                idx INTEGER NOT NULL CHECK(idx BETWEEN 0 AND 11),
                body BLOB NOT NULL, group_body BLOB, source_tag BLOB UNIQUE,
                PRIMARY KEY(file_id,idx));
             CREATE TABLE IF NOT EXISTS voice_targets (
                file_id INTEGER NOT NULL REFERENCES voice_files(id) ON DELETE CASCADE,
                peer_tag BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('active','acknowledged','failed')),
                acked INTEGER NOT NULL DEFAULT 0,
                stub_sent INTEGER NOT NULL DEFAULT 0 CHECK(stub_sent IN (0,1)),
                stub_outbox INTEGER,
                error_code TEXT, body BLOB NOT NULL,
                PRIMARY KEY(file_id,peer_tag));
             CREATE INDEX IF NOT EXISTS voice_targets_peer ON voice_targets(peer_tag,state);
             CREATE TABLE IF NOT EXISTS voice_outbox (
                outbox_id INTEGER PRIMARY KEY REFERENCES outbox(id) ON DELETE CASCADE,
                file_id INTEGER NOT NULL REFERENCES voice_files(id) ON DELETE CASCADE,
                peer_tag BLOB NOT NULL, idx INTEGER NOT NULL, stored_at INTEGER,
                answered INTEGER NOT NULL DEFAULT 0 CHECK(answered IN (0,1)),
                sent INTEGER NOT NULL DEFAULT 0 CHECK(sent IN (0,1)),
                UNIQUE(file_id,peer_tag,idx));
             CREATE TABLE IF NOT EXISTS voice_kept_openings (
                receipt_tag BLOB PRIMARY KEY, sender_tag BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('waiting','dropped','refused')),
                kind INTEGER NOT NULL CHECK(kind IN (3,4)),
                stranger INTEGER NOT NULL CHECK(stranger IN (0,1)),
                size INTEGER NOT NULL CHECK(size>=0),
                expires_at INTEGER NOT NULL, body BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS voice_caps (
                peer_tag BLOB PRIMARY KEY, supported INTEGER NOT NULL CHECK(supported IN (0,1)),
                checked_at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS voice_chain_use (
                group_id BLOB PRIMARY KEY, gen INTEGER NOT NULL, used INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS voice_keeper_use (
                job_id INTEGER NOT NULL, keeper_tag BLOB NOT NULL, peer_tag BLOB NOT NULL,
                bytes INTEGER NOT NULL CHECK(bytes>=0), expires_at INTEGER NOT NULL,
                next_ask INTEGER NOT NULL DEFAULT 0, asked INTEGER NOT NULL DEFAULT 0,
                body BLOB NOT NULL, PRIMARY KEY(job_id,keeper_tag));
             DROP TRIGGER IF EXISTS voice_history_deleted;
             DROP TRIGGER IF EXISTS voice_group_history_deleted;
             DROP TRIGGER IF EXISTS voice_outbox_deleted;
             CREATE TRIGGER voice_history_deleted AFTER DELETE ON messages
                BEGIN DELETE FROM voice_files WHERE history_id=OLD.id; END;
             CREATE TRIGGER voice_group_history_deleted AFTER DELETE ON group_messages
                BEGIN DELETE FROM voice_files WHERE group_history_id=OLD.id; END;
             CREATE TRIGGER voice_outbox_deleted AFTER DELETE ON voice_outbox
                BEGIN DELETE FROM mailbox_jobs WHERE source_kind=0 AND source_id=OLD.outbox_id;
                      DELETE FROM dm_deliveries WHERE outbox_id=OLD.outbox_id;
                      DELETE FROM outbox WHERE id=OLD.outbox_id; END;
             PRAGMA user_version=11;",
        )?;
        tx.commit()?;
        Ok(())
    }

    fn voice_tag(&self, chat: &Chat, sender: &[u8], voice_id: &[u8; 16]) -> Vec<u8> {
        let mut key = Vec::new();
        for field in [&chat.bytes()[..], sender, voice_id] {
            key.extend_from_slice(&(field.len() as u32).to_be_bytes());
            key.extend_from_slice(field);
        }
        self.repair_index(b"voice-file", &key)
    }
    fn voice_chat_tag(&self, chat: &Chat) -> Vec<u8> {
        self.repair_index(b"voice-chat", &chat.bytes())
    }

    /// Tags of a recording, its chat and its sender for a row that comes from a
    /// backup and was tagged with the DEK of another device.
    pub(super) fn voice_tags_of(&self, body: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let body: FileBody = serde_json::from_slice(body)?;
        ensure!(body.version == 1, "unknown voice row version");
        body.info.validate()?;
        Ok((
            self.voice_tag(&body.chat, &body.sender, &body.info.voice_id),
            self.voice_chat_tag(&body.chat),
            self.voice_sender_tag(&body.sender),
        ))
    }

    /// Body of one row, checked against the tag that identifies the row.
    fn voice_body(&self, id: i64) -> Result<FileBody> {
        let (tag, blob): (Vec<u8>, Vec<u8>) = self.conn.query_row(
            "SELECT voice_tag,body FROM voice_files WHERE id=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let body: FileBody = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
        ensure!(
            body.version == 1
                && tag == self.voice_tag(&body.chat, &body.sender, &body.info.voice_id),
            "voice row binding mismatch"
        );
        body.info.validate()?;
        Ok(body)
    }

    /// Frame `index` of a recording, proven to belong to it.
    fn voice_frame(&self, id: i64, info: &VoiceInfo, index: u16) -> Result<Vec<u8>> {
        let blob: Vec<u8> = self.conn.query_row(
            "SELECT body FROM voice_chunks WHERE file_id=?1 AND idx=?2",
            params![id, index],
            |r| r.get(0),
        )?;
        let frame = self.decrypt_at_rest(&blob)?;
        let part = VoicePart::decode(&frame)?;
        ensure!(
            part.info == *info && part.index == index,
            "voice part binding mismatch"
        );
        Ok(frame)
    }

    fn voice_assemble(&self, id: i64, info: &VoiceInfo) -> Result<Vec<u8>> {
        let mut assembly = VoiceAssembly::new(*info)?;
        let mut file = Vec::with_capacity(info.file_len as usize);
        for index in 0..info.total() {
            let frame = self.voice_frame(id, info, index)?;
            let part = VoicePart::decode(&frame)?;
            assembly.accept(&part)?;
            file.extend_from_slice(part.data);
        }
        assembly.finish(&file)?;
        Ok(file)
    }

    /// Whether our own recording of this size may be stored.
    fn voice_fits(&self, tx: &Connection, extra: u64) -> Result<bool> {
        let used: i64 = tx.query_row("SELECT coalesce(sum(size),0) FROM voice_files", [], |r| {
            r.get(0)
        })?;
        Ok(used as u64 + extra <= wire::MAX_STORED_BYTES)
    }

    /// Whether we have ever shown interest in this sender: gave it a name, wrote
    /// to it, or wrote in a group with it. Being written to, or added to a group
    /// by a stranger, is not enough.
    fn voice_knows(&self, tx: &Connection, me: &[u8], sender: &[u8]) -> Result<bool> {
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE peer_id=?1 AND length(alias)>0)
                OR EXISTS(SELECT 1 FROM messages WHERE recipient=?1 AND sender=?2)
                OR EXISTS(SELECT 1 FROM group_members m JOIN groups g ON g.group_id=m.group_id
                    WHERE m.peer_id=?1 AND (g.founder_pid=?2
                        OR EXISTS(SELECT 1 FROM group_messages t WHERE t.group_id=m.group_id AND t.sender=?2)))",
            params![sender, me],
            |r| r.get(0),
        )?)
    }

    /// Whether a new recording of this sender may be started: its share of the
    /// places for unfinished ones and of the storage.
    fn voice_admits(
        &self,
        tx: &Connection,
        me: &[u8],
        sender: &[u8],
        info: &VoiceInfo,
        now: i64,
    ) -> Result<bool> {
        let tag = self.voice_sender_tag(sender);
        let known = self.voice_knows(tx, me, sender)?;
        let (mut pending, mut pending_own, mut pending_strangers) = (0, 0, 0);
        let groups = tx
            .prepare(
                "SELECT sender_tag,stranger,count(*) FROM voice_files
                 WHERE state='partial' AND expires_at>?1 GROUP BY sender_tag,stranger",
            )?
            .query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(Vec<u8>, bool, usize)>>>()?;
        for (owner, stranger, count) in groups {
            pending += count;
            pending_own += if owner == tag { count } else { 0 };
            pending_strangers += if stranger { count } else { 0 };
        }
        // A one-part recording is complete at once and never pending.
        if info.total() > 1
            && (pending >= wire::MAX_PENDING_TOTAL
                || pending_own >= wire::MAX_PENDING_PER_SENDER
                || (!known && pending_strangers >= wire::MAX_PENDING_STRANGERS))
        {
            return Ok(false);
        }
        // The whole recording is reserved with its first part, so an accepted
        // one can always be finished.
        let size = info.stored_len() as u64;
        let (received, own, strangers): (i64, i64, i64) = tx.query_row(
            "SELECT coalesce(sum(size),0),
                coalesce(sum(CASE WHEN sender_tag=?1 THEN size ELSE 0 END),0),
                coalesce(sum(CASE WHEN stranger=1 THEN size ELSE 0 END),0)
             FROM voice_files WHERE incoming=1",
            [&tag],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let share = if known {
            wire::MAX_STORED_PER_SENDER
        } else {
            wire::MAX_STORED_PER_STRANGER
        };
        Ok(own as u64 + size <= share
            && received as u64 + size <= wire::MAX_STORED_BYTES - wire::OWN_STORED_RESERVE
            && (known || strangers as u64 + size <= wire::MAX_STORED_STRANGERS)
            && self.voice_fits(tx, size)?)
    }

    #[allow(clippy::too_many_arguments)]
    fn voice_insert_file(
        &self,
        tx: &Connection,
        chat: &Chat,
        sender: &[u8],
        info: &VoiceInfo,
        incoming: bool,
        history: Option<i64>,
        expires_at: i64,
    ) -> Result<i64> {
        let body = serde_json::to_vec(&FileBody {
            version: 1,
            chat: chat.clone(),
            sender: sender.to_vec(),
            info: *info,
        })?;
        let (direct, group) = match chat {
            Chat::Direct(_) => (history, None),
            Chat::Group(_) => (None, history),
        };
        tx.execute(
            "INSERT INTO voice_files(voice_tag,chat_tag,sender_tag,history_id,group_history_id,
                incoming,state,total,size,expires_at,body) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                self.voice_tag(chat, sender, &info.voice_id),
                self.voice_chat_tag(chat),
                self.voice_sender_tag(sender),
                direct,
                group,
                incoming,
                if incoming { "partial" } else { "ready" },
                info.total(),
                info.stored_len() as i64,
                expires_at,
                self.encrypt_at_rest(&body)
            ],
        )?;
        Ok(tx.last_insert_rowid())
    }

    fn voice_insert_history(
        &self,
        tx: &Connection,
        chat: &Chat,
        sender: &[u8],
        recipient: &[u8],
        info: &VoiceInfo,
        expires_at: i64,
    ) -> Result<i64> {
        let text = info.history_text();
        match chat {
            Chat::Direct(_) => {
                let now = chrono_time();
                tx.execute(
                    "INSERT INTO messages(sender,recipient,ciphertext,timestamp,ttl) VALUES(?1,?2,?3,?4,?5)",
                    params![sender, recipient, self.encrypt_at_rest(text.as_bytes()), now, expires_at - now],
                )?;
                Ok(tx.last_insert_rowid())
            }
            Chat::Group(group) => {
                self.group_message_until_in(tx, group, sender, text.as_bytes(), expires_at)
            }
        }
    }

    // ------------------------------------------------------------ sending

    /// Recording, history row and delivery intent are one commit. Returns the
    /// history row and whether this call created it.
    pub fn voice_queue(&self, me: &[u8], send: &VoiceSend, expires_at: i64) -> Result<(i64, bool)> {
        let info = VoiceInfo::for_file(send.client_id, send.codec, send.duration_ms, &send.bytes)?;
        let chat = match send.chat {
            VoiceChat::Direct(peer) => Chat::Direct(peer.to_bytes()),
            VoiceChat::Group(group) => Chat::Group(group),
        };
        let now = chrono_time();
        ensure!(expires_at > now, "voice message expired");
        let tx = self.conn.unchecked_transaction()?;
        let old: Option<(i64, Option<i64>, Option<i64>)> = tx
            .query_row(
                "SELECT id,history_id,group_history_id FROM voice_files WHERE voice_tag=?1",
                [self.voice_tag(&chat, me, &info.voice_id)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((id, direct, group)) = old {
            // The duration is only a label; the first one stays.
            let stored = self.voice_body(id)?.info;
            ensure!(
                stored.sha256 == info.sha256
                    && stored.file_len == info.file_len
                    && stored.codec == info.codec,
                "another recording already uses this client id"
            );
            let history = direct
                .or(group)
                .ok_or_else(|| anyhow!("this recording was deleted"))?;
            return Ok((history, false));
        }
        let recipients = match &chat {
            Chat::Direct(peer) => {
                ensure!(peer != me, "cannot send a voice message to yourself");
                vec![peer.clone()]
            }
            Chat::Group(group) => {
                let mut members = self.group_members(group)?;
                ensure!(members.iter().any(|m| m == me), "not a group member");
                members.retain(|m| m != me);
                members
            }
        };
        ensure!(
            self.voice_fits(&tx, info.stored_len() as u64)?,
            "voice storage is full"
        );
        let peer = recipients.first().map_or(&[][..], Vec::as_slice);
        let history = self.voice_insert_history(&tx, &chat, me, peer, &info, expires_at)?;
        let id = self.voice_insert_file(&tx, &chat, me, &info, false, Some(history), expires_at)?;
        for index in 0..info.total() {
            let frame = info.encode_part(&send.bytes, index)?;
            tx.execute(
                "INSERT INTO voice_chunks(file_id,idx,body) VALUES(?1,?2,?3)",
                params![id, index, self.encrypt_at_rest(&frame)],
            )?;
        }
        for peer in &recipients {
            tx.execute(
                "INSERT INTO contacts(peer_id,public_key,alias,created_at) VALUES(?1,?1,NULL,?2)
                 ON CONFLICT(peer_id) DO NOTHING",
                params![peer, now],
            )?;
            tx.execute(
                "INSERT INTO voice_targets(file_id,peer_tag,state,body) VALUES(?1,?2,'active',?3)",
                params![
                    id,
                    outbox_peer_tag(&self.dek, peer),
                    self.encrypt_at_rest(peer)
                ],
            )?;
            if self.voice_capability(peer)? == Some(false) {
                self.voice_queue_stubs_in(&tx, peer)?;
            }
        }
        tx.commit()?;
        Ok((history, true))
    }

    pub fn voice_capability(&self, peer: &[u8]) -> Result<Option<bool>> {
        Ok(self
            .conn
            .query_row(
                "SELECT supported FROM voice_caps WHERE peer_tag=?1",
                [outbox_peer_tag(&self.dek, peer)],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Record what an authenticated Identify (or a received recording) proved.
    /// A peer without voice gets one text stub per waiting recording, in the
    /// same commit that marks it as sent. Returns true if anything is new.
    pub fn voice_set_capability(&self, peer: &[u8], supported: bool) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = self.voice_set_capability_in(&tx, peer, supported)?;
        tx.commit()?;
        Ok(changed)
    }
    fn voice_set_capability_in(
        &self,
        tx: &Connection,
        peer: &[u8],
        supported: bool,
    ) -> Result<bool> {
        let changed = self.voice_capability(peer)? != Some(supported);
        tx.execute(
            "INSERT INTO voice_caps(peer_tag,supported,checked_at) VALUES(?1,?2,?3)
             ON CONFLICT(peer_tag) DO UPDATE SET supported=excluded.supported,checked_at=excluded.checked_at",
            params![outbox_peer_tag(&self.dek, peer), supported, chrono_time()],
        )?;
        let stubs = if supported {
            0
        } else {
            self.voice_queue_stubs_in(tx, peer)?
        };
        Ok(changed || stubs > 0)
    }

    /// The stub is an ordinary text row without a history row of its own.
    fn voice_queue_stubs_in(&self, tx: &Connection, peer: &[u8]) -> Result<usize> {
        let tag = outbox_peer_tag(&self.dek, peer);
        let now = chrono_time();
        let files = tx
            .prepare(
                "SELECT f.id,f.expires_at,t.stub_outbox FROM voice_targets t JOIN voice_files f ON f.id=t.file_id
                 WHERE t.peer_tag=?1 AND t.state='active' AND f.expires_at>?2 AND (t.stub_sent=0
                    OR EXISTS(SELECT 1 FROM dm_deliveries d WHERE d.outbox_id=t.stub_outbox AND d.state='failed'))
                 ORDER BY f.id",
            )?
            .query_map(params![tag, now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<(i64, i64, Option<i64>)>>>()?;
        for &(id, expires_at, failed) in &files {
            // A stub has no history row, so nobody else could send it again.
            // Its prepared bytes may carry the only session opening.
            if let Some(failed) = failed {
                let again = tx.execute(
                    &format!(
                        "UPDATE dm_deliveries SET state='queued',attempts=0,next_attempt_at=0,error_code=NULL
                         WHERE outbox_id=?1 AND state='failed' AND expires_at>?2
                         AND coalesce(error_code,'') NOT IN ({REENCRYPT_CODES})"
                    ),
                    params![failed, now],
                )?;
                if again == 1 {
                    continue;
                }
                tx.execute("DELETE FROM dm_deliveries WHERE outbox_id=?1", [failed])?;
                tx.execute("DELETE FROM outbox WHERE id=?1", [failed])?;
            }
            let body = self.voice_body(id)?;
            let group = match &body.chat {
                Chat::Direct(_) => None,
                Chat::Group(group) => self.group_get(group)?.map(|row| row.name),
            };
            let text = body.info.stub_text(group.as_deref());
            tx.execute(
                "INSERT INTO outbox(peer_id,ciphertext,created_at,ttl,is_wire_bytes) VALUES(?1,?2,?3,?4,0)",
                params![tag, self.encrypt_at_rest(text.as_bytes()), now, expires_at - now],
            )?;
            let outbox_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO dm_deliveries(outbox_id,state,expires_at) VALUES(?1,'queued',?2)",
                params![outbox_id, expires_at],
            )?;
            tx.execute(
                "UPDATE voice_targets SET stub_sent=1,stub_outbox=?3 WHERE file_id=?1 AND peer_tag=?2",
                params![id, tag, outbox_id],
            )?;
        }
        Ok(files.len())
    }

    /// Recipients with voice support that have not confirmed everything, oldest
    /// recording first. Parts stored before `stale_before` are marked.
    pub fn voice_due_targets(&self, now: i64, stale_before: i64) -> Result<Vec<VoiceTarget>> {
        let rows = self
            .conn
            .prepare(
                "WITH waiting AS (SELECT t.file_id,t.acked,t.body,f.total,coalesce((
                    SELECT sum(1<<o.idx) FROM voice_outbox o WHERE o.file_id=t.file_id
                    AND o.peer_tag=t.peer_tag AND o.stored_at IS NOT NULL),0) AS stored,coalesce((
                    SELECT sum(1<<o.idx) FROM voice_outbox o WHERE o.file_id=t.file_id
                    AND o.peer_tag=t.peer_tag AND o.stored_at<=?2),0) AS stale,t.peer_tag
                 FROM voice_targets t JOIN voice_files f ON f.id=t.file_id
                 JOIN voice_caps c ON c.peer_tag=t.peer_tag AND c.supported=1
                 WHERE t.state='active' AND f.expires_at>?1),
                 turns AS (SELECT *,row_number() OVER (PARTITION BY peer_tag
                    ORDER BY (acked|stored)=(1<<total)-1,file_id) AS turn
                 FROM waiting WHERE (acked|stored)<>(1<<total)-1 OR stale<>0)
                 SELECT file_id,acked,body,total,stored,stale FROM turns WHERE turn<=?3 ORDER BY file_id",
            )?
            .query_map([now, stale_before, MAX_PLANNED_PER_RECIPIENT], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, u16>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, u16>(3)?,
                    r.get::<_, u16>(4)?,
                    r.get::<_, u16>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut targets = Vec::new();
        // One description serves all recipients of a group recording.
        let mut last: Option<(i64, Option<GroupId>, VoiceInfo)> = None;
        for (file_id, acked, peer, _, stored, stale) in rows {
            let (group, info) = match last {
                Some((id, group, info)) if id == file_id => (group, info),
                _ => {
                    let body = self.voice_body(file_id)?;
                    let group = match body.chat {
                        Chat::Direct(_) => None,
                        Chat::Group(group) => Some(group),
                    };
                    last = Some((file_id, group, body.info));
                    (group, body.info)
                }
            };
            targets.push(VoiceTarget {
                file_id,
                peer: self.decrypt_at_rest(&peer)?,
                group,
                info,
                acked,
                stored,
                stale,
            });
        }
        Ok(targets)
    }

    /// True while a recipient still has to be reached, also to learn whether
    /// its client supports voice at all.
    pub fn voice_wants_connection(&self, peer: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_targets t JOIN voice_files f ON f.id=t.file_id
             WHERE t.peer_tag=?1 AND t.state='active' AND f.expires_at>?2)",
            params![outbox_peer_tag(&self.dek, peer), chrono_time()],
            |r| r.get(0),
        )?)
    }

    /// Text or voice waits for this peer.
    pub fn needs_connection(&self, peer: &[u8]) -> Result<bool> {
        Ok(self.has_pending_outbox_for(peer)? || self.voice_wants_connection(peer)?)
    }

    /// Text that is not encrypted yet goes first: voice must neither take the
    /// session opening from it nor delay it.
    pub fn voice_text_waiting(&self, peer: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM outbox o LEFT JOIN dm_deliveries d ON d.outbox_id=o.id
             WHERE o.peer_id=?1 AND o.kind<3 AND o.is_wire_bytes=0 AND o.created_at+o.ttl>?2
             AND (d.state IS NULL OR d.state IN ('queued','awaiting_keys','sending','waiting_dependency')))",
            params![outbox_peer_tag(&self.dek, peer), chrono_time()],
            |r| r.get(0),
        )?)
    }

    /// Our invitation and sender key must reach the member before kind 4:
    /// confirmed by it, or, for the mailbox route, stored by a keeper.
    pub fn voice_group_ready(&self, group: &GroupId, peer: &[u8], live: bool) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM outbox o JOIN group_fanout f ON f.outbox_id=o.id
                JOIN dm_deliveries d ON d.outbox_id=o.id
                WHERE f.group_id=?1 AND o.peer_id=?2 AND o.kind=1 AND o.created_at+o.ttl>?3
                AND d.state NOT IN ('acknowledged','failed','expired')
                AND (?4 OR NOT EXISTS(SELECT 1 FROM mailbox_jobs j JOIN mailbox_replicas r ON r.job_id=j.id
                    WHERE j.source_kind=0 AND j.source_id=o.id)))",
            params![&group[..], outbox_peer_tag(&self.dek, peer), chrono_time(), live],
            |r| r.get(0),
        )?)
    }

    pub fn voice_are_members(&self, group: &GroupId, me: &[u8], peer: &[u8]) -> Result<bool> {
        let members = self.group_members(group)?;
        Ok(members.iter().any(|m| m == me) && members.iter().any(|m| m == peer))
    }

    pub fn voice_part_row(&self, t: &VoiceTarget, index: u16) -> Result<Option<VoicePartRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT outbox_id FROM voice_outbox WHERE file_id=?1 AND peer_tag=?2 AND idx=?3",
                params![t.file_id, outbox_peer_tag(&self.dek, &t.peer), index],
                |r| r.get(0),
            )
            .optional()?
            .map(|outbox_id| VoicePartRow {
                outbox_id,
                file_id: t.file_id,
                index,
            }))
    }

    /// Which part an outbox row carries, if it is voice at all.
    pub fn voice_outbox_part(&self, outbox_id: i64) -> Result<Option<VoicePartRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT file_id,idx FROM voice_outbox WHERE outbox_id=?1",
                [outbox_id],
                |r| {
                    Ok(VoicePartRow {
                        outbox_id,
                        file_id: r.get(0)?,
                        index: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Queue one part for one recipient. Parts are queued one at a time, when
    /// the pacer is ready to send them, never the whole recording at once.
    pub fn voice_enqueue_part(
        &self,
        t: &VoiceTarget,
        index: u16,
        me: &[u8],
        keypair: &Keypair,
    ) -> Result<VoicePartRow> {
        if let Some(row) = self.voice_part_row(t, index)? {
            return Ok(row);
        }
        let now = chrono_time();
        let tx = self.conn.unchecked_transaction()?;
        let expires_at: i64 = tx.query_row(
            "SELECT expires_at FROM voice_files WHERE id=?1 AND incoming=0",
            [t.file_id],
            |r| r.get(0),
        )?;
        ensure!(expires_at > now, "voice message expired");
        let (kind, content) = match &t.group {
            None => (KIND_VOICE_DM, self.voice_frame(t.file_id, &t.info, index)?),
            Some(group) => (
                KIND_VOICE_GROUP,
                self.voice_group_body_in(&tx, t, group, index, me, keypair, expires_at)?,
            ),
        };
        let tag = outbox_peer_tag(&self.dek, &t.peer);
        tx.execute(
            "INSERT INTO outbox(peer_id,ciphertext,created_at,ttl,is_wire_bytes,kind) VALUES(?1,?2,?3,?4,0,?5)",
            params![tag, self.encrypt_at_rest(&content), now, expires_at - now, kind],
        )?;
        let outbox_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO dm_deliveries(outbox_id,state,expires_at) VALUES(?1,'queued',?2)",
            params![outbox_id, expires_at],
        )?;
        tx.execute(
            "INSERT INTO voice_outbox(outbox_id,file_id,peer_tag,idx) VALUES(?1,?2,?3,?4)",
            params![outbox_id, t.file_id, tag, index],
        )?;
        tx.commit()?;
        Ok(VoicePartRow {
            outbox_id,
            file_id: t.file_id,
            index,
        })
    }

    /// The same group body for every member. All frames of a recording are
    /// encrypted together, once per sender-chain generation and epoch.
    #[allow(clippy::too_many_arguments)]
    fn voice_group_body_in(
        &self,
        tx: &Connection,
        t: &VoiceTarget,
        group: &GroupId,
        index: u16,
        me: &[u8],
        keypair: &Keypair,
        expires_at: i64,
    ) -> Result<Vec<u8>> {
        let gen: Option<i64> = tx.query_row(
            "SELECT group_gen FROM voice_files WHERE id=?1",
            [t.file_id],
            |r| r.get(0),
        )?;
        if gen.is_none() {
            let parts = i64::from(t.info.total());
            let members = self.group_members(group)?;
            let (mut chain, epoch) =
                self.group_sender_in(tx, group, me, &members, keypair, expires_at, parts)?;
            for part in 0..t.info.total() {
                let frame = self.voice_frame(t.file_id, &t.info, part)?;
                let envelope = Self::group_seal(&mut chain, group, me, epoch, &frame)?;
                tx.execute(
                    "UPDATE voice_chunks SET group_body=?3 WHERE file_id=?1 AND idx=?2",
                    params![
                        t.file_id,
                        part,
                        self.encrypt_at_rest(&wire::encode_group_body(&envelope)?)
                    ],
                )?;
            }
            self.my_sender_key_save(group, &chain.to_json()?)?;
            tx.execute(
                "INSERT INTO voice_chain_use(group_id,gen,used) VALUES(?1,?2,?3)
                 ON CONFLICT(group_id) DO UPDATE SET
                 used=CASE WHEN gen=excluded.gen THEN used+excluded.used ELSE excluded.used END,
                 gen=excluded.gen",
                params![&group[..], chain.gen() as i64, parts],
            )?;
            tx.execute(
                "UPDATE voice_files SET group_epoch=?2,group_gen=?3 WHERE id=?1",
                params![t.file_id, epoch as i64, chain.gen() as i64],
            )?;
        }
        let blob: Vec<u8> = tx.query_row(
            "SELECT group_body FROM voice_chunks WHERE file_id=?1 AND idx=?2",
            params![t.file_id, index],
            |r| r.get(0),
        )?;
        self.decrypt_at_rest(&blob)
    }

    /// Voice indexes used in the current generation of our chain in `group`.
    fn voice_chain_used(&self, tx: &Connection, group: &GroupId) -> Result<i64> {
        Ok(tx
            .query_row(
                "SELECT u.used FROM voice_chain_use u JOIN group_own_generation g
                 ON g.group_id=u.group_id AND g.gen=u.gen WHERE u.group_id=?1",
                [&group[..]],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// Whether the sender chain must be replaced before it is used for
    /// `voice_parts` more voice indexes (0 for text), so that a member without
    /// voice support never meets a gap it cannot skip.
    pub(super) fn voice_rotation_due(
        &self,
        tx: &Connection,
        group: &GroupId,
        voice_parts: i64,
    ) -> Result<bool> {
        let used = self.voice_chain_used(tx, group)?;
        if used < ROTATE_AFTER {
            return Ok(false);
        }
        if used + voice_parts > ROTATE_ALWAYS {
            return Ok(true);
        }
        // Members cannot open a late text of the previous generation.
        let pending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM group_fanout f JOIN outbox o ON o.id=f.outbox_id
                JOIN dm_deliveries d ON d.outbox_id=o.id
                WHERE f.group_id=?1 AND o.kind=2 AND o.created_at+o.ttl>?2
                AND d.state NOT IN ('acknowledged','failed','expired'))",
            params![&group[..], chrono_time()],
            |r| r.get(0),
        )?;
        Ok(!pending)
    }

    /// Drop prepared parts that their recipient can no longer open: the pair
    /// session was replaced, or the group key or roster changed. They are
    /// encrypted again from the stored frames when their turn comes.
    pub fn voice_reset_stale(&self) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        let mut reset = tx.execute(
            &format!(
                "DELETE FROM voice_outbox WHERE outbox_id IN (SELECT outbox_id FROM dm_deliveries
                 WHERE state='failed' AND error_code IN ({REENCRYPT_CODES}))"
            ),
            [],
        )?;
        let stale = tx
            .prepare(
                "SELECT f.id FROM voice_files f JOIN group_messages m ON m.id=f.group_history_id
                 LEFT JOIN groups g ON g.group_id=m.group_id
                 LEFT JOIN group_own_generation o ON o.group_id=m.group_id
                 WHERE f.incoming=0 AND f.group_gen IS NOT NULL
                 AND (g.epoch IS NOT f.group_epoch OR o.gen IS NOT f.group_gen)
                 AND EXISTS(SELECT 1 FROM voice_targets t WHERE t.file_id=f.id AND t.state='active')",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        for id in stale {
            self.voice_detach_opening_in(&tx, id, None)?;
            tx.execute("DELETE FROM voice_outbox WHERE file_id=?1", [id])?;
            Self::voice_drop_group_bodies(&tx, id)?;
            reset += 1;
        }
        // A detached session opening (see `voice_detach_opening_in`) is of no use
        // once its prepared wire is gone.
        tx.execute(
            "DELETE FROM voice_files WHERE incoming=0 AND history_id IS NULL AND group_history_id IS NULL
             AND NOT EXISTS(SELECT 1 FROM voice_outbox o WHERE o.file_id=voice_files.id)",
            [],
        )?;
        tx.commit()?;
        Ok(reset)
    }
    fn voice_drop_group_bodies(tx: &Connection, id: i64) -> Result<()> {
        tx.execute(
            "UPDATE voice_chunks SET group_body=NULL WHERE file_id=?1",
            [id],
        )?;
        tx.execute(
            "UPDATE voice_files SET group_epoch=NULL,group_gen=NULL WHERE id=?1",
            [id],
        )?;
        Ok(())
    }

    /// Forget one prepared part; it will be encrypted again.
    pub fn voice_reset_part(&self, outbox_id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM voice_outbox WHERE outbox_id=?1", [outbox_id])?;
        Ok(())
    }

    /// Ready an unprepared row for another attempt. Voice has its own pauses
    /// and is limited by its expiry, not by the eight attempts of a text.
    pub fn voice_rearm(&self, outbox_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE dm_deliveries SET state='queued',attempts=0,next_attempt_at=0,error_code=NULL
             WHERE outbox_id=?1 AND EXISTS(SELECT 1 FROM outbox WHERE id=?1 AND is_wire_bytes=0)",
            [outbox_id],
        )?;
        Ok(())
    }

    /// Plaintext or prepared wire of a part.
    pub fn voice_outbox_content(&self, outbox_id: i64) -> Result<(Vec<u8>, bool)> {
        let (blob, is_wire): (Vec<u8>, bool) = self.conn.query_row(
            "SELECT o.ciphertext,o.is_wire_bytes FROM outbox o JOIN voice_outbox v ON v.outbox_id=o.id
             WHERE o.id=?1",
            [outbox_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok((self.decrypt_at_rest(&blob)?, is_wire))
    }

    /// Hash of a prepared part, recorded when it was encrypted.
    pub fn voice_part_digest(&self, t: &VoiceTarget, index: u16) -> Result<Option<[u8; 32]>> {
        match self.voice_part_row(t, index)? {
            Some(row) => self.outbox_wire_digest(row.outbox_id),
            None => Ok(None),
        }
    }

    /// Existing mailbox job of a prepared part, or a new one.
    pub fn voice_mailbox_job(
        &self,
        outbox_id: i64,
        wire: &[u8],
        keypair: &Keypair,
        now: i64,
    ) -> Result<OfflineJob> {
        let job: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM mailbox_jobs WHERE source_kind=0 AND source_id=?1",
                [outbox_id],
                |r| r.get(0),
            )
            .optional()?;
        let job = match job {
            Some(job) => job,
            None => {
                let record = crate::protocol::mailbox::MailboxRecord::with_deadline(
                    wire.to_vec(),
                    keypair,
                    now,
                    self.outbox_expires_at(outbox_id)?,
                )?;
                self.mailbox_enqueue_outbox(outbox_id, record, now)?
            }
        };
        self.mailbox_signed_job(job, keypair, now)
    }

    /// Whether the recipient of this session opening has answered it in any way.
    pub fn voice_opening_answered(&self, outbox_id: i64) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_outbox WHERE outbox_id=?1 AND answered=1)",
            [outbox_id],
            |r| r.get(0),
        )?)
    }
    /// Whether this session opening may have left this device.
    pub fn voice_opening_sent(&self, outbox_id: i64) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_outbox
             WHERE outbox_id=?1 AND (sent=1 OR stored_at IS NOT NULL))",
            [outbox_id],
            |r| r.get(0),
        )?)
    }
    pub fn voice_note_opening_sent(&self, outbox_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE voice_outbox SET sent=1 WHERE outbox_id=?1 AND sent=0",
            [outbox_id],
        )?;
        Ok(())
    }
    pub fn voice_note_opening_answer(&self, outbox_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE voice_outbox SET answered=1 WHERE outbox_id=?1",
            [outbox_id],
        )?;
        Ok(())
    }

    pub fn voice_part_stored(&self, outbox_id: i64) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_outbox WHERE outbox_id=?1 AND stored_at IS NOT NULL)",
            [outbox_id],
            |r| r.get(0),
        )?)
    }

    /// A keeper has confirmed this copy: it takes room there until its
    /// recipient fetches it, even if we encrypt the part anew meanwhile.
    pub fn voice_copy_stored(
        &self,
        job_id: i64,
        keeper: &[u8],
        receipt: &crate::protocol::mailbox::StoreReceipt,
        wire_len: usize,
    ) -> Result<()> {
        let body = serde_json::to_vec(&(&receipt.recipient, receipt.drop_id))?;
        self.conn.execute(
            "INSERT OR IGNORE INTO voice_keeper_use(job_id,keeper_tag,peer_tag,bytes,expires_at,body)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                job_id,
                self.repair_index(b"mailbox-v2-keeper", keeper),
                outbox_peer_tag(&self.dek, &receipt.recipient),
                (wire_len as u64 + wire::KEEPER_RECORD_OVERHEAD) as i64,
                receipt.expires_at,
                self.encrypt_at_rest(&body)
            ],
        )?;
        Ok(())
    }
    pub fn voice_copy_gone(&self, keeper: &[u8], job_id: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM voice_keeper_use WHERE job_id=?1 AND keeper_tag=?2",
            params![job_id, self.repair_index(b"mailbox-v2-keeper", keeper)],
        )?;
        Ok(())
    }
    /// Whether a voice record of this size fits our share of a keeper.
    pub fn voice_keeper_room(
        &self,
        keeper: &[u8],
        recipient: &[u8],
        wire_len: usize,
        now: i64,
    ) -> Result<bool> {
        let (all, pair): (i64, i64) = self.conn.query_row(
            "SELECT coalesce(sum(bytes),0),coalesce(sum(CASE WHEN peer_tag=?2 THEN bytes ELSE 0 END),0)
             FROM voice_keeper_use WHERE keeper_tag=?1 AND expires_at>?3",
            params![
                self.repair_index(b"mailbox-v2-keeper", keeper),
                outbox_peer_tag(&self.dek, recipient),
                now
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let new = wire_len as u64 + wire::KEEPER_RECORD_OVERHEAD;
        Ok(all as u64 + new <= wire::MAX_KEEPER_IN_ALL
            && pair as u64 + new <= wire::MAX_KEEPER_PER_RECIPIENT)
    }
    /// A copy that belongs to no waiting part any more: job, recipient, drop id.
    /// Also moves the next question about it further away.
    pub fn voice_forgotten_copy(&self, keeper: &[u8], now: i64) -> Result<Option<KeeperCopy>> {
        let tag = self.repair_index(b"mailbox-v2-keeper", keeper);
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT job_id,body FROM voice_keeper_use u WHERE keeper_tag=?1 AND expires_at>?2
                 AND next_ask<=?2 AND NOT EXISTS(SELECT 1 FROM mailbox_jobs j WHERE j.id=u.job_id)
                 ORDER BY next_ask,job_id LIMIT 1",
                params![tag, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((job_id, blob)) = row else {
            return Ok(None);
        };
        self.conn.execute(
            "UPDATE voice_keeper_use SET next_ask=?3+min(900,30*(1<<min(asked,5))),asked=asked+1
             WHERE job_id=?1 AND keeper_tag=?2",
            params![job_id, tag, now],
        )?;
        let (recipient, drop_id) = serde_json::from_slice(&self.decrypt_at_rest(&blob)?)?;
        Ok(Some((job_id, recipient, drop_id)))
    }
    /// Show, or stop showing, that a recording waits for space in the mailbox.
    pub fn voice_note_room(&self, file_id: i64, peer: &[u8], room: bool) -> Result<()> {
        let (from, to) = if room {
            (Some(MAILBOX_FULL), None)
        } else {
            (None, Some(MAILBOX_FULL))
        };
        self.conn.execute(
            "UPDATE voice_targets SET error_code=?4
             WHERE file_id=?1 AND peer_tag=?2 AND state='active' AND error_code IS ?3",
            params![file_id, outbox_peer_tag(&self.dek, peer), from, to],
        )?;
        Ok(())
    }

    pub fn voice_mark_stored(&self, outbox_id: i64, now: i64) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE voice_outbox SET stored_at=coalesce(stored_at,?2) WHERE outbox_id=?1",
            params![outbox_id, now],
        )?;
        // The recipient needs some time before its confirmation is worth asking for.
        tx.execute(
            "UPDATE mailbox_jobs SET next_attempt=max(next_attempt,?2) WHERE source_kind=0 AND source_id=?1",
            params![outbox_id, now + 10],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The oldest unconfirmed part that some keeper holds and this one does not,
    /// if it fits our share of this one.
    /// A keeper that has given its receipt never gets the same record again.
    pub fn voice_missing_replica(&self, keeper: &[u8], now: i64) -> Result<Option<VoiceStored>> {
        Ok(self
            .conn
            .query_row(
                "SELECT j.id,v.outbox_id,v.file_id,v.idx FROM voice_outbox v
                 JOIN mailbox_jobs j ON j.source_kind=0 AND j.source_id=v.outbox_id
                 JOIN outbox o ON o.id=v.outbox_id
                 WHERE v.stored_at IS NOT NULL AND j.state='queued' AND j.expires_at>?1
                 AND NOT EXISTS(SELECT 1 FROM mailbox_replicas r WHERE r.job_id=j.id AND r.keeper_tag=?2)
                 AND length(o.ciphertext)+?3+coalesce((SELECT sum(bytes) FROM voice_keeper_use u
                    WHERE u.keeper_tag=?2 AND u.expires_at>?1 AND u.peer_tag=v.peer_tag),0)<=?4
                 AND length(o.ciphertext)+?3+coalesce((SELECT sum(bytes) FROM voice_keeper_use u
                    WHERE u.keeper_tag=?2 AND u.expires_at>?1),0)<=?5
                 ORDER BY v.stored_at,v.outbox_id LIMIT 1",
                params![
                    now,
                    self.repair_index(b"mailbox-v2-keeper", keeper),
                    wire::KEEPER_RECORD_OVERHEAD as i64,
                    wire::MAX_KEEPER_PER_RECIPIENT as i64,
                    wire::MAX_KEEPER_IN_ALL as i64
                ],
                Self::voice_stored_row,
            )
            .optional()?)
    }
    /// The next part whose confirmation may be asked for. Only the first one of
    /// every recording and recipient: the others follow once it has arrived.
    pub fn voice_next_poll(&self, now: i64) -> Result<Option<VoiceStored>> {
        Ok(self
            .conn
            .query_row(
                "SELECT j.id,v.outbox_id,v.file_id,v.idx FROM voice_outbox v
                 JOIN mailbox_jobs j ON j.source_kind=0 AND j.source_id=v.outbox_id
                 WHERE v.stored_at IS NOT NULL AND j.state='queued' AND j.expires_at>?1 AND j.next_attempt<=?1
                 AND v.idx=(SELECT min(n.idx) FROM voice_outbox n WHERE n.file_id=v.file_id
                    AND n.peer_tag=v.peer_tag AND n.stored_at IS NOT NULL)
                 ORDER BY j.next_attempt,v.outbox_id LIMIT 1",
                [now],
                Self::voice_stored_row,
            )
            .optional()?)
    }
    fn voice_stored_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<VoiceStored> {
        Ok(VoiceStored {
            job_id: r.get(0)?,
            part: VoicePartRow {
                outbox_id: r.get(1)?,
                file_id: r.get(2)?,
                index: r.get(3)?,
            },
        })
    }

    /// The recipient refused a part: for good, or until it is encrypted again.
    pub fn voice_rejected(
        &self,
        part: &VoicePartRow,
        peer: &[u8],
        reason: crate::network::RejectionReason,
    ) -> Result<()> {
        self.delivery_rejected(part.outbox_id, reason)?;
        let code = self
            .delivery_for_outbox(part.outbox_id)?
            .and_then(|row| row.error_code);
        match code {
            Some(code) if !REENCRYPT_CODES.contains(&format!("'{code}'")) => {
                self.voice_fail(part.file_id, peer, &code)
            }
            // `voice_reset_stale` encrypts it again.
            _ => Ok(()),
        }
    }

    /// Whether support for voice of this peer is worth remembering.
    pub fn voice_concerns(&self, peer: &[u8]) -> Result<bool> {
        let contact: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM contacts WHERE peer_id=?1)",
            [peer],
            |r| r.get(0),
        )?;
        Ok(contact || self.voice_wants_connection(peer)?)
    }

    /// A session opening sent as a voice part and not confirmed yet: until it
    /// arrives, the peer cannot open any of our messages.
    pub fn voice_pending_hello(&self, peer: &[u8]) -> Result<Option<VoicePartRow>> {
        let id: Option<i64> = self
            .conn
            .query_row(
                "SELECT outbox_id FROM group_bootstrap_lane WHERE peer_tag=?1 AND ready=0",
                [outbox_peer_tag(&self.dek, peer)],
                |r| r.get(0),
            )
            .optional()?;
        match id {
            Some(id) => self.voice_outbox_part(id),
            None => Ok(None),
        }
    }

    /// Recipients of such session openings.
    pub fn voice_openings(&self) -> Result<Vec<(Vec<u8>, VoicePartRow)>> {
        let rows = self
            .conn
            .prepare(
                "SELECT t.body,v.outbox_id,v.file_id,v.idx FROM group_bootstrap_lane l
                 JOIN voice_outbox v ON v.outbox_id=l.outbox_id
                 JOIN voice_targets t ON t.file_id=v.file_id AND t.peer_tag=v.peer_tag WHERE l.ready=0",
            )?
            .query_map([], |r| {
                let part = VoicePartRow {
                    outbox_id: r.get(1)?,
                    file_id: r.get(2)?,
                    index: r.get(3)?,
                };
                Ok((r.get::<_, Vec<u8>>(0)?, part))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(blob, part)| Ok((self.decrypt_at_rest(&blob)?, part)))
            .collect()
    }

    /// The recipient has opened this session opening, whatever became of the
    /// recording in it.
    pub fn voice_opening_arrived(&self, outbox_id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE group_bootstrap_lane SET ready=1 WHERE outbox_id=?1",
            [outbox_id],
        )?;
        Ok(())
    }

    /// Drop a session that only its unconfirmed voice opening could establish.
    /// Everything encrypted for it is lost: voice is encrypted again, texts ask
    /// the user to send them again, as after a session repair.
    pub fn voice_forget_opening(&self, peer: &[u8], outbox_id: i64) -> Result<()> {
        let tag = outbox_peer_tag(&self.dek, peer);
        let tx = self.conn.unchecked_transaction()?;
        let dropped = tx.execute(
            "DELETE FROM group_bootstrap_lane WHERE peer_tag=?1 AND outbox_id=?2 AND ready=0",
            params![tag, outbox_id],
        )?;
        ensure!(dropped == 1, "the session opening was confirmed");
        tx.execute(
            "DELETE FROM voice_outbox WHERE peer_tag=?1
             AND outbox_id IN (SELECT id FROM outbox WHERE is_wire_bytes=1)",
            [&tag],
        )?;
        tx.execute(
            "UPDATE dm_deliveries SET state='failed',error_code='session_replaced_requires_resend'
             WHERE state!='acknowledged' AND outbox_id IN
                (SELECT id FROM outbox WHERE peer_id=?1 AND is_wire_bytes=1)",
            [&tag],
        )?;
        tx.execute("DELETE FROM ratchet_sessions WHERE peer_id=?1", [peer])?;
        tx.execute(
            "DELETE FROM session_anchors WHERE tag=?1",
            [self.repair_index(b"anchor", peer)],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// A part opened a session, but its recording is refused, for now or for
    /// good. Commit the session, the one-time prekey, the reply prekey and the
    /// part together: no later message repeats the opening, and its key is spent.
    pub fn voice_keep_opening(
        &self,
        input: VoiceReceived<'_>,
        refused: bool,
        reply_prekey: Option<(&crate::protocol::prekey::SignedPrekeyRef, i64)>,
    ) -> Result<KeptOpening> {
        let now = chrono_time();
        ensure!(input.expires_at > now, "voice part expired before commit");
        let state = input.state.context("an opening without a session")?;
        let sender_tag = self.voice_sender_tag(input.sender);
        let size = input.content.len() as i64;
        let tx = self.conn.unchecked_transaction()?;
        let stranger = !self.voice_knows(&tx, input.recipient, input.sender)?;
        let fits: bool = tx.query_row(
            "SELECT coalesce(sum(size),0)+?2<=?3
                AND (?4=0 OR coalesce(sum(CASE WHEN stranger=1 THEN size ELSE 0 END),0)+?2<=?5)
                AND count(CASE WHEN sender_tag=?1 THEN 1 END)<?6
             FROM voice_kept_openings WHERE state='waiting' AND expires_at>?7",
            params![
                sender_tag,
                size,
                wire::MAX_KEPT_OPENINGS as i64,
                stranger,
                wire::MAX_KEPT_STRANGERS as i64,
                wire::MAX_KEPT_PER_SENDER as i64,
                now
            ],
            |r| r.get(0),
        )?;
        let (name, content) = match (refused, fits) {
            (true, _) => ("refused", &[][..]),
            (false, true) => ("waiting", input.content),
            (false, false) => ("dropped", &[][..]),
        };
        let tag = self.dm_receipt_tag(input.sender, input.recipient, input.payload);
        let body = self.encrypt_at_rest(&[&tag[..], content].concat());
        tx.execute(
            "INSERT INTO voice_kept_openings(receipt_tag,sender_tag,state,kind,stranger,size,expires_at,body)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                tag,
                sender_tag,
                name,
                input.kind,
                stranger,
                content.len() as i64,
                input.expires_at,
                body
            ],
        )?;
        tx.execute(
            "DELETE FROM voice_kept_openings WHERE state!='waiting' AND receipt_tag NOT IN
                (SELECT receipt_tag FROM voice_kept_openings WHERE state!='waiting'
                 ORDER BY stranger,expires_at DESC,receipt_tag LIMIT ?1)",
            [MAX_OPENING_MARKS],
        )?;
        self.save_receive_state_in(&tx, input.sender, state, input.expires_at)?;
        self.voice_spend_otpk_in(&tx, input.otpk_id)?;
        if let Some((reference, authored_at)) = reply_prekey {
            self.remember_return_prekey_in(&tx, input.sender, reference, authored_at)?;
        }
        tx.commit()?;
        Ok(match name {
            "refused" => KeptOpening::Refused,
            "dropped" => KeptOpening::Dropped,
            _ => KeptOpening::Waiting {
                kind: input.kind,
                content: content.to_vec(),
                expires_at: input.expires_at,
            },
        })
    }

    /// Such a part by the identity of its bytes, before anything is decrypted.
    pub fn voice_kept_opening(
        &self,
        sender: &[u8],
        recipient: &[u8],
        payload: &[u8],
    ) -> Result<Option<KeptOpening>> {
        let tag = self.dm_receipt_tag(sender, recipient, payload);
        let row: Option<(String, u8, i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT state,kind,expires_at,body FROM voice_kept_openings
                 WHERE receipt_tag=?1 AND expires_at>?2",
                params![tag, chrono_time()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((state, kind, expires_at, blob)) = row else {
            return Ok(None);
        };
        let body = self.decrypt_at_rest(&blob)?;
        let content = body
            .strip_prefix(&tag[..])
            .context("voice opening row binding mismatch")?;
        Ok(Some(match &state[..] {
            "waiting" => KeptOpening::Waiting {
                kind,
                content: content.to_vec(),
                expires_at,
            },
            "dropped" => KeptOpening::Dropped,
            _ => KeptOpening::Refused,
        }))
    }

    /// The content that waited turned out to be worthless.
    pub fn voice_refuse_opening(
        &self,
        sender: &[u8],
        recipient: &[u8],
        payload: &[u8],
    ) -> Result<()> {
        self.voice_refuse_opening_in(&self.conn, &self.dm_receipt_tag(sender, recipient, payload))
    }
    fn voice_refuse_opening_in(&self, tx: &Connection, tag: &[u8]) -> Result<()> {
        tx.execute(
            "UPDATE voice_kept_openings SET state='refused',size=0,body=?2 WHERE receipt_tag=?1",
            params![tag, self.encrypt_at_rest(tag)],
        )?;
        Ok(())
    }

    fn voice_spend_otpk_in(&self, tx: &Connection, id: Option<i64>) -> Result<()> {
        if let Some(id) = id {
            ensure!(
                tx.execute(
                    "DELETE FROM my_otpks WHERE id=?1 AND consumed_at IS NULL",
                    [id]
                )? == 1,
                "voice bootstrap OTPK already consumed"
            );
        }
        Ok(())
    }

    /// `file` is about to lose its prepared parts. One that carries an
    /// unconfirmed session opening stays queued on its own, without our copy of
    /// the audio: the peer can open no later message without it.
    fn voice_detach_opening_in(
        &self,
        tx: &Connection,
        file: i64,
        only: Option<&[u8]>,
    ) -> Result<()> {
        let openings = tx
            .prepare(
                "SELECT v.outbox_id,v.idx,v.peer_tag,t.body FROM voice_outbox v
                 JOIN group_bootstrap_lane l ON l.outbox_id=v.outbox_id AND l.ready=0
                 JOIN voice_targets t ON t.file_id=v.file_id AND t.peer_tag=v.peer_tag
                 JOIN outbox o ON o.id=v.outbox_id AND o.is_wire_bytes=1
                 WHERE v.file_id=?1 AND (?2 IS NULL OR v.peer_tag=?2)",
            )?
            .query_map(params![file, only], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<rusqlite::Result<Vec<(i64, u16, Vec<u8>, Vec<u8>)>>>()?;
        for (outbox_id, index, tag, peer) in openings {
            let old = self.voice_body(file)?;
            let expires_at: i64 = tx.query_row(
                "SELECT expires_at FROM voice_files WHERE id=?1",
                [file],
                |r| r.get(0),
            )?;
            let info = VoiceInfo {
                voice_id: rand::random(),
                ..old.info
            };
            let chat = Chat::Direct(self.decrypt_at_rest(&peer)?);
            let id =
                self.voice_insert_file(tx, &chat, &old.sender, &info, false, None, expires_at)?;
            tx.execute("UPDATE voice_files SET size=0 WHERE id=?1", [id])?;
            tx.execute(
                "INSERT INTO voice_targets(file_id,peer_tag,state,acked,stub_sent,body)
                 VALUES(?1,?2,'active',?3,1,?4)",
                params![id, tag, full_mask(info.total()) & !(1 << index), peer],
            )?;
            tx.execute(
                "UPDATE voice_outbox SET file_id=?2 WHERE outbox_id=?1",
                params![outbox_id, id],
            )?;
        }
        Ok(())
    }

    /// The recipient's device has stored this part. Returns false for rows that
    /// are not voice.
    pub(super) fn voice_ack_in(&self, tx: &Connection, outbox_id: i64) -> Result<bool> {
        // Whoever has opened this message has the session it was encrypted for,
        // also if the answer to the voice part that opened the session is lost.
        tx.execute(
            "UPDATE group_bootstrap_lane SET ready=1 WHERE ready=0 AND outbox_id<?1
             AND peer_tag=(SELECT peer_id FROM outbox WHERE id=?1 AND is_wire_bytes=1)
             AND EXISTS(SELECT 1 FROM voice_outbox v WHERE v.outbox_id=group_bootstrap_lane.outbox_id)",
            [outbox_id],
        )?;
        let Some((file, tag, index)) = tx
            .query_row(
                "SELECT file_id,peer_tag,idx FROM voice_outbox WHERE outbox_id=?1",
                [outbox_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, u16>(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(false);
        };
        tx.execute(
            "UPDATE voice_targets SET acked=acked|(1<<?3) WHERE file_id=?1 AND peer_tag=?2",
            params![file, tag, index],
        )?;
        tx.execute(
            "UPDATE voice_targets SET state='acknowledged',error_code=NULL WHERE file_id=?1
             AND peer_tag=?2 AND acked=(SELECT (1<<total)-1 FROM voice_files WHERE id=?1)",
            params![file, tag],
        )?;
        tx.execute(
            "UPDATE group_bootstrap_lane SET ready=1 WHERE outbox_id=?1",
            [outbox_id],
        )?;
        tx.execute("DELETE FROM voice_outbox WHERE outbox_id=?1", [outbox_id])?;
        let left: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_targets WHERE file_id=?1 AND state='active')",
            [file],
            |r| r.get(0),
        )?;
        if !left {
            Self::voice_drop_group_bodies(tx, file)?;
            // A detached session opening has done its work, see delete_contact.
            tx.execute(
                "DELETE FROM voice_files WHERE id=?1 AND incoming=0 AND history_id IS NULL
                 AND group_history_id IS NULL",
                [file],
            )?;
        }
        Ok(true)
    }

    /// Give up on one recipient until the user retries.
    pub fn voice_fail(&self, file_id: i64, peer: &[u8], code: &str) -> Result<()> {
        let tag = outbox_peer_tag(&self.dek, peer);
        let tx = self.conn.unchecked_transaction()?;
        self.voice_detach_opening_in(&tx, file_id, Some(&tag))?;
        tx.execute(
            "UPDATE voice_targets SET state='failed',error_code=?3
             WHERE file_id=?1 AND peer_tag=?2 AND state='active'",
            params![file_id, tag, code],
        )?;
        tx.execute(
            "DELETE FROM voice_outbox WHERE file_id=?1 AND peer_tag=?2",
            params![file_id, tag],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Put failed recipients of our own recording back in the queue.
    pub fn voice_retry(&self, file_id: i64) -> Result<()> {
        let changed = self.conn.execute(
            "UPDATE voice_targets SET state='active',error_code=NULL WHERE file_id=?1 AND state='failed'
             AND EXISTS(SELECT 1 FROM voice_files WHERE id=?1 AND incoming=0 AND expires_at>?2)",
            params![file_id, chrono_time()],
        )?;
        ensure!(
            changed > 0,
            "voice message has no failed recipients or has expired"
        );
        Ok(())
    }

    /// Our recordings whose delivery may still change.
    pub fn voice_unfinished(&self) -> Result<Vec<i64>> {
        Ok(self
            .conn
            .prepare(
                "SELECT id FROM voice_files f WHERE incoming=0 AND EXISTS(SELECT 1 FROM voice_targets t
                 WHERE t.file_id=f.id AND t.state<>'acknowledged') ORDER BY id DESC LIMIT 256",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Delivery of our own recording, `None` if there is no such recording.
    pub fn voice_delivery_of(&self, file_id: i64) -> Result<Option<VoiceDeliveryDto>> {
        let row: Option<(u16, i64)> = self
            .conn
            .query_row(
                "SELECT total,expires_at FROM voice_files WHERE id=?1 AND incoming=0",
                [file_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(total, expires_at)| self.voice_delivery(file_id, total, expires_at))
            .transpose()
    }

    pub fn voice_progress(&self, file_id: i64) -> Result<Option<VoiceProgress>> {
        let known: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM voice_files WHERE id=?1 AND incoming=0)",
            [file_id],
            |r| r.get(0),
        )?;
        if !known {
            return Ok(None);
        }
        let info = self.voice_body(file_id)?.info;
        let delivery = self.voice_delivery(file_id, info.total(), i64::MAX)?;
        Ok(Some(VoiceProgress {
            client_id: info.voice_id,
            sent_parts: delivery.sent_parts,
            total_parts: delivery.total_parts,
        }))
    }

    fn voice_delivery(
        &self,
        file_id: i64,
        total: u16,
        expires_at: i64,
    ) -> Result<VoiceDeliveryDto> {
        let full = full_mask(total);
        let mut mailbox_full = false;
        let mut dto = VoiceDeliveryDto {
            state: VoiceDeliveryState::Acknowledged,
            sent_parts: 0,
            total_parts: 0,
            delivered_to: 0,
            recipients: 0,
            error_code: None,
        };
        let (mut sending, mut failed, mut waiting, mut old) = (0, 0, 0, 0);
        let mut select = self.conn.prepare(
            "SELECT t.state,t.acked,t.error_code,c.supported,
                coalesce((SELECT sum(1<<o.idx) FROM voice_outbox o WHERE o.file_id=t.file_id
                    AND o.peer_tag=t.peer_tag AND o.stored_at IS NOT NULL),0),
                EXISTS(SELECT 1 FROM outbox o JOIN dm_deliveries d ON d.outbox_id=o.id
                    WHERE o.peer_id=t.peer_tag AND d.state='awaiting_keys')
             FROM voice_targets t LEFT JOIN voice_caps c ON c.peer_tag=t.peer_tag WHERE t.file_id=?1",
        )?;
        let mut rows = select.query([file_id])?;
        while let Some(row) = rows.next()? {
            let state: String = row.get(0)?;
            let acked: u16 = row.get(1)?;
            let supported: Option<bool> = row.get(3)?;
            let sent = acked | row.get::<_, u16>(4)?;
            dto.recipients += 1;
            dto.total_parts += u32::from(total);
            dto.sent_parts += sent.count_ones();
            if acked == full {
                dto.delivered_to += 1;
            } else if state == "failed" {
                failed += 1;
                let code: Option<String> = row.get(2)?;
                dto.error_code = dto.error_code.take().or(code);
            } else if sent == full {
                // In a keeper; nothing is left for us to send.
            } else if supported.is_none() || row.get::<_, bool>(5)? {
                waiting += 1;
            } else if supported == Some(false) {
                old += 1;
            } else {
                sending += 1;
                let code: Option<String> = row.get(2)?;
                mailbox_full |= code.as_deref() == Some(MAILBOX_FULL);
            }
        }
        use VoiceDeliveryState as S;
        if dto.delivered_to != dto.recipients {
            dto.state = if expires_at <= chrono_time() {
                S::Expired
            } else if sending > 0 {
                S::Sending
            } else if failed > 0 {
                S::Failed
            } else if waiting > 0 {
                S::WaitingPeer
            } else if old > 0 {
                S::NeedsUpdate
            } else {
                S::InMailbox
            };
        }
        if mailbox_full && dto.state == S::Sending {
            dto.error_code = Some(MAILBOX_FULL.into());
        }
        Ok(dto)
    }

    // ------------------------------------------------------------ reading

    /// `voice` field of a direct (`group` = false) or group history row.
    pub fn voice_for_history(&self, group: bool, history_id: i64) -> Result<Option<VoiceDto>> {
        let column = if group {
            "group_history_id"
        } else {
            "history_id"
        };
        let row: Option<(i64, bool, String, i64)> = self
            .conn
            .query_row(
                &format!("SELECT id,incoming,state,expires_at FROM voice_files WHERE {column}=?1"),
                [history_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((id, incoming, state, expires_at)) = row else {
            return Ok(None);
        };
        let info = self.voice_body(id)?.info;
        Ok(Some(VoiceDto {
            voice_id: id.to_string(),
            duration_ms: info.duration_ms,
            mime: info.codec.mime(),
            ready: state == "ready",
            delivery: if incoming {
                None
            } else {
                Some(self.voice_delivery(id, info.total(), expires_at)?)
            },
        }))
    }

    /// The newest complete direct recording of `sender`. By its history row:
    /// `id` follows the first part to arrive, not the last.
    pub fn voice_last_received(&self, sender: &[u8]) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id FROM voice_files WHERE incoming=1 AND state='ready' AND sender_tag=?1
                 AND history_id IS NOT NULL ORDER BY history_id DESC LIMIT 1",
                [self.voice_sender_tag(sender)],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// A complete recording, checked against its hash.
    pub fn voice_blob(&self, id: i64) -> Result<VoiceBlob> {
        let ready: Option<bool> = self
            .conn
            .query_row(
                "SELECT state='ready' AND expires_at>?2 FROM voice_files WHERE id=?1",
                params![id, chrono_time()],
                |r| r.get(0),
            )
            .optional()?;
        ensure!(ready == Some(true), "voice message is not available");
        let info = self.voice_body(id)?.info;
        Ok(VoiceBlob {
            codec: info.codec,
            bytes: self.voice_assemble(id, &info)?,
        })
    }

    // ---------------------------------------------------------- receiving

    /// Store one authenticated part together with its receipt, ratchet state
    /// and one-time prekey. The part that completes the recording commits only
    /// if the assembled bytes match the hash and the container, and adds the
    /// history row in the same transaction. Nothing is written for `Busy`.
    pub fn commit_received_voice(
        &self,
        input: VoiceReceived<'_>,
        keypair: &Keypair,
    ) -> Result<VoiceCommit> {
        ensure!(
            input.expires_at > chrono_time(),
            "voice part expired before commit"
        );
        if self.has_dm_receipt(input.sender, input.recipient, input.payload)? {
            return Ok(VoiceCommit::Duplicate);
        }
        let envelope = match input.kind {
            KIND_VOICE_DM => None,
            KIND_VOICE_GROUP => match self.voice_group_envelope(&input, keypair)? {
                Ok(envelope) => Some(envelope),
                Err(refused) => return Ok(refused),
            },
            _ => return Ok(VoiceCommit::Invalid),
        };
        let tx = self.conn.unchecked_transaction()?;
        let mut source_tag = None;
        let mut repeated = false;
        let (chat, frame) = match envelope {
            None => (
                Chat::Direct(input.sender.to_vec()),
                std::borrow::Cow::Borrowed(input.content),
            ),
            Some(envelope) => {
                // The same group body may come again in another pair envelope
                // (lost ACK, then session repair). Its chain key is spent, so
                // it is recognised before decryption.
                let key = [
                    &(input.sender.len() as u32).to_be_bytes()[..],
                    input.sender,
                    input.content,
                ];
                let tag = self.repair_index(b"voice-group-part", &key.concat());
                repeated = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM voice_chunks WHERE source_tag=?1)",
                    [&tag],
                    |r| r.get(0),
                )?;
                source_tag = Some(tag);
                let chat = Chat::Group(envelope.group_id);
                if repeated {
                    (chat, Vec::new().into())
                } else {
                    match self.group_open_in(&tx, &envelope, input.sender, input.recipient) {
                        Ok(frame) => (chat, frame.into()),
                        Err(e) if e.downcast_ref::<rusqlite::Error>().is_some() => return Err(e),
                        Err(_) => return Ok(VoiceCommit::Invalid),
                    }
                }
            }
        };
        let ready = if repeated {
            false
        } else {
            let Ok(part) = VoicePart::decode(&frame) else {
                return Ok(VoiceCommit::Invalid);
            };
            match self.voice_accept_in(&tx, &input, &chat, &part, source_tag)? {
                Accepted::Busy => return Ok(VoiceCommit::Busy),
                Accepted::Invalid => return Ok(VoiceCommit::Invalid),
                Accepted::Corrupt => {
                    // Undo this part, then remember the refusal on its own:
                    // later parts of the same recording must not look deliverable.
                    drop(tx);
                    self.voice_reject(&chat, input.sender, &part.info.voice_id)?;
                    return Ok(VoiceCommit::Invalid);
                }
                Accepted::Part => false,
                Accepted::Complete => true,
            }
        };
        tx.execute(
            "INSERT INTO dm_receipts(receipt_tag,expires_at) VALUES(?1,?2)",
            params![
                self.dm_receipt_tag(input.sender, input.recipient, input.payload),
                input.expires_at
            ],
        )?;
        if let Some(state) = input.state {
            self.save_receive_state_in(&tx, input.sender, state, input.expires_at)?;
        }
        self.voice_spend_otpk_in(&tx, input.otpk_id)?;
        // The content of a session opening that had to wait for room.
        tx.execute(
            "DELETE FROM voice_kept_openings WHERE receipt_tag=?1",
            [self.dm_receipt_tag(input.sender, input.recipient, input.payload)],
        )?;
        tx.execute(
            "INSERT INTO contacts(peer_id,public_key,alias,created_at) VALUES(?1,?1,NULL,?2)
             ON CONFLICT(peer_id) DO NOTHING",
            params![input.sender, chrono_time()],
        )?;
        // Whoever sends voice can also receive it.
        self.voice_set_capability_in(&tx, input.sender, true)?;
        tx.commit()?;
        Ok(VoiceCommit::Stored {
            ready,
            group: match chat {
                Chat::Direct(_) => None,
                Chat::Group(group) => Some(group),
            },
        })
    }

    /// Roster and key checks of a group text, without its dependency buffer: a
    /// buffered voice part would fill that quota by itself. The part waits at
    /// the sender or the keeper, and we ask for the missing state.
    fn voice_group_envelope(
        &self,
        input: &VoiceReceived<'_>,
        keypair: &Keypair,
    ) -> Result<std::result::Result<crate::protocol::GroupMessageEnvelope, VoiceCommit>> {
        let Ok(envelope) = wire::decode_group_body(input.content) else {
            return Ok(Err(VoiceCommit::Invalid));
        };
        let dependency = self.group_dependency(&GroupReceived {
            sender: input.sender,
            recipient: input.recipient,
            payload: input.payload,
            content: input.content,
            kind: input.kind,
            state: None,
            otpk_id: None,
            expires_at: input.expires_at,
        });
        Ok(match dependency {
            Ok(None) => Ok(envelope),
            Ok(Some(dependency)) => {
                if let Err(e) = self.ensure_recovery_request(dependency, keypair) {
                    tracing::debug!("Voice recovery request deferred: {}", e);
                }
                Err(VoiceCommit::Busy)
            }
            Err(e) if e.downcast_ref::<rusqlite::Error>().is_some() => return Err(e),
            Err(_) => Err(VoiceCommit::NotAuthorized),
        })
    }

    fn voice_accept_in(
        &self,
        tx: &Connection,
        input: &VoiceReceived<'_>,
        chat: &Chat,
        part: &VoicePart<'_>,
        source_tag: Option<Vec<u8>>,
    ) -> Result<Accepted> {
        let tag = self.voice_tag(chat, input.sender, &part.info.voice_id);
        let known: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT id,state,expires_at FROM voice_files WHERE voice_tag=?1",
                [tag],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (id, expires_at) = match known {
            Some((_, state, _)) if state == "rejected" => return Ok(Accepted::Invalid),
            Some((id, state, expires_at)) => {
                if self.voice_body(id)?.info != part.info {
                    return Ok(Accepted::Invalid);
                }
                let duplicate: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM voice_chunks WHERE file_id=?1 AND idx=?2)",
                    params![id, part.index],
                    |r| r.get(0),
                )?;
                // Keep the first copy. The whole-file hash decides at the end.
                if duplicate || state == "ready" {
                    // Recognise the newer group body, its key is spent now.
                    if source_tag.is_some() {
                        tx.execute(
                            "UPDATE voice_chunks SET source_tag=?3 WHERE file_id=?1 AND idx=?2",
                            params![id, part.index, source_tag],
                        )?;
                    }
                    return Ok(Accepted::Part);
                }
                (id, expires_at)
            }
            None => {
                let now = chrono_time();
                if !self.voice_admits(tx, input.recipient, input.sender, &part.info, now)? {
                    return Ok(Accepted::Busy);
                }
                let expires_at = input
                    .expires_at
                    .min(now + crate::protocol::prekey::MAX_ENVELOPE_LIFETIME);
                let id = self.voice_insert_file(
                    tx,
                    chat,
                    input.sender,
                    &part.info,
                    true,
                    None,
                    expires_at,
                )?;
                if !self.voice_knows(tx, input.recipient, input.sender)? {
                    tx.execute("UPDATE voice_files SET stranger=1 WHERE id=?1", [id])?;
                }
                (id, expires_at)
            }
        };
        let frame = part.info.encode_frame(part.index, part.data)?;
        tx.execute(
            "INSERT INTO voice_chunks(file_id,idx,body,source_tag) VALUES(?1,?2,?3,?4)",
            params![id, part.index, self.encrypt_at_rest(&frame), source_tag],
        )?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM voice_chunks WHERE file_id=?1",
            [id],
            |r| r.get(0),
        )?;
        if count < i64::from(part.total) {
            return Ok(Accepted::Part);
        }
        match self.voice_assemble(id, &part.info) {
            Ok(_) => {}
            Err(e) if e.downcast_ref::<wire::VoiceError>().is_some() => {
                return Ok(Accepted::Corrupt)
            }
            Err(e) => return Err(e),
        }
        let history = self.voice_insert_history(
            tx,
            chat,
            input.sender,
            input.recipient,
            &part.info,
            expires_at,
        )?;
        let column = match chat {
            Chat::Direct(_) => "history_id",
            Chat::Group(_) => "group_history_id",
        };
        tx.execute(
            &format!("UPDATE voice_files SET state='ready',{column}=?2 WHERE id=?1"),
            params![id, history],
        )?;
        Ok(Accepted::Complete)
    }

    /// Free a corrupt recording and keep only the fact of its refusal. A
    /// one-part recording leaves no row: every retry is checked from scratch.
    fn voice_reject(&self, chat: &Chat, sender: &[u8], voice_id: &[u8; 16]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let id: Option<i64> = tx
            .query_row(
                "SELECT id FROM voice_files WHERE voice_tag=?1 AND state='partial'",
                [self.voice_tag(chat, sender, voice_id)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = id {
            self.voice_refuse_in(&tx, id, sender)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Free an unfinished recording and leave a mark, without audio or its
    /// description, that its other parts are to be refused.
    fn voice_refuse_in(&self, tx: &Connection, id: i64, sender: &[u8]) -> Result<()> {
        tx.execute("DELETE FROM voice_chunks WHERE file_id=?1", [id])?;
        tx.execute(
            "UPDATE voice_files SET state='rejected',size=0,body=?2 WHERE id=?1",
            params![id, self.encrypt_at_rest(b"{}")],
        )?;
        tx.execute(
            "DELETE FROM voice_files WHERE state='rejected' AND sender_tag=?1 AND id NOT IN
             (SELECT id FROM voice_files WHERE state='rejected' AND sender_tag=?1 ORDER BY id DESC LIMIT ?2)",
            params![self.voice_sender_tag(sender), MAX_REJECTED_PER_SENDER],
        )?;
        Ok(())
    }

    // ----------------------------------------------------------- deletion

    /// Called inside `delete_contact`. Finished recordings go with their
    /// history rows (trigger); this removes unfinished incoming ones. An
    /// unconfirmed session opening stays queued, like a text does: without it
    /// the peer could not open our next message.
    pub(super) fn voice_delete_chat_in(&self, tx: &Connection, peer: &[u8]) -> Result<()> {
        if let Some(hello) = self.voice_pending_hello(peer)? {
            // Recordings sent to a group stay, and so does their opening.
            let direct: bool = tx.query_row(
                "SELECT history_id IS NOT NULL FROM voice_files WHERE id=?1",
                [hello.file_id],
                |r| r.get(0),
            )?;
            if direct {
                self.voice_detach_opening_in(tx, hello.file_id, None)?;
            }
        }
        let unfinished = tx
            .prepare(
                "SELECT id FROM voice_files WHERE incoming=1 AND state='partial' AND chat_tag=?1",
            )?
            .query_map([self.voice_chat_tag(&Chat::Direct(peer.to_vec()))], |r| {
                r.get(0)
            })?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        for id in unfinished {
            self.voice_refuse_in(tx, id, peer)?;
        }
        let waiting = tx
            .prepare(
                "SELECT receipt_tag FROM voice_kept_openings WHERE state='waiting' AND kind=?1 AND sender_tag=?2",
            )?
            .query_map(params![KIND_VOICE_DM, self.voice_sender_tag(peer)], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<Vec<u8>>>>()?;
        for tag in waiting {
            self.voice_refuse_opening_in(tx, &tag)?;
        }
        Ok(())
    }

    pub(super) fn voice_cleanup(&self, now: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM voice_files WHERE expires_at<=?1", [now])?;
        self.conn
            .execute("DELETE FROM voice_keeper_use WHERE expires_at<=?1", [now])?;
        self.conn.execute(
            "DELETE FROM voice_kept_openings WHERE expires_at<=?1",
            [now],
        )?;
        Ok(())
    }

    pub(super) fn voice_sender_tag(&self, sender: &[u8]) -> Vec<u8> {
        self.repair_index(b"voice-sender", sender)
    }
}

#[cfg(test)]
impl MessageStore {
    /// As if both sides had agreed on a new session with this tag.
    pub fn set_repair_tag_for_test(&self, peer: &[u8], tag: [u8; 32]) {
        let mut anchor = self.session_anchor(peer).unwrap().unwrap();
        anchor.repair_tag = Some(tag);
        let blob = self.encrypt_at_rest(&serde_json::to_vec(&anchor).unwrap());
        let index = self.repair_index(b"anchor", peer);
        let sql = "UPDATE session_anchors SET body=?2 WHERE tag=?1";
        assert_eq!(self.conn.execute(sql, params![index, blob]).unwrap(), 1);
    }
    pub fn voice_refuse_often_for_test(&self) {
        let sql = "UPDATE mailbox_fetch SET attempts=9,next_attempt=next_attempt+999 WHERE state='deferred'";
        self.conn.execute(sql, []).unwrap();
    }
    /// As if the first pause before asking for receipts had passed.
    pub fn voice_receipts_due_for_test(&self) {
        let sql = "UPDATE mailbox_jobs SET next_attempt=0 WHERE source_kind=0";
        self.conn.execute(sql, []).unwrap();
    }
    pub fn voice_ask_again_for_test(&self) {
        let sql = "UPDATE voice_keeper_use SET next_ask=0";
        self.conn.execute(sql, []).unwrap();
    }
    /// Rows written since the store was opened.
    pub fn changes_for_test(&self) -> i64 {
        let sql = "SELECT total_changes()";
        self.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
    /// Contents of refused session openings: how many, and their bytes.
    pub fn kept_openings_for_test(&self) -> (i64, i64) {
        let sql =
            "SELECT count(*),coalesce(sum(size),0) FROM voice_kept_openings WHERE state='waiting'";
        let row = |r: &rusqlite::Row<'_>| Ok((r.get(0)?, r.get(1)?));
        self.conn.query_row(sql, [], row).unwrap()
    }
    /// Take all the room for them, or give it back.
    pub fn fill_kept_openings_for_test(&self, full: bool) {
        let sql = if full {
            "INSERT INTO voice_kept_openings VALUES(x'00',x'00','waiting',3,0,4194304,1<<60,x'')"
        } else {
            "DELETE FROM voice_kept_openings WHERE receipt_tag=x'00'"
        };
        assert_eq!(self.conn.execute(sql, []).unwrap(), 1);
    }
    pub fn voice_retry_fetches_for_test(&self) {
        let sql = "UPDATE mailbox_fetch SET next_attempt=0";
        self.conn.execute(sql, []).unwrap();
    }
    pub fn fail_inserts_for_test(&self, table: &str, fail: bool) {
        let sql = if fail {
            format!("CREATE TRIGGER fail_write BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT,'injected'); END;")
        } else {
            "DROP TRIGGER fail_write".into()
        };
        self.conn.execute_batch(&sql).unwrap();
    }
    pub fn otpks_for_test(&self) -> i64 {
        let sql = "SELECT count(*) FROM my_otpks WHERE consumed_at IS NULL";
        self.conn.query_row(sql, [], |r| r.get(0)).unwrap()
    }
    pub fn drop_unfinished_voice_for_test(&self) {
        let sql = "DELETE FROM voice_files WHERE state='partial'";
        self.conn.execute(sql, []).unwrap();
    }
}

#[cfg(test)]
#[path = "voice_tests.rs"]
mod tests;
