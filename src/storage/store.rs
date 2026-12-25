use anyhow::{anyhow, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hmac::{digest::KeyInit as HmacKeyInit, Hmac, Mac};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use tracing::info;

#[path = "delivery.rs"]
pub mod delivery;
#[path = "group_delivery.rs"]
pub mod group_delivery;
#[path = "mailbox_v2.rs"]
pub mod mailbox_v2;
#[path = "mailbox_receive.rs"]
pub mod mailbox_receive;
#[path = "voice.rs"]
pub mod voice;
#[path = "keeper.rs"]
pub mod keeper;
#[path = "pq_policy.rs"]
mod pq_policy;
#[path = "prekey_rotation.rs"]
mod prekey_rotation;
#[path = "session_recovery.rs"]
pub mod session_recovery;
#[path = "dek_guard.rs"]
mod dek_guard;
#[path = "otpk_limits.rs"]
mod otpk_limits;
#[path = "backup_rows.rs"]
pub(super) mod backup_rows;
#[path = "local_profile.rs"]
mod local_profile;
#[path = "metadata.rs"]
pub mod metadata;

#[cfg(test)]
#[path = "group_membership_tests.rs"]
mod group_membership_tests;

/// Version byte that prefixes every AEAD-encrypted blob stored at rest
/// (ratchet session state, message content, etc). Bump if the AEAD
/// construction changes (algorithm, AAD layout, nonce size).
const AT_REST_VERSION: u8 = 1;
/// ChaCha20-Poly1305 nonce length.
const NONCE_LEN: usize = 12;

/// Domain separator for the `outbox.peer_id` HMAC tag (audit finding
/// F12). A dedicated constant keeps this DEK-keyed MAC from ever
/// colliding with another at-rest MAC the codebase might add later.
const OUTBOX_PEER_DOMAIN: &[u8] = b"ME55-outbox-peer-v1";

/// Encrypted message stored locally
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: i64,
    pub sender: Vec<u8>,
    pub recipient: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub timestamp: i64,
    pub ttl: i64,
}

/// One step of a schema change: a transaction of its own, or a part of the one
/// that [`MessageStore::open`] holds. Dropped without `commit`, it is undone.
struct SchemaStep<'a> {
    conn: &'a Connection,
    done: bool,
}

impl<'a> SchemaStep<'a> {
    fn begin(conn: &'a Connection) -> Result<Self> {
        conn.execute_batch("SAVEPOINT schema_step")?;
        Ok(Self { conn, done: false })
    }

    fn commit(mut self) -> Result<()> {
        self.conn.execute_batch("RELEASE schema_step")?;
        self.done = true;
        Ok(())
    }
}

impl Drop for SchemaStep<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self
                .conn
                .execute_batch("ROLLBACK TO schema_step; RELEASE schema_step");
        }
    }
}

impl std::ops::Deref for SchemaStep<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn
    }
}

/// A single contact row: (peer_id, public_key, alias).
pub type ContactRow = (Vec<u8>, Vec<u8>, Option<String>);

/// Local message storage using SQLite.
///
/// Holds the data-encryption key (DEK) used to AEAD-encrypt sensitive
/// blobs at rest — currently just `ratchet_sessions.state_blob`, more
/// in future Phase 3.5 commits. The DEK lives in the OS keyring (see
/// [`crate::crypto::keyring::load_or_create_dek`]); this struct just
/// keeps a copy in memory for the duration of the process.
pub struct MessageStore {
    conn: Connection,
    dek: [u8; 32],
}

impl MessageStore {
    /// Open or create database. `dek` is the 32-byte symmetric key used
    /// to AEAD-encrypt at-rest blobs — obtain it via
    /// [`crate::crypto::keyring::load_or_create_dek`].
    /// Open with the default (keyring) DEK source. Convenience wrapper used by
    /// tests and any path that doesn't track DEK provenance.
    pub fn open<P: AsRef<Path>>(data_dir: P, dek: [u8; 32]) -> Result<Self> {
        Self::open_with_source(data_dir, dek, crate::crypto::keyring::DekSource::Keyring)
    }

    /// Open, threading the DEK provenance for the F14 (WP-K) fingerprint gate.
    pub fn open_with_source<P: AsRef<Path>>(
        data_dir: P,
        dek: [u8; 32],
        dek_source: crate::crypto::keyring::DekSource,
    ) -> Result<Self> {
        let db_path = data_dir.as_ref().join("messages.db");

        info!("Opening message store: {:?}", db_path);

        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let schema_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        anyhow::ensure!(
            schema_version <= 11,
            "message database was created by a newer client"
        );
        // Check the existing database before any DDL, retagging or version bump.
        // A wrong durable key must leave even a pre-fingerprint database intact.
        let existing = Self { conn, dek };
        existing.validate_existing_dek(dek_source)?;
        let Self { conn, dek } = existing;
        // A delivery receipt must mean the transaction reached durable storage.
        conn.pragma_update(None, "synchronous", "FULL")?;

        // The whole schema is one commit. Forty separate ones made the first
        // start wait for the disk 120 times, which is a minute on a slow one,
        // and could leave a half-made database behind. An error below closes
        // the connection, and SQLite rolls the transaction back.
        conn.execute_batch("BEGIN IMMEDIATE")?;

        // Create tables
        conn.execute(
            "CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender BLOB NOT NULL,
                recipient BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                timestamp INTEGER NOT NULL,
                ttl INTEGER NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_id BLOB UNIQUE NOT NULL,
                public_key BLOB NOT NULL,
                alias TEXT,
                created_at INTEGER NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS channels (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                topic TEXT,
                created_at INTEGER NOT NULL
            )",
            [],
        )?;

        // Cache of remote peers' signed X25519 prekeys. Populated by the
        // /ME55/prekey/1.0.0 response handler. Each row's signature
        // has already been verified against the peer's Ed25519 key before
        // insertion — callers can trust the bytes here.
        //
        // Phase 2.B: the optional `ml_kem_ek` column carries the peer's
        // verified ML-KEM-768 encapsulation key (1184 bytes) for the
        // PQ-X3DH hybrid path. NULL = peer is pre-Phase-2 / no PQ
        // prekey published; initiator falls back to classical X25519.
        // CREATE includes the column; pre-Phase-2.B databases get it
        // backfilled via the ALTER TABLE below.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS prekeys_seen (
                peer_id    BLOB PRIMARY KEY,
                x25519_pub BLOB NOT NULL,
                signature  BLOB NOT NULL,
                fetched_at INTEGER NOT NULL,
                ml_kem_ek  BLOB
            )",
            [],
        )?;
        // Idempotent column-add migration for pre-Phase-2.B databases.
        // Same pattern as the outbox.is_wire_bytes migration above.
        if let Err(e) = conn.execute("ALTER TABLE prekeys_seen ADD COLUMN ml_kem_ek BLOB", []) {
            let msg = format!("{}", e);
            if !msg.contains("duplicate column") {
                return Err(e.into());
            }
        }

        // Persistent Double Ratchet sessions, one per remote peer. The
        // state blob is JSON (see RatchetState::to_json / from_json).
        // The state blob is JSON encrypted at rest with the per-profile
        // DEK (see `encrypt_at_rest`).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ratchet_sessions (
                peer_id    BLOB PRIMARY KEY,
                state_blob BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            )",
            [],
        )?;

        // Our one-time prekeys (OTPKs). Each row is a single X25519
        // keypair signed by our Ed25519 identity. The public half is
        // published on demand via the prekey protocol; the responder
        // consumes it on the next X3DH handshake, providing forward-
        // secret *asynchronous* first-message delivery (initiator can
        // send even when we are offline at handshake time).
        //
        // The private bytes are AEAD-encrypted at rest with the DEK.
        //
        // An OTPK moves through three states, tracked by two nullable
        // timestamp columns:
        //   - both NULL       → fresh, available to hand out
        //   - served_at set   → handed to an initiator in a prekey
        //                       response; must not be served again, but
        //                       the private key is STILL needed to
        //                       complete the responder X3DH when that
        //                       initiator's first message lands
        //   - consumed_at set → that first message has been decrypted;
        //                       the key is spent and a replay of the
        //                       first message must be rejected
        // Collapsing "served" and "consumed" into one column was the bug
        // behind dropped first DMs: `pop_unused_otpk` marked the row at
        // serve time, so `load_otpk_private` (gated on the spent state)
        // refused the key for the very first legitimate use.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS my_otpks (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                x25519_priv   BLOB NOT NULL,
                x25519_pub    BLOB NOT NULL,
                signature     BLOB NOT NULL,
                created_at    INTEGER NOT NULL,
                served_at     INTEGER,
                consumed_at   INTEGER
            )",
            [],
        )?;

        // Pre-fix databases predate the `served_at` column and used
        // `consumed_at` as the serve-time marker. Add the column (the
        // "duplicate column" error is ignored exactly like the
        // outbox.is_wire_bytes migration below), then backfill: a row
        // the old code marked `consumed_at` was really only *served* —
        // the collapsed-state bug meant no 3-DH first message ever
        // actually completed — so treat it as served. `consumed_at`
        // stays set, which correctly keeps `load_otpk_private` gating
        // out that dead handshake. New databases get `served_at` at
        // CREATE time and the backfill matches nothing.
        if let Err(e) = conn.execute("ALTER TABLE my_otpks ADD COLUMN served_at INTEGER", []) {
            let msg = format!("{}", e);
            if !msg.contains("duplicate column") {
                return Err(e.into());
            }
        }
        conn.execute(
            "UPDATE my_otpks SET served_at = consumed_at
              WHERE consumed_at IS NOT NULL AND served_at IS NULL",
            [],
        )?;

        // Outbox: messages we wanted to send but the recipient wasn't
        // connected at the time. Drained when ConnectionEstablished
        // fires for that peer. Plaintext is AEAD-encrypted at rest so
        // a disk-read attacker can't see queued messages; `peer_id`
        // holds an HMAC tag (not the raw PeerId) so the same attacker
        // also can't see *who* has mail queued — see `outbox_peer_tag`.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS outbox (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                peer_id       BLOB NOT NULL,
                ciphertext    BLOB NOT NULL,
                created_at    INTEGER NOT NULL,
                ttl           INTEGER NOT NULL,
                is_wire_bytes INTEGER NOT NULL DEFAULT 0
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_outbox_peer ON outbox(peer_id)",
            [],
        )?;

        // Phase 5 mailbox encrypt-once: pre-existing databases that
        // predate the `is_wire_bytes` column get it via a one-shot
        // migration. SQLite's `ALTER TABLE ADD COLUMN` is idempotent
        // when the column is absent and errors otherwise — we ignore
        // the "duplicate column" error to keep startup clean. New
        // databases pick up the column at CREATE time above.
        if let Err(e) = conn.execute(
            "ALTER TABLE outbox ADD COLUMN is_wire_bytes INTEGER NOT NULL DEFAULT 0",
            [],
        ) {
            // rusqlite returns a SqliteFailure with extended code
            // SQLITE_ERROR for "duplicate column name"; the message
            // contains "duplicate column". Any other ALTER failure
            // surfaces.
            let msg = format!("{}", e);
            if !msg.contains("duplicate column") {
                return Err(e.into());
            }
        }

        // F12 (audit) — outbox.peer_id at-rest hardening. Pre-F12
        // databases stored the recipient PeerId in the clear in
        // `outbox.peer_id`, leaking who-has-mail-queued to a disk-read
        // attacker even though the message body was encrypted. The
        // column now holds an HMAC tag (see `outbox_peer_tag`); re-tag
        // any rows left over from a pre-F12 build exactly once. Gated
        // on `PRAGMA user_version` so a normal startup — and a fresh
        // database, which has no rows anyway — skips the table scan.
        let schema_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if schema_version < 1 {
            let legacy_rows: Vec<(i64, Vec<u8>)> = {
                let mut stmt = conn.prepare("SELECT id, peer_id FROM outbox")?;
                let collected = stmt
                    .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                collected
            };
            // F18 (WP-S): re-tag + version bump in ONE transaction. Otherwise a
            // crash mid-loop leaves some rows re-tagged while user_version stays
            // 0, and the re-run would double-tag the already-tagged rows
            // (HMAC(HMAC(peer)) != HMAC(peer) → broken by-peer lookup).
            let tx = SchemaStep::begin(&conn)?;
            for (id, raw_peer) in legacy_rows {
                tx.execute(
                    "UPDATE outbox SET peer_id = ?1 WHERE id = ?2",
                    params![outbox_peer_tag(&dek, &raw_peer), id],
                )?;
            }
            tx.execute("PRAGMA user_version = 1", [])?;
            tx.commit()?;
        }

        // DHT-mailbox drops we have published on behalf of the local
        // user. Used to drive republish-before-Kad-TTL-expires and to
        // know when to stop republishing (recipient ACK or 7-day cap).
        //
        // `wire_ciphertext` is the serialized EncryptedPayload — the
        // exact bytes we put into the DHT record. It is **already**
        // confidential by construction (Double Ratchet output). We
        // additionally encrypt-at-rest with the DEK so a local-disk
        // attacker can't tie our published drops to recipients.
        //
        // `slot_id` is the Kad key derivation input — `floor(unix_ts /
        // SLOT_SECONDS)`. Recorded so we can recompute the Kad key for
        // republish.
        //
        // `acknowledged_at` is set when the recipient confirms receipt
        // (Phase 3 of the mailbox plan; see plans/phase4-mailbox.md).
        // Once set, we stop republishing this row.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS mailbox_drops (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_pid     BLOB NOT NULL,
                slot_id           INTEGER NOT NULL,
                wire_ciphertext   BLOB NOT NULL,
                created_at        INTEGER NOT NULL,
                last_published_at INTEGER NOT NULL,
                expires_at        INTEGER NOT NULL,
                acknowledged_at   INTEGER
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_drops_recipient ON mailbox_drops(recipient_pid)",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_drops_repub
             ON mailbox_drops(last_published_at)
             WHERE acknowledged_at IS NULL",
            [],
        )?;

        // Recipient-side state: last DHT slot we polled. Used to avoid
        // re-querying empty slots on every startup. Single-row table
        // (id=0 always).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS mailbox_poll_state (
                id              INTEGER PRIMARY KEY,
                last_slot_polled INTEGER NOT NULL
            )",
            [],
        )?;

        // Phase 1.A peer-exchange (PEX) cache. Every time we complete a
        // successful DM exchange with a peer, the (peer_id, observed
        // multiaddr) pair is upserted here. On node startup we read the
        // most-recently-good N entries and seed the dial loop with them
        // BEFORE falling back to the shipped default bootstraps — so a
        // returning user reconnects to peers they already know without
        // depending on the public bootstrap network being reachable.
        //
        // Schema is intentionally minimal: no encryption (peer_id +
        // observed multiaddr aren't more sensitive than what an on-path
        // observer can already see), no source-attribution, no quality
        // score. LRU eviction by `last_good_at` keeps the table bounded
        // — see `peer_cache_trim` for the cap.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS peer_cache (
                peer_id        BLOB PRIMARY KEY,
                multiaddr      TEXT NOT NULL,
                last_good_at   INTEGER NOT NULL,
                -- F29 (WP-N): provenance so only OUTBOUND dials to a VETTED seed
                -- are re-served as bootstrap candidates (eclipse resistance).
                source         TEXT NOT NULL DEFAULT 'legacy',
                dial_direction TEXT NOT NULL DEFAULT 'unknown',
                subnet24       TEXT
            )",
            [],
        )?;
        // F29 migration for pre-WP-N DBs: add the provenance columns if absent.
        // Idempotent via duplicate-column-swallow (no user_version bump needed —
        // ADD COLUMN with DEFAULT is a pure schema op, no row backfill).
        for col in [
            "source TEXT NOT NULL DEFAULT 'legacy'",
            "dial_direction TEXT NOT NULL DEFAULT 'unknown'",
            "subnet24 TEXT",
        ] {
            if let Err(e) = conn.execute(&format!("ALTER TABLE peer_cache ADD COLUMN {col}"), []) {
                if !e.to_string().contains("duplicate column") {
                    return Err(e.into());
                }
            }
        }
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_peer_cache_recent
             ON peer_cache(last_good_at DESC)",
            [],
        )?;

        // Phase 5 group chats. Five tables: `groups` and
        // `group_members` are public metadata (member PeerIds in clear
        // — same trade-off as `messages.sender/recipient`, query-
        // efficiency over metadata privacy). `my_sender_keys` and
        // `their_sender_keys` carry Megolm chain state and are AEAD-
        // wrapped at rest under the DEK exactly like
        // `ratchet_sessions.state_blob`. `group_messages` carries the
        // decrypted plaintext for the user's local conversation view,
        // also AEAD-wrapped.
        //
        // The schema is deliberately separate from the DM `messages`
        // table — group-message rows have a group_id and no recipient
        // PeerId in the DM sense (the recipient is the group itself,
        // and every member has their own local copy).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS groups (
                group_id    BLOB PRIMARY KEY,
                name        TEXT NOT NULL,
                founder_pid BLOB NOT NULL,
                epoch       INTEGER NOT NULL,
                created_at  INTEGER NOT NULL
            )",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS group_members (
                group_id  BLOB NOT NULL,
                peer_id   BLOB NOT NULL,
                joined_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, peer_id)
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_group_members_gid ON group_members(group_id)",
            [],
        )?;

        // My own per-group sender chain. One row per group I belong to.
        // `state_blob` is the AEAD-wrapped JSON of `crypto::megolm::
        // SenderChain` (chain_key + index + ed25519 signing key).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS my_sender_keys (
                group_id   BLOB PRIMARY KEY,
                state_blob BLOB NOT NULL,
                updated_at INTEGER NOT NULL
            )",
            [],
        )?;

        // Per-(group, member) sender chain that *they* are sending
        // from. One row per other member of each of my groups.
        // `state_blob` is the AEAD-wrapped JSON of
        // `crypto::megolm::ReceiverChain` (chain_key + next-index +
        // their ed25519 verify key + bounded skipped-keys cache, all
        // in one blob — mirrors the DR ratchet pattern of carrying its
        // own skipped queue inside the session blob).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS their_sender_keys (
                group_id   BLOB NOT NULL,
                peer_id    BLOB NOT NULL,
                state_blob BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, peer_id)
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_their_sender_keys_gid
             ON their_sender_keys(group_id)",
            [],
        )?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS group_messages (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id   BLOB NOT NULL,
                sender     BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                timestamp  INTEGER NOT NULL,
                ttl        INTEGER NOT NULL
            )",
            [],
        )?;
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_group_messages_gid_ts
             ON group_messages(group_id, timestamp)",
            [],
        )?;

        // F21/F22 (WP-G): replay watermark for peers' group sender chains.
        // Records the highest `(epoch, gen)` AND the chain identity `verify_pub`
        // we have installed per (group, peer). A SenderKeyDistribution that
        // rewinds the chain or replays an old bundle is rejected (gen <= stored
        // on the SAME verify_pub) while a genuine rotation (NEW verify_pub) is
        // accepted. Holds only integers + public verify keys — NO secret
        // material — so it is NOT routed through encrypt_at_rest.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS their_sender_watermarks (
                group_id   BLOB NOT NULL,
                peer_id    BLOB NOT NULL,
                epoch      INTEGER NOT NULL,
                gen        INTEGER NOT NULL,
                verify_pub BLOB NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (group_id, peer_id)
            )",
            [],
        )?;
        // F23 (WP-G): highest Leave epoch applied per (group, member), so a
        // captured signed Leave cannot be replayed to evict a member who has
        // since been re-added.
        conn.execute(
            "CREATE TABLE IF NOT EXISTS group_leave_watermark (
                group_id    BLOB NOT NULL,
                member_pid  BLOB NOT NULL,
                leave_epoch INTEGER NOT NULL,
                applied_at  INTEGER NOT NULL,
                PRIMARY KEY (group_id, member_pid)
            )",
            [],
        )?;

        // F21/F22/F23 (WP-G) one-time backfill (user_version 1 -> 2). Seed a
        // floor watermark for every pre-existing their_sender_keys row so a
        // legacy chain accepts the next genuine bundle: floor (epoch=0, gen=0,
        // empty verify_pub) == "no known chain identity yet -> accept-and-seed".
        // INSERT OR IGNORE makes a crash-retry a no-op. Placed AFTER the group
        // tables exist (their_sender_keys is the SELECT source); the DDL above is
        // created unconditionally, and the version bump rides in ONE transaction
        // with the backfill for atomicity (the F18 lesson).
        let wm_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if wm_version < 2 {
            let tx = SchemaStep::begin(&conn)?;
            tx.execute(
                "INSERT OR IGNORE INTO their_sender_watermarks
                     (group_id, peer_id, epoch, gen, verify_pub, updated_at)
                 SELECT group_id, peer_id, 0, 0, X'', ?1 FROM their_sender_keys",
                params![chrono_time()],
            )?;
            tx.execute("PRAGMA user_version = 2", [])?;
            tx.commit()?;
        }

        // F14 (WP-K): single-row DEK-generation fingerprint. Seeded + checked at
        // open time by `check_dek_fingerprint` (no user_version bump — idempotent
        // DDL; the tag is runtime-managed, not backfilled).
        conn.execute(
            "CREATE TABLE IF NOT EXISTS dek_fingerprint (
                id  INTEGER PRIMARY KEY CHECK (id = 0),
                tag BLOB NOT NULL
            )",
            [],
        )?;

        // Create indexes
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_recipient ON messages(recipient)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_timestamp ON messages(timestamp)",
            [],
        )?;

        let store = Self { conn, dek };
        // F14 (WP-K): refuse to open under a wrong DEK generation (rather than
        // silently failing to decrypt every row and dropping history); seed the
        // fingerprint on a fresh/legacy DB only after a trial-decrypt proves the
        // DEK is right.
        store.check_dek_fingerprint(dek_source)?;
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version < 3 {
            let tx = SchemaStep::begin(&store.conn)?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS dm_receipts (
                    receipt_tag BLOB PRIMARY KEY NOT NULL,
                    expires_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_dm_receipts_expiry ON dm_receipts(expires_at);
                PRAGMA user_version = 3;",
            )?;
            tx.commit()?;
        }
        store.migrate_delivery_state()?;
        store.migrate_group_delivery()?;
        store.migrate_group_dependencies()?;
        store.migrate_session_recovery()?;
        store.migrate_prekey_rotation()?;
        store.migrate_pq_policy()?;
        store.migrate_mailbox_v2()?;
        store.migrate_voice()?;
        store.migrate_local_profile()?;
        store.conn.execute_batch("COMMIT")?;
        Ok(store)
    }

    /// Recheck before seeding; SQL errors must never look like an absent tag.
    fn check_dek_fingerprint(&self, source: crate::crypto::keyring::DekSource) -> Result<()> {
        self.validate_existing_dek(source)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO dek_fingerprint (id, tag) VALUES (0, ?1)",
            params![dek_fingerprint_tag(&self.dek)],
        )?;
        Ok(())
    }

    /// Encrypt a blob for at-rest storage. Used for both ratchet session
    /// state and message content. Output layout:
    ///   [version: u8] [nonce: 12 bytes] [ciphertext + 16-byte tag]
    fn encrypt_at_rest(&self, plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.dek[..]));
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce[..]),
                Payload {
                    msg: plaintext,
                    aad: &[],
                },
            )
            .expect("ChaCha20-Poly1305 encryption is infallible for valid keys");

        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(AT_REST_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Inverse of [`Self::encrypt_at_rest`]. Returns Err for unknown
    /// version, malformed length, or AEAD verification failure (which
    /// usually means the DEK changed).
    fn decrypt_at_rest(&self, blob: &[u8]) -> Result<Vec<u8>> {
        let Some((&version, rest)) = blob.split_first() else {
            return Err(anyhow!("empty at-rest blob"));
        };
        if version != AT_REST_VERSION {
            return Err(anyhow!(
                "unknown at-rest blob version {} (expected {})",
                version,
                AT_REST_VERSION
            ));
        }
        if rest.len() < NONCE_LEN + 16 {
            return Err(anyhow!("at-rest blob too short ({} bytes)", rest.len()));
        }
        let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.dek[..]));
        cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &[],
                },
            )
            .map_err(|_| anyhow!("AEAD failed — DEK rotated or blob tampered"))
    }

    /// Persist a message. The `content` argument is the plaintext on
    /// this device's local view of the conversation; this function
    /// AEAD-encrypts it under the per-profile DEK before writing.
    ///
    /// Sender / recipient PeerId bytes stay in the clear so we can still
    /// query "messages from peer X" without expensive scan-and-decrypt.
    /// Those are who-talks-to-whom metadata, an acceptable trade-off for
    /// query efficiency; full metadata privacy is a Phase 4 concern.
    pub fn store_message(
        &self,
        sender: &[u8],
        recipient: &[u8],
        content: &[u8],
        ttl_secs: i64,
    ) -> Result<i64> {
        let timestamp = chrono_time();
        let encrypted = self.encrypt_at_rest(content);

        self.conn.execute(
            "INSERT INTO messages (sender, recipient, ciphertext, timestamp, ttl)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![sender, recipient, encrypted, timestamp, ttl_secs],
        )?;
        // `execute` returns affected-rows count, not the new primary key.
        // For an `INTEGER PRIMARY KEY AUTOINCREMENT` column SQLite gives
        // us the rowid via `last_insert_rowid`.
        Ok(self.conn.last_insert_rowid())
    }

    /// Durable user intent and local history are one commit, including when
    /// the peer is online but its prekey has not arrived yet.
    pub fn queue_dm(
        &self,
        sender: &[u8],
        recipient: &[u8],
        content: &[u8],
        ttl: i64,
    ) -> Result<i64> {
        anyhow::ensure!(ttl > 0, "DM TTL must be positive");
        let now = chrono_time();
        let history = self.encrypt_at_rest(content);
        let pending = self.encrypt_at_rest(content);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO messages (sender, recipient, ciphertext, timestamp, ttl) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![sender, recipient, history, now, ttl],
        )?;
        let history_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO outbox (peer_id, ciphertext, created_at, ttl, is_wire_bytes) VALUES (?1, ?2, ?3, ?4, 0)",
            params![outbox_peer_tag(&self.dek, recipient), pending, now, ttl],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO dm_deliveries(outbox_id, history_id, state, expires_at)
             VALUES (?1, ?2, 'queued', ?3)",
            params![
                id,
                history_id,
                now.checked_add(ttl)
                    .ok_or_else(|| anyhow!("DM expiry overflow"))?
            ],
        )?;
        tx.execute(
            "INSERT INTO contacts (peer_id, public_key, alias, created_at) VALUES (?1, ?1, NULL, ?2)
             ON CONFLICT(peer_id) DO NOTHING",
            params![recipient, now],
        )?;
        tx.commit()?;
        Ok(id)
    }

    /// Replace plaintext intent with its immutable wire bytes and advance the
    /// ratchet in the SAME transaction. No network I/O may precede this commit.
    pub fn prepare_outbox_dm(&self, id: i64, peer: &[u8], wire: &[u8], state: &[u8]) -> Result<()> {
        let wire_blob = self.encrypt_at_rest(wire);
        let tx = self.conn.unchecked_transaction()?;
        let changed = tx.execute(
            "UPDATE outbox SET ciphertext = ?1, is_wire_bytes = 1, establishment_suite=?5
             WHERE id = ?2 AND peer_id = ?3 AND is_wire_bytes = 0 AND created_at + ttl > ?4",
            params![
                wire_blob,
                id,
                outbox_peer_tag(&self.dek, peer),
                chrono_time(),
                self.outbox_suite_record(id, wire, state)?
            ],
        )?;
        anyhow::ensure!(
            changed == 1,
            "outbox intent missing, expired, or already prepared"
        );
        self.save_session_in(&tx, peer, state)?;
        if crate::protocol::voice::open_wire(wire)
            .is_ok_and(|(_, payload)| payload.x3dh_eph.is_some())
        {
            tx.execute(
                "INSERT INTO group_bootstrap_lane(peer_tag,outbox_id,ready) VALUES(?1,?2,0)
                ON CONFLICT(peer_tag) DO UPDATE SET outbox_id=excluded.outbox_id,ready=0",
                params![outbox_peer_tag(&self.dek, peer), id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn outbox_expires_at(&self, id: i64) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT created_at + ttl FROM outbox WHERE id = ?1",
            [id],
            |r| r.get(0),
        )?)
    }

    /// Receipt identity binds both peers and the complete canonical encrypted
    /// payload. HMAC hides the association with observed ciphertext on disk.
    fn dm_receipt_tag(&self, sender: &[u8], recipient: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(&self.dek).expect("HMAC key");
        mac.update(b"ME55-inbox-receipt-v1");
        for field in [sender, recipient, payload] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        mac.finalize().into_bytes().to_vec()
    }

    pub fn has_dm_receipt(&self, sender: &[u8], recipient: &[u8], payload: &[u8]) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM dm_receipts WHERE receipt_tag = ?1)",
            params![self.dm_receipt_tag(sender, recipient, payload)],
            |r| r.get(0),
        )?)
    }

    /// Atomically commit the authenticated DM, replay receipt, ratchet state,
    /// and optional first-message OTPK consumption. `state=None` is only the
    /// simultaneous-init winner's throwaway responder: keep its winning state.
    /// Returns false for a previously committed receipt, without changing state.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_received_dm(
        &self,
        sender: &[u8],
        recipient: &[u8],
        payload: &[u8],
        content: &[u8],
        state: Option<&[u8]>,
        otpk_id: Option<i64>,
        expires_at: i64,
    ) -> Result<bool> {
        self.commit_received_dm_state(
            sender,
            recipient,
            payload,
            content,
            state.map(session_recovery::ReceiveState::Active),
            otpk_id,
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_received_dm_state(
        &self,
        sender: &[u8],
        recipient: &[u8],
        payload: &[u8],
        content: &[u8],
        state: Option<session_recovery::ReceiveState<'_>>,
        otpk_id: Option<i64>,
        expires_at: i64,
    ) -> Result<bool> {
        let now = chrono_time();
        anyhow::ensure!(expires_at > now, "received DM expired before commit");
        let tag = self.dm_receipt_tag(sender, recipient, payload);
        let content_blob = self.encrypt_at_rest(content);
        let tx = self.conn.unchecked_transaction()?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO dm_receipts (receipt_tag, expires_at) VALUES (?1, ?2)",
            params![tag, expires_at],
        )?;
        if inserted == 0 {
            return Ok(false);
        }
        if let Some(state) = state {
            self.save_receive_state_in(&tx, sender, state, expires_at)?;
        }
        tx.execute(
            "INSERT INTO messages (sender, recipient, ciphertext, timestamp, ttl) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![sender, recipient, content_blob, now, expires_at.saturating_sub(now)],
        )?;
        if let Some(id) = otpk_id {
            let consumed = tx.execute(
                "DELETE FROM my_otpks WHERE id = ?1 AND consumed_at IS NULL",
                [id],
            )?;
            anyhow::ensure!(
                consumed == 1,
                "OTPK already consumed or missing during DM commit"
            );
        }
        tx.execute(
            "INSERT INTO contacts (peer_id, public_key, alias, created_at) VALUES (?1, ?1, NULL, ?2)
             ON CONFLICT(peer_id) DO NOTHING",
            params![sender, now],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Get messages for a recipient. The `ciphertext` field in the
    /// returned [`StoredMessage`]s contains decrypted plaintext.
    /// Rows whose blob fails to decrypt (DEK rotation, corruption) are
    /// **skipped silently** — we don't return errors here because the
    /// alternative is a single bad row blocking all history.
    pub fn get_messages(&self, recipient: &[u8]) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, sender, recipient, ciphertext, timestamp, ttl
             FROM messages
             WHERE recipient = ?1
             ORDER BY timestamp ASC",
        )?;

        let messages = stmt
            .query_map(params![recipient], |row| {
                Ok(StoredMessage {
                    id: row.get(0)?,
                    sender: row.get(1)?,
                    recipient: row.get(2)?,
                    ciphertext: row.get(3)?,
                    timestamp: row.get(4)?,
                    ttl: row.get(5)?,
                })
            })?
            .filter_map(|r| r.ok())
            .filter_map(|m| self.decrypt_message_row(m))
            .collect();

        Ok(messages)
    }

    /// Delete expired messages
    pub fn cleanup_expired(&self) -> Result<usize> {
        let now = chrono_time();
        // Keep receipts past the envelope expiry to allow clock skew/retries;
        // history deletion alone must never make an old ciphertext new again.
        self.conn.execute(
            "DELETE FROM dm_receipts WHERE expires_at < ?1",
            [now - 24 * 3600],
        )?;
        self.conn.execute(
            "DELETE FROM group_messages WHERE timestamp + ttl <= ?1",
            [now],
        )?;
        self.voice_cleanup(now)?;

        let deleted = self.conn.execute(
            "DELETE FROM messages WHERE timestamp + ttl < ?1",
            params![now],
        )?;

        info!("Cleaned up {} expired messages", deleted);

        Ok(deleted)
    }

    /// Add a contact
    pub fn add_contact(
        &self,
        peer_id: &[u8],
        public_key: &[u8],
        alias: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO contacts (peer_id, public_key, alias, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![peer_id, public_key, alias, chrono_time()],
        )?;

        Ok(())
    }

    /// Delete a contact and its conversation history.
    ///
    /// Removes the `contacts` row plus every `messages` row where this
    /// peer is the sender or recipient, so a deleted contact leaves no
    /// history rows behind. This does not recall messages already queued for
    /// delivery locally or stored by a remote keeper; the UI explains that
    /// before confirmation. Queue and cryptographic state are separate.
    /// `peer_id` is the same `PeerId::to_bytes()` encoding used by
    /// [`Self::add_contact`] and the `messages.sender`/`recipient`
    /// columns. The persisted ratchet session and prekey cache are left
    /// intact (see the `DeleteContact` handler for the rationale).
    pub fn delete_contact(&self, peer_id: &[u8]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx
            .execute("DELETE FROM contacts WHERE peer_id = ?1", params![peer_id])?;
        self.voice_delete_chat_in(&tx, peer_id)?;
        self.forget_verified_in(&tx, peer_id)?;
        tx.execute(
            "DELETE FROM messages WHERE sender = ?1 OR recipient = ?1",
            params![peer_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Get all contacts
    pub fn get_contacts(&self) -> Result<Vec<ContactRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_id, public_key, alias FROM contacts ORDER BY alias")?;

        let contacts = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(contacts)
    }

    /// Get recent messages (for history). Returns plaintext content;
    /// rows that fail to decrypt are skipped (logged at warn).
    pub fn get_recent_messages(&self, limit: usize) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, sender, recipient, ciphertext, timestamp, ttl
             FROM messages
             ORDER BY timestamp DESC
             LIMIT ?1",
        )?;

        let messages = stmt
            .query_map(params![limit as i64], |row| {
                Ok(StoredMessage {
                    id: row.get(0)?,
                    sender: row.get(1)?,
                    recipient: row.get(2)?,
                    ciphertext: row.get(3)?,
                    timestamp: row.get(4)?,
                    ttl: row.get(5)?,
                })
            })?
            .filter_map(|r| r.ok())
            .filter_map(|m| self.decrypt_message_row(m))
            .collect();

        Ok(messages)
    }

    /// Cache a verified prekey for a peer. Overwrites any previous entry —
    /// peers rotate prekeys, and the most recently verified one wins.
    ///
    /// Caller is responsible for verifying the Ed25519 signature against
    /// the peer's identity key BEFORE calling this. The store does not
    /// re-verify; the column exists for forensic / re-export purposes.
    pub fn save_prekey(
        &self,
        peer_id: &[u8],
        x25519_pub: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<()> {
        // Preserve any existing ml_kem_ek when overwriting the X25519
        // half — UPSERT semantics, not full REPLACE, so a pre-existing
        // PQ prekey doesn't get nulled out by a routine X25519 refresh.
        self.conn.execute(
            "INSERT INTO prekeys_seen
                 (peer_id, x25519_pub, signature, fetched_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(peer_id) DO UPDATE SET
                 x25519_pub = excluded.x25519_pub,
                 signature  = excluded.signature,
                 fetched_at = excluded.fetched_at",
            params![peer_id, &x25519_pub[..], &signature[..], chrono_time()],
        )?;
        Ok(())
    }

    /// Phase 2.B. Upsert the verified ML-KEM-768 encapsulation key for
    /// a peer. Caller must verify the Ed25519 signature over `ek` against
    /// the peer's identity key BEFORE invoking this. The row's x25519
    /// half must already exist (created via [`Self::save_prekey`]);
    /// otherwise this is a no-op so we don't accidentally create a row
    /// that's PQ-only without classical fallback.
    pub fn save_pq_prekey(&self, peer_id: &[u8], ml_kem_ek: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE prekeys_seen
                SET ml_kem_ek = ?2
              WHERE peer_id = ?1",
            params![peer_id, ml_kem_ek],
        )?;
        Ok(())
    }

    /// Phase 2.B. Load the cached ML-KEM-768 encapsulation key for a
    /// peer, if any was previously verified and stored.
    pub fn load_pq_prekey(&self, peer_id: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT ml_kem_ek FROM prekeys_seen WHERE peer_id = ?1")?;
        let mut rows = stmt.query(params![peer_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let ek_opt: Option<Vec<u8>> = row.get(0)?;
        Ok(ek_opt)
    }

    /// Persist (or update) the ratchet session for `peer_id`.
    /// `state_plaintext` is the serialized session JSON; this function
    /// AEAD-encrypts it with the per-profile DEK before writing.
    /// Callers should invoke this after every successful encrypt or
    /// decrypt so a crash doesn't wedge the chain.
    pub fn save_session(&self, peer_id: &[u8], state_plaintext: &[u8]) -> Result<()> {
        // Group application already owns a transaction on this connection.
        if !self.conn.is_autocommit() {
            return self.save_session_in(&self.conn, peer_id, state_plaintext);
        }
        let tx = self.conn.unchecked_transaction()?;
        self.save_session_in(&tx, peer_id, state_plaintext)?;
        tx.commit()?;
        Ok(())
    }

    /// Delete the persisted ratchet session for `peer_id`, if any.
    /// Used when a session must be abandoned and replaced (the
    /// simultaneous-initiation collision resolver drops the losing
    /// session so a later `load_session` can't resurrect it). Deleting a
    /// non-existent row is a no-op success.
    pub fn delete_session(&self, peer_id: &[u8]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM ratchet_sessions WHERE peer_id = ?1",
            params![peer_id],
        )?;
        Ok(())
    }

    /// Load and decrypt the ratchet session JSON for `peer_id`, if any.
    /// Returns `Ok(None)` for an unknown peer; `Err` if a row exists but
    /// cannot be decrypted (DEK rotated, file tampered, format changed).
    pub fn load_session(&self, peer_id: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT state_blob FROM ratchet_sessions WHERE peer_id = ?1")?;
        let mut rows = stmt.query(params![peer_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let blob: Vec<u8> = row.get(0)?;
        let plaintext = self.decrypt_at_rest(&blob)?;
        Ok(Some(plaintext))
    }

    /// F36 (WP-S): every persisted ratchet-session peer_id. The mailbox poll
    /// loop enumerates these (not just the in-memory `self.sessions`) so an
    /// idle session evicted from memory still has its session-keyed DHT slots
    /// polled for inbound — otherwise eviction would silently drop offline
    /// messages for exactly the idle peers eviction targets.
    pub fn all_session_peer_ids(&self) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare("SELECT peer_id FROM ratchet_sessions")?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// F36 (WP-S): peer_ids of sessions whose on-disk `updated_at` is older
    /// than `older_than_unix`. Because every ratchet mutation persists
    /// (F16/F32), `updated_at` is a truthful last-activity clock, so an entry
    /// here is genuinely idle and safe to evict from the in-memory map (the
    /// authoritative state stays on disk and restores on next use).
    pub fn idle_session_peer_ids(&self, older_than_unix: i64) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT peer_id FROM ratchet_sessions WHERE updated_at < ?1")?;
        let rows = stmt
            .query_map(params![older_than_unix], |row| row.get::<_, Vec<u8>>(0))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Insert a fresh one-time prekey owned by us. The private bytes
    /// are AEAD-encrypted at rest under the DEK; the public bytes and
    /// signature are stored plain (they are inherently public).
    pub fn add_my_otpk(
        &self,
        priv_bytes: &[u8; 32],
        pub_bytes: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<i64> {
        let enc_priv = self.encrypt_at_rest(priv_bytes);
        self.conn.execute(
            "INSERT INTO my_otpks (x25519_priv, x25519_pub, signature, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![enc_priv, &pub_bytes[..], &signature[..], chrono_time()],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Insert many fresh one-time prekeys, all of them or none. One commit: the
    /// first start makes a hundred, and a commit each took minutes on a slow disk.
    pub fn add_my_otpks(&self, keys: &[([u8; 32], [u8; 32], [u8; 64])]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for (private, public, signature) in keys {
            self.add_my_otpk(private, public, signature)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Count OTPKs still available to hand out — never served to any
    /// initiator. Drives `P2PNode::replenish_otpk_pool`.
    pub fn unused_otpk_count(&self) -> Result<i64> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM my_otpks WHERE served_at IS NULL",
            [],
            |row| row.get(0),
        )?;
        Ok(n)
    }

    /// Atomically pop the oldest never-served OTPK and mark it served.
    /// Returns `(id, public_bytes, signature)`. The private bytes stay
    /// in the row — `load_otpk_private(id)` retrieves them when the
    /// initiator's first message lands, and `mark_otpk_consumed(id)`
    /// retires the row only then.
    ///
    /// Marking served at pop time (rather than after the responder
    /// confirms) is the conservative choice: a single OTPK is never
    /// served to two different initiator handshakes, even under
    /// concurrent prekey-fetch races. The cost is wasted OTPKs when an
    /// initiator fetches but never sends — pool size compensates.
    pub fn pop_unused_otpk(&self) -> Result<Option<(i64, [u8; 32], [u8; 64])>> {
        let now = chrono_time();
        self.cleanup_expired_otpks(now)?;
        // Single round-trip: pick the oldest never-served row, return
        // its public+signature, mark it served. UPDATE ... RETURNING is
        // a sqlite 3.35+ feature; bundled rusqlite ships current sqlite.
        let mut stmt = self.conn.prepare(
            "UPDATE my_otpks
                SET served_at = ?1
              WHERE id = (
                    SELECT id FROM my_otpks
                     WHERE served_at IS NULL
                     ORDER BY id ASC
                     LIMIT 1
              ) AND (SELECT COUNT(*) FROM my_otpks WHERE served_at IS NOT NULL AND consumed_at IS NULL) < ?2
              RETURNING id, x25519_pub, signature",
        )?;
        let row = stmt.query_row(params![now, otpk_limits::MAX_SERVED_OTPKS], |row| {
            let id: i64 = row.get(0)?;
            let pub_vec: Vec<u8> = row.get(1)?;
            let sig_vec: Vec<u8> = row.get(2)?;
            Ok((id, pub_vec, sig_vec))
        });

        match row {
            Ok((id, pub_vec, sig_vec)) => {
                let Ok(pub_arr): Result<[u8; 32], _> = pub_vec.try_into() else {
                    return Err(anyhow!("OTPK row {} has malformed pubkey", id));
                };
                let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
                    return Err(anyhow!("OTPK row {} has malformed signature", id));
                };
                Ok(Some((id, pub_arr, sig_arr)))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Load and decrypt the private bytes for the OTPK with the given id.
    /// Returns `None` if the id is unknown OR if the row is already spent
    /// (`consumed_at` set) — the audit's F3 finding.
    ///
    /// The gate is `consumed_at IS NULL`, NOT `served_at IS NULL`: a
    /// served-but-not-yet-spent OTPK MUST still load, because completing
    /// the responder X3DH for the initiator's first message is exactly
    /// what `served_at` was set in anticipation of. Gating on the spent
    /// state defends against a replay of that first message — the replay
    /// would otherwise re-derive the same SK and a fresh
    /// `RatchetState::new_responder` would overwrite in-memory chain
    /// progress on this peer.
    pub fn load_otpk_private(&self, id: i64) -> Result<Option<[u8; 32]>> {
        let row = self.conn.query_row(
            "SELECT x25519_priv FROM my_otpks WHERE id = ?1 AND consumed_at IS NULL",
            params![id],
            |row| row.get::<_, Vec<u8>>(0),
        );
        let enc_priv = match row {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let plain = self.decrypt_at_rest(&enc_priv)?;
        let arr: [u8; 32] = plain
            .try_into()
            .map_err(|_| anyhow!("OTPK private has unexpected length"))?;
        Ok(Some(arr))
    }

    /// Mark an OTPK spent after a successful responder first-decrypt.
    /// This is the replay gate: once `consumed_at` is set,
    /// `load_otpk_private` refuses the key, so a replayed first message
    /// can no longer re-bootstrap a responder session. Distinct from
    /// `delete_otpk` (physical GC) — keeping the consumed marker means a
    /// replay stays rejected even if the row outlives a failed delete.
    pub fn mark_otpk_consumed(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE my_otpks SET consumed_at = ?1 WHERE id = ?2",
            params![chrono_time(), id],
        )?;
        Ok(())
    }

    /// Permanently delete an OTPK row — pure GC after `mark_otpk_consumed`.
    /// Optional: keeps the table small. Not strictly required — the
    /// `consumed_at` marker already blocks re-load and `served_at` blocks
    /// re-pop, so a row that survives a failed delete is still safe.
    pub fn delete_otpk(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM my_otpks WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Queue a plaintext message for later delivery to `peer_id`. The
    /// content is AEAD-encrypted before persisting. Returns the row id.
    /// Used on the "no session yet" offline path where we can't ratchet-
    /// encrypt up front; `drain_outbox_for` will re-feed the plaintext
    /// through `try_send_or_queue` and encrypt then.
    pub fn outbox_add(&self, peer_id: &[u8], plaintext: &[u8], ttl_secs: i64) -> Result<i64> {
        let enc = self.encrypt_at_rest(plaintext);
        self.conn.execute(
            "INSERT INTO outbox (peer_id, ciphertext, created_at, ttl, is_wire_bytes)
             VALUES (?1, ?2, ?3, ?4, 0)",
            params![
                outbox_peer_tag(&self.dek, peer_id),
                enc,
                chrono_time(),
                ttl_secs
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Phase 5 mailbox encrypt-once: queue an ALREADY-encrypted
    /// `ProtocolMessage` (wire bytes that would have gone over the
    /// live `request-response` channel) for later delivery to
    /// `peer_id`. The wire bytes are AEAD-encrypted again at rest under
    /// the local DEK. `drain_outbox_for` sends these bytes directly
    /// via `request_response::send_request` without re-encrypting,
    /// guaranteeing that the recipient sees identical ciphertext for
    /// the direct-delivery and mailbox-fetch paths.
    pub fn outbox_add_wire(&self, peer_id: &[u8], wire_bytes: &[u8], ttl_secs: i64) -> Result<i64> {
        let enc = self.encrypt_at_rest(wire_bytes);
        self.conn.execute(
            "INSERT INTO outbox (peer_id, ciphertext, created_at, ttl, is_wire_bytes)
             VALUES (?1, ?2, ?3, ?4, 1)",
            params![
                outbox_peer_tag(&self.dek, peer_id),
                enc,
                chrono_time(),
                ttl_secs
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Return all unsent outbox entries for `peer_id`, oldest first.
    /// Each entry is `(row_id, content, is_wire_bytes)`:
    /// - `is_wire_bytes = false` → `content` is plaintext; the caller
    ///   should re-feed it through the normal encrypt path.
    /// - `is_wire_bytes = true` → `content` is the encrypted
    ///   `ProtocolMessage` wire bytes; the caller should send them
    ///   directly without re-encrypting.
    /// Caller must `outbox_delete` after successful delivery in either
    /// case. Rows whose at-rest blob fails to decrypt are skipped
    /// (logged at warn).
    pub fn outbox_get_for(&self, peer_id: &[u8]) -> Result<Vec<(i64, Vec<u8>, bool)>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, ciphertext, is_wire_bytes
             FROM outbox WHERE peer_id = ?1 AND created_at + ttl > ?2 AND kind < 3 ORDER BY id ASC",
        )?;
        let rows: Vec<(i64, Vec<u8>, bool)> = stmt
            .query_map(
                params![outbox_peer_tag(&self.dek, peer_id), chrono_time()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)? != 0,
                    ))
                },
            )?
            .filter_map(|r| r.ok())
            .filter_map(|(id, enc, is_wire)| match self.decrypt_at_rest(&enc) {
                Ok(content) => Some((id, content, is_wire)),
                Err(e) => {
                    tracing::warn!("Skipping outbox row id={}: {}", id, e);
                    None
                }
            })
            .collect();
        Ok(rows)
    }

    /// Delete a single outbox row after successful delivery.
    pub fn outbox_delete(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM outbox WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Drop outbox entries whose `created_at + ttl < now`. Called from
    /// the same hourly tick that prunes expired stored messages.
    pub fn outbox_cleanup_expired(&self) -> Result<usize> {
        let now = chrono_time();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE dm_deliveries SET state = 'expired', error_code = NULL, next_attempt_at = 0
             WHERE expires_at <= ?1 AND state != 'acknowledged'",
            [now],
        )?;
        let deleted = tx.execute(
            "DELETE FROM outbox WHERE created_at + ttl <= ?1",
            params![now],
        )?;
        tx.execute(
            "DELETE FROM dm_deliveries WHERE NOT EXISTS(SELECT 1 FROM outbox WHERE id = outbox_id)
             AND NOT EXISTS(SELECT 1 FROM messages WHERE id = dm_deliveries.history_id)
             AND NOT EXISTS(SELECT 1 FROM group_fanout f JOIN group_messages m ON m.id = f.history_id
                            WHERE f.outbox_id = dm_deliveries.outbox_id)", [],
        )?;
        tx.execute(
            "DELETE FROM group_fanout WHERE NOT EXISTS(SELECT 1 FROM outbox WHERE id = outbox_id)
             AND NOT EXISTS(SELECT 1 FROM dm_deliveries WHERE outbox_id = group_fanout.outbox_id)",
            [],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    // ============================================================
    // DHT mailbox — scaffolding (Phase 2 of the mailbox plan wires
    // these into the network layer). See plans/phase4-mailbox.md.
    // ============================================================

    /// Record that we have published a mailbox drop for `recipient` at
    /// `slot_id`. `wire_ciphertext` is the serialized EncryptedPayload
    /// — i.e. the bytes that went into the DHT record. We additionally
    /// AEAD-encrypt at rest under the DEK.
    pub fn mailbox_drop_record(
        &self,
        recipient: &[u8],
        slot_id: i64,
        wire_ciphertext: &[u8],
        expires_at: i64,
    ) -> Result<i64> {
        let enc = self.encrypt_at_rest(wire_ciphertext);
        let now = chrono_time();
        self.conn.execute(
            "INSERT INTO mailbox_drops
                 (recipient_pid, slot_id, wire_ciphertext,
                  created_at, last_published_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
            params![recipient, slot_id, enc, now, expires_at],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Update the `last_published_at` timestamp for a row after a
    /// successful republish to the DHT. Called by the republish tick.
    pub fn mailbox_drop_touch(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE mailbox_drops SET last_published_at = ?1 WHERE id = ?2",
            params![chrono_time(), id],
        )?;
        Ok(())
    }

    /// Mark a drop as acknowledged (recipient confirmed receipt).
    /// Republish loop will skip ACK'd rows.
    pub fn mailbox_drop_ack(&self, id: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE mailbox_drops SET acknowledged_at = ?1 WHERE id = ?2",
            params![chrono_time(), id],
        )?;
        Ok(())
    }

    /// F24 (WP-S): look up one drop by row id, returning
    /// `(recipient_pid, slot_id, wire_ciphertext)` with the ciphertext
    /// decrypted at rest. The sender uses this to recompute the per-drop
    /// discriminator and verify a recipient-signed ACK token before it
    /// stops republishing — so an unauthenticated or cross-drop ACK can no
    /// longer suppress delivery. `None` if the row no longer exists (already
    /// cleaned up), which the caller treats as "do not ACK".
    pub fn mailbox_drop_by_id(&self, id: i64) -> Result<Option<(Vec<u8>, i64, Vec<u8>)>> {
        let row = self.conn.query_row(
            "SELECT recipient_pid, slot_id, wire_ciphertext FROM mailbox_drops WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        );
        match row {
            Ok((recipient, slot, enc)) => {
                let plain = self.decrypt_at_rest(&enc)?;
                Ok(Some((recipient, slot, plain)))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Return drops that need republishing — unacked AND last published
    /// more than `republish_after_secs` ago AND not yet expired.
    /// Each entry is `(id, recipient_pid, slot_id, wire_ciphertext)`.
    pub fn mailbox_drops_due_for_republish(
        &self,
        republish_after_secs: i64,
    ) -> Result<Vec<(i64, Vec<u8>, i64, Vec<u8>)>> {
        let now = chrono_time();
        let threshold = now - republish_after_secs;
        let mut stmt = self.conn.prepare(
            "SELECT id, recipient_pid, slot_id, wire_ciphertext
             FROM mailbox_drops
             WHERE acknowledged_at IS NULL
               AND last_published_at < ?1
               AND expires_at > ?2
             ORDER BY last_published_at ASC",
        )?;
        let rows: Vec<(i64, Vec<u8>, i64, Vec<u8>)> = stmt
            .query_map(params![threshold, now], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })?
            .filter_map(|r| r.ok())
            .filter_map(
                |(id, recipient, slot, enc)| match self.decrypt_at_rest(&enc) {
                    Ok(plain) => Some((id, recipient, slot, plain)),
                    Err(e) => {
                        tracing::warn!("Skipping mailbox_drops row id={}: {}", id, e);
                        None
                    }
                },
            )
            .collect();
        Ok(rows)
    }

    /// Prune drops past their expires_at OR acknowledged more than
    /// 24h ago. Called from the hourly cleanup tick.
    pub fn mailbox_drops_cleanup(&self) -> Result<usize> {
        let now = chrono_time();
        let n = self.conn.execute(
            "DELETE FROM mailbox_drops
             WHERE expires_at < ?1
                OR (acknowledged_at IS NOT NULL AND acknowledged_at < ?2)",
            params![now, now - 86400],
        )?;
        Ok(n)
    }

    /// Recipient-side: get the last DHT slot we've polled (or 0 if
    /// none recorded yet). Used to bound the slot-range to query.
    pub fn mailbox_last_polled_slot(&self) -> Result<i64> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT last_slot_polled FROM mailbox_poll_state WHERE id = 0",
                [],
                |row| row.get(0),
            )
            .ok();
        Ok(v.unwrap_or(0))
    }

    /// Recipient-side: record that we have completed polling up to
    /// `slot_id`. Future polls only need to start from `slot_id + 1`.
    pub fn mailbox_set_last_polled_slot(&self, slot_id: i64) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO mailbox_poll_state (id, last_slot_polled)
             VALUES (0, ?1)",
            params![slot_id],
        )?;
        Ok(())
    }

    /// Load the cached prekey for a peer if present. Returns
    /// `(x25519_pub, signature)`.
    pub fn load_prekey(&self, peer_id: &[u8]) -> Result<Option<([u8; 32], [u8; 64])>> {
        let mut stmt = self
            .conn
            .prepare("SELECT x25519_pub, signature FROM prekeys_seen WHERE peer_id = ?1")?;

        let mut rows = stmt.query(params![peer_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };

        let pub_vec: Vec<u8> = row.get(0)?;
        let sig_vec: Vec<u8> = row.get(1)?;

        // Defensive: corrupt rows with wrong widths just look like "no
        // cache" to the caller, which will refetch and re-verify.
        let Ok(pub_arr): Result<[u8; 32], _> = pub_vec.try_into() else {
            return Ok(None);
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
            return Ok(None);
        };

        Ok(Some((pub_arr, sig_arr)))
    }

    /// Get messages between two peers. Returns plaintext content.
    pub fn get_conversation(
        &self,
        peer1: &[u8],
        peer2: &[u8],
        limit: usize,
    ) -> Result<Vec<StoredMessage>> {
        self.get_conversation_before(peer1, peer2, limit, None)
    }

    pub fn last_incoming_message_id(&self, me: &[u8], peer: &[u8]) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM messages WHERE sender = ?1 AND recipient = ?2 AND timestamp + ttl > ?3",
            params![peer, me, chrono_time()], |r| r.get(0),
        )?)
    }

    /// Latest live rows, returned oldest first. The timestamp/id cursor is
    /// exclusive so equal timestamps cannot duplicate or skip page boundaries.
    pub fn get_conversation_before(
        &self,
        peer1: &[u8],
        peer2: &[u8],
        limit: usize,
        before: Option<(i64, i64)>,
    ) -> Result<Vec<StoredMessage>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, sender, recipient, ciphertext, timestamp, ttl
             FROM messages
             WHERE ((sender = ?1 AND recipient = ?2) OR (sender = ?2 AND recipient = ?1))
               AND timestamp + ttl > ?6
               AND (?4 IS NULL OR timestamp < ?4 OR (timestamp = ?4 AND id < ?5))
             ORDER BY timestamp DESC, id DESC
             LIMIT ?3",
        )?;

        let mut messages: Vec<_> = stmt
            .query_map(
                params![
                    peer1,
                    peer2,
                    limit.min(500) as i64,
                    before.map(|v| v.0),
                    before.map(|v| v.1),
                    chrono_time()
                ],
                |row| {
                    Ok(StoredMessage {
                        id: row.get(0)?,
                        sender: row.get(1)?,
                        recipient: row.get(2)?,
                        ciphertext: row.get(3)?,
                        timestamp: row.get(4)?,
                        ttl: row.get(5)?,
                    })
                },
            )?
            .filter_map(|r| r.ok())
            .filter_map(|m| self.decrypt_message_row(m))
            .collect();
        messages.reverse();
        Ok(messages)
    }

    /// Decrypt the `ciphertext` field of a freshly-read row in place.
    /// Returns `None` if the row can't be decrypted — caller skips it.
    fn decrypt_message_row(&self, mut m: StoredMessage) -> Option<StoredMessage> {
        match self.decrypt_at_rest(&m.ciphertext) {
            Ok(plain) => {
                m.ciphertext = plain;
                Some(m)
            }
            Err(e) => {
                tracing::warn!("Dropping message row id={}: {}", m.id, e);
                None
            }
        }
    }

    // ───────────────────────── Phase 5 group chats ─────────────────────────

    /// Install a verified CreateGroup and its complete initial member set in
    /// one commit. An existing group is immutable here: replaying a bootstrap
    /// must not re-add members removed by a later MembershipUpdate.
    pub fn group_create_atomic(
        &self,
        group_id: &crate::protocol::GroupId,
        name: &str,
        founder_pid: &[u8],
        members: &[Vec<u8>],
        epoch: u64,
    ) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = self.group_create_in(&tx, group_id, name, founder_pid, members, epoch)?;
        tx.commit()?;
        Ok(changed)
    }

    fn group_create_in(
        &self,
        tx: &Connection,
        group_id: &crate::protocol::GroupId,
        name: &str,
        founder_pid: &[u8],
        members: &[Vec<u8>],
        epoch: u64,
    ) -> Result<bool> {
        let epoch = i64::try_from(epoch)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT founder_pid FROM groups WHERE group_id = ?1",
                params![&group_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing != founder_pid {
                anyhow::bail!("CreateGroup conflicts with the stored founder");
            }
            return Ok(false);
        }
        let now = chrono_time();
        tx.execute(
            "INSERT INTO groups (group_id, name, founder_pid, epoch, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&group_id[..], name, founder_pid, epoch, now],
        )?;
        for member in members {
            tx.execute(
                "INSERT INTO group_members (group_id, peer_id, joined_at)
                 VALUES (?1, ?2, ?3) ON CONFLICT(group_id, peer_id) DO NOTHING",
                params![&group_id[..], member, now],
            )?;
        }
        Ok(true)
    }

    /// Verify and apply exactly the next founder-signed delta. Members, epoch,
    /// evicted receiver keys and our replacement sender chain share a commit.
    /// A future epoch fails without mutation; durable gap recovery is separate.
    pub fn group_apply_membership_update_atomic(
        &self,
        ctrl: &crate::protocol::GroupControl,
        my_pid: &[u8],
    ) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = self.group_apply_membership_in(&tx, ctrl, my_pid)?;
        tx.commit()?;
        Ok(changed)
    }

    fn group_apply_membership_in(
        &self,
        tx: &Connection,
        ctrl: &crate::protocol::GroupControl,
        my_pid: &[u8],
    ) -> Result<bool> {
        let crate::protocol::GroupControl::MembershipUpdate {
            group_id,
            added,
            removed,
            epoch,
            ..
        } = ctrl
        else {
            anyhow::bail!("expected MembershipUpdate");
        };
        let (founder, current): (Vec<u8>, i64) = tx.query_row(
            "SELECT founder_pid, epoch FROM groups WHERE group_id = ?1",
            params![&group_id[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ctrl.verify_membership_update(&founder)?;
        let next = i64::try_from(*epoch)?;
        if current < 0 {
            anyhow::bail!("invalid stored group epoch");
        }
        if next <= current {
            return Ok(false);
        }
        if current.checked_add(1) != Some(next) {
            anyhow::bail!(
                "missing membership epochs: stored {}, received {}",
                current,
                next
            );
        }
        if added.iter().any(|m| removed.contains(m)) {
            anyhow::bail!("membership delta both adds and removes the same member");
        }
        for member in added {
            tx.execute(
                "INSERT INTO group_members (group_id, peer_id, joined_at)
                 VALUES (?1, ?2, ?3) ON CONFLICT(group_id, peer_id) DO NOTHING",
                params![&group_id[..], member, chrono_time()],
            )?;
        }
        for member in removed {
            tx.execute(
                "DELETE FROM group_members WHERE group_id = ?1 AND peer_id = ?2",
                params![&group_id[..], member],
            )?;
            tx.execute(
                "DELETE FROM their_sender_keys WHERE group_id = ?1 AND peer_id = ?2",
                params![&group_id[..], member],
            )?;
        }
        if !removed.is_empty() {
            self.group_rotate_sender_in_transaction(tx, group_id, my_pid)?;
        }
        tx.execute(
            "UPDATE groups SET epoch = ?1 WHERE group_id = ?2",
            params![next, &group_id[..]],
        )?;
        Ok(true)
    }

    /// A Leave is valid only in the currently installed membership epoch.
    /// In particular, an old, previously unseen Leave cannot evict a rejoiner.
    pub fn group_apply_leave_atomic(
        &self,
        ctrl: &crate::protocol::GroupControl,
        my_pid: &[u8],
    ) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let changed = self.group_apply_leave_in(&tx, ctrl, my_pid)?;
        tx.commit()?;
        Ok(changed)
    }

    fn group_apply_leave_in(
        &self,
        tx: &Connection,
        ctrl: &crate::protocol::GroupControl,
        my_pid: &[u8],
    ) -> Result<bool> {
        let crate::protocol::GroupControl::Leave {
            group_id,
            leaver_pid,
            epoch,
            ..
        } = ctrl
        else {
            anyhow::bail!("expected Leave");
        };
        ctrl.verify_signature()?;
        let current: Option<i64> = tx
            .query_row(
                "SELECT epoch FROM groups WHERE group_id = ?1",
                params![&group_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        let Some(current) = current else {
            return Ok(false);
        };
        let epoch = i64::try_from(*epoch)?;
        if current != epoch {
            anyhow::bail!("Leave epoch differs from the stored group epoch");
        }
        let last: Option<i64> = tx.query_row(
            "SELECT leave_epoch FROM group_leave_watermark WHERE group_id = ?1 AND member_pid = ?2",
            params![&group_id[..], leaver_pid], |r| r.get(0),
        ).optional()?;
        if last.is_some_and(|last| epoch <= last) {
            return Ok(false);
        }
        let removed = tx.execute(
            "DELETE FROM group_members WHERE group_id = ?1 AND peer_id = ?2",
            params![&group_id[..], leaver_pid],
        )?;
        if removed == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM their_sender_keys WHERE group_id = ?1 AND peer_id = ?2",
            params![&group_id[..], leaver_pid],
        )?;
        tx.execute(
            "INSERT INTO group_leave_watermark (group_id, member_pid, leave_epoch, applied_at)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(group_id, member_pid) DO UPDATE SET
             leave_epoch = MAX(leave_epoch, excluded.leave_epoch), applied_at = excluded.applied_at",
            params![&group_id[..], leaver_pid, epoch, chrono_time()],
        )?;
        self.group_rotate_sender_in_transaction(tx, group_id, my_pid)?;
        Ok(true)
    }

    fn group_rotate_sender_in_transaction(
        &self,
        tx: &Connection,
        group_id: &crate::protocol::GroupId,
        my_pid: &[u8],
    ) -> Result<()> {
        let still_member: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM group_members WHERE group_id = ?1 AND peer_id = ?2)",
            params![&group_id[..], my_pid],
            |r| r.get(0),
        )?;
        if !still_member {
            tx.execute(
                "DELETE FROM my_sender_keys WHERE group_id = ?1",
                params![&group_id[..]],
            )?;
            return Ok(());
        }
        let previous: Option<Vec<u8>> = tx
            .query_row(
                "SELECT state_blob FROM my_sender_keys WHERE group_id = ?1",
                params![&group_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        let previous_generation = match previous {
            Some(blob) => {
                crate::crypto::megolm::SenderChain::from_json(&self.decrypt_at_rest(&blob)?)?.gen()
            }
            None => 0,
        };
        let floor: Option<i64> = tx
            .query_row(
                "SELECT gen FROM group_own_generation WHERE group_id=?1",
                params![&group_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        let generation = previous_generation.max(floor.unwrap_or(0).max(0) as u64);
        anyhow::ensure!(
            generation < i64::MAX as u64,
            "group chain generation exhausted"
        );
        let chain = crate::crypto::megolm::SenderChain::rotated(generation);
        let blob = self.encrypt_at_rest(&chain.to_json()?);
        tx.execute(
            "INSERT INTO my_sender_keys (group_id, state_blob, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id) DO UPDATE SET state_blob = excluded.state_blob, updated_at = excluded.updated_at",
            params![&group_id[..], blob, chrono_time()],
        )?;
        tx.execute(
            "INSERT INTO group_own_generation(group_id,gen) VALUES(?1,?2)
            ON CONFLICT(group_id) DO UPDATE SET gen=MAX(gen,excluded.gen)",
            params![&group_id[..], chain.gen() as i64],
        )?;
        Ok(())
    }

    /// Insert or replace a `groups` row. `epoch=0` on initial create;
    /// callers bump it themselves on accepted MembershipUpdates.
    pub fn group_upsert(
        &self,
        group_id: &crate::protocol::GroupId,
        name: &str,
        founder_pid: &[u8],
        epoch: u64,
    ) -> Result<()> {
        let now = chrono_time();
        // F20 (WP-G): `founder_pid` is WRITE-ONCE — it is deliberately NOT in the
        // ON CONFLICT … SET list, so a second CreateGroup for an existing group_id can
        // never overwrite the stored founder and seize §25 authority. `epoch` is monotone
        // (`MAX`) so a re-create cannot reset §25.3 epoch back to 0. This SQL clause is the
        // defence-in-depth backstop; the explicit loud rejection on a founder mismatch lives
        // in the node `CreateGroup` arm (WP-G Step 5).
        self.conn.execute(
            "INSERT INTO groups (group_id, name, founder_pid, epoch, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_id) DO UPDATE SET
                 name = excluded.name,
                 epoch = MAX(epoch, excluded.epoch)",
            params![&group_id[..], name, founder_pid, epoch as i64, now],
        )?;
        Ok(())
    }

    /// Load a single group by id. Returns `None` if not present.
    pub fn group_get(
        &self,
        group_id: &crate::protocol::GroupId,
    ) -> Result<Option<crate::protocol::GroupRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, founder_pid, epoch, created_at
             FROM groups WHERE group_id = ?1",
        )?;
        let row = stmt
            .query_row(params![&group_id[..]], group_row_from_db)
            .optional()?;
        row.map(|r| r.map_err(|_| anyhow!("invalid stored group row")))
            .transpose()
    }

    /// List all groups, oldest first.
    pub fn group_list(&self) -> Result<Vec<crate::protocol::GroupRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT group_id, name, founder_pid, epoch, created_at
             FROM groups ORDER BY created_at ASC",
        )?;
        let rows = stmt
            .query_map([], group_row_from_db)?
            .filter_map(|r| r.ok().and_then(|x| x.ok()))
            .collect();
        Ok(rows)
    }

    /// Bump a group's epoch. Called on accepted MembershipUpdates.
    pub fn group_bump_epoch(
        &self,
        group_id: &crate::protocol::GroupId,
        new_epoch: u64,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET epoch = ?1 WHERE group_id = ?2",
            params![new_epoch as i64, &group_id[..]],
        )?;
        Ok(())
    }

    /// Add a member to a group. Idempotent — re-adding leaves the
    /// original `joined_at` untouched (ON CONFLICT DO NOTHING).
    pub fn group_member_add(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO group_members (group_id, peer_id, joined_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id, peer_id) DO NOTHING",
            params![&group_id[..], peer_id, chrono_time()],
        )?;
        Ok(())
    }

    /// Remove a member from a group. No-op if not present.
    pub fn group_member_remove(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "DELETE FROM group_members WHERE group_id = ?1 AND peer_id = ?2",
            params![&group_id[..], peer_id],
        )?;
        Ok(())
    }

    /// List a group's members as PeerId byte strings.
    pub fn group_members(&self, group_id: &crate::protocol::GroupId) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT peer_id FROM group_members WHERE group_id = ?1 ORDER BY joined_at ASC",
        )?;
        let rows = stmt
            .query_map(params![&group_id[..]], |r| r.get::<_, Vec<u8>>(0))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Drop the entire group: removes the `groups` row, all members,
    /// my sender chain, and all their-sender-chains. Used on `leave`
    /// (self-leave) and after receiving a remove-me MembershipUpdate.
    /// Group-message history rows are kept for local audit.
    pub fn group_forget(&self, group_id: &crate::protocol::GroupId) -> Result<()> {
        // One transaction so a crash cannot leave an orphan watermark outliving
        // its group (WP-G). Whole-group teardown DOES cascade the watermarks
        // (unlike the per-member their_sender_key_delete, which retains them).
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM their_sender_keys WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.execute(
            "DELETE FROM my_sender_keys WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.execute(
            "DELETE FROM group_members WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.execute(
            "DELETE FROM their_sender_watermarks WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.execute(
            "DELETE FROM group_leave_watermark WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.execute(
            "DELETE FROM groups WHERE group_id = ?1",
            params![&group_id[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Save my sender-chain state for a group. `state_plaintext` is
    /// the JSON of `crypto::megolm::SenderChain`; AEAD-wrapped under
    /// the DEK before write.
    pub fn my_sender_key_save(
        &self,
        group_id: &crate::protocol::GroupId,
        state_plaintext: &[u8],
    ) -> Result<()> {
        let blob = self.encrypt_at_rest(state_plaintext);
        self.conn.execute(
            "INSERT OR REPLACE INTO my_sender_keys (group_id, state_blob, updated_at)
             VALUES (?1, ?2, ?3)",
            params![&group_id[..], blob, chrono_time()],
        )?;
        Ok(())
    }

    /// Load my sender-chain state. Returns `None` if no row exists.
    /// AEAD failure is silent-skip (returns `None`) so a single
    /// corrupt row doesn't block all group work.
    pub fn my_sender_key_load(
        &self,
        group_id: &crate::protocol::GroupId,
    ) -> Result<Option<Vec<u8>>> {
        let mut stmt = self
            .conn
            .prepare("SELECT state_blob FROM my_sender_keys WHERE group_id = ?1")?;
        let blob: Option<Vec<u8>> = stmt
            .query_row(params![&group_id[..]], |r| r.get(0))
            .optional()?;
        match blob {
            Some(b) => match self.decrypt_at_rest(&b) {
                Ok(pt) => Ok(Some(pt)),
                Err(e) => {
                    tracing::warn!("Skipping my_sender_keys row: {}", e);
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }

    /// Save a peer's sender-chain receiver state for a group.
    pub fn their_sender_key_save(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
        state_plaintext: &[u8],
    ) -> Result<()> {
        let blob = self.encrypt_at_rest(state_plaintext);
        self.conn.execute(
            "INSERT OR REPLACE INTO their_sender_keys
             (group_id, peer_id, state_blob, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![&group_id[..], peer_id, blob, chrono_time()],
        )?;
        Ok(())
    }

    /// Load a peer's sender-chain receiver state.
    pub fn their_sender_key_load(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let mut stmt = self.conn.prepare(
            "SELECT state_blob FROM their_sender_keys
             WHERE group_id = ?1 AND peer_id = ?2",
        )?;
        let blob: Option<Vec<u8>> = stmt
            .query_row(params![&group_id[..], peer_id], |r| r.get(0))
            .optional()?;
        match blob {
            Some(b) => match self.decrypt_at_rest(&b) {
                Ok(pt) => Ok(Some(pt)),
                Err(e) => {
                    tracing::warn!("Skipping their_sender_keys row: {}", e);
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }

    /// Drop a peer's sender-chain state. Used when the peer is
    /// removed from a group or rotates their key (the old chain is
    /// discarded so future messages must use the new one).
    pub fn their_sender_key_delete(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
    ) -> Result<()> {
        self.conn.execute(
            "DELETE FROM their_sender_keys WHERE group_id = ?1 AND peer_id = ?2",
            params![&group_id[..], peer_id],
        )?;
        // NOTE (WP-G): we deliberately do NOT delete the their_sender_watermarks
        // row here. Retaining the (epoch, gen) high-water mark across a per-member
        // chain delete closes the remove-then-readd replay window (a captured old
        // bundle cannot reinstall after the peer rejoins the same group_id). The
        // whole-group teardown path (group_forget) DOES cascade the watermark.
        Ok(())
    }

    /// F21/F22 (WP-G): the highest `(epoch, gen)` and chain identity
    /// (`verify_pub`) installed for this peer's sender chain. Returns the floor
    /// `(0, 0, [])` when absent — NEVER unwraps (a peer with no prior SKD cannot
    /// trigger a panic), and the install gate treats the floor as accept-and-seed.
    pub fn their_sender_watermark_get(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
    ) -> Result<(u64, u64, Vec<u8>)> {
        let mut stmt = self.conn.prepare(
            "SELECT epoch, gen, verify_pub FROM their_sender_watermarks
             WHERE group_id = ?1 AND peer_id = ?2",
        )?;
        let row = stmt
            .query_row(params![&group_id[..], peer_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .optional()?;
        let Some((epoch, generation, key)) = row else {
            return Ok((0, 0, Vec::new()));
        };
        anyhow::ensure!(
            epoch >= 0 && generation >= 0 && (key.is_empty() || key.len() == 32),
            "invalid stored group watermark"
        );
        Ok((epoch as u64, generation as u64, key))
    }

    /// F21/F22 (WP-G): install a peer's verified sender-chain bundle AND advance
    /// its replay watermark in ONE transaction, so the chain blob and the
    /// `(epoch, gen, verify_pub)` watermark can never diverge on a crash (the
    /// F18-class hazard). Callers MUST have verified the SKD signature and passed
    /// the install gate first. `state_plaintext` is the JSON of
    /// `crypto::megolm::ReceiverChain`, AEAD-wrapped here.
    pub fn their_sender_key_install_atomic(
        &self,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
        state_plaintext: &[u8],
        epoch: u64,
        gen: u64,
        verify_pub: &[u8],
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.their_sender_key_install_in(
            &tx,
            group_id,
            peer_id,
            state_plaintext,
            (epoch, gen, verify_pub),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn their_sender_key_install_in(
        &self,
        tx: &Connection,
        group_id: &crate::protocol::GroupId,
        peer_id: &[u8],
        state_plaintext: &[u8],
        watermark: (u64, u64, &[u8]),
    ) -> Result<()> {
        let (epoch, gen, verify_pub) = watermark;
        let blob = self.encrypt_at_rest(state_plaintext);
        let now = chrono_time();
        tx.execute(
            "INSERT OR REPLACE INTO their_sender_keys
             (group_id, peer_id, state_blob, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![&group_id[..], peer_id, blob, now],
        )?;
        tx.execute(
            "INSERT INTO their_sender_watermarks
                 (group_id, peer_id, epoch, gen, verify_pub, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(group_id, peer_id) DO UPDATE SET
                 epoch = excluded.epoch,
                 gen = excluded.gen,
                 verify_pub = excluded.verify_pub,
                 updated_at = excluded.updated_at",
            params![
                &group_id[..],
                peer_id,
                epoch as i64,
                gen as i64,
                verify_pub,
                now
            ],
        )?;
        let index = crate::crypto::megolm::ReceiverChain::from_json(state_plaintext)?.next_index();
        tx.execute(
            "UPDATE their_sender_watermarks SET next_index=?3 WHERE group_id=?1 AND peer_id=?2",
            params![&group_id[..], peer_id, index],
        )?;
        Ok(())
    }

    /// F23 (WP-G): the highest Leave epoch applied for this member of this
    /// group, or `None` if no Leave has been applied. A Leave whose signed epoch
    /// is `<=` this must be rejected (replay of an old, captured Leave).
    pub fn group_leave_epoch_get(
        &self,
        group_id: &crate::protocol::GroupId,
        member_pid: &[u8],
    ) -> Result<Option<u64>> {
        let mut stmt = self.conn.prepare(
            "SELECT leave_epoch FROM group_leave_watermark
             WHERE group_id = ?1 AND member_pid = ?2",
        )?;
        let v: Option<i64> = stmt
            .query_row(params![&group_id[..], member_pid], |r| r.get(0))
            .ok();
        Ok(v.map(|e| e as u64))
    }

    /// F23 (WP-G): record a monotone (`MAX`) Leave epoch for a member.
    pub fn group_leave_epoch_record(
        &self,
        group_id: &crate::protocol::GroupId,
        member_pid: &[u8],
        leave_epoch: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO group_leave_watermark
                 (group_id, member_pid, leave_epoch, applied_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(group_id, member_pid) DO UPDATE SET
                 leave_epoch = MAX(leave_epoch, excluded.leave_epoch),
                 applied_at = excluded.applied_at",
            params![&group_id[..], member_pid, leave_epoch as i64, chrono_time()],
        )?;
        Ok(())
    }

    /// Persist a decrypted group message. Returns the row id.
    pub fn group_message_store(
        &self,
        group_id: &crate::protocol::GroupId,
        sender: &[u8],
        plaintext: &[u8],
        ttl_secs: i64,
    ) -> Result<i64> {
        let encrypted = self.encrypt_at_rest(plaintext);
        self.conn.execute(
            "INSERT INTO group_messages (group_id, sender, ciphertext, timestamp, ttl)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&group_id[..], sender, encrypted, chrono_time(), ttl_secs],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Load the latest 500 live messages in a group, oldest first. Rows whose at-rest
    /// blob fails to decrypt are silently skipped (same policy as
    /// `get_messages`).
    pub fn group_messages_get(
        &self,
        group_id: &crate::protocol::GroupId,
    ) -> Result<Vec<crate::protocol::GroupStoredMessage>> {
        self.group_messages_before(group_id, 500, None)
    }

    /// Stable (timestamp,id) cursor; the old latest-500 API remains compatible.
    pub fn group_messages_before(
        &self, group_id: &crate::protocol::GroupId, limit: usize, before: Option<(i64,i64)>,
    ) -> Result<Vec<crate::protocol::GroupStoredMessage>> {
        let (before_time,before_id) = before.unwrap_or((i64::MAX,i64::MAX));
        let mut stmt = self.conn.prepare(
            "SELECT id, group_id, sender, ciphertext, timestamp, ttl
             FROM group_messages
             WHERE group_id = ?1 AND timestamp + ttl > ?2
               AND (timestamp < ?3 OR (timestamp = ?3 AND id < ?4))
             ORDER BY timestamp DESC, id DESC LIMIT ?5",
        )?;
        let mut rows: Vec<_> = stmt
            .query_map(params![&group_id[..], chrono_time(), before_time, before_id, limit.clamp(1,500) as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?
            .filter_map(|r| r.ok())
            .filter_map(|(id, gid_bytes, sender, blob, timestamp, ttl)| {
                let plaintext = match self.decrypt_at_rest(&blob) {
                    Ok(pt) => pt,
                    Err(e) => {
                        tracing::warn!("Skipping group_messages id={}: {}", id, e);
                        return None;
                    }
                };
                let mut group_id = [0u8; 32];
                if gid_bytes.len() != 32 {
                    return None;
                }
                group_id.copy_from_slice(&gid_bytes);
                Some(crate::protocol::GroupStoredMessage {
                    id,
                    group_id,
                    sender,
                    plaintext,
                    timestamp,
                    ttl,
                })
            })
            .collect();
        rows.reverse();
        Ok(rows)
    }

    // -------------------------------------------------------------
    // Phase 1.A PEX cache helpers.
    // -------------------------------------------------------------

    /// Upsert a peer we just had a successful exchange with. Overwrites
    /// `multiaddr` and bumps `last_good_at` if the row already exists.
    /// Called from the DM-decrypt success path so the cache reflects
    /// peers we proved a working bidirectional flow with — not just
    /// "we saw them on the wire".
    pub fn peer_cache_upsert(
        &self,
        peer_id: &[u8],
        multiaddr: &str,
        source: &str,
        dial_direction: &str,
        now: i64,
    ) -> Result<()> {
        let subnet24 = subnet24_of(multiaddr);
        self.conn.execute(
            "INSERT INTO peer_cache
                 (peer_id, multiaddr, last_good_at, source, dial_direction, subnet24)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(peer_id) DO UPDATE SET
                 multiaddr = excluded.multiaddr,
                 last_good_at = excluded.last_good_at,
                 subnet24 = excluded.subnet24,
                 source = excluded.source,
                 -- F29: dial_direction is promote-only — once we've OUTBOUND-dialed
                 -- a peer it stays 'outbound', so a later inbound Sybil connection
                 -- can't demote it out of the served set.
                 dial_direction = CASE
                     WHEN peer_cache.dial_direction = 'outbound' THEN 'outbound'
                     ELSE excluded.dial_direction END",
            params![peer_id, multiaddr, now, source, dial_direction, subnet24],
        )?;
        Ok(())
    }

    /// Return the most-recently-good peers, newest first, capped at
    /// `limit`. Returned as `(peer_id_bytes, multiaddr_str)` so the
    /// caller can hand them straight to libp2p without re-parsing.
    /// Failures to parse the stored multiaddr at dial time are the
    /// caller's problem (logged and skipped, not propagated here).
    pub fn peer_cache_recent_good(&self, limit: i64) -> Result<Vec<(Vec<u8>, String)>> {
        // F29 (WP-N): only OUTBOUND-dialed peers are re-served as bootstrap
        // candidates (an inbound Sybil flood never reaches here), and at most
        // PER_SUBNET_SEED_CAP per /24 so one subnet can't dominate cold-start.
        const PER_SUBNET_SEED_CAP: i64 = 3;
        let mut stmt = self.conn.prepare(
            "SELECT peer_id, multiaddr FROM (
                 SELECT peer_id, multiaddr, last_good_at,
                        ROW_NUMBER() OVER (
                            PARTITION BY COALESCE(subnet24, hex(peer_id))
                            ORDER BY last_good_at DESC
                        ) AS rn
                   FROM peer_cache
                  WHERE dial_direction = 'outbound'
             )
              WHERE rn <= ?1
              ORDER BY last_good_at DESC
              LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![PER_SUBNET_SEED_CAP, limit], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    /// Cap the cache at `max_rows`, deleting the oldest entries first.
    /// Cheap: indexed by `last_good_at`. Called periodically (on the
    /// hourly cleanup tick) rather than on every upsert.
    pub fn peer_cache_trim(&self, max_rows: i64) -> Result<usize> {
        // F29 (WP-N): keep the newest `max_rows`, but PRIORITIZE outbound-dialed
        // rows so a flood of inbound Sybil rows is evicted before our vetted
        // outbound peers (which would otherwise be lost from cold-start).
        let deleted = self.conn.execute(
            "DELETE FROM peer_cache
              WHERE peer_id IN (
                  SELECT peer_id FROM peer_cache
                   ORDER BY (dial_direction = 'outbound') DESC, last_good_at DESC
                   LIMIT -1 OFFSET ?1
              )",
            params![max_rows],
        )?;
        Ok(deleted)
    }
}

/// F29 (WP-N): coarse subnet bucket of a multiaddr, for per-subnet diversity
/// caps in the peer cache. `/ip4/a.b.c.d/...` → `"a.b.c"` (the /24); `/ip6/…`
/// → a coarse /48-ish textual prefix; `/dns*` or relay-circuit addrs → `None`
/// (own partition). Used only for eviction diversity, not routing — exactness
/// matters only enough that one /24 can't dominate the cache.
fn subnet24_of(multiaddr: &str) -> Option<String> {
    let parts: Vec<&str> = multiaddr.split('/').collect();
    for w in parts.windows(2) {
        match w[0] {
            "ip4" => {
                let o: Vec<&str> = w[1].split('.').collect();
                if o.len() == 4 {
                    return Some(format!("{}.{}.{}", o[0], o[1], o[2]));
                }
            }
            "ip6" => {
                let g: Vec<&str> = w[1].split(':').filter(|s| !s.is_empty()).collect();
                if g.len() >= 3 {
                    return Some(format!("{}:{}:{}", g[0], g[1], g[2]));
                }
                return Some(w[1].to_string());
            }
            _ => {}
        }
    }
    None
}

/// Inflate a `groups` row from SQL. Outer `Result` is sqlite's; inner
/// `Result` flags a bad-shape `group_id` blob length so the caller can
/// drop the row instead of panicking.
fn group_row_from_db(r: &rusqlite::Row) -> rusqlite::Result<Result<crate::protocol::GroupRow, ()>> {
    let gid_bytes: Vec<u8> = r.get(0)?;
    let name: String = r.get(1)?;
    let founder_pid: Vec<u8> = r.get(2)?;
    let epoch: i64 = r.get(3)?;
    let created_at: i64 = r.get(4)?;
    if gid_bytes.len() != 32 || epoch < 0 {
        return Ok(Err(()));
    }
    let mut group_id = [0u8; 32];
    group_id.copy_from_slice(&gid_bytes);
    Ok(Ok(crate::protocol::GroupRow {
        group_id,
        name,
        founder_pid,
        epoch: epoch as u64,
        created_at,
    }))
}

fn chrono_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Deterministically tag a recipient `PeerId` for storage in the
/// `outbox.peer_id` column (audit finding F12).
///
/// Pre-F12 the column held the raw `PeerId` bytes, so a disk-read
/// attacker without the OS-keyring DEK could enumerate exactly who had
/// undelivered mail queued — the message body was encrypted, the
/// recipient was not. The stored value is now
/// `HMAC-SHA256(DEK, OUTBOX_PEER_DOMAIN || peer_id)`:
///
/// - keyed by the DEK, so the mapping is opaque without the keyring;
/// - deterministic (unlike `encrypt_at_rest`, which uses a random
///   nonce), so the equality lookup in `outbox_get_for` and the
///   `idx_outbox_peer` index keep working unchanged;
/// - one-way, which is sufficient: `drain_outbox_for` is only ever
///   called with a `PeerId` already in hand, so the column never
///   needs to be reversed.
///
/// An attacker who already holds the DEK can confirm a *guessed*
/// PeerId by recomputing the tag — but that same attacker can already
/// decrypt every queued body, so this draws the line at the DEK
/// boundary, matching the rest of the at-rest model.
fn outbox_peer_tag(dek: &[u8; 32], peer_id: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(dek)
        .expect("HMAC-SHA256 accepts a key of any length");
    mac.update(OUTBOX_PEER_DOMAIN);
    mac.update(peer_id);
    mac.finalize().into_bytes().to_vec()
}

/// F14 (WP-K) domain separator for the DEK-generation fingerprint.
const DEK_FINGERPRINT_DOMAIN: &[u8] = b"ME55-dek-fingerprint-v1";

/// HMAC-SHA256(dek, domain) — a one-way tag that identifies the DEK generation
/// without storing the DEK. Lets `open` detect a wrong-DEK reopen (F14).
fn dek_fingerprint_tag(dek: &[u8; 32]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(dek)
        .expect("HMAC-SHA256 accepts a key of any length");
    mac.update(DEK_FINGERPRINT_DOMAIN);
    mac.finalize().into_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversation_tail_and_cursor_keep_equal_timestamps_without_gaps() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let now = chrono_time();
        for i in 0..521 {
            store
                .store_message(b"alice", b"bob", i.to_string().as_bytes(), 3600)
                .unwrap();
        }
        store
            .conn
            .execute("UPDATE messages SET timestamp = ?1", [now])
            .unwrap();
        let tail = store.get_conversation(b"alice", b"bob", 500).unwrap();
        assert_eq!(tail.len(), 500);
        assert_eq!(tail.first().unwrap().id, 22);
        assert_eq!(tail.last().unwrap().id, 521);
        let mut ids = Vec::new();
        let mut before = None;
        loop {
            let page = store
                .get_conversation_before(b"alice", b"bob", 60, before)
                .unwrap();
            if page.is_empty() {
                break;
            }
            before = page.first().map(|m| (m.timestamp, m.id));
            ids.extend(page.into_iter().map(|m| m.id));
        }
        ids.sort_unstable();
        assert_eq!(ids, (1..=521).collect::<Vec<_>>());
        store
            .conn
            .execute(
                "UPDATE messages SET timestamp = ?1, ttl = 1 WHERE id = 521",
                [now - 2],
            )
            .unwrap();
        assert_eq!(
            store.get_conversation(b"alice", b"bob", 1).unwrap()[0].id,
            520
        );
        assert_eq!(
            store.last_incoming_message_id(b"bob", b"alice").unwrap(),
            520
        );
    }

    #[test]
    fn group_history_is_bounded_live_and_stably_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let group = [9; 32];
        for i in 0..503 {
            store
                .group_message_store(&group, b"alice", i.to_string().as_bytes(), 3600)
                .unwrap();
        }
        store
            .conn
            .execute("UPDATE group_messages SET timestamp = ?1", [chrono_time()])
            .unwrap();
        let rows = store.group_messages_get(&group).unwrap();
        assert_eq!(rows.len(), 500);
        assert_eq!(rows.first().unwrap().id, 4);
        assert_eq!(rows.last().unwrap().id, 503);
        store
            .conn
            .execute(
                "UPDATE group_messages SET timestamp = ?1, ttl = 1 WHERE id = 503",
                [chrono_time() - 2],
            )
            .unwrap();
        assert_eq!(
            store.group_messages_get(&group).unwrap().last().unwrap().id,
            502
        );
        let mut ids = Vec::new();
        let mut before = None;
        loop {
            let page = store.group_messages_before(&group, 60, before).unwrap();
            if page.is_empty() { break; }
            before = page.first().map(|m| (m.timestamp,m.id));
            ids.extend(page.into_iter().map(|m| m.id));
        }
        ids.sort_unstable();
        assert_eq!(ids, (1..=502).collect::<Vec<_>>());
        store.cleanup_expired().unwrap();
        let expired: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM group_messages WHERE id = 503",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(expired, 0);
    }

    #[test]
    fn dm_receive_transaction_rolls_back_at_every_write_and_reopens() {
        for table in [
            "dm_receipts",
            "ratchet_sessions",
            "messages",
            "my_otpks",
            "contacts",
            "commit",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            store.save_session(b"alice", b"old-state").unwrap();
            let otpk = store.add_my_otpk(&[5; 32], &[6; 32], &[7; 64]).unwrap();
            store.pop_unused_otpk().unwrap().unwrap();
            if table == "commit" {
                store.conn.execute_batch(
                    "PRAGMA foreign_keys = ON;
                     CREATE TABLE fault_parent (id INTEGER PRIMARY KEY);
                     CREATE TABLE fault_child (id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                     CREATE TRIGGER reject_write AFTER INSERT ON messages BEGIN INSERT INTO fault_child VALUES (1); END;",
                ).unwrap();
            } else {
                let op = if table == "my_otpks" {
                    "DELETE"
                } else {
                    "INSERT"
                };
                store.conn.execute_batch(&format!(
                    "CREATE TRIGGER reject_write BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT, 'injected'); END;",
                )).unwrap();
            }
            assert!(
                store
                    .commit_received_dm(
                        b"alice",
                        b"bob",
                        b"payload",
                        b"hello",
                        Some(b"new-state"),
                        Some(otpk),
                        chrono_time() + 600
                    )
                    .is_err(),
                "{table}"
            );
            assert_eq!(
                store.load_session(b"alice").unwrap().unwrap(),
                b"old-state",
                "{table}"
            );
            assert!(store.get_messages(b"bob").unwrap().is_empty(), "{table}");
            assert!(
                !store.has_dm_receipt(b"alice", b"bob", b"payload").unwrap(),
                "{table}"
            );
            assert!(store.load_otpk_private(otpk).unwrap().is_some(), "{table}");
            store
                .conn
                .execute_batch("DROP TRIGGER reject_write;")
                .unwrap();
            drop(store);
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            assert!(
                store
                    .commit_received_dm(
                        b"alice",
                        b"bob",
                        b"payload",
                        b"hello",
                        Some(b"new-state"),
                        Some(otpk),
                        chrono_time() + 600
                    )
                    .unwrap(),
                "{table}"
            );
            drop(store);
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            assert!(store.has_dm_receipt(b"alice", b"bob", b"payload").unwrap());
            assert!(!store.has_dm_receipt(b"eve", b"bob", b"payload").unwrap());
            assert!(!store.has_dm_receipt(b"alice", b"eve", b"payload").unwrap());
            assert!(!store
                .has_dm_receipt(b"alice", b"bob", b"other-payload")
                .unwrap());
            assert!(!store
                .commit_received_dm(
                    b"alice",
                    b"bob",
                    b"payload",
                    b"duplicate",
                    Some(b"stale-state"),
                    Some(otpk),
                    chrono_time() + 600
                )
                .unwrap());
            assert_eq!(store.load_session(b"alice").unwrap().unwrap(), b"new-state");
            let messages = store.get_messages(b"bob").unwrap();
            assert_eq!(messages.len(), 1);
            assert_eq!(messages[0].ciphertext, b"hello");
            assert!(store.load_otpk_private(otpk).unwrap().is_none());
        }
    }

    #[test]
    fn dm_send_transactions_keep_original_intent_and_expiry_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store.conn.execute_batch("CREATE TRIGGER fail_queue BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        assert!(store.queue_dm(b"alice", b"bob", b"hello", 600).is_err());
        assert!(store.get_messages(b"bob").unwrap().is_empty());
        store
            .conn
            .execute_batch("DROP TRIGGER fail_queue;")
            .unwrap();
        let id = store.queue_dm(b"alice", b"bob", b"hello", 600).unwrap();
        let expiry = store.outbox_expires_at(id).unwrap();
        store.save_session(b"bob", b"old-state").unwrap();
        store.conn.execute_batch("CREATE TRIGGER fail_prepare BEFORE INSERT ON ratchet_sessions BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        assert!(store
            .prepare_outbox_dm(id, b"bob", b"immutable-wire", b"new-state")
            .is_err());
        assert_eq!(store.load_session(b"bob").unwrap().unwrap(), b"old-state");
        assert_eq!(
            store.outbox_get_for(b"bob").unwrap(),
            [(id, b"hello".to_vec(), false)]
        );
        store
            .conn
            .execute_batch("DROP TRIGGER fail_prepare;")
            .unwrap();
        store
            .prepare_outbox_dm(id, b"bob", b"immutable-wire", b"new-state")
            .unwrap();
        assert_eq!(store.outbox_expires_at(id).unwrap(), expiry);
        assert!(store
            .prepare_outbox_dm(id, b"bob", b"different-wire", b"other-state")
            .is_err());
        drop(store);
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        assert_eq!(
            store.outbox_get_for(b"bob").unwrap(),
            [(id, b"immutable-wire".to_vec(), true)]
        );
        assert_eq!(store.get_messages(b"bob").unwrap().len(), 1);
        let blob: Vec<u8> = store
            .conn
            .query_row("SELECT ciphertext FROM outbox WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap();
        assert!(!contains_subslice(&blob, b"immutable-wire"));
    }

    #[test]
    fn dm_receipts_migrate_v2_preserve_alias_and_reject_expired_input() {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store
            .add_contact(b"alice", b"key", Some("My friend"))
            .unwrap();
        store.save_session(b"alice", b"winning-session").unwrap();
        store
            .conn
            .execute_batch("DROP TABLE dm_receipts; PRAGMA user_version = 2;")
            .unwrap();
        drop(store);
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        assert_eq!(
            store
                .conn
                .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            11
        );
        assert!(store
            .commit_received_dm(
                b"alice",
                b"bob",
                b"expired",
                b"hello",
                None,
                None,
                chrono_time() - 1
            )
            .is_err());
        assert!(!store.has_dm_receipt(b"alice", b"bob", b"expired").unwrap());
        // A simultaneous-init throwaway message commits without replacing the winner's session.
        store
            .commit_received_dm(
                b"alice",
                b"bob",
                b"payload",
                b"hello",
                None,
                None,
                chrono_time() + 600,
            )
            .unwrap();
        assert_eq!(
            store.load_session(b"alice").unwrap().unwrap(),
            b"winning-session"
        );
        assert_eq!(
            store.get_contacts().unwrap()[0].2.as_deref(),
            Some("My friend")
        );
        store.delete_contact(b"alice").unwrap();
        assert!(
            store.has_dm_receipt(b"alice", b"bob", b"payload").unwrap(),
            "deleted history must not resurrect on retry"
        );
    }

    use tempfile::tempdir;

    fn test_dek() -> [u8; 32] {
        [42u8; 32]
    }

    #[test]
    fn prekey_roundtrip() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();

        let peer = [9u8; 38]; // PeerId byte length varies; the column is BLOB.
        let pubkey = [7u8; 32];
        let sig = [3u8; 64];

        assert!(store.load_prekey(&peer).unwrap().is_none());
        store.save_prekey(&peer, &pubkey, &sig).unwrap();

        let (got_pub, got_sig) = store.load_prekey(&peer).unwrap().expect("present");
        assert_eq!(got_pub, pubkey);
        assert_eq!(got_sig, sig);

        // Rotation: save a new prekey for the same peer, latest wins.
        let pubkey2 = [4u8; 32];
        let sig2 = [5u8; 64];
        store.save_prekey(&peer, &pubkey2, &sig2).unwrap();
        let (got_pub2, got_sig2) = store.load_prekey(&peer).unwrap().expect("present");
        assert_eq!(got_pub2, pubkey2);
        assert_eq!(got_sig2, sig2);
    }

    #[test]
    fn prekey_unknown_peer_returns_none() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        assert!(store.load_prekey(&[1, 2, 3]).unwrap().is_none());
    }

    #[test]
    fn pq_prekey_roundtrip_and_rotation() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [11u8; 38];
        let pubkey = [7u8; 32];
        let sig = [3u8; 64];
        // Row must exist (PQ update is a no-op without a base row).
        store.save_prekey(&peer, &pubkey, &sig).unwrap();
        assert!(store.load_pq_prekey(&peer).unwrap().is_none());

        // Set, read back.
        let ek = vec![42u8; 1184];
        store.save_pq_prekey(&peer, &ek).unwrap();
        assert_eq!(
            store.load_pq_prekey(&peer).unwrap().as_deref(),
            Some(&ek[..])
        );

        // X25519 rotation must preserve the PQ key (UPSERT semantics).
        let pubkey2 = [4u8; 32];
        let sig2 = [5u8; 64];
        store.save_prekey(&peer, &pubkey2, &sig2).unwrap();
        assert_eq!(
            store.load_pq_prekey(&peer).unwrap().as_deref(),
            Some(&ek[..])
        );

        // PQ rotation: latest wins.
        let ek2 = vec![99u8; 1184];
        store.save_pq_prekey(&peer, &ek2).unwrap();
        assert_eq!(
            store.load_pq_prekey(&peer).unwrap().as_deref(),
            Some(&ek2[..])
        );
    }

    #[test]
    fn pq_prekey_save_without_base_row_is_noop() {
        // We refuse to create a PQ-only row — that would defeat the
        // classical-fallback property. The UPDATE just affects 0 rows.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [22u8; 38];
        let ek = vec![1u8; 1184];
        store.save_pq_prekey(&peer, &ek).unwrap();
        assert!(store.load_pq_prekey(&peer).unwrap().is_none());
    }

    #[test]
    fn otpk_lifecycle_serve_then_consume() {
        // The OTPK three-state lifecycle, end to end:
        //   fresh        → load_otpk_private returns the key
        //   served (pop) → STILL returns the key (the responder needs
        //                  it to complete X3DH for the initiator's
        //                  first DM)
        //   consumed     → returns None — the F3 replay gate
        // Regression guard: an earlier version collapsed "served" and
        // "consumed" into one column, so pop() alone made
        // load_otpk_private return None and EVERY 3-DH first message
        // was dropped with "OTPK id=N not found in our store".
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();

        let priv_bytes = [7u8; 32];
        let pub_bytes = [8u8; 32];
        let sig = [9u8; 64];
        let id = store.add_my_otpk(&priv_bytes, &pub_bytes, &sig).unwrap();

        // Fresh: loadable, and counted as available.
        assert_eq!(store.unused_otpk_count().unwrap(), 1);
        assert_eq!(
            store.load_otpk_private(id).unwrap().as_ref(),
            Some(&priv_bytes)
        );

        // Serve via pop: the row leaves the available pool, but the
        // private key MUST still load — this is the bug fix.
        let (popped_id, _, _) = store.pop_unused_otpk().unwrap().unwrap();
        assert_eq!(popped_id, id);
        assert_eq!(store.unused_otpk_count().unwrap(), 0);
        assert_eq!(
            store.load_otpk_private(id).unwrap().as_ref(),
            Some(&priv_bytes),
            "served-but-not-spent OTPK must still load"
        );

        // A second pop must not hand out the same OTPK again.
        assert!(store.pop_unused_otpk().unwrap().is_none());

        // Consume after a successful first-decrypt: the F3 replay gate
        // now kicks in and the key is no longer retrievable.
        store.mark_otpk_consumed(id).unwrap();
        assert!(
            store.load_otpk_private(id).unwrap().is_none(),
            "consumed OTPK must not load (F3 replay gate)"
        );

        // delete_otpk is pure GC; load stays None afterwards.
        store.delete_otpk(id).unwrap();
        assert!(store.load_otpk_private(id).unwrap().is_none());
    }

    #[test]
    fn session_roundtrip() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [1u8; 38];
        assert!(store.load_session(&peer).unwrap().is_none());
        store.save_session(&peer, b"{\"some\":\"blob\"}").unwrap();
        assert_eq!(
            store.load_session(&peer).unwrap().as_deref(),
            Some(b"{\"some\":\"blob\"}".as_ref())
        );
        // Update overwrites.
        store.save_session(&peer, b"{\"newer\":1}").unwrap();
        assert_eq!(
            store.load_session(&peer).unwrap().as_deref(),
            Some(b"{\"newer\":1}".as_ref())
        );
    }

    #[test]
    fn all_session_peer_ids_lists_every_persisted_session() {
        // F36: the mailbox poll enumerates persisted peers from disk, so this
        // must return all of them regardless of in-memory residency.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let a = [1u8; 38];
        let b = [2u8; 38];
        assert!(store.all_session_peer_ids().unwrap().is_empty());
        store.save_session(&a, b"{\"s\":1}").unwrap();
        store.save_session(&b, b"{\"s\":2}").unwrap();
        let mut got = store.all_session_peer_ids().unwrap();
        got.sort();
        assert_eq!(got, vec![a.to_vec(), b.to_vec()]);
    }

    #[test]
    fn idle_session_peer_ids_filters_by_updated_at() {
        // F36: eviction selects sessions whose truthful on-disk updated_at is
        // older than the threshold. A just-written row is idle only relative
        // to a future threshold, never relative to the epoch.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [3u8; 38];
        store.save_session(&peer, b"{\"s\":1}").unwrap();
        assert_eq!(
            store.idle_session_peer_ids(i64::MAX).unwrap(),
            vec![peer.to_vec()]
        );
        assert!(store.idle_session_peer_ids(0).unwrap().is_empty());
    }

    #[test]
    fn session_blob_is_actually_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [2u8; 38];
        let secret_text = b"top-secret-needle-marker-xyzzy";
        store.save_session(&peer, secret_text).unwrap();

        // Read the raw row bypassing decrypt — must NOT contain the marker.
        let mut stmt = store
            .conn
            .prepare("SELECT state_blob FROM ratchet_sessions WHERE peer_id = ?1")
            .unwrap();
        let raw: Vec<u8> = stmt
            .query_row(params![&peer[..]], |row| row.get(0))
            .unwrap();
        assert!(
            !contains_subslice(&raw, secret_text),
            "ratchet_sessions.state_blob still contains plaintext — encryption-at-rest broken"
        );
        // And the version byte should be present.
        assert_eq!(raw[0], AT_REST_VERSION);
    }

    #[test]
    fn wrong_dek_fails_to_decrypt() {
        let dir = tempdir().unwrap();
        let store_a = MessageStore::open(dir.path(), [1u8; 32]).unwrap();
        store_a.save_session(&[3u8; 38], b"payload").unwrap();
        drop(store_a);

        // F14 (WP-K): reopening under a DIFFERENT DEK must FAIL CLOSED at open
        // (fingerprint mismatch) — not silently fail to decrypt and drop rows.
        assert!(
            MessageStore::open(dir.path(), [2u8; 32]).is_err(),
            "wrong-DEK reopen must be rejected by the fingerprint gate"
        );
    }

    fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn message_content_is_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let sender = [1u8; 38];
        let recipient = [2u8; 38];
        let marker = b"unique-plaintext-marker-blorbo";
        store
            .store_message(&sender, &recipient, marker, 60)
            .unwrap();

        // Raw row must not contain the marker.
        let mut stmt = store
            .conn
            .prepare("SELECT ciphertext FROM messages WHERE recipient = ?1")
            .unwrap();
        let raw: Vec<u8> = stmt
            .query_row(params![&recipient[..]], |row| row.get(0))
            .unwrap();
        assert!(
            !contains_subslice(&raw, marker),
            "messages.ciphertext still contains plaintext — encryption-at-rest broken"
        );
        assert_eq!(raw[0], AT_REST_VERSION);

        // Round-trip via public API gives plaintext back.
        let history = store.get_recent_messages(10).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].ciphertext, marker);
    }

    #[test]
    fn outbox_queue_drain_delete() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [7u8; 38];

        assert!(store.outbox_get_for(&peer).unwrap().is_empty());
        let id1 = store.outbox_add(&peer, b"hello bob", 60).unwrap();
        let id2 = store.outbox_add(&peer, b"and a follow-up", 60).unwrap();

        let queued = store.outbox_get_for(&peer).unwrap();
        assert_eq!(queued.len(), 2);
        // The plaintext path returns is_wire_bytes = false.
        assert_eq!(queued[0], (id1, b"hello bob".to_vec(), false));
        assert_eq!(queued[1], (id2, b"and a follow-up".to_vec(), false));

        // After delivery, caller deletes.
        store.outbox_delete(id1).unwrap();
        let after = store.outbox_get_for(&peer).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].0, id2);
    }

    #[test]
    fn outbox_add_wire_round_trips_with_kind_flag() {
        // Phase 5: outbox_add_wire stores already-encrypted bytes and
        // returns them via outbox_get_for tagged is_wire_bytes = true,
        // so the drain path knows not to re-encrypt.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [11u8; 38];

        let plain_id = store.outbox_add(&peer, b"plaintext one", 60).unwrap();
        let wire_id = store
            .outbox_add_wire(&peer, b"opaque-protocol-message-bytes", 60)
            .unwrap();

        let queued = store.outbox_get_for(&peer).unwrap();
        assert_eq!(queued.len(), 2);
        // Insertion order preserved.
        let (got_plain_id, got_plain, got_plain_wire) = &queued[0];
        let (got_wire_id, got_wire, got_wire_wire) = &queued[1];
        assert_eq!(*got_plain_id, plain_id);
        assert_eq!(got_plain.as_slice(), b"plaintext one");
        assert!(
            !got_plain_wire,
            "plaintext rows must report is_wire_bytes=false"
        );
        assert_eq!(*got_wire_id, wire_id);
        assert_eq!(got_wire.as_slice(), b"opaque-protocol-message-bytes");
        assert!(got_wire_wire, "wire rows must report is_wire_bytes=true");
    }

    #[test]
    fn outbox_is_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [8u8; 38];
        let marker = b"outbox-secret-marker-fnord";
        store.outbox_add(&peer, marker, 60).unwrap();

        // peer_id is HMAC-tagged at rest (F12), so a by-peer filter on
        // the raw peer would no longer match; the single row is enough.
        let mut stmt = store.conn.prepare("SELECT ciphertext FROM outbox").unwrap();
        let raw: Vec<u8> = stmt.query_row([], |row| row.get(0)).unwrap();
        assert!(
            !contains_subslice(&raw, marker),
            "outbox ciphertext leaks plaintext"
        );
        assert_eq!(raw[0], AT_REST_VERSION);
    }

    #[test]
    fn outbox_cleanup_expired_drops_old_rows() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [9u8; 38];

        // Add a row with a very old created_at to simulate expiry.
        let _id = store.outbox_add(&peer, b"old", 1).unwrap();
        // Backdate the row directly so it's already expired. (peer_id
        // is HMAC-tagged at rest now, so backdate the lone row outright
        // rather than filtering by the raw peer.)
        store
            .conn
            .execute("UPDATE outbox SET created_at = 0", [])
            .unwrap();

        // Selection must exclude expired work before the hourly sweep runs.
        assert!(store.outbox_get_for(&peer).unwrap().is_empty());
        let live_id = store.outbox_add(&peer, b"live", 60).unwrap();
        assert_eq!(store.outbox_get_for(&peer).unwrap()[0].0, live_id);
        store.outbox_delete(live_id).unwrap();
        let deleted = store.outbox_cleanup_expired().unwrap();
        assert_eq!(deleted, 1);
        assert!(store.outbox_get_for(&peer).unwrap().is_empty());
    }

    #[test]
    fn outbox_peer_id_is_hmac_tagged_at_rest() {
        // F12: the recipient PeerId must not sit in the clear in the
        // outbox.peer_id column. After an add, the stored value is the
        // 32-byte HMAC tag — not the raw peer — and lookup still works.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let peer = [13u8; 38];

        store.outbox_add(&peer, b"queued for later", 60).unwrap();

        let stored: Vec<u8> = store
            .conn
            .query_row("SELECT peer_id FROM outbox", [], |r| r.get(0))
            .unwrap();
        assert_ne!(stored, peer.to_vec(), "raw PeerId must not be on disk");
        assert_eq!(stored.len(), 32, "stored peer_id is an HMAC-SHA256 tag");
        assert_eq!(stored, outbox_peer_tag(&test_dek(), &peer));

        // Lookup by the original peer still resolves the row.
        let queued = store.outbox_get_for(&peer).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1, b"queued for later");

        // A different DEK produces a different tag — the mapping is
        // opaque without the keyring key.
        assert_ne!(
            outbox_peer_tag(&[7u8; 32], &peer),
            outbox_peer_tag(&test_dek(), &peer),
        );
    }

    #[test]
    fn delete_contact_rolls_back_contact_when_history_delete_fails() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store.add_contact(b"alice", b"public", Some("Alice")).unwrap();
        store.store_message(b"alice", b"self", b"keep history", 3600).unwrap();
        store.conn.execute_batch("CREATE TRIGGER fail_history_delete BEFORE DELETE ON messages BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert!(store.delete_contact(b"alice").is_err());
        assert_eq!(store.get_contacts().unwrap().len(), 1);
        assert_eq!(store.get_recent_messages(10).unwrap().len(), 1);
    }

    #[test]
    fn outbox_peer_id_migration_retags_legacy_rows() {
        // A pre-F12 database has raw PeerId bytes in outbox.peer_id and
        // user_version = 0. Re-opening the store must re-tag those rows
        // so drain still finds them — without the migration, mail
        // queued before the upgrade would be silently orphaned.
        let dir = tempdir().unwrap();
        let peer = [21u8; 38];

        {
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            // Simulate a pre-F12 row: raw peer_id in the column, and
            // rewind the schema marker so the next open re-migrates.
            let body = store.encrypt_at_rest(b"legacy queued message");
            store
                .conn
                .execute(
                    "INSERT INTO outbox
                       (peer_id, ciphertext, created_at, ttl, is_wire_bytes)
                     VALUES (?1, ?2, ?3, ?4, 0)",
                    params![&peer[..], body, chrono_time(), 3600],
                )
                .unwrap();
            store.conn.execute("PRAGMA user_version = 0", []).unwrap();
        }

        // Re-open: the F12 migration runs and re-tags the legacy row.
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();

        let stored: Vec<u8> = store
            .conn
            .query_row("SELECT peer_id FROM outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(stored, outbox_peer_tag(&test_dek(), &peer));

        // The legacy row is now reachable through the normal API.
        let queued = store.outbox_get_for(&peer).unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1, b"legacy queued message");

        // The migration is one-shot: user_version is bumped, so a
        // second open must not double-tag the (now 32-byte) value.
        drop(store);
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let again: Vec<u8> = store
            .conn
            .query_row("SELECT peer_id FROM outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(again, outbox_peer_tag(&test_dek(), &peer));
    }

    #[test]
    fn mailbox_drops_basic_lifecycle() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let recip = [0xAAu8; 38];
        let now = chrono_time();

        let id = store
            .mailbox_drop_record(&recip, 12345, b"ciphertext-bytes", now + 86400)
            .unwrap();

        // A fresh row is not due within the republish interval. Do not rely
        // on the wall clock staying in the same second during this test.
        let due = store.mailbox_drops_due_for_republish(3600).unwrap();
        assert!(due.iter().all(|(rid, ..)| *rid != id));

        // After a long-enough threshold it shows up.
        let due = store.mailbox_drops_due_for_republish(-10).unwrap();
        assert!(due.iter().any(|(rid, ..)| *rid == id));
        let (_, got_recip, got_slot, got_ct) = due.iter().find(|(rid, ..)| *rid == id).unwrap();
        assert_eq!(got_recip, &recip[..]);
        assert_eq!(*got_slot, 12345);
        assert_eq!(got_ct, b"ciphertext-bytes");

        // Mark republished — last_published_at advances.
        store.mailbox_drop_touch(id).unwrap();
        let due = store.mailbox_drops_due_for_republish(3600).unwrap();
        assert!(due.iter().all(|(rid, ..)| *rid != id));

        // ACK removes from due-list.
        store.mailbox_drop_ack(id).unwrap();
        let due = store.mailbox_drops_due_for_republish(-10).unwrap();
        assert!(due.iter().all(|(rid, ..)| *rid != id));
    }

    #[test]
    fn mailbox_drop_ciphertext_is_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let needle = b"mailbox-secret-pls-no-leak";
        store
            .mailbox_drop_record(&[0xBBu8; 38], 1, needle, chrono_time() + 3600)
            .unwrap();
        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT wire_ciphertext FROM mailbox_drops LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!contains_subslice(&raw, needle));
        assert_eq!(raw[0], AT_REST_VERSION);
    }

    #[test]
    fn mailbox_poll_state_roundtrip() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        assert_eq!(store.mailbox_last_polled_slot().unwrap(), 0);
        store.mailbox_set_last_polled_slot(42).unwrap();
        assert_eq!(store.mailbox_last_polled_slot().unwrap(), 42);
        // Idempotent update.
        store.mailbox_set_last_polled_slot(100).unwrap();
        assert_eq!(store.mailbox_last_polled_slot().unwrap(), 100);
    }

    #[test]
    fn mailbox_drops_cleanup_drops_expired_and_old_acks() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let recip = [0xCCu8; 38];

        // Expired
        let id_exp = store
            .mailbox_drop_record(&recip, 1, b"e", chrono_time() - 1)
            .unwrap();
        // Live + ACKed long ago
        let id_old_ack = store
            .mailbox_drop_record(&recip, 2, b"o", chrono_time() + 86400)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE mailbox_drops SET acknowledged_at = 0 WHERE id = ?1",
                params![id_old_ack],
            )
            .unwrap();
        // Live, not acked
        let id_live = store
            .mailbox_drop_record(&recip, 3, b"l", chrono_time() + 86400)
            .unwrap();

        let removed = store.mailbox_drops_cleanup().unwrap();
        assert_eq!(removed, 2);

        let due = store.mailbox_drops_due_for_republish(-1).unwrap();
        let ids: Vec<i64> = due.iter().map(|(id, ..)| *id).collect();
        assert!(!ids.contains(&id_exp));
        assert!(!ids.contains(&id_old_ack));
        assert!(ids.contains(&id_live));
    }

    #[test]
    fn message_with_wrong_dek_is_skipped_not_errored() {
        // §10 row-level resilience: a single un-decryptable row (e.g. on-disk
        // corruption) under the CORRECT DEK is skipped, not fatal. (Whole-DB
        // wrong-DEK is now rejected at open by the F14 fingerprint gate — see
        // `wrong_dek_fails_to_decrypt`.)
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store
            .store_message(&[1u8; 38], &[2u8; 38], b"hello", 60)
            .unwrap();
        // Corrupt the ciphertext in place (same DEK → fingerprint still matches).
        store
            .conn
            .execute("UPDATE messages SET ciphertext = X'00010203'", [])
            .unwrap();
        let history = store.get_recent_messages(10).unwrap();
        assert!(
            history.is_empty(),
            "corrupted row must be filtered, not error"
        );
    }

    #[test]
    fn same_dek_reopen_ok() {
        // F14: reopening under the SAME DEK matches the fingerprint and succeeds.
        let dir = tempdir().unwrap();
        {
            let store = MessageStore::open(dir.path(), [5u8; 32]).unwrap();
            store.save_session(&[8u8; 38], b"data").unwrap();
        }
        assert!(
            MessageStore::open(dir.path(), [5u8; 32]).is_ok(),
            "same-DEK reopen must succeed"
        );
    }

    #[test]
    fn legacy_db_without_fingerprint_rejects_wrong_dek_seed() {
        // F14 trial-decrypt-before-seed: a populated DB with NO fingerprint (a
        // pre-F14 legacy DB) must NOT adopt a wrong DEK and drop its history.
        let dir = tempdir().unwrap();
        {
            let store = MessageStore::open(dir.path(), [1u8; 32]).unwrap();
            store.save_session(&[7u8; 38], b"data").unwrap();
            store
                .conn
                .execute("DELETE FROM dek_fingerprint", [])
                .unwrap(); // simulate pre-F14
        }
        // Wrong DEK: trial-decrypt fails → refuse to seed (fail closed).
        assert!(
            MessageStore::open(dir.path(), [2u8; 32]).is_err(),
            "must not seed a wrong-DEK fingerprint on a populated legacy DB"
        );
        // Correct DEK: trial-decrypt succeeds → seed + open.
        assert!(
            MessageStore::open(dir.path(), [1u8; 32]).is_ok(),
            "correct DEK on a legacy DB must seed and open"
        );
    }

    #[test]
    fn subnet24_of_buckets_ipv4_and_skips_dns() {
        assert_eq!(
            subnet24_of("/ip4/1.2.3.4/tcp/4001").as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            subnet24_of("/ip4/10.0.0.99/udp/1").as_deref(),
            Some("10.0.0")
        );
        assert_eq!(subnet24_of("/dns4/relay.example/tcp/443"), None);
        assert_eq!(
            subnet24_of("/ip6/2001:db8:abcd::1/tcp/4001").as_deref(),
            Some("2001:db8:abcd")
        );
    }

    #[test]
    fn peer_cache_recent_good_serves_outbound_only() {
        // F29: an inbound (Sybil-flood) row is NOT re-served as a seed.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store
            .peer_cache_upsert(b"\x01", "/ip4/1.2.3.4/tcp/1", "dialed", "outbound", 10)
            .unwrap();
        store
            .peer_cache_upsert(b"\x02", "/ip4/5.6.7.8/tcp/2", "inbound", "inbound", 20)
            .unwrap();
        let served = store.peer_cache_recent_good(50).unwrap();
        assert_eq!(served.len(), 1, "only the outbound peer is served");
        assert_eq!(served[0].0, b"\x01".to_vec());
    }

    #[test]
    fn peer_cache_per_subnet_cap_limits_one_24() {
        // F29: a flood of outbound peers all in one /24 is capped (eclipse).
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        for i in 0..5u8 {
            store
                .peer_cache_upsert(
                    &[i],
                    &format!("/ip4/9.9.9.{}/tcp/1", i),
                    "dialed",
                    "outbound",
                    i as i64,
                )
                .unwrap();
        }
        let served = store.peer_cache_recent_good(50).unwrap();
        assert_eq!(served.len(), 3, "one /24 capped at PER_SUBNET_SEED_CAP");
    }

    #[test]
    fn peer_cache_provenance_columns_present_and_reopen_idempotent() {
        let dir = tempdir().unwrap();
        {
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            store
                .conn
                .execute(
                    "INSERT INTO peer_cache
                         (peer_id, multiaddr, last_good_at, source, dial_direction, subnet24)
                     VALUES (X'01', '/ip4/1.2.3.4/tcp/1', 1, 'dialed-vetted', 'outbound', '1.2.3')",
                    [],
                )
                .unwrap();
        }
        // Reopen re-runs the ADD COLUMN migration — must be idempotent (no error).
        assert!(MessageStore::open(dir.path(), test_dek()).is_ok());
    }

    // ─────────────────── Phase 5 group-chat storage tests ───────────────────

    fn gid(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn group_upsert_and_get_roundtrip() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();

        let g = gid(0xA1);
        assert!(store.group_get(&g).unwrap().is_none());

        store.group_upsert(&g, "team-alpha", &[1u8; 38], 0).unwrap();
        let row = store.group_get(&g).unwrap().expect("present");
        assert_eq!(row.group_id, g);
        assert_eq!(row.name, "team-alpha");
        assert_eq!(row.founder_pid, vec![1u8; 38]);
        assert_eq!(row.epoch, 0);

        // Upsert with new epoch + name; row is updated in place.
        store
            .group_upsert(&g, "team-alpha-v2", &[1u8; 38], 3)
            .unwrap();
        let row2 = store.group_get(&g).unwrap().expect("present");
        assert_eq!(row2.name, "team-alpha-v2");
        assert_eq!(row2.epoch, 3);
        assert_eq!(
            row2.created_at, row.created_at,
            "created_at preserved on upsert"
        );
    }

    #[test]
    fn group_upsert_founder_is_write_once() {
        // F20 (WP-G) regression: a second CreateGroup for an existing group_id, signed by a
        // DIFFERENT member, must NOT overwrite the stored founder_pid (no authority takeover),
        // and must NOT lower the epoch (no §25.3 monotonicity reset).
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();

        let g = gid(0xF2);
        let real_founder = [0x11u8; 38];
        let attacker = [0x99u8; 38];

        store.group_upsert(&g, "real", &real_founder, 5).unwrap();

        // Attacker re-creates the same group_id with their own pid and a reset epoch=0.
        store.group_upsert(&g, "hijacked", &attacker, 0).unwrap();

        let row = store.group_get(&g).unwrap().expect("present");
        assert_eq!(
            row.founder_pid,
            real_founder.to_vec(),
            "founder must be write-once"
        );
        assert_eq!(row.epoch, 5, "epoch must never be lowered by a re-create");
    }

    #[test]
    fn their_sender_watermark_get_floor_when_absent() {
        // F21/F22: a peer with no prior SKD returns the floor, never panics.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let (epoch, gen, vp) = store
            .their_sender_watermark_get(&gid(0x5A), &[7u8; 38])
            .unwrap();
        assert_eq!((epoch, gen), (0, 0));
        assert!(vp.is_empty());
    }

    #[test]
    fn their_sender_key_install_atomic_writes_blob_and_watermark() {
        // F21/F22: install writes the chain blob AND advances the watermark together.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0x5B);
        let state = crate::crypto::megolm::ReceiverChain::from_bundle(
            &crate::crypto::megolm::SenderChain::new().current_bundle(),
        )
        .to_json()
        .unwrap();
        let peer = [8u8; 38];
        let vp = [0xABu8; 32];
        store
            .their_sender_key_install_atomic(&g, &peer, &state, 3, 5, &vp)
            .unwrap();
        assert_eq!(
            store.their_sender_key_load(&g, &peer).unwrap().unwrap(),
            state.clone()
        );
        let (epoch, gen, got_vp) = store.their_sender_watermark_get(&g, &peer).unwrap();
        assert_eq!((epoch, gen), (3, 5));
        assert_eq!(got_vp, vp.to_vec());
    }

    #[test]
    fn their_sender_key_delete_retains_watermark() {
        // F21 conflict-resolution: per-member delete drops the chain blob but
        // RETAINS the (epoch, gen) high-water mark (closes remove+readd replay).
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0x5E);
        let state = crate::crypto::megolm::ReceiverChain::from_bundle(
            &crate::crypto::megolm::SenderChain::new().current_bundle(),
        )
        .to_json()
        .unwrap();
        let peer = [11u8; 38];
        store
            .their_sender_key_install_atomic(&g, &peer, &state, 2, 3, &[2u8; 32])
            .unwrap();
        store.their_sender_key_delete(&g, &peer).unwrap();
        assert!(store.their_sender_key_load(&g, &peer).unwrap().is_none());
        let (e, gn, _) = store.their_sender_watermark_get(&g, &peer).unwrap();
        assert_eq!(
            (e, gn),
            (2, 3),
            "watermark retained across per-member delete"
        );
    }

    #[test]
    fn group_leave_epoch_record_is_monotone() {
        // F23: a lower replayed Leave epoch cannot lower the stored high-water mark.
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0x5C);
        let m = [9u8; 38];
        assert_eq!(store.group_leave_epoch_get(&g, &m).unwrap(), None);
        store.group_leave_epoch_record(&g, &m, 4).unwrap();
        store.group_leave_epoch_record(&g, &m, 2).unwrap(); // replay of older Leave
        assert_eq!(store.group_leave_epoch_get(&g, &m).unwrap(), Some(4));
    }

    #[test]
    fn group_forget_cascades_watermarks() {
        // WP-G: whole-group teardown removes the watermark rows too (no orphans).
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0x5D);
        let state = crate::crypto::megolm::ReceiverChain::from_bundle(
            &crate::crypto::megolm::SenderChain::new().current_bundle(),
        )
        .to_json()
        .unwrap();
        let peer = [10u8; 38];
        store.group_upsert(&g, "g", &[1u8; 38], 0).unwrap();
        store
            .their_sender_key_install_atomic(&g, &peer, &state, 1, 1, &[1u8; 32])
            .unwrap();
        store.group_leave_epoch_record(&g, &peer, 1).unwrap();
        store.group_forget(&g).unwrap();
        let (e, gn, _) = store.their_sender_watermark_get(&g, &peer).unwrap();
        assert_eq!((e, gn), (0, 0), "watermark gone after forget");
        assert_eq!(store.group_leave_epoch_get(&g, &peer).unwrap(), None);
    }

    #[test]
    fn migration_v2_backfills_watermark_for_legacy_their_sender_keys() {
        // WP-G migration: a pre-WP-G their_sender_keys row gets a floor watermark
        // seeded on the 1->2 backfill (so legacy chains accept the next bundle).
        let dir = tempdir().unwrap();
        let g = gid(0x6A);
        let peer = [12u8; 38];
        {
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            store
                .their_sender_key_save(&g, &peer, b"legacy-chain")
                .unwrap();
            // Force the WP-G backfill to re-run on next open (simulate pre-WP-G db).
            store.conn.execute("PRAGMA user_version = 1", []).unwrap();
            // Remove the watermark the install path would have created, leaving a
            // bare legacy chain row exactly as a pre-WP-G build would have.
            store
                .conn
                .execute("DELETE FROM their_sender_watermarks", [])
                .unwrap();
        }
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let (epoch, gen, vp) = store.their_sender_watermark_get(&g, &peer).unwrap();
        assert_eq!((epoch, gen), (0, 0));
        assert!(
            vp.is_empty(),
            "legacy backfill seeds empty verify_pub (accept-and-seed)"
        );
    }

    #[test]
    fn group_list_returns_all_groups_oldest_first() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        store.group_upsert(&gid(1), "first", &[1u8; 38], 0).unwrap();
        store
            .group_upsert(&gid(2), "second", &[2u8; 38], 0)
            .unwrap();
        let list = store.group_list().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "first");
        assert_eq!(list[1].name, "second");
    }

    #[test]
    fn group_bump_epoch_persists() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(7);
        store.group_upsert(&g, "g", &[1u8; 38], 0).unwrap();
        store.group_bump_epoch(&g, 12).unwrap();
        assert_eq!(store.group_get(&g).unwrap().unwrap().epoch, 12);
    }

    #[test]
    fn group_member_add_remove_idempotent() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(1);
        store.group_upsert(&g, "g", &[0u8; 38], 0).unwrap();

        let alice = [0xAAu8; 38];
        let bob = [0xBBu8; 38];

        store.group_member_add(&g, &alice).unwrap();
        store.group_member_add(&g, &bob).unwrap();
        // Re-adding alice is a no-op (ON CONFLICT DO NOTHING).
        store.group_member_add(&g, &alice).unwrap();

        let members = store.group_members(&g).unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.contains(&alice.to_vec()));
        assert!(members.contains(&bob.to_vec()));

        store.group_member_remove(&g, &alice).unwrap();
        // Remove of an absent member is a no-op (idempotent).
        store.group_member_remove(&g, &alice).unwrap();
        let members = store.group_members(&g).unwrap();
        assert_eq!(members, vec![bob.to_vec()]);
    }

    #[test]
    fn my_sender_key_roundtrip_and_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0xCC);
        let plaintext = b"opaque-chain-state-blob".to_vec();

        assert!(store.my_sender_key_load(&g).unwrap().is_none());
        store.my_sender_key_save(&g, &plaintext).unwrap();
        let loaded = store.my_sender_key_load(&g).unwrap().expect("present");
        assert_eq!(loaded, plaintext);

        // Direct table read returns the AEAD-wrapped bytes, NOT the
        // plaintext — protects against a "we accidentally stored it
        // plaintext" regression.
        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT state_blob FROM my_sender_keys WHERE group_id = ?1",
                params![&g[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw, plaintext, "state_blob must be ciphertext on disk");
        assert!(
            raw.len() > plaintext.len(),
            "AEAD adds nonce + tag overhead"
        );
    }

    #[test]
    fn their_sender_key_roundtrip_per_peer() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0xDD);
        let alice = [0xAAu8; 38];
        let bob = [0xBBu8; 38];

        store
            .their_sender_key_save(&g, &alice, b"alice-chain")
            .unwrap();
        store.their_sender_key_save(&g, &bob, b"bob-chain").unwrap();
        assert_eq!(
            store.their_sender_key_load(&g, &alice).unwrap().as_deref(),
            Some(&b"alice-chain"[..])
        );
        assert_eq!(
            store.their_sender_key_load(&g, &bob).unwrap().as_deref(),
            Some(&b"bob-chain"[..])
        );

        store.their_sender_key_delete(&g, &alice).unwrap();
        assert!(store.their_sender_key_load(&g, &alice).unwrap().is_none());
        // Bob's chain is untouched.
        assert_eq!(
            store.their_sender_key_load(&g, &bob).unwrap().as_deref(),
            Some(&b"bob-chain"[..])
        );
    }

    #[test]
    fn group_message_store_and_get_oldest_first() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0xEE);
        let alice = [0xAAu8; 38];
        let bob = [0xBBu8; 38];

        store.group_message_store(&g, &alice, b"hello", 60).unwrap();
        store.group_message_store(&g, &bob, b"hi", 60).unwrap();

        let history = store.group_messages_get(&g).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].plaintext, b"hello");
        assert_eq!(history[1].plaintext, b"hi");
        assert_eq!(history[0].sender, alice.to_vec());
        assert_eq!(history[1].sender, bob.to_vec());
    }

    #[test]
    fn group_message_is_encrypted_at_rest() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0xEF);
        let alice = [0xAAu8; 38];
        let plaintext = b"sensitive group chat content";
        store
            .group_message_store(&g, &alice, plaintext, 60)
            .unwrap();

        let raw: Vec<u8> = store
            .conn
            .query_row(
                "SELECT ciphertext FROM group_messages WHERE group_id = ?1",
                params![&g[..]],
                |r| r.get(0),
            )
            .unwrap();
        assert_ne!(raw, plaintext.to_vec());
        // Plaintext substring must not appear in the at-rest blob.
        assert!(
            raw.windows(plaintext.len()).all(|w| w != plaintext),
            "plaintext leaked into on-disk row"
        );
    }

    #[test]
    fn group_forget_removes_metadata_keeps_history() {
        let dir = tempdir().unwrap();
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        let g = gid(0xF0);
        let me = [0xAAu8; 38];

        store.group_upsert(&g, "g", &me, 0).unwrap();
        store.group_member_add(&g, &me).unwrap();
        store.my_sender_key_save(&g, b"my-chain").unwrap();
        store
            .their_sender_key_save(&g, &[0xBBu8; 38], b"their-chain")
            .unwrap();
        store
            .group_message_store(&g, &me, b"historical msg", 60)
            .unwrap();

        store.group_forget(&g).unwrap();

        assert!(store.group_get(&g).unwrap().is_none());
        assert!(store.group_members(&g).unwrap().is_empty());
        assert!(store.my_sender_key_load(&g).unwrap().is_none());
        assert!(store
            .their_sender_key_load(&g, &[0xBBu8; 38])
            .unwrap()
            .is_none());
        // Local message history is intentionally retained for audit.
        let history = store.group_messages_get(&g).unwrap();
        assert_eq!(history.len(), 1);
    }

    #[test]
    fn group_open_is_idempotent() {
        // Re-opening an existing db must not error on CREATE TABLE — all
        // schema statements use IF NOT EXISTS.
        let dir = tempdir().unwrap();
        let g = gid(0xAB);
        {
            let store = MessageStore::open(dir.path(), test_dek()).unwrap();
            store.group_upsert(&g, "persist", &[1u8; 38], 0).unwrap();
        }
        let store = MessageStore::open(dir.path(), test_dek()).unwrap();
        assert!(store.group_get(&g).unwrap().is_some());
    }
}
