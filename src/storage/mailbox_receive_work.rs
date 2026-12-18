use super::*;
type FetchRow = (Vec<u8>, Vec<u8>, i64, Vec<u8>, i64, Vec<u8>);

impl MessageStore {
    fn decode_fetch(&self, row: FetchRow) -> Result<(FetchKey, FetchBody)> {
        let (keeper, epoch, sequence, tag, expiry, blob) = row;
        let body: FetchBody = decode(&self.decrypt_at_rest(&blob)?)?;
        ensure!(
            body.version == 1
                && self.keeper_index(&body.keeper) == keeper
                && body.epoch.as_slice() == epoch
                && sequence > 0
                && body.entry.sequence == sequence as u64
                && body.entry.expires_at == expiry
                && self.fetch_index(&body.entry) == tag
                && body.entry.locator(&body.recipient).key() == body.entry.record_key,
            "mailbox fetch binding mismatch"
        );
        if let Some(record) = &body.record {
            Self::fetch_record_matches(&body, record)?;
        }
        Ok((
            FetchKey {
                keeper: body.keeper.clone(),
                epoch: body.epoch,
                tag,
            },
            body,
        ))
    }
    fn fetch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FetchRow> {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
        ))
    }
    fn load_fetch(&self, key: &FetchKey) -> Result<FetchBody> {
        let row = self.conn.query_row(
            "SELECT keeper_tag,db_epoch,sequence,record_tag,expires_at,body FROM mailbox_fetch
            WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
            params![self.keeper_index(&key.keeper), &key.epoch[..], key.tag],
            Self::fetch_row,
        )?;
        let (_, body) = self.decode_fetch(row)?;
        ensure!(
            body.keeper == key.keeper && body.epoch == key.epoch,
            "wrong fetch key"
        );
        Ok(body)
    }
    fn fetch_record_matches(body: &FetchBody, record: &MailboxRecord) -> Result<()> {
        ensure!(
            record.sender == body.entry.sender
                && record.recipient == body.recipient
                && record.drop_id == body.entry.drop_id
                && record.record_key() == body.entry.record_key
                && record.expires_at == body.entry.expires_at
                && record.wire.len() == body.entry.wire_len as usize,
            "mailbox record differs from signed index"
        );
        Ok(())
    }
    pub fn mailbox_due_fetches(
        &self,
        recipient: &[u8],
        now: i64,
        limit: usize,
    ) -> Result<Vec<FetchTask>> {
        self.mailbox_due_fetches_of(recipient, now, limit, None)
    }
    /// `bulk`: records of a voice size, which are downloaded one at a time, or
    /// everything else. The size is only a hint: the parser decides.
    pub fn mailbox_due_fetches_of(
        &self,
        recipient: &[u8],
        now: i64,
        limit: usize,
        bulk: Option<bool>,
    ) -> Result<Vec<FetchTask>> {
        let mut select = self.conn.prepare(
            "SELECT keeper_tag,db_epoch,sequence,record_tag,expires_at,body FROM mailbox_fetch
            WHERE state IN ('pending','deferred') AND expires_at>?1 AND next_attempt<=?1
            AND (?3 IS NULL OR bulk=?3) ORDER BY (state='deferred') DESC,next_attempt,sequence LIMIT ?2",
        )?;
        let rows = select.query_map(params![now, limit.min(128) as i64, bulk], Self::fetch_row)?;
        let mut tasks = Vec::new();
        for row in rows {
            let (key, body) = self.decode_fetch(row?)?;
            ensure!(
                body.recipient == recipient,
                "fetch recipient differs from active identity"
            );
            tasks.push(FetchTask {
                key,
                entry: body.entry,
                record: body.record,
            });
        }
        Ok(tasks)
    }
    pub fn mailbox_fetch_attempt(&self, key: &FetchKey, now: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        self.load_fetch(key)?;
        let attempts:Option<i64>=tx.query_row("SELECT attempts FROM mailbox_fetch WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3
            AND state IN ('pending','deferred') AND expires_at>?4 AND next_attempt<=?4",
            params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag,now],|r|r.get(0)).optional()?;
        let Some(attempts) = attempts else {
            return Ok(false);
        };
        let delay = (5i64 * (1 << attempts.min(6))).min(300);
        tx.execute("UPDATE mailbox_fetch SET attempts=min(attempts+1,1000000),next_attempt=min(expires_at,?4)
            WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag,now.saturating_add(delay)])?;
        tx.commit()?;
        Ok(true)
    }
    pub fn mailbox_save_fetched(
        &self,
        key: &FetchKey,
        record: MailboxRecord,
        now: i64,
    ) -> Result<()> {
        record.validate(now, None)?;
        let tx = self.conn.unchecked_transaction()?;
        let mut body = self.load_fetch(key)?;
        Self::fetch_record_matches(&body, &record)?;
        if let Some(old) = &body.record {
            ensure!(old == &record, "immutable fetched record changed");
        }
        body.record = Some(record);
        body.last_error = None;
        let blob = self.encrypt_at_rest(&encode(&body)?);
        let (total,old):(i64,i64)=tx.query_row("SELECT (SELECT coalesce(sum(length(body)),0) FROM mailbox_fetch),length(body) FROM mailbox_fetch
            WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag],|r|Ok((r.get(0)?,r.get(1)?)))?;
        ensure!(
            total - old + blob.len() as i64 <= MAX_FETCH_BYTES,
            "mailbox fetch byte quota exceeded"
        );
        tx.execute("UPDATE mailbox_fetch SET body=?4,state='deferred' WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
            params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag,blob])?;
        tx.commit()?;
        Ok(())
    }
    pub fn mailbox_fetch_error(&self, key: &FetchKey, code: &str, terminal: bool) -> Result<()> {
        ensure!(code.len() <= 80, "mailbox error code too long");
        let tx = self.conn.unchecked_transaction()?;
        let mut body = self.load_fetch(key)?;
        if body.last_error.as_deref() != Some(code) {
            body.last_error = Some(code.to_owned());
            tx.execute("UPDATE mailbox_fetch SET body=?4 WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
                params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag,self.encrypt_at_rest(&encode(&body)?)])?;
        }
        if terminal {
            tx.execute("UPDATE mailbox_fetch SET state='rejected' WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
            params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag])?;
            // A refused voice record would otherwise hold its room until expiry.
            if crate::protocol::voice::TIERS.iter().any(|t| t.wire == body.entry.wire_len as usize) {
                body.record = None;
                tx.execute("UPDATE mailbox_fetch SET body=?4 WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
                    params![self.keeper_index(&key.keeper),&key.epoch[..],key.tag,self.encrypt_at_rest(&encode(&body)?)])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
    fn ack_index(&self, task: &AckTask) -> Vec<u8> {
        let mut fields = Vec::new();
        crate::protocol::mailbox::lp(&mut fields, &task.keeper);
        fields.extend_from_slice(
            &DropLocator {
                sender: task.ack.sender.clone(),
                recipient: task.ack.recipient.clone(),
                drop_id: task.ack.drop_id,
            }
            .key(),
        );
        fields.extend_from_slice(&task.ack.expires_at.to_be_bytes());
        self.repair_index(b"mailbox-v2-ack-intent", &fields)
    }
    /// Call only after the common receive pipeline verified the actual sealed sender.
    /// SQL state='applied', keeper Stored, or an outer signature never suffice.
    pub fn mailbox_ack_committed_fetch(
        &self,
        key: &FetchKey,
        signer: &libp2p::identity::Keypair,
        now: i64,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let body = self.load_fetch(key)?;
        let record = body
            .record
            .as_ref()
            .ok_or_else(|| anyhow!("no fetched record"))?;
        record.validate(now, None)?;
        let (envelope, payload) = crate::protocol::voice::open_wire(&record.wire)?;
        let receipt = self.dm_receipt_tag(
            &record.sender,
            &record.recipient,
            &crate::protocol::voice::receipt_payload(&payload)?,
        );
        let expiry = envelope
            .timestamp
            .checked_add(envelope.ttl)
            .ok_or_else(|| anyhow!("envelope expiry overflow"))?;
        let committed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM dm_receipts WHERE receipt_tag=?1 AND expires_at=?2 AND expires_at>?3)",params![receipt,expiry,now],|r|r.get(0))?;
        ensure!(committed, "application receipt missing or deadline differs");
        let task = AckTask {
            version: 1,
            keeper: body.keeper.clone(),
            ack: RecipientAck::applied(record, signer)?,
        };
        let tag = self.ack_index(&task);
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM mailbox_ack_intents WHERE record_tag!=?1",
            [&tag],
            |r| r.get(0),
        )?;
        ensure!(count < MAX_ACK_TASKS, "mailbox ACK intent quota exceeded");
        tx.execute(
            "INSERT INTO mailbox_ack_intents(record_tag,expires_at,body) VALUES(?1,?2,?3)
            ON CONFLICT(record_tag) DO UPDATE SET body=excluded.body",
            params![
                tag,
                task.ack.expires_at,
                self.encrypt_at_rest(&encode(&task)?)
            ],
        )?;
        tx.execute(
            "DELETE FROM mailbox_fetch WHERE keeper_tag=?1 AND db_epoch=?2 AND record_tag=?3",
            params![self.keeper_index(&key.keeper), &key.epoch[..], key.tag],
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn mailbox_due_acks(
        &self,
        recipient: &[u8],
        now: i64,
        limit: usize,
    ) -> Result<Vec<AckTask>> {
        let mut select=self.conn.prepare("SELECT record_tag,expires_at,body FROM mailbox_ack_intents WHERE expires_at>?1 AND next_attempt<=?1 ORDER BY next_attempt LIMIT ?2")?;
        let rows = select.query_map(params![now, limit.min(128) as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut tasks = Vec::new();
        for row in rows {
            let (tag, expiry, blob) = row?;
            let task: AckTask = decode(&self.decrypt_at_rest(&blob)?)?;
            ensure!(
                task.version == 1
                    && task.ack.recipient == recipient
                    && task.ack.expires_at == expiry
                    && self.ack_index(&task) == tag,
                "mailbox ACK intent binding mismatch"
            );
            task.ack.verify_locator(&DropLocator {
                sender: task.ack.sender.clone(),
                recipient: task.ack.recipient.clone(),
                drop_id: task.ack.drop_id,
            })?;
            tasks.push(task);
        }
        Ok(tasks)
    }
    pub fn mailbox_ack_attempt(&self, task: &AckTask, now: i64) -> Result<bool> {
        let tx = self.conn.unchecked_transaction()?;
        let tag = self.ack_index(task);
        let attempts:Option<i64>=tx.query_row("SELECT attempts FROM mailbox_ack_intents WHERE record_tag=?1 AND expires_at>?2 AND next_attempt<=?2",params![tag,now],|r|r.get(0)).optional()?;
        let Some(attempts) = attempts else {
            return Ok(false);
        };
        let delay = (5i64 * (1 << attempts.min(6))).min(300);
        tx.execute("UPDATE mailbox_ack_intents SET attempts=min(attempts+1,1000000),next_attempt=min(expires_at,?2) WHERE record_tag=?1",params![tag,now.saturating_add(delay)])?;
        tx.commit()?;
        Ok(true)
    }
    pub fn mailbox_ack_stored(&self, task: &AckTask) -> Result<()> {
        self.conn.execute(
            "DELETE FROM mailbox_ack_intents WHERE record_tag=?1",
            [self.ack_index(task)],
        )?;
        Ok(())
    }
}
