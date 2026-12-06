//! Request/response signatures bind Noise identities, keeper, nonce and exact operation.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DropLocator {
    #[serde(with = "super::bytes::peer")]
    pub sender: Vec<u8>,
    #[serde(with = "super::bytes::peer")]
    pub recipient: Vec<u8>,
    pub drop_id: [u8; 32],
}
impl DropLocator {
    pub fn for_record(record: &MailboxRecord) -> Self {
        Self {
            sender: record.sender.clone(),
            recipient: record.recipient.clone(),
            drop_id: record.drop_id,
        }
    }
    pub fn key(&self) -> [u8; 32] {
        record_key(&self.sender, &self.recipient, &self.drop_id)
    }
    pub fn validate(&self) -> Result<()> {
        PeerId::from_bytes(&self.sender)?;
        PeerId::from_bytes(&self.recipient)?;
        ensure!(self.sender != self.recipient, "self mailbox locator");
        Ok(())
    }
    fn append(&self, out: &mut Vec<u8>) {
        lp(out, &self.sender);
        lp(out, &self.recipient);
        out.extend_from_slice(&self.drop_id);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum RequestBody {
    Put {
        record: MailboxRecord,
    },
    List {
        #[serde(with = "super::bytes::peer")]
        recipient: Vec<u8>,
        after: u64,
        upper: Option<u64>,
        limit: u16,
    },
    Get {
        locator: DropLocator,
    },
    Ack {
        ack: RecipientAck,
    },
    GetAck {
        locator: DropLocator,
    },
}
impl RequestBody {
    pub fn operation(&self) -> u8 {
        match self {
            Self::Put { .. } => 0,
            Self::List { .. } => 1,
            Self::Get { .. } => 2,
            Self::Ack { .. } => 3,
            Self::GetAck { .. } => 4,
        }
    }
    fn domain(&self) -> &'static [u8] {
        match self {
            Self::Put { .. } => b"ME55-mailbox-put-v1",
            Self::List { .. } => b"ME55-mailbox-list-v1",
            Self::Get { .. } => b"ME55-mailbox-get-v1",
            Self::Ack { .. } => b"ME55-mailbox-ack-v1",
            Self::GetAck { .. } => b"ME55-mailbox-get-ack-v1",
        }
    }
    fn canonical(&self) -> Vec<u8> {
        let mut out = vec![self.operation()];
        match self {
            Self::Put { record } => out.extend_from_slice(&record.signed_hash()),
            Self::List {
                recipient,
                after,
                upper,
                limit,
            } => {
                lp(&mut out, recipient);
                out.extend_from_slice(&after.to_be_bytes());
                out.push(u8::from(upper.is_some()));
                out.extend_from_slice(&upper.unwrap_or(0).to_be_bytes());
                out.extend_from_slice(&limit.to_be_bytes());
            }
            Self::Get { locator } | Self::GetAck { locator } => locator.append(&mut out),
            Self::Ack { ack } => out.extend_from_slice(&ack.signed_hash()),
        }
        out
    }
    fn authorize(&self, requester: &[u8], now: i64) -> Result<()> {
        match self {
            Self::Put { record } => record.validate(now, Some(requester)),
            Self::List {
                recipient,
                after,
                upper,
                limit,
            } => {
                ensure!(
                    requester == recipient
                        && *after <= i64::MAX as u64
                        && upper.is_none_or(|u| u >= *after && u <= i64::MAX as u64)
                        && *limit > 0
                        && usize::from(*limit) <= MAX_PAGE,
                    "invalid mailbox List scope/bounds"
                );
                Ok(())
            }
            Self::Get { locator } | Self::GetAck { locator } => {
                locator.validate()?;
                ensure!(
                    requester == locator.sender || requester == locator.recipient,
                    "mailbox Get is private to participants"
                );
                Ok(())
            }
            Self::Ack { ack } => {
                ensure!(requester == ack.recipient, "ACK publisher is not recipient");
                ack.verify_locator(&DropLocator {
                    sender: ack.sender.clone(),
                    recipient: ack.recipient.clone(),
                    drop_id: ack.drop_id,
                })
            }
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MailboxRequest {
    pub version: u32,
    #[serde(with = "super::bytes::peer")]
    pub requester: Vec<u8>,
    #[serde(with = "super::bytes::peer")]
    pub keeper: Vec<u8>,
    pub nonce: [u8; 32],
    pub expires_at: i64,
    pub body: RequestBody,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl MailboxRequest {
    pub fn new(keeper: Vec<u8>, body: RequestBody, key: &Keypair, now: i64) -> Result<Self> {
        use rand::RngCore;
        let mut nonce = [0; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut request = Self {
            version: 1,
            requester: key.public().to_peer_id().to_bytes(),
            keeper,
            nonce,
            expires_at: now.saturating_add(120),
            body,
            signature: [0; 64],
        };
        request.body.authorize(&request.requester, now)?;
        PeerId::from_bytes(&request.keeper)?;
        request.signature = sign(key, &request.signing_bytes())?;
        Ok(request)
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = self.body.domain().to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        lp(&mut out, &self.requester);
        lp(&mut out, &self.keeper);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        lp(&mut out, &self.body.canonical());
        out
    }
    pub fn signed_hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.signing_bytes());
        h.update(self.signature);
        h.finalize().into()
    }
    pub fn verify(&self, noise_peer: &[u8], keeper: &[u8], now: i64) -> Result<()> {
        ensure!(
            self.version == 1
                && self.requester == noise_peer
                && self.keeper == keeper
                && self.nonce != [0; 32]
                && self.expires_at > now
                && self.expires_at <= now.saturating_add(120),
            "mailbox request context mismatch"
        );
        PeerId::from_bytes(&self.keeper)?;
        verify_signature(&self.requester, &self.signing_bytes(), &self.signature)?;
        self.body.authorize(&self.requester, now)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IndexEntry {
    pub sequence: u64,
    #[serde(with = "super::bytes::peer")]
    pub sender: Vec<u8>,
    pub drop_id: [u8; 32],
    pub record_key: [u8; 32],
    pub expires_at: i64,
    pub wire_len: u32,
}
impl IndexEntry {
    pub fn locator(&self, recipient: &[u8]) -> DropLocator {
        DropLocator {
            sender: self.sender.clone(),
            recipient: recipient.to_vec(),
            drop_id: self.drop_id,
        }
    }
    fn append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sequence.to_be_bytes());
        lp(out, &self.sender);
        out.extend_from_slice(&self.drop_id);
        out.extend_from_slice(&self.record_key);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.wire_len.to_be_bytes());
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListPage {
    pub db_epoch: [u8; 32],
    pub after: u64,
    pub upper: u64,
    #[serde(with = "page_entries")]
    pub entries: Vec<IndexEntry>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RejectCode {
    Invalid,
    QuotaExceeded,
    Expired,
    CursorReset,
    Disabled,
    RateLimited,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum ResponseBody {
    Stored { receipt: StoreReceipt },
    AlreadyStored { receipt: StoreReceipt },
    Page { page: ListPage },
    Record { record: MailboxRecord },
    Ack { ack: RecipientAck },
    AckStored { ack_hash: [u8; 32] },
    NotFound,
    Rejected { code: RejectCode },
}
impl ResponseBody {
    fn canonical(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Stored { receipt } | Self::AlreadyStored { receipt } => {
                out.push(u8::from(matches!(self, Self::AlreadyStored { .. })));
                lp(&mut out, &receipt.signing_bytes());
                out.extend_from_slice(&receipt.signature);
            }
            Self::Page { page } => {
                out.push(2);
                out.extend_from_slice(&page.db_epoch);
                out.extend_from_slice(&page.after.to_be_bytes());
                out.extend_from_slice(&page.upper.to_be_bytes());
                out.extend_from_slice(&(page.entries.len() as u64).to_be_bytes());
                for e in &page.entries {
                    e.append(&mut out);
                }
            }
            Self::Record { record } => {
                out.push(3);
                out.extend_from_slice(&record.signed_hash());
            }
            Self::Ack { ack } => {
                out.push(4);
                out.extend_from_slice(&ack.signed_hash());
            }
            Self::AckStored { ack_hash } => {
                out.push(5);
                out.extend_from_slice(ack_hash);
            }
            Self::NotFound => out.push(6),
            Self::Rejected { code } => {
                out.push(7);
                out.push(match code {
                    RejectCode::Invalid => 0,
                    RejectCode::QuotaExceeded => 1,
                    RejectCode::Expired => 2,
                    RejectCode::CursorReset => 3,
                    RejectCode::Disabled => 4,
                    RejectCode::RateLimited => 5,
                });
            }
        }
        out
    }
    fn validate_for(&self, request: &MailboxRequest, now: i64) -> Result<()> {
        match (self, &request.body) {
            (
                Self::Stored { receipt } | Self::AlreadyStored { receipt },
                RequestBody::Put { record },
            ) => receipt.verify(record, &request.keeper, now),
            (
                Self::Page { page },
                RequestBody::List {
                    recipient,
                    after,
                    upper,
                    limit,
                },
            ) => {
                ensure!(
                    page.db_epoch != [0; 32]
                        && page.after == *after
                        && page.upper >= *after
                        && page.upper <= i64::MAX as u64
                        && upper.is_none_or(|u| page.upper == u)
                        && page.entries.len() <= usize::from(*limit),
                    "mailbox page bounds mismatch"
                );
                let mut previous = *after;
                for entry in &page.entries {
                    let locator = entry.locator(recipient);
                    locator.validate()?;
                    ensure!(
                        entry.sequence > previous
                            && entry.sequence <= page.upper
                            && entry.record_key == locator.key()
                            && entry.expires_at > 0
                            && entry.wire_len > 0
                            && entry.wire_len as usize <= MAX_WIRE,
                        "invalid mailbox page entry"
                    );
                    previous = entry.sequence;
                }
                Ok(())
            }
            (Self::Record { record }, RequestBody::Get { locator }) => {
                ensure!(
                    DropLocator::for_record(record) == *locator,
                    "mailbox Get record mismatch"
                );
                record.validate(now, None)
            }
            (Self::Ack { ack }, RequestBody::GetAck { locator }) => ack.verify_locator(locator),
            (Self::AckStored { ack_hash }, RequestBody::Ack { ack }) => {
                ensure!(*ack_hash == ack.signed_hash(), "ACK storage mismatch");
                Ok(())
            }
            (Self::NotFound, RequestBody::Get { .. } | RequestBody::GetAck { .. })
            | (Self::Rejected { .. }, _) => Ok(()),
            _ => anyhow::bail!("mailbox response operation mismatch"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MailboxResponse {
    pub version: u32,
    pub operation: u8,
    #[serde(with = "super::bytes::peer")]
    pub keeper: Vec<u8>,
    #[serde(with = "super::bytes::peer")]
    pub requester: Vec<u8>,
    pub nonce: [u8; 32],
    pub request_hash: [u8; 32],
    pub body: ResponseBody,
    #[serde(with = "crate::serde_helpers::serde_arr64")]
    pub signature: [u8; 64],
}
impl MailboxResponse {
    pub fn new(
        request: &MailboxRequest,
        body: ResponseBody,
        key: &Keypair,
        now: i64,
    ) -> Result<Self> {
        let keeper = key.public().to_peer_id().to_bytes();
        request.verify(&request.requester, &keeper, now)?;
        body.validate_for(request, now)?;
        let mut response = Self {
            version: 1,
            operation: request.body.operation(),
            keeper,
            requester: request.requester.clone(),
            nonce: request.nonce,
            request_hash: request.signed_hash(),
            body,
            signature: [0; 64],
        };
        response.signature = sign(key, &response.signing_bytes())?;
        Ok(response)
    }
    pub fn signing_bytes(&self) -> Vec<u8> {
        let domain: &[u8] = match self.operation {
            0 => b"ME55-mailbox-put-result-v1",
            1 => b"ME55-mailbox-list-result-v1",
            2 => b"ME55-mailbox-get-result-v1",
            3 => b"ME55-mailbox-ack-result-v1",
            4 => b"ME55-mailbox-get-ack-result-v1",
            _ => b"ME55-mailbox-invalid-result-v1",
        };
        let mut out = domain.to_vec();
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.operation);
        lp(&mut out, &self.keeper);
        lp(&mut out, &self.requester);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.request_hash);
        lp(&mut out, &self.body.canonical());
        out
    }
    pub fn verify(&self, request: &MailboxRequest, noise_keeper: &[u8], now: i64) -> Result<()> {
        ensure!(
            self.version == 1
                && self.operation == request.body.operation()
                && self.keeper == request.keeper
                && self.keeper == noise_keeper
                && self.requester == request.requester
                && self.nonce == request.nonce
                && self.request_hash == request.signed_hash()
                && request.expires_at > now,
            "mailbox response context mismatch"
        );
        verify_signature(&self.keeper, &self.signing_bytes(), &self.signature)?;
        self.body.validate_for(request, now)
    }
}

mod page_entries {
    use super::*;
    use serde::de::{Error, SeqAccess, Visitor};
    pub fn serialize<S: serde::Serializer>(
        v: &[IndexEntry],
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if v.len() > MAX_PAGE {
            return Err(serde::ser::Error::custom("mailbox page too large"));
        }
        v.serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<IndexEntry>, D::Error> {
        struct Entries;
        impl<'de> Visitor<'de> for Entries {
            type Value = Vec<IndexEntry>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bounded mailbox page")
            }
            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                if seq.size_hint().is_some_and(|n| n > MAX_PAGE) {
                    return Err(A::Error::custom("mailbox page too large"));
                }
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_PAGE));
                while let Some(entry) = seq.next_element()? {
                    if out.len() == MAX_PAGE {
                        return Err(A::Error::custom("mailbox page too large"));
                    }
                    out.push(entry);
                }
                Ok(out)
            }
        }
        d.deserialize_seq(Entries)
    }
}
