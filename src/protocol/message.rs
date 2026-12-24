use libp2p::identity::Keypair;
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use x25519_dalek::StaticSecret;
#[path = "message_v2.rs"]
mod envelope_v2;
pub use envelope_v2::EnvelopeV2;

/// Domain-separator tag for direct-message signatures. Prevents a signature
/// produced under a different protocol (or a future revision of this one)
/// from being accepted here.
///
/// Kept at `v1` even though the wire payload changed from plaintext to a
/// serialized [`EncryptedPayload`] in Phase 3 — the *signed-bytes layout*
/// did not change (still to+from+payload+timestamp+ttl+msg_type). Bump
/// only if that layout changes.
const DOMAIN_SEPARATOR: &[u8] = b"ME55-dm-v1";

/// Phase 5 sealed-sender signature domain separator. Distinct from
/// [`DOMAIN_SEPARATOR`] so a signature produced under the direct path
/// cannot be replayed under the sealed path or vice versa (INVARIANTS §1
/// hygiene).
const SEALED_DOMAIN_SEPARATOR: &[u8] = b"ME55-sealed-dm-v1";

/// Phase 3 wire-form payload: a Double-Ratchet ciphertext plus the per-
/// message header. The outer [`ProtocolMessage::payload`] field carries
/// this serialized as JSON.
///
/// `x3dh_eph` is present **only on the very first message** of a new
/// session — it's the initiator's ephemeral X25519 pubkey that the
/// responder needs to derive the same shared secret via X3DH-lite. After
/// the responder has been bootstrapped it is omitted (and ignored if seen).
///
/// `kind` (Phase 5) discriminates the decrypted plaintext: 0 = raw user
/// text (default for backward compat with pre-Phase-5 senders), 1 =
/// `protocol::group::GroupControl` (cbor-or-json — currently json), 2 =
/// `protocol::group::GroupMessageEnvelope`. Recipients sniff this AFTER
/// ratchet-decrypt and route accordingly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedPayload {
    #[serde(default = "legacy_version", skip_serializing_if = "is_legacy_version")]
    pub ad_ver: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_prekey: Option<super::prekey::PrekeyLocator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x3dh_identity: Option<super::prekey::SignedPrekeyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x3dh_responder: Option<super::prekey::PrekeyLocator>,
    /// Sender's current DH ratchet pubkey.
    pub dh: [u8; 32],
    /// Length of the previous sending chain (`PN` in the Signal spec).
    pub pn: u32,
    /// Sequence number in the current sending chain.
    pub n: u32,
    /// AEAD ciphertext, includes the Poly1305 tag.
    pub ct: Vec<u8>,
    /// Initiator's X3DH ephemeral pubkey. Present only on the first
    /// message of a fresh session; `None` afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x3dh_eph: Option<[u8; 32]>,

    /// Responder's OTPK id that the initiator consumed during X3DH.
    /// Present only on the first message AND only if the prekey-fetch
    /// response carried an OTPK bundle. Tells the responder which row
    /// in `my_otpks` to look up for the private bytes. `None` means
    /// the 2-DH variant of X3DH was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otpk_id: Option<i64>,

    /// Content discriminator for the decrypted plaintext:
    /// `0` = direct-DM text (default for backward compat),
    /// `1` = `GroupControl`, `2` = `GroupMessageEnvelope`.
    /// `#[serde(default)]` so old envelopes (no field) decode as 0,
    /// and `skip_serializing_if` keeps wire bytes byte-identical for
    /// the zero case — pre-Phase-5 senders observe no change.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub kind: u8,

    /// Phase 2 PQ-X3DH ciphertext. Present only on the first message
    /// of a fresh session AND only when both peers support PQ (the
    /// responder published an `MlKemPrekey` in its prekey response).
    /// Raw 1088 bytes — the responder decapsulates with its long-term
    /// ML-KEM-768 decapsulation key to recover the same 32-byte
    /// shared secret the initiator encapsulated, which is then fed
    /// into the X3DH HKDF alongside the classical X25519 DH outputs.
    /// Pre-Phase-2 peers omit this; receiving an envelope with
    /// `ml_kem_ct: None` means the session uses classical X3DH only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_kem_ct: Option<Vec<u8>>,
    /// P06 repair transcript. Bound by the repaired-session AD, never an SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_tag: Option<[u8; 32]>,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn legacy_version() -> u8 {
    1
}
fn is_legacy_version(v: &u8) -> bool {
    *v == 1
}

impl EncryptedPayload {
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
    pub fn from_bytes(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

/// Protocol-level error surface. Kept tiny on purpose — higher layers map
/// these into `anyhow::Error`.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("invalid envelope metadata: {0}")]
    InvalidMetadata(&'static str),
    #[error("message expired before encryption completed")]
    Expired,
    #[error("serialization failed: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("message is missing a signature")]
    MissingSignature,

    #[error("sender field does not parse as a PeerId: {0}")]
    InvalidSender(String),

    #[error("sender PeerId does not embed an inlinable public key — cannot verify")]
    NoInlinePublicKey,

    #[error("signature verification failed")]
    BadSignature,

    /// Sealed envelope was passed to [`ProtocolMessage::verify`] which
    /// expects the legacy direct path. Caller should route to
    /// [`ProtocolMessage::verify_sealed`] instead.
    #[error("envelope is sealed; call verify_sealed with the recipient's X25519 priv")]
    EnvelopeIsSealed,

    #[error("envelope has no sealed_sender field (direct path)")]
    EnvelopeNotSealed,

    #[error("failed to decrypt sealed envelope: {0}")]
    SealDecryptFailed(String),

    #[error("sealed sender cert is malformed: {0}")]
    MalformedSealedCert(String),
}

/// Protocol message envelope. Supports two authentication paths:
///
/// **Direct path (legacy).** `from` + `signature` carry a clear sender
/// PeerId and an Ed25519 signature over the canonical signing bytes
/// (`ME55-dm-v1` || to || from || payload || ts || ttl || msg_type).
/// The transport-layer source PeerId is cross-checked against `from`
/// (INVARIANTS §2). Used when the sender does NOT yet have the
/// recipient's X25519 prekey (e.g. very first contact before
/// `cached_prekey` is populated).
///
/// **Sealed path (Phase 5).** `sealed_sender` carries an ECIES-style
/// ciphertext encrypted to the recipient's long-term X25519 prekey
/// containing `(sender_pid_bytes || signature_bytes)`. The signature
/// uses a DISTINCT domain separator (`ME55-sealed-dm-v1`) so a
/// captured direct signature can't be replayed under sealed semantics.
/// `from` and `signature` are empty on the wire. The §2 transport-peer
/// cross-check is intentionally skipped — the entire point of sealed
/// sender is to make the transport peer orthogonal to the actual
/// sender identity.
///
/// Recipients MUST call [`Self::verify`] (direct) or
/// [`Self::verify_sealed`] (sealed) before trusting any field. The
/// caller inspects [`Self::is_sealed`] to pick the right path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolMessage {
    #[serde(default = "legacy_version", skip_serializing_if = "is_legacy_version")]
    pub ver: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_prekey: Option<super::prekey::PrekeyLocator>,
    /// Recipient identifier (PeerId bytes). Always clear — needed for
    /// libp2p routing and (for DHT-mailbox) `slot_kad_key` derivation.
    pub to: Vec<u8>,

    /// Sender identifier (PeerId bytes) — direct path only. Empty for
    /// sealed-path envelopes (the sender PeerId is inside
    /// `sealed_sender`).
    #[serde(default)]
    pub from: Vec<u8>,

    /// Phase 5 sealed-path field — ECIES-encrypted
    /// `(sender_pid || signature)`. Empty for direct-path envelopes.
    /// See [`crate::crypto::sealed`] for the wire layout.
    #[serde(default)]
    pub sealed_sender: Vec<u8>,

    /// Payload. Plaintext for now — Phase 3 will replace this with a
    /// Double-Ratchet ciphertext.
    pub payload: Vec<u8>,

    /// Unix timestamp (seconds).
    pub timestamp: i64,

    /// Time to live in seconds.
    pub ttl: i64,

    /// Message type.
    pub msg_type: MessageType,

    /// Ed25519 signature over the canonical signing bytes — direct
    /// path only. Empty for sealed-path envelopes (the inner signature
    /// is inside `sealed_sender`).
    #[serde(default)]
    pub signature: Vec<u8>,
}

/// Type of message
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    /// Direct message
    Direct = 0,

    /// Group message
    Group = 1,

    /// File transfer
    File = 2,

    /// Voice message
    Voice = 3,

    /// System/control message
    Control = 4,
}

impl ProtocolMessage {
    /// Build a DM with the original durable intent's expiry. Expiry is set
    /// BEFORE signing/sealing; retries must reuse the returned wire bytes.
    pub fn new_dm_expiring(
        to: Vec<u8>,
        sender: Vec<u8>,
        payload: Vec<u8>,
        keypair: &Keypair,
        recipient_prekey: Option<&[u8; 32]>,
        deniable: bool,
        expires_at: i64,
    ) -> Result<Self, ProtocolError> {
        let now = current_timestamp();
        if expires_at <= now {
            return Err(ProtocolError::Expired);
        }
        let mut msg = Self {
            ver: 1,
            recipient_prekey: None,
            to,
            from: Vec::new(),
            sealed_sender: Vec::new(),
            payload,
            timestamp: now,
            ttl: expires_at.saturating_sub(now),
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };
        if let Some(prekey) = recipient_prekey {
            let sig = if deniable {
                Vec::new()
            } else {
                keypair
                    .sign(&msg.sealed_signing_bytes(&sender))
                    .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?
            };
            let mut cert = Vec::new();
            push_bytes(&mut cert, &sender);
            push_bytes(&mut cert, &sig);
            msg.sealed_sender = crate::crypto::sealed::seal_sender_cert(prekey, &cert)
                .map_err(|e| ProtocolError::SealDecryptFailed(e.to_string()))?;
        } else {
            msg.from = sender;
            if !deniable {
                msg.signature = keypair
                    .sign(&msg.direct_signing_bytes())
                    .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;
            }
        }
        Ok(msg)
    }

    /// Build and sign a new direct (legacy) message.
    ///
    /// The sender's libp2p [`Keypair`] must correspond to the `from` PeerId,
    /// otherwise recipients will reject the message at verification time.
    pub fn new_direct_signed(
        to: Vec<u8>,
        from: Vec<u8>,
        payload: Vec<u8>,
        keypair: &Keypair,
    ) -> Result<Self, ProtocolError> {
        let mut msg = Self {
            ver: 1,
            recipient_prekey: None,
            to,
            from,
            sealed_sender: Vec::new(),
            payload,
            timestamp: current_timestamp(),
            ttl: 7 * 24 * 60 * 60, // 7 days
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };

        let signing_bytes = msg.direct_signing_bytes();
        // libp2p's Keypair::sign returns an Err only for RSA without a private
        // key; for Ed25519 it is infallible in practice, but we still surface
        // the error rather than unwrapping.
        let sig = keypair
            .sign(&signing_bytes)
            .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;
        msg.signature = sig;
        Ok(msg)
    }

    /// Phase 3 deniable variant of [`Self::new_direct_signed`]. Builds a
    /// direct-path envelope WITHOUT a per-message Ed25519 signature.
    /// The empty-`signature` field is the wire signal to receivers that
    /// the envelope is deniable; [`Self::verify`] then skips the
    /// cryptographic check and relies on the downstream ratchet AEAD
    /// (whose key is shared by both parties) for authentication.
    ///
    /// Cryptographically, ANY of the two participants in a session can
    /// produce a syntactically valid envelope after the fact — so a
    /// third party who later obtains a transcript cannot prove which
    /// of the two actually wrote a given message. That's the property
    /// "deniability" buys.
    ///
    /// Opt-in via the `--deniable-dm` CLI flag. Off by default for
    /// wire-compatibility with peers expecting the signed legacy path
    /// (they'd otherwise reject with `MissingSignature`).
    pub fn new_direct_deniable(to: Vec<u8>, from: Vec<u8>, payload: Vec<u8>) -> Self {
        Self {
            ver: 1,
            recipient_prekey: None,
            to,
            from,
            sealed_sender: Vec::new(),
            payload,
            timestamp: current_timestamp(),
            ttl: 7 * 24 * 60 * 60,
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        }
    }

    /// Build a Phase 5 sealed envelope. `sender_pid` and `keypair` go
    /// INSIDE the seal; only the recipient (who holds the private of
    /// `recipient_x25519_pub`) can recover them. The outer envelope on
    /// the wire reveals only `to` (needed for routing) and the encrypted
    /// payload. Returns an envelope with empty `from` and `signature`
    /// fields — the actual signature is inside `sealed_sender`.
    pub fn new_sealed(
        to: Vec<u8>,
        sender_pid: Vec<u8>,
        payload: Vec<u8>,
        keypair: &Keypair,
        recipient_x25519_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let mut msg = Self {
            ver: 1,
            recipient_prekey: None,
            to,
            from: Vec::new(),
            sealed_sender: Vec::new(),
            payload,
            timestamp: current_timestamp(),
            ttl: 7 * 24 * 60 * 60,
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };

        // Sign with the sealed-path domain separator. Scope includes
        // sender_pid, to, payload, ts, ttl, msg_type so a captured
        // signature can't be transplanted onto a different envelope.
        let inner_signing_bytes = msg.sealed_signing_bytes(&sender_pid);
        let sig = keypair
            .sign(&inner_signing_bytes)
            .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;

        // sender_cert layout (inside the seal): length-prefixed
        // `sender_pid || signature`. Mirror the same length-prefix
        // convention used by `direct_signing_bytes` for uniformity.
        let mut cert = Vec::with_capacity(8 + sender_pid.len() + sig.len());
        push_bytes(&mut cert, &sender_pid);
        push_bytes(&mut cert, &sig);

        let sealed = crate::crypto::sealed::seal_sender_cert(recipient_x25519_pub, &cert)
            .map_err(|e| ProtocolError::SealDecryptFailed(format!("seal failed: {}", e)))?;
        msg.sealed_sender = sealed;
        Ok(msg)
    }

    /// Phase 3 deniable variant of [`Self::new_sealed`]. Like the
    /// signed sealed variant, the seal's contents carry
    /// `(sender_pid || signature)` for wire-shape compatibility, but
    /// the signature payload is empty (length-prefixed zero-length
    /// vector). [`Self::verify_sealed`] treats an empty inner sig as
    /// "deniable, trust the parsed sender_pid + rely on AEAD downstream
    /// for authentication". Sealed sender's recipient-hiding property
    /// is preserved orthogonally to the deniability property.
    pub fn new_sealed_deniable(
        to: Vec<u8>,
        sender_pid: Vec<u8>,
        payload: Vec<u8>,
        recipient_x25519_pub: &[u8; 32],
    ) -> Result<Self, ProtocolError> {
        let mut msg = Self {
            ver: 1,
            recipient_prekey: None,
            to,
            from: Vec::new(),
            sealed_sender: Vec::new(),
            payload,
            timestamp: current_timestamp(),
            ttl: 7 * 24 * 60 * 60,
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };
        // Wire-shape parity with `new_sealed`: cert layout is
        // length-prefixed `sender_pid || signature`, with the
        // signature half having length zero.
        let mut cert = Vec::with_capacity(8 + sender_pid.len() + 0);
        push_bytes(&mut cert, &sender_pid);
        push_bytes(&mut cert, &[]);
        let sealed = crate::crypto::sealed::seal_sender_cert(recipient_x25519_pub, &cert)
            .map_err(|e| ProtocolError::SealDecryptFailed(format!("seal failed: {}", e)))?;
        msg.sealed_sender = sealed;
        Ok(msg)
    }

    /// Returns true iff this envelope uses the Phase 5 sealed path
    /// (i.e. has a non-empty `sealed_sender` field).
    pub fn is_sealed(&self) -> bool {
        !self.sealed_sender.is_empty()
    }

    /// Returns true iff this envelope is in Phase 3 deniable mode.
    /// Direct path: `signature` is empty AND `from` is non-empty.
    /// Sealed path: callers should rely on `verify_sealed()` returning
    /// Ok without observing a sig — there's no cheap external check.
    pub fn is_deniable_direct(&self) -> bool {
        !self.is_sealed() && self.signature.is_empty() && !self.from.is_empty()
    }

    /// Direct-path verification. Returns the parsed sender PeerId on
    /// success. Caller MUST call [`Self::is_sealed`] first and route
    /// sealed envelopes to [`Self::verify_sealed`] instead.
    ///
    /// **Two modes:**
    /// - **Signed (legacy).** `signature` is non-empty → Ed25519
    ///   verification against the PeerId-embedded pubkey. Failure ⇒
    ///   `BadSignature`. Tampered envelopes drop here before any
    ///   state change.
    /// - **Deniable (Phase 3).** `signature` is empty → the parsed
    ///   `from` PeerId is returned WITHOUT a cryptographic check. The
    ///   ratchet AEAD downstream provides per-message authenticity
    ///   (its key is shared by exactly the two session participants,
    ///   so a forgery requires the recipient's own key — useless to
    ///   any third party but indistinguishable from a real Alice
    ///   message *to the recipient*). This is the property
    ///   "deniability" buys: neither participant can prove to a third
    ///   party that the other authored a specific transcript.
    pub fn verify(&self) -> Result<PeerId, ProtocolError> {
        self.validate_version()?;
        if self.is_sealed() {
            return Err(ProtocolError::EnvelopeIsSealed);
        }

        let peer_id = PeerId::from_bytes(&self.from)
            .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;

        // Phase 3 deniable path. Empty signature = caller opted into
        // the deniable construction; AEAD downstream is the auth.
        if self.signature.is_empty() {
            return Ok(peer_id);
        }

        let public_key = extract_inline_pubkey(&peer_id)?;
        if public_key.verify(&self.direct_signing_bytes(), &self.signature) {
            Ok(peer_id)
        } else {
            Err(ProtocolError::BadSignature)
        }
    }

    /// Phase 5 sealed-path verification. Decrypts `sealed_sender` with
    /// the recipient's X25519 prekey private, recovers
    /// `(sender_pid || signature)`, and verifies the signature against
    /// the sender PeerId's embedded Ed25519 pubkey. Returns the
    /// recovered sender PeerId on success.
    pub fn verify_sealed(
        &self,
        recipient_x25519_priv: &StaticSecret,
    ) -> Result<PeerId, ProtocolError> {
        self.verify_sealed_author(recipient_x25519_priv)
            .map(|(peer, _)| peer)
    }

    /// [`Self::verify_sealed`] that also tells whether the author signed. Without
    /// a signature nothing outside the ratchet AEAD is authenticated.
    pub fn verify_sealed_author(
        &self,
        recipient_x25519_priv: &StaticSecret,
    ) -> Result<(PeerId, bool), ProtocolError> {
        self.validate_version()?;
        if !self.is_sealed() {
            return Err(ProtocolError::EnvelopeNotSealed);
        }
        let cert_bytes = if self.ver == 2 {
            crate::crypto::sealed_v2::unseal(
                recipient_x25519_priv,
                &self.sealed_sender,
                &self.sealed_ad_v2()?,
            )
        } else {
            crate::crypto::sealed::unseal_sender_cert(recipient_x25519_priv, &self.sealed_sender)
        }
        .map_err(|e| ProtocolError::SealDecryptFailed(e.to_string()))?;

        let mut cur = &cert_bytes[..];
        let sender_pid_bytes = pop_bytes(&mut cur)
            .map_err(|e| ProtocolError::MalformedSealedCert(format!("sender_pid: {}", e)))?;
        let sig_bytes = pop_bytes(&mut cur)
            .map_err(|e| ProtocolError::MalformedSealedCert(format!("signature: {}", e)))?;
        if !cur.is_empty() {
            return Err(ProtocolError::MalformedSealedCert(format!(
                "trailing {} bytes in sealed cert",
                cur.len()
            )));
        }

        let peer_id = PeerId::from_bytes(&sender_pid_bytes)
            .map_err(|e| ProtocolError::InvalidSender(e.to_string()))?;

        // Phase 3 deniable sealed-path: an empty inner signature
        // means the sender opted into the deniable construction. Same
        // semantics as the deniable direct path — AEAD downstream is
        // the auth, and either participant could have produced this
        // envelope, so no third party can prove authorship.
        if sig_bytes.is_empty() {
            return Ok((peer_id, false));
        }

        let public_key = extract_inline_pubkey(&peer_id)?;
        let signing_bytes = self.sealed_signing_bytes(&sender_pid_bytes);
        if public_key.verify(&signing_bytes, &sig_bytes) {
            Ok((peer_id, true))
        } else {
            Err(ProtocolError::BadSignature)
        }
    }

    /// Canonical signing bytes for the direct path.
    /// Domain `"ME55-dm-v1"`. Layout has not changed since Phase 1.
    fn direct_signing_bytes(&self) -> Vec<u8> {
        if self.ver == 2 {
            return self.signing_bytes_v2(false, &self.from);
        }
        let mut out = Vec::with_capacity(
            DOMAIN_SEPARATOR.len() + self.to.len() + self.from.len() + self.payload.len() + 32,
        );
        out.extend_from_slice(DOMAIN_SEPARATOR);
        push_bytes(&mut out, &self.to);
        push_bytes(&mut out, &self.from);
        push_bytes(&mut out, &self.payload);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        out.push(self.msg_type as u8);
        out
    }

    /// Phase 5 canonical signing bytes for the sealed path. Distinct
    /// domain separator (`"ME55-sealed-dm-v1"`) keeps the signed-
    /// bytes namespace disjoint from the direct path so neither
    /// signature can be transplanted into the other context.
    /// `sender_pid` is passed in because the envelope's own `from`
    /// field is empty on the sealed path — the PeerId lives inside
    /// `sealed_sender` and only appears at verify time.
    fn sealed_signing_bytes(&self, sender_pid: &[u8]) -> Vec<u8> {
        if self.ver == 2 {
            return self.signing_bytes_v2(true, sender_pid);
        }
        let mut out = Vec::with_capacity(
            SEALED_DOMAIN_SEPARATOR.len()
                + self.to.len()
                + sender_pid.len()
                + self.payload.len()
                + 32,
        );
        out.extend_from_slice(SEALED_DOMAIN_SEPARATOR);
        push_bytes(&mut out, &self.to);
        push_bytes(&mut out, sender_pid);
        push_bytes(&mut out, &self.payload);
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ttl.to_be_bytes());
        out.push(self.msg_type as u8);
        out
    }

    /// Check if message is expired.
    pub fn is_expired(&self) -> bool {
        self.ttl <= 0 || current_timestamp() >= self.timestamp.saturating_add(self.ttl)
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(data)
    }
}

/// Length-prefix a byte slice (u32 big-endian length, then payload).
fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// Inverse of `push_bytes`. Reads a u32-be length prefix from `cur`,
/// then `len` payload bytes, advancing `cur`. Returns the payload bytes.
fn pop_bytes(cur: &mut &[u8]) -> Result<Vec<u8>, String> {
    if cur.len() < 4 {
        return Err(format!("need 4 length-prefix bytes, have {}", cur.len()));
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&cur[..4]);
    let len = u32::from_be_bytes(len_bytes) as usize;
    let rest = &cur[4..];
    if rest.len() < len {
        return Err(format!("need {} payload bytes, have {}", len, rest.len()));
    }
    let payload = rest[..len].to_vec();
    *cur = &rest[len..];
    Ok(payload)
}

/// Extract a libp2p `PublicKey` from an inlined-pubkey PeerId.
/// Returns `NoInlinePublicKey` for hash-coded PeerIds (multihash code
/// != 0), which require an out-of-band pubkey lookup we don't yet do.
pub(crate) fn extract_inline_pubkey(
    peer_id: &PeerId,
) -> Result<libp2p::identity::PublicKey, ProtocolError> {
    let multihash = peer_id.as_ref();
    if multihash.code() != 0 {
        return Err(ProtocolError::NoInlinePublicKey);
    }
    libp2p::identity::PublicKey::try_decode_protobuf(multihash.digest())
        .map_err(|e| ProtocolError::InvalidSender(e.to_string()))
}

fn current_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    #[test]
    fn durable_expiry_is_preserved_in_all_envelope_modes() {
        let alice = Keypair::generate_ed25519();
        let sender = PeerId::from(alice.public()).to_bytes();
        let (secret, public) = random_x25519_keypair();
        let expiry = current_timestamp() + 1234;
        for sealed in [false, true] {
            for deniable in [false, true] {
                let mut msg = ProtocolMessage::new_dm_expiring(
                    b"recipient".to_vec(),
                    sender.clone(),
                    b"payload".to_vec(),
                    &alice,
                    if sealed { Some(&public) } else { None },
                    deniable,
                    expiry,
                )
                .unwrap();
                assert_eq!(msg.timestamp + msg.ttl, expiry);
                assert_eq!(msg.is_sealed(), sealed);
                let verify = |m: &ProtocolMessage| {
                    if sealed {
                        m.verify_sealed(&secret)
                    } else {
                        m.verify()
                    }
                };
                assert_eq!(verify(&msg).unwrap().to_bytes(), sender);
                msg.ttl += 1;
                if !deniable {
                    assert!(matches!(verify(&msg), Err(ProtocolError::BadSignature)));
                }
            }
        }
        assert!(matches!(
            ProtocolMessage::new_dm_expiring(
                vec![],
                sender,
                vec![],
                &alice,
                None,
                false,
                current_timestamp() - 1,
            ),
            Err(ProtocolError::Expired)
        ));
    }

    #[test]
    fn expiry_rejects_nonpositive_ttl_without_integer_overflow() {
        let mut msg = ProtocolMessage::new_direct_deniable(vec![], vec![], vec![]);
        msg.timestamp = i64::MAX;
        msg.ttl = 1;
        assert!(!msg.is_expired());
        msg.ttl = 0;
        assert!(msg.is_expired());
        msg.timestamp = i64::MIN;
        msg.ttl = -1;
        assert!(msg.is_expired());
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let alice = Keypair::generate_ed25519();
        let bob = Keypair::generate_ed25519();

        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let bob_pid = PeerId::from(bob.public()).to_bytes();

        let msg = ProtocolMessage::new_direct_signed(
            bob_pid,
            alice_pid.clone(),
            b"hello bob".to_vec(),
            &alice,
        )
        .expect("sign");

        let verified_peer = msg.verify().expect("verify");
        assert_eq!(verified_peer.to_bytes(), alice_pid);
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();

        let mut msg = ProtocolMessage::new_direct_signed(
            vec![0u8; 16],
            alice_pid,
            b"original".to_vec(),
            &alice,
        )
        .expect("sign");

        msg.payload = b"tampered".to_vec();
        assert!(matches!(msg.verify(), Err(ProtocolError::BadSignature)));
    }

    #[test]
    fn forged_sender_fails_verification() {
        // Mallory signs a message but claims it's from Alice.
        let alice = Keypair::generate_ed25519();
        let mallory = Keypair::generate_ed25519();

        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let msg = ProtocolMessage::new_direct_signed(
            vec![0u8; 16],
            alice_pid, // lie: claim to be Alice
            b"you owe me 100 dollars".to_vec(),
            &mallory, // but sign with Mallory's key
        )
        .expect("sign");

        // verify() extracts Alice's pubkey from `from` and tries to verify
        // against it — the signature was produced by Mallory, so it fails.
        assert!(matches!(msg.verify(), Err(ProtocolError::BadSignature)));
    }

    #[test]
    fn empty_envelope_rejects_for_unparseable_sender() {
        // Phase 3: empty signature no longer triggers MissingSignature —
        // it now means "deniable mode". An empty envelope with no
        // parseable `from` field still fails, but at a later step
        // (PeerId::from_bytes on an empty slice).
        let msg = ProtocolMessage {
            ver: 1,
            recipient_prekey: None,
            to: vec![],
            from: vec![],
            sealed_sender: vec![],
            payload: vec![],
            timestamp: 0,
            ttl: 0,
            msg_type: MessageType::Direct,
            signature: Vec::new(),
        };
        assert!(matches!(msg.verify(), Err(ProtocolError::InvalidSender(_))));
    }

    // -------- Phase 3 deniable tests --------

    #[test]
    fn deniable_sealed_mismatched_inner_sender_fails_ratchet_aead() {
        // F28 (WP-D): a deniable-sealed envelope carries NO inner signature, so
        // `verify_sealed` returns whatever sender_pid the sender claims,
        // unchecked — an attacker can claim to be anyone. Authenticity
        // therefore rests ENTIRELY on the downstream ratchet AEAD: a payload
        // encrypted under the real (Alice↔Bob) session cannot be decrypted
        // under the session Bob holds for the CLAIMED sender (Charlie), so the
        // impersonation fails closed. Locks that authenticity is a property of
        // the established session, not the sealed sender field.
        use crate::crypto::ratchet::RatchetState;
        use crate::crypto::x3dh;
        use rand::rngs::OsRng;
        use x25519_dalek::{PublicKey, StaticSecret};

        const AD: &[u8] = b"f28-ad";

        // Bob's signed prekey doubles as his X25519 sealing key + initial DH.
        let bob_spk = StaticSecret::random_from_rng(OsRng);
        let bob_spk_pub = PublicKey::from(&bob_spk);
        let bob_pid = PeerId::from(Keypair::generate_ed25519().public()).to_bytes();

        // Real session: Alice ↔ Bob.
        let alice_id = StaticSecret::random_from_rng(OsRng);
        let alice_id_pub = PublicKey::from(&alice_id);
        let (a_eph, sk_alice) = x3dh::initiator_derive(&alice_id, &bob_spk_pub);
        let sk_bob_alice = x3dh::responder_derive(&bob_spk, &a_eph, &alice_id_pub);
        let mut alice = RatchetState::new_initiator(sk_alice, bob_spk_pub);
        let mut bob_for_alice = RatchetState::new_responder(sk_bob_alice, bob_spk.clone());

        // A DIFFERENT session Bob holds for Charlie (the impersonated identity).
        let charlie_id = StaticSecret::random_from_rng(OsRng);
        let charlie_id_pub = PublicKey::from(&charlie_id);
        let (c_eph, _sk_charlie) = x3dh::initiator_derive(&charlie_id, &bob_spk_pub);
        let sk_bob_charlie = x3dh::responder_derive(&bob_spk, &c_eph, &charlie_id_pub);
        let mut bob_for_charlie = RatchetState::new_responder(sk_bob_charlie, bob_spk.clone());
        let charlie_pid = PeerId::from(Keypair::generate_ed25519().public()).to_bytes();

        // Alice encrypts under the genuine Alice↔Bob ratchet.
        let rm = alice.encrypt(b"deniable hi", AD).unwrap();

        // Attacker wraps it in a deniable-sealed envelope CLAIMING to be Charlie.
        let env = ProtocolMessage::new_sealed_deniable(
            bob_pid,
            charlie_pid.clone(),
            b"opaque-ratchet-payload".to_vec(),
            bob_spk_pub.as_bytes(),
        )
        .expect("seal");
        // The sealed layer does NOT catch the lie — that is the deniability.
        assert!(env.is_sealed());
        assert_eq!(
            env.verify_sealed(&bob_spk).unwrap().to_bytes(),
            charlie_pid,
            "deniable-sealed returns the claimed sender unchecked"
        );

        // The ratchet AEAD is the real backstop: Bob's Charlie-session rejects it.
        assert!(
            bob_for_charlie.decrypt(&rm, AD).is_err(),
            "must NOT decrypt under the impersonated sender's session"
        );
        // Control: the genuine Alice-session decrypts it fine.
        assert_eq!(bob_for_alice.decrypt(&rm, AD).unwrap(), b"deniable hi");
    }

    #[test]
    fn deniable_envelope_verifies_to_parsed_sender() {
        // A deniable envelope: empty signature, valid `from`. verify()
        // returns the parsed sender PeerId WITHOUT a cryptographic
        // check (relies on downstream AEAD for auth).
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let msg = ProtocolMessage::new_direct_deniable(
            b"to".to_vec(),
            alice_pid.clone(),
            b"payload".to_vec(),
        );
        assert!(msg.is_deniable_direct(), "should detect deniable mode");
        let verified = msg.verify().expect("deniable envelope should verify");
        assert_eq!(verified.to_bytes(), alice_pid);
    }

    #[test]
    fn deniable_envelope_accepts_any_claimed_from() {
        // Property of deniability: ANY party can claim ANY `from`
        // (Mallory pretends to be Alice). The envelope verifies on
        // its own — the downstream ratchet AEAD with the actual
        // session key is what catches the forgery, NOT verify().
        // This test pins that behavior so we don't accidentally
        // re-introduce signature-style auth at the envelope layer.
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let msg = ProtocolMessage::new_direct_deniable(
            b"to".to_vec(),
            alice_pid.clone(),
            b"forged-payload".to_vec(),
        );
        let parsed = msg.verify().expect("verifies");
        assert_eq!(parsed.to_bytes(), alice_pid);
        // The point: no signature was required to produce this.
        assert!(msg.signature.is_empty());
    }

    #[test]
    fn deniable_sealed_envelope_roundtrips() {
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let (bob_priv, bob_pub) = random_x25519_keypair();
        let msg = ProtocolMessage::new_sealed_deniable(
            b"to".to_vec(),
            alice_pid.clone(),
            b"payload".to_vec(),
            &bob_pub,
        )
        .expect("seal ok");
        assert!(msg.is_sealed(), "is sealed");
        assert!(msg.signature.is_empty(), "outer signature empty");
        assert!(msg.from.is_empty(), "outer from empty (sender inside seal)");
        let recovered = msg.verify_sealed(&bob_priv).expect("unseal ok");
        assert_eq!(recovered.to_bytes(), alice_pid);
    }

    #[test]
    fn signed_envelope_still_verifies_normally() {
        // Wire-compat sanity: legacy signed envelopes work unchanged.
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let msg = ProtocolMessage::new_direct_signed(
            b"to".to_vec(),
            alice_pid.clone(),
            b"payload".to_vec(),
            &alice,
        )
        .expect("sign ok");
        assert!(!msg.signature.is_empty(), "legacy path: signature present");
        let parsed = msg.verify().expect("legacy verify works");
        assert_eq!(parsed.to_bytes(), alice_pid);
    }

    // -------- Phase 5 sealed-sender tests --------

    fn random_x25519_keypair() -> (StaticSecret, [u8; 32]) {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let priv_k = StaticSecret::from(bytes);
        let pub_k = x25519_dalek::PublicKey::from(&priv_k);
        (priv_k, *pub_k.as_bytes())
    }

    #[test]
    fn sealed_envelope_roundtrips_through_recipient() {
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let bob_pid = vec![0xBBu8; 32];

        let (bob_x25519_priv, bob_x25519_pub) = random_x25519_keypair();

        let msg = ProtocolMessage::new_sealed(
            bob_pid.clone(),
            alice_pid.clone(),
            b"sealed payload".to_vec(),
            &alice,
            &bob_x25519_pub,
        )
        .expect("seal");

        assert!(msg.is_sealed());
        assert!(msg.from.is_empty());
        assert!(msg.signature.is_empty());
        assert!(!msg.sealed_sender.is_empty());
        assert_eq!(msg.to, bob_pid);

        // Bob unseals and recovers Alice as the verified sender.
        let verified = msg.verify_sealed(&bob_x25519_priv).expect("unseal");
        assert_eq!(verified.to_bytes(), alice_pid);

        // verify() on a sealed envelope must return EnvelopeIsSealed.
        assert!(matches!(msg.verify(), Err(ProtocolError::EnvelopeIsSealed)));
    }

    #[test]
    fn sealed_envelope_rejected_by_wrong_recipient() {
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();

        let (_real_priv, real_pub) = random_x25519_keypair();
        let (other_priv, _) = random_x25519_keypair();

        let msg = ProtocolMessage::new_sealed(
            b"bob".to_vec(),
            alice_pid,
            b"payload".to_vec(),
            &alice,
            &real_pub,
        )
        .expect("seal");

        // A different recipient's private cannot AEAD-decrypt the seal.
        let result = msg.verify_sealed(&other_priv);
        assert!(matches!(result, Err(ProtocolError::SealDecryptFailed(_))));
    }

    #[test]
    fn sealed_envelope_tampered_payload_fails_signature() {
        // Even with the right recipient key, mutating the payload
        // after sealing breaks the inner Ed25519 signature scope.
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let (bob_priv, bob_pub) = random_x25519_keypair();

        let mut msg = ProtocolMessage::new_sealed(
            b"bob".to_vec(),
            alice_pid,
            b"original".to_vec(),
            &alice,
            &bob_pub,
        )
        .expect("seal");

        msg.payload = b"tampered".to_vec();
        let result = msg.verify_sealed(&bob_priv);
        assert!(matches!(result, Err(ProtocolError::BadSignature)));
    }

    #[test]
    fn sealed_signature_uses_distinct_domain() {
        // A direct-path signature must NOT verify when interpreted as a
        // sealed-path signature, and vice versa. The domain separators
        // are different (`ME55-dm-v1` vs `ME55-sealed-dm-v1`)
        // so this is true by construction; the test pins it down.
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();

        // Build a direct-path message and a sealed message with the
        // SAME inner content (to, payload, ts, ttl, msg_type).
        // Force the timestamps to match so only the signing scope
        // differs.
        let to = b"bob".to_vec();
        let payload = b"hello".to_vec();

        let direct = ProtocolMessage::new_direct_signed(
            to.clone(),
            alice_pid.clone(),
            payload.clone(),
            &alice,
        )
        .expect("sign");

        // Cross-construct: fake a "sealed" envelope whose inner
        // signature is actually the DIRECT signature. If the domain
        // separators were equal, this would verify.
        let (bob_priv, bob_pub) = random_x25519_keypair();
        let mut faked_cert = Vec::new();
        push_bytes(&mut faked_cert, &alice_pid);
        push_bytes(&mut faked_cert, &direct.signature);
        let sealed_bytes =
            crate::crypto::sealed::seal_sender_cert(&bob_pub, &faked_cert).expect("seal cert");

        let mut faked = direct.clone();
        faked.from = Vec::new();
        faked.signature = Vec::new();
        faked.sealed_sender = sealed_bytes;

        let result = faked.verify_sealed(&bob_priv);
        // The seal decrypts (recipient is right) but the inner
        // signature was produced under the direct-path domain
        // separator, so it fails against the sealed-path scope.
        assert!(matches!(result, Err(ProtocolError::BadSignature)));
    }

    #[test]
    fn verify_sealed_rejects_direct_envelope() {
        let alice = Keypair::generate_ed25519();
        let alice_pid = PeerId::from(alice.public()).to_bytes();
        let msg = ProtocolMessage::new_direct_signed(
            b"bob".to_vec(),
            alice_pid,
            b"payload".to_vec(),
            &alice,
        )
        .expect("sign");

        let (bob_priv, _) = random_x25519_keypair();
        assert!(matches!(
            msg.verify_sealed(&bob_priv),
            Err(ProtocolError::EnvelopeNotSealed)
        ));
    }
}
