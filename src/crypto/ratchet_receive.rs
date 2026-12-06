//! P06 collision branch: receiving keys only, fixed DH, no sending/root/private DH.
use super::*;

/// Only for an authenticated losing bootstrap while our own initiator is
/// unconfirmed. This type has no encrypt or DH-ratchet API.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReceiveOnlyChain {
    #[serde(default)]
    establishment_suite: EstablishmentSuite,
    remote_dh: [u8; 32],
    pn: u32,
    next: u32,
    chain_key: [u8; 32],
    skipped: VecDeque<SkippedKey>,
    // Opaque mailbox addressing token, not an encryption/root key. Never wire.
    session_id: [u8; 32],
}

impl ReceiveOnlyChain {
    pub fn from_authenticated_bootstrap(
        state: &RatchetState,
        header: &Header,
    ) -> Result<Self, RatchetError> {
        if state.is_initiator()
            || state.nr != header.n.saturating_add(1)
            || header.n > MAX_SKIP as u32
            || state
                .dhr
                .as_ref()
                .is_none_or(|dh| dh.as_bytes() != &header.dh)
        {
            return Err(RatchetError::NotInitializedForRecv);
        }
        let chain_key = state.ckr.ok_or(RatchetError::NotInitializedForRecv)?;
        Ok(Self {
            establishment_suite: state.establishment_suite(),
            remote_dh: header.dh,
            pn: header.pn,
            next: state.nr,
            chain_key,
            skipped: state.skipped.clone(),
            session_id: state.session_id,
        })
    }

    pub fn matches_header(&self, header: &Header) -> bool {
        self.remote_dh == header.dh && self.pn == header.pn
    }
    pub fn bound_header(&self) -> Header {
        Header {
            dh: self.remote_dh,
            pn: self.pn,
            n: 0,
        }
    }
    pub fn same_chain(&self, other: &Self) -> bool {
        self.remote_dh == other.remote_dh
            && self.pn == other.pn
            && self.session_id == other.session_id
    }
    pub fn session_id(&self) -> [u8; 32] {
        self.session_id
    }
    pub fn establishment_suite(&self) -> EstablishmentSuite {
        self.establishment_suite
    }

    pub fn decrypt(&mut self, msg: &RatchetMessage, ad: &[u8]) -> Result<Vec<u8>, RatchetError> {
        // Clone/commit also protects a cached skipped key on failed AEAD.
        let mut candidate = self.clone();
        let plaintext = candidate.decrypt_candidate(msg, ad)?;
        *self = candidate;
        Ok(plaintext)
    }

    fn decrypt_candidate(
        &mut self,
        msg: &RatchetMessage,
        ad: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        if !self.matches_header(&msg.header) {
            return Err(RatchetError::NotInitializedForRecv);
        }
        if msg.header.n > MAX_SKIP as u32 {
            return Err(RatchetError::TooManySkipped);
        }
        if let Some(pos) = self
            .skipped
            .iter()
            .position(|key| key.dh_pub == msg.header.dh && key.n == msg.header.n)
        {
            let plaintext = aead_decrypt(&self.skipped[pos].mk, &msg.ciphertext, ad, &msg.header)?;
            self.skipped.remove(pos);
            return Ok(plaintext);
        }
        if msg.header.n < self.next {
            return Err(RatchetError::MessageKeyMissing);
        }
        if (msg.header.n - self.next) as usize + self.skipped.len() > MAX_SKIP {
            return Err(RatchetError::TooManySkipped);
        }
        while self.next < msg.header.n {
            let (next, mk) = kdf_ck(&self.chain_key);
            self.chain_key = next;
            self.skipped.push_back(SkippedKey {
                dh_pub: self.remote_dh,
                n: self.next,
                mk,
            });
            self.next += 1;
        }
        let (next, mk) = kdf_ck(&self.chain_key);
        let plaintext = aead_decrypt(&mk, &msg.ciphertext, ad, &msg.header)?;
        self.chain_key = next;
        self.next += 1;
        Ok(plaintext)
    }

    pub fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(self)
    }
    pub fn from_json(blob: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(blob)
    }
}

impl Drop for ReceiveOnlyChain {
    fn drop(&mut self) {
        self.chain_key.zeroize();
        self.session_id.zeroize();
        self.skipped.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (RatchetState, RatchetState) {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        (
            RatchetState::new_initiator([9; 32], public),
            RatchetState::new_responder([9; 32], secret),
        )
    }

    #[test]
    fn receive_only_burst_survives_reordering_and_serialization_without_send_secrets() {
        let (mut sender, mut responder) = pair();
        let packets: Vec<_> = (0..21)
            .map(|i| {
                sender
                    .encrypt(format!("{i}").as_bytes(), b"bound peers")
                    .unwrap()
            })
            .collect();
        assert_eq!(
            responder.decrypt(&packets[0], b"bound peers").unwrap(),
            b"0"
        );
        let mut branch =
            ReceiveOnlyChain::from_authenticated_bootstrap(&responder, &packets[0].header).unwrap();
        let serialized = branch.to_json().unwrap();
        let text = String::from_utf8(serialized.clone()).unwrap();
        for forbidden in ["dhs_secret", "dhs_public", "\"rk\"", "\"cks\""] {
            assert!(!text.contains(forbidden));
        }
        drop(responder);
        branch = ReceiveOnlyChain::from_json(&serialized).unwrap();
        for i in (1..21).rev() {
            assert_eq!(
                branch.decrypt(&packets[i], b"bound peers").unwrap(),
                i.to_string().as_bytes()
            );
        }
        assert!(branch.decrypt(&packets[1], b"bound peers").is_err());
        assert!(branch.skipped.is_empty());
        assert_eq!(branch.session_id(), sender.session_id());
    }

    #[test]
    fn bad_aead_wrong_header_or_overflow_preserves_receive_only_chain() {
        let (mut sender, mut responder) = pair();
        let first = sender.encrypt(b"first", b"ad").unwrap();
        responder.decrypt(&first, b"ad").unwrap();
        let mut branch =
            ReceiveOnlyChain::from_authenticated_bootstrap(&responder, &first.header).unwrap();
        let next = sender.encrypt(b"next", b"ad").unwrap();
        let third = sender.encrypt(b"third", b"ad").unwrap();
        branch.decrypt(&third, b"ad").unwrap();
        for i in 0..5 {
            let mut forged = next.clone();
            let mut ad = b"ad".as_slice();
            match i {
                0 => forged.ciphertext[0] ^= 1,
                1 => forged.header.dh[0] ^= 1,
                2 => forged.header.pn += 1,
                3 => forged.header.n = u32::MAX,
                _ => ad = b"other",
            }
            let before = branch.to_json().unwrap();
            assert!(branch.decrypt(&forged, ad).is_err());
            assert!(
                branch.to_json().unwrap() == before,
                "rejected branch input changed state"
            );
        }
        assert_eq!(branch.decrypt(&next, b"ad").unwrap(), b"next");
        let (initiator, uninitialized) = pair();
        assert!(ReceiveOnlyChain::from_authenticated_bootstrap(&initiator, &first.header).is_err());
        assert!(
            ReceiveOnlyChain::from_authenticated_bootstrap(&uninitialized, &first.header).is_err()
        );
    }
}
