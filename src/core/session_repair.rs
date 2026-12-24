//! P06 durable repair coordinator. A healthy session never resets on BadAEAD.
use super::*;
use crate::crypto::session_repair as keys;
use crate::protocol::session_repair::{
    self as wire, RepairBody as Body, RepairCause as Cause, RepairFrame as Frame,
};
use crate::storage::{PendingRepair, RepairReceipt};
use anyhow::{bail, ensure};
use zeroize::{Zeroize, Zeroizing};

impl P2PNode {
    pub(super) fn repair_store_pending_or_lost(
        &self,
        peer: PeerId,
        restored: bool,
    ) -> Result<bool> {
        let store = self.repair_store()?;
        Ok(store.pending_repair(&peer.to_bytes())?.is_some()
            || (!restored && store.needs_session_repair(&peer.to_bytes())?))
    }
    pub(super) fn received_session_ad(
        &self,
        peer: PeerId,
        payload: &EncryptedPayload,
        expires_at: i64,
    ) -> Result<Vec<u8>> {
        let expected = self
            .repair_store()?
            .session_anchor(&peer.to_bytes())?
            .and_then(|a| a.repair_tag);
        ensure!(
            payload.repair_tag == expected,
            "repair transcript tag missing/mismatched"
        );
        let legacy = Self::ratchet_ad(&peer, &self.peer_id());
        let base = match expected {
            Some(tag) => keys::associated_data(&legacy, &tag),
            None => legacy,
        };
        Ok(if payload.ad_ver == 2 {
            payload.associated_data_v2(&base, expires_at)?
        } else {
            base
        })
    }
    fn repair_store(&self) -> Result<&MessageStore> {
        self.message_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing store"))
    }
    fn repair_frame(
        &self,
        peer: PeerId,
        template: &Frame,
        body: Body,
        fresh: bool,
    ) -> Result<Frame> {
        Frame::new(
            crate::protocol::session_repair::RepairContext {
                cause: template.cause,
                recipient: peer.to_bytes(),
                old_commitment: template.old_commitment,
                generation: template.generation,
                nonce_a: template.nonce_a,
                nonce_b: template.nonce_b,
                expires_at: if fresh {
                    unix_seconds_now() + wire::LIFETIME
                } else {
                    template.expires_at
                },
            },
            body,
            self.identity.keypair(),
        )
    }
    fn repair_bundle(&mut self, peer: PeerId) -> Result<PrekeyResponse> {
        self.identity
            .prekey_locator()
            .valid_for_send(unix_seconds_now())?;
        ensure!(
            self.repair_store()?
                .repair_pending_capacity(&peer.to_bytes())?,
            "pending repair quota exceeded"
        );
        let otpk = if self.should_attach_otpk(peer) {
            self.pop_one_otpk_bundle()
        } else {
            None
        };
        let suites = crate::core::identity::SUITE_CLASSICAL
            | crate::core::identity::SUITE_PQ
            | if otpk.is_some() {
                crate::core::identity::SUITE_OTPK
            } else {
                0
            };
        let mut bundle = PrekeyResponse {
            prekey: None,
            x25519_public: *self.identity.x25519_public().as_bytes(),
            signature: self.identity.x25519_signature().to_bytes(),
            capability_sig: Some(
                self.identity
                    .sign_prekey_capability(
                        suites,
                        otpk.as_ref().map(|o| o.id),
                        otpk.as_ref().map(|o| &o.x25519_public),
                    )
                    .to_bytes(),
            ),
            otpk,
            pq_prekey: Some(crate::network::MlKemPrekey {
                ek: self.identity.ml_kem_ek_bytes().to_vec(),
                signature: self.identity.ml_kem_signature().to_bytes(),
            }),
            suites,
        };
        self.identity.attest_prekey_bundle(&mut bundle)?;
        Ok(bundle)
    }
    pub(super) fn start_session_repair(&mut self, peer: PeerId) -> Result<()> {
        if self
            .repair_store()?
            .pending_repair(&peer.to_bytes())?
            .is_some()
        {
            return Ok(());
        }
        let cause = if self.config.pq_mandatory
            && self
                .sessions
                .get(&peer)
                .is_some_and(|s| s.establishment_suite() != Suite::HybridX25519MlKem768)
        {
            Cause::PolicyUpgrade
        } else {
            ensure!(
                !self.sessions.contains_key(&peer)
                    && self
                        .repair_store()?
                        .needs_session_repair(&peer.to_bytes())?,
                "repair requires a lost known session"
            );
            Cause::StateLoss
        };
        let anchor = self
            .repair_store()?
            .session_anchor(&peer.to_bytes())?
            .ok_or_else(|| anyhow::anyhow!("unknown repair peer"))?;
        let body = if self.wins_initiator_tiebreak(&peer) {
            Body::Offer {
                bundle: self.repair_bundle(peer)?,
            }
        } else {
            Body::Probe
        };
        let frame = Frame::new(
            crate::protocol::session_repair::RepairContext {
                cause,
                recipient: peer.to_bytes(),
                old_commitment: anchor.commitment,
                generation: anchor
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("repair generation exhausted"))?,
                nonce_a: wire::nonce(),
                nonce_b: [0; 32],
                expires_at: unix_seconds_now() + wire::LIFETIME,
            },
            body,
            self.identity.keypair(),
        )?;
        let offer = if matches!(frame.body, Body::Offer { .. }) {
            Some(frame.clone())
        } else {
            None
        };
        self.repair_store()?.save_pending_repair(&PendingRepair {
            peer: peer.to_bytes(),
            outgoing: frame,
            offer,
            challenge: None,
            commit: None,
            candidate: None,
            confirmation_key: None,
        })
    }

    /// First connection to `peer`. libp2p drops every request that waits for a
    /// dial as soon as one dial fails, even if another one succeeds a moment
    /// later, so the frame may be gone although the peer is here now.
    pub(super) fn resume_session_repair(&mut self, swarm: &mut Swarm<Behaviour>, peer: PeerId) {
        if self.repair_store_pending_or_lost(peer, true).unwrap_or(false) {
            if let Err(e) = self
                .repair_store()
                .and_then(|store| store.repair_due_now(&peer.to_bytes()))
            {
                warn!("Cannot resume session repair: {}", e);
            }
            self.maintain_session_repairs(swarm);
        }
    }

    pub(super) fn maintain_session_repairs(&mut self, swarm: &mut Swarm<Behaviour>) {
        let pending = match self.repair_store().and_then(|s| s.due_session_repairs()) {
            Ok(p) => p,
            Err(e) => {
                warn!("Repair maintenance: {}", e);
                return;
            }
        };
        for mut pending in pending {
            let Ok(peer) = PeerId::from_bytes(&pending.peer) else {
                continue;
            };
            if self
                .inflight_session_repair
                .values()
                .any(|f| f.recipient == pending.peer)
            {
                continue;
            }
            // Commit uncertainty survives its handshake deadline. A fresh status
            // nonce asks for durable evidence; it does not create another Commit.
            if let Some(commit) = &pending.commit {
                if commit.ver < 3 || commit.expires_at <= unix_seconds_now() {
                    // Keep the exchange nonce_a; nonce_b is a fresh status query.
                    let query_nonce = wire::nonce();
                    pending.outgoing = match Frame::new(
                        crate::protocol::session_repair::RepairContext {
                            cause: commit.cause,
                            recipient: peer.to_bytes(),
                            old_commitment: commit.old_commitment,
                            generation: commit.generation,
                            nonce_a: commit.nonce_a,
                            nonce_b: query_nonce,
                            expires_at: unix_seconds_now() + wire::LIFETIME,
                        },
                        Body::Status {
                            commit_hash: match commit.hash() {
                                Ok(h) => h,
                                Err(_) => continue,
                            },
                        },
                        self.identity.keypair(),
                    ) {
                        Ok(f) => f,
                        Err(_) => continue,
                    };
                    if self
                        .repair_store()
                        .and_then(|s| s.save_pending_repair(&pending))
                        .is_err()
                    {
                        continue;
                    }
                }
            }
            if self
                .repair_store()
                .and_then(|s| s.repair_attempt(&pending.peer))
                .is_err()
            {
                continue;
            }
            let frame = pending.outgoing.clone();
            let id = swarm
                .behaviour_mut()
                .session_repair
                .send_request(&peer, frame.clone());
            self.inflight_session_repair.insert(id, frame);
            if !swarm.is_connected(&peer) {
                self.dial_via_relay(swarm, peer);
            }
        }
    }

    pub(super) fn handle_session_repair_event(
        &mut self,
        swarm: &mut Swarm<Behaviour>,
        event: request_response::Event<Frame, Frame>,
    ) {
        // Whose waiting messages may be able to go now.
        let mut repaired = None;
        match event {
            request_response::Event::Message { peer, message, .. } => match message {
                request_response::Message::Request {
                    request, channel, ..
                } => match self.process_session_repair(peer, &request) {
                    Ok(Some(reply)) => {
                        let _ = swarm
                            .behaviour_mut()
                            .session_repair
                            .send_response(channel, reply);
                    }
                    Ok(None) => {
                        if let Ok(reply) =
                            self.repair_frame(peer, &request, Body::Unavailable, true)
                        {
                            let _ = swarm
                                .behaviour_mut()
                                .session_repair
                                .send_response(channel, reply);
                        }
                    }
                    Err(e) => {
                        if let Some(code) =
                            e.downcast_ref::<PqPolicyError>().map(PqPolicyError::code)
                        {
                            if let Some(store) = &self.message_store {
                                let _ = store.fail_peer_policy(&peer.to_bytes(), code);
                            }
                        }
                        debug!("Session repair from {} rejected: {}", peer, e);
                    }
                },
                request_response::Message::Response {
                    request_id,
                    response,
                } => {
                    let Some(request) = self.inflight_session_repair.remove(&request_id) else {
                        return;
                    };
                    if request.recipient != peer.to_bytes() {
                        return;
                    }
                    // Inbound processing persists each next action before use.
                    repaired = Some(peer);
                    if let Err(e) = self.process_session_repair(peer, &response) {
                        if let Some(code) =
                            e.downcast_ref::<PqPolicyError>().map(PqPolicyError::code)
                        {
                            if let Some(store) = &self.message_store {
                                let _ = store.fail_peer_policy(&peer.to_bytes(), code);
                            }
                        }
                        debug!("Repair response from {} rejected: {}", peer, e);
                    }
                }
            },
            request_response::Event::OutboundFailure { request_id, .. } => {
                self.inflight_session_repair.remove(&request_id);
            }
            // The responder waits until its ACK has left: a message under the new
            // session must not reach a coordinator that still has the old one.
            request_response::Event::ResponseSent { peer, .. } => repaired = Some(peer),
            _ => {}
        }
        self.maintain_session_repairs(swarm);
        if let Some(peer) = repaired {
            if !self.repair_store_pending_or_lost(peer, true).unwrap_or(true) {
                self.drain_outbox_for(swarm, peer);
            }
        }
    }

    pub(super) fn process_session_repair(
        &mut self,
        peer: PeerId,
        frame: &Frame,
    ) -> Result<Option<Frame>> {
        let now = unix_seconds_now();
        frame.verify(&peer.to_bytes(), &self.peer_id().to_bytes(), now, false)?;
        // A replay of exactly the committed bytes can only retrieve its ACK.
        // This check precedes expiry/anchor checks and never installs a session.
        if let Body::Commit { .. } = &frame.body {
            if let Some(receipt) = self.repair_store()?.repair_receipt(&peer.to_bytes())? {
                if receipt.commit_hash == frame.hash()? {
                    return Ok(Some(self.repair_frame(
                        peer,
                        &receipt.ack,
                        receipt.ack.body.clone(),
                        true,
                    )?));
                }
            }
        }
        ensure!(
            frame.ver == 3
                || matches!(
                    frame.body,
                    Body::Ack { .. } | Body::Status { .. } | Body::StatusResult { .. }
                ),
            "legacy repair cannot establish a session"
        );
        frame.verify(&peer.to_bytes(), &self.peer_id().to_bytes(), now, true)?;
        match &frame.body {
            Body::Unavailable => Ok(None),
            Body::Ack {
                commit_hash,
                transcript,
                confirmation,
            } => {
                self.finish_session_repair(peer, frame, commit_hash, transcript, confirmation)?;
                Ok(None)
            }
            Body::Status { commit_hash } => {
                ensure!(
                    peer.to_bytes() < self.peer_id().to_bytes(),
                    "status sender is not coordinator"
                );
                let receipt = self.repair_store()?.repair_receipt(&peer.to_bytes())?;
                let (tag, proof) = match receipt {
                    Some(RepairReceipt {
                        commit_hash: hash,
                        ack,
                    }) if hash == *commit_hash && frame.matches_exchange(&ack) => {
                        let Body::Ack {
                            transcript,
                            confirmation,
                            ..
                        } = ack.body
                        else {
                            bail!("invalid stored repair receipt")
                        };
                        (Some(transcript), Some(confirmation))
                    }
                    _ => {
                        let anchor = self
                            .repair_store()?
                            .session_anchor(&peer.to_bytes())?
                            .ok_or_else(|| anyhow::anyhow!("unknown session"))?;
                        ensure!(
                            anchor.commitment == frame.old_commitment
                                && anchor.generation + 1 == frame.generation,
                            "stale repair status"
                        );
                        (None, None)
                    }
                };
                Ok(Some(self.repair_frame(
                    peer,
                    frame,
                    Body::StatusResult {
                        query_nonce: frame.nonce_b,
                        commit_hash: *commit_hash,
                        transcript: tag,
                        confirmation: proof,
                    },
                    true,
                )?))
            }
            Body::StatusResult {
                query_nonce,
                commit_hash,
                transcript,
                confirmation,
            } => {
                let pending = self
                    .repair_store()?
                    .pending_repair(&peer.to_bytes())?
                    .ok_or_else(|| anyhow::anyhow!("unsolicited repair status"))?;
                ensure!(
                    matches!(pending.outgoing.body, Body::Status { .. })
                        && pending.outgoing.nonce_b == *query_nonce,
                    "repair status nonce mismatch"
                );
                if let (Some(tag), Some(proof)) = (transcript, confirmation) {
                    self.finish_session_repair(peer, frame, commit_hash, tag, proof)?;
                }
                // Negative evidence leaves commit_sent intact for explicit resolution.
                Ok(None)
            }
            Body::Probe | Body::Offer { .. } => self.repair_offer_or_probe(peer, frame),
            Body::Challenge { .. } => self.repair_challenge(peer, frame),
            Body::Commit { .. } => self.repair_commit(peer, frame),
        }
    }

    fn verify_repair_anchor(&self, peer: PeerId, frame: &Frame) -> Result<()> {
        let anchor = self
            .repair_store()?
            .session_anchor(&peer.to_bytes())?
            .ok_or_else(|| anyhow::anyhow!("no known session anchor"))?;
        ensure!(
            anchor.commitment == frame.old_commitment
                && anchor.generation.checked_add(1) == Some(frame.generation),
            "repair anchor/generation mismatch"
        );
        Ok(())
    }

    fn repair_offer_or_probe(&mut self, peer: PeerId, frame: &Frame) -> Result<Option<Frame>> {
        self.verify_repair_anchor(peer, frame)?;
        if matches!(frame.body, Body::Probe) {
            ensure!(
                self.wins_initiator_tiebreak(&peer),
                "only lower PeerId coordinates repair"
            );
            if let Some(pending) = self.repair_store()?.pending_repair(&peer.to_bytes())? {
                return Ok(Some(pending.outgoing.clone()));
            }
            let bundle = self.repair_bundle(peer)?;
            let mut template = frame.clone();
            template.nonce_a = wire::nonce();
            template.nonce_b = [0; 32];
            let offer = self.repair_frame(peer, &template, Body::Offer { bundle }, true)?;
            self.repair_store()?.save_pending_repair(&PendingRepair {
                peer: peer.to_bytes(),
                outgoing: offer.clone(),
                offer: Some(offer.clone()),
                challenge: None,
                commit: None,
                candidate: None,
                confirmation_key: None,
            })?;
            return Ok(Some(offer));
        }
        ensure!(
            !self.wins_initiator_tiebreak(&peer),
            "offer sender is not coordinator"
        );
        let Body::Offer { bundle } = &frame.body else {
            unreachable!()
        };
        self.validate_prekey_bundle(peer, bundle)?;
        if frame.cause == Cause::PolicyUpgrade && bundle.pq_prekey.is_none() {
            return Err(PqPolicyError::Required.into());
        }
        if let Some(pending) = self.repair_store()?.pending_repair(&peer.to_bytes())? {
            if pending.offer.as_ref() == Some(frame) {
                return Ok(Some(pending.outgoing.clone()));
            }
            // An upper peer's Probe can be replaced by the lower coordinator's
            // independently created Offer, provided both name the same anchor.
            ensure!(
                matches!(pending.outgoing.body, Body::Probe)
                    && pending.outgoing.old_commitment == frame.old_commitment
                    && pending.outgoing.generation == frame.generation,
                "another repair is unresolved"
            );
        }
        let bundle = self.repair_bundle(peer)?;
        let mut template = frame.clone();
        template.nonce_b = wire::nonce();
        let challenge = self.repair_frame(
            peer,
            &template,
            Body::Challenge {
                offer_hash: frame.hash()?,
                bundle,
            },
            false,
        )?;
        self.repair_store()?.save_pending_repair(&PendingRepair {
            peer: peer.to_bytes(),
            outgoing: challenge.clone(),
            offer: Some(frame.clone()),
            challenge: Some(challenge.clone()),
            commit: None,
            candidate: None,
            confirmation_key: None,
        })?;
        Ok(Some(challenge))
    }

    fn repair_challenge(&mut self, peer: PeerId, challenge: &Frame) -> Result<Option<Frame>> {
        ensure!(
            self.wins_initiator_tiebreak(&peer),
            "only coordinator accepts challenge"
        );
        self.verify_repair_anchor(peer, challenge)?;
        let mut pending = self
            .repair_store()?
            .pending_repair(&peer.to_bytes())?
            .ok_or_else(|| anyhow::anyhow!("unsolicited repair challenge"))?;
        let offer = pending
            .offer
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing repair offer"))?
            .clone();
        let Body::Challenge { offer_hash, bundle } = &challenge.body else {
            unreachable!()
        };
        ensure!(
            challenge.matches_exchange(&offer) && *offer_hash == offer.hash()?,
            "challenge correlation mismatch"
        );
        if let Some(commit) = &pending.commit {
            ensure!(
                pending.challenge.as_ref() == Some(challenge),
                "challenge changed after Commit"
            );
            return Ok(Some(commit.clone()));
        }
        let prekey =
            self.validate_prekey_bundle_at(peer, bundle, challenge.expires_at - wire::LIFETIME)?;
        let Body::Offer { bundle: our_offer } = &offer.body else {
            bail!("repair offer missing")
        };
        let own_locator = &our_offer
            .prekey
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing offer key proof"))?
            .locator;
        let own_secret = self
            .identity
            .secret_for_locator(own_locator, unix_seconds_now())?;
        if challenge.cause == Cause::PolicyUpgrade && bundle.pq_prekey.is_none() {
            return Err(PqPolicyError::Required.into());
        }
        let pq = self.encapsulate_checked_bundle(peer, bundle)?;
        let otpk = bundle
            .otpk
            .as_ref()
            .map(|o| X25519Pub::from(o.x25519_public));
        let (eph, raw) = match (&otpk, &pq) {
            (Some(otpk), Some((_, ss))) => {
                x3dh::initiator_derive_with_otpk_hybrid(own_secret, &prekey, otpk, ss)
            }
            (None, Some((_, ss))) => x3dh::initiator_derive_hybrid(own_secret, &prekey, ss),
            (Some(otpk), None) => x3dh::initiator_derive_with_otpk(own_secret, &prekey, otpk),
            (None, None) => x3dh::initiator_derive(own_secret, &prekey),
        };
        let raw = Zeroizing::new(raw);
        let ct = pq.map(|(ct, mut ss)| {
            ss.zeroize();
            ct
        });
        let tag = wire::transcript(
            &serde_json::to_vec(&offer)?,
            &serde_json::to_vec(challenge)?,
            eph.as_bytes(),
            bundle.otpk.as_ref().map(|o| o.id),
            ct.as_deref(),
        );
        let sk = Zeroizing::new(keys::root(*raw, &tag));
        let suite = if ct.is_some() {
            Suite::HybridX25519MlKem768
        } else {
            Suite::ClassicalX25519
        };
        let mut candidate =
            RatchetState::new_initiator(*sk, prekey).with_establishment_suite(suite);
        let init = candidate.encrypt(
            b"ME55-session-repair-confirm-v1",
            &keys::associated_data(&Self::ratchet_ad(&self.peer_id(), &peer), &tag),
        )?;
        let body = Body::Commit {
            offer: Box::new(offer),
            challenge: Box::new(challenge.clone()),
            ephemeral: *eph.as_bytes(),
            otpk_id: bundle.otpk.as_ref().map(|o| o.id),
            pq_ciphertext: ct,
            transcript: tag,
            confirmation: keys::confirmation(&sk, &tag, 0),
            ratchet_init: init,
        };
        let commit = self.repair_frame(peer, challenge, body, false)?;
        pending.candidate = Some(candidate.to_json()?.into_bytes());
        pending.confirmation_key = Some(*sk);
        pending.challenge = Some(challenge.clone());
        pending.commit = Some(commit.clone());
        pending.outgoing = commit.clone();
        self.repair_store()?.save_pending_repair(&pending)?;
        Ok(Some(commit))
    }

    fn repair_commit(&mut self, peer: PeerId, commit: &Frame) -> Result<Option<Frame>> {
        ensure!(
            !self.wins_initiator_tiebreak(&peer),
            "commit sender is not coordinator"
        );
        self.verify_repair_anchor(peer, commit)?;
        let pending = self
            .repair_store()?
            .pending_repair(&peer.to_bytes())?
            .ok_or_else(|| anyhow::anyhow!("no live repair challenge"))?;
        let Body::Commit {
            offer,
            challenge,
            ephemeral,
            otpk_id,
            pq_ciphertext,
            transcript,
            confirmation,
            ratchet_init,
        } = &commit.body
        else {
            unreachable!()
        };
        ensure!(
            pending.offer.as_ref() == Some(offer.as_ref())
                && pending.challenge.as_ref() == Some(challenge.as_ref())
                && commit.matches_exchange(challenge)
                && commit.nonce_b == challenge.nonce_b,
            "commit does not match durable challenge"
        );
        offer.verify(
            &peer.to_bytes(),
            &self.peer_id().to_bytes(),
            unix_seconds_now(),
            true,
        )?;
        challenge.verify(
            &self.peer_id().to_bytes(),
            &peer.to_bytes(),
            unix_seconds_now(),
            true,
        )?;
        let (
            Body::Offer { bundle: initiator },
            Body::Challenge {
                bundle: ours,
                offer_hash,
            },
        ) = (&offer.body, &challenge.body)
        else {
            bail!("invalid repair transcript")
        };
        ensure!(
            *offer_hash == offer.hash()?,
            "challenge offer hash mismatch"
        );
        let initiator_pk =
            self.validate_prekey_bundle_at(peer, initiator, offer.expires_at - wire::LIFETIME)?;
        let own_locator = &ours
            .prekey
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing challenge key proof"))?
            .locator;
        let own_secret = self
            .identity
            .secret_for_locator(own_locator, unix_seconds_now())?;
        ensure!(
            ours.x25519_public == own_locator.public
                && *otpk_id == ours.otpk.as_ref().map(|o| o.id),
            "repair prekey/OTPK mismatch"
        );
        ensure!(
            pq_ciphertext.is_some() == ours.pq_prekey.is_some(),
            "repair PQ downgrade"
        );
        if (self.requires_hybrid(peer)? || commit.cause == Cause::PolicyUpgrade)
            && pq_ciphertext.is_none()
        {
            return Err(PqPolicyError::Required.into());
        }
        keys::validate_public(ephemeral)?;
        keys::validate_public(&ratchet_init.header.dh)?;
        let tag = wire::transcript(
            &serde_json::to_vec(offer)?,
            &serde_json::to_vec(challenge)?,
            ephemeral,
            *otpk_id,
            pq_ciphertext.as_deref(),
        );
        ensure!(tag == *transcript, "repair transcript hash mismatch");
        let eph = X25519Pub::from(*ephemeral);
        let mut pq = match pq_ciphertext {
            Some(ct) => Some(Zeroizing::new(
                x3dh::pq_decapsulate(self.identity.ml_kem_dk_bytes(), ct)
                    .map_err(|_| PqPolicyError::InvalidCiphertext)?,
            )),
            None => None,
        };
        let otpk = match otpk_id {
            Some(id) => Some(x25519_dalek::StaticSecret::from(
                self.repair_store()?
                    .load_otpk_private(*id)?
                    .ok_or_else(|| anyhow::anyhow!("repair OTPK unavailable"))?,
            )),
            None => None,
        };
        let raw = Zeroizing::new(match (&otpk, &pq) {
            (Some(otpk), Some(ss)) => {
                x3dh::responder_derive_with_otpk_hybrid(own_secret, otpk, &eph, &initiator_pk, ss)
            }
            (None, Some(ss)) => x3dh::responder_derive_hybrid(own_secret, &eph, &initiator_pk, ss),
            (Some(otpk), None) => {
                x3dh::responder_derive_with_otpk(own_secret, otpk, &eph, &initiator_pk)
            }
            (None, None) => x3dh::responder_derive(own_secret, &eph, &initiator_pk),
        });
        if let Some(pq) = pq.as_mut() {
            pq.zeroize();
        }
        let sk = Zeroizing::new(keys::root(*raw, &tag));
        keys::verify_confirmation(&sk, &tag, 0, confirmation)?;
        let suite = if pq_ciphertext.is_some() {
            Suite::HybridX25519MlKem768
        } else {
            Suite::ClassicalX25519
        };
        let mut candidate = RatchetState::new_responder(
            *sk,
            x25519_dalek::StaticSecret::from(own_secret.to_bytes()),
        )
        .with_establishment_suite(suite);
        ensure!(
            candidate.decrypt(
                ratchet_init,
                &keys::associated_data(&Self::ratchet_ad(&peer, &self.peer_id()), &tag)
            )? == b"ME55-session-repair-confirm-v1",
            "invalid repair ratchet initialization"
        );
        let proof = keys::confirmation(&sk, &tag, 1);
        let ack = self.repair_frame(
            peer,
            commit,
            Body::Ack {
                commit_hash: commit.hash()?,
                transcript: tag,
                confirmation: proof,
            },
            true,
        )?;
        self.repair_store()?.commit_session_repair(
            &peer.to_bytes(),
            candidate.to_json()?.as_bytes(),
            commit,
            &ack,
            *otpk_id,
        )?;
        self.sessions.insert(peer, candidate);
        Ok(Some(ack))
    }

    fn finish_session_repair(
        &mut self,
        peer: PeerId,
        ack: &Frame,
        hash: &[u8; 32],
        tag: &[u8; 32],
        proof: &[u8; 32],
    ) -> Result<()> {
        ensure!(
            self.wins_initiator_tiebreak(&peer),
            "only coordinator installs repair ACK"
        );
        let Some(pending) = self.repair_store()?.pending_repair(&peer.to_bytes())? else {
            return Ok(());
        };
        let commit = pending
            .commit
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("unsolicited repair ACK"))?;
        let Body::Commit { transcript, .. } = commit.body else {
            bail!("invalid durable repair commit")
        };
        ensure!(
            commit.matches_exchange(ack) && commit.hash()? == *hash && transcript == *tag,
            "repair ACK transcript mismatch"
        );
        if matches!(ack.body, Body::Ack { .. }) {
            ensure!(
                ack.nonce_b == commit.nonce_b,
                "repair ACK challenge mismatch"
            );
        }
        keys::verify_confirmation(
            pending
                .confirmation_key
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("missing candidate key"))?,
            tag,
            1,
            proof,
        )?;
        let state = pending
            .candidate
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing repair candidate"))?;
        let candidate = RatchetState::from_json(std::str::from_utf8(state)?)?;
        self.repair_store()?
            .commit_session_repair(&peer.to_bytes(), state, commit, ack, None)?;
        self.sessions.insert(peer, candidate);
        Ok(())
    }
}
