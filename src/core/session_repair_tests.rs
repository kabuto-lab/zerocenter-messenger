use super::pending_delivery_tests::{cache_prekey, established_pair, node_with};
use super::*;
use crate::crypto::keyring::{IdentityKeyStore, SecretKey};
use crate::crypto::ratchet::EstablishmentSuite;
use crate::protocol::session_repair::{nonce, RepairBody as B, RepairContext, RepairFrame as F};

struct Fixture {
    _ld: tempfile::TempDir,
    lower: P2PNode,
    ud: tempfile::TempDir,
    upper: P2PNode,
    offer: F,
    challenge: F,
    commit: F,
}
impl Fixture {
    async fn new() -> Self {
        let (ad, a, bd, b) = established_pair().await;
        let (ld, mut lower, ud, mut upper) = if a.peer_id().to_bytes() < b.peer_id().to_bytes() {
            (ad, a, bd, b)
        } else {
            (bd, b, ad, a)
        };
        lower.sessions.remove(&upper.peer_id());
        lower
            .message_store
            .as_ref()
            .unwrap()
            .delete_session(&upper.peer_id().to_bytes())
            .unwrap();
        lower.start_session_repair(upper.peer_id()).unwrap();
        let offer = lower
            .message_store
            .as_ref()
            .unwrap()
            .pending_repair(&upper.peer_id().to_bytes())
            .unwrap()
            .unwrap()
            .outgoing
            .clone();
        let challenge = upper
            .process_session_repair(lower.peer_id(), &offer)
            .unwrap()
            .unwrap();
        let commit = lower
            .process_session_repair(upper.peer_id(), &challenge)
            .unwrap()
            .unwrap();
        Self {
            _ld: ld,
            lower,
            ud,
            upper,
            offer,
            challenge,
            commit,
        }
    }
}
fn resign(frame: &F, key: &libp2p::identity::Keypair) -> F {
    F::new(
        RepairContext {
            cause: crate::protocol::session_repair::RepairCause::StateLoss,
            recipient: frame.recipient.clone(),
            old_commitment: frame.old_commitment,
            generation: frame.generation,
            nonce_a: frame.nonce_a,
            nonce_b: frame.nonce_b,
            expires_at: frame.expires_at,
        },
        frame.body.clone(),
        key,
    )
    .unwrap()
}

#[tokio::test]
async fn legacy_commit_sent_candidate_only_finishes_with_matching_status_proof() {
    legacy_unknown_candidate_status_fixture(1).await;
}

#[tokio::test]
async fn legacy_v2_commit_sent_candidate_remains_unknown_after_matching_status_proof() {
    legacy_unknown_candidate_status_fixture(2).await;
}

async fn legacy_unknown_candidate_status_fixture(version: u32) {
    let mut f = Fixture::new().await;
    let lp = f.lower.peer_id();
    let up = f.upper.peer_id();
    let mut pending = f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&up.to_bytes())
        .unwrap()
        .unwrap();
    let mut legacy = f.commit.clone();
    if let B::Commit {
        offer, challenge, ..
    } = &mut legacy.body
    {
        for (frame, key) in [
            (&mut **offer, f.lower.identity.keypair()),
            (&mut **challenge, f.upper.identity.keypair()),
        ] {
            let bundle = match &mut frame.body {
                B::Offer { bundle } | B::Challenge { bundle, .. } => bundle,
                _ => unreachable!(),
            };
            if version == 1 {
                bundle.prekey = None;
            }
            frame.sign_legacy_fixture(key, version);
        }
    }
    legacy.sign_legacy_fixture(f.lower.identity.keypair(), version);
    assert!(
        f.upper.process_session_repair(lp, &legacy).is_err(),
        "legacy Commit cannot establish anything"
    );
    let mut candidate: serde_json::Value =
        serde_json::from_slice(pending.candidate.as_ref().unwrap()).unwrap();
    candidate
        .as_object_mut()
        .unwrap()
        .remove("establishment_suite");
    let original_candidate = serde_json::to_vec(&candidate).unwrap();
    let original_state =
        RatchetState::from_json(std::str::from_utf8(&original_candidate).unwrap()).unwrap();
    assert_eq!(
        original_state.establishment_suite(),
        EstablishmentSuite::Unknown
    );
    pending.candidate = Some(original_candidate.clone());
    let transcript = match legacy.body {
        B::Commit { transcript, .. } => transcript,
        _ => unreachable!(),
    };
    let mut status = resign(&legacy, f.lower.identity.keypair());
    status.nonce_b = nonce();
    status.body = B::Status {
        commit_hash: legacy.hash().unwrap(),
    };
    status = resign(&status, f.lower.identity.keypair());
    pending.commit = Some(legacy.clone());
    pending.outgoing = status.clone();
    // Install a prior-version fixture, rather than rewriting an existing
    // production commit (save_pending_repair correctly forbids that).
    let db = rusqlite::Connection::open(f._ld.path().join("messages.db")).unwrap();
    db.execute("DELETE FROM session_repair_pending", [])
        .unwrap();
    drop(db);
    f.lower
        .message_store
        .as_ref()
        .unwrap()
        .save_pending_repair(&pending)
        .unwrap();
    let proof = crate::crypto::session_repair::confirmation(
        pending.confirmation_key.as_ref().unwrap(),
        &transcript,
        1,
    );
    let reply = F::new(
        RepairContext {
            cause: crate::protocol::session_repair::RepairCause::StateLoss,
            recipient: lp.to_bytes(),
            old_commitment: status.old_commitment,
            generation: status.generation,
            nonce_a: status.nonce_a,
            nonce_b: status.nonce_b,
            expires_at: status.expires_at,
        },
        B::StatusResult {
            query_nonce: status.nonce_b,
            commit_hash: legacy.hash().unwrap(),
            transcript: Some(transcript),
            confirmation: Some(proof),
        },
        f.upper.identity.keypair(),
    )
    .unwrap();
    let mut bad = reply.clone();
    if let B::StatusResult {
        confirmation: Some(p),
        ..
    } = &mut bad.body
    {
        p[0] ^= 1;
    }
    bad = resign(&bad, f.upper.identity.keypair());
    assert!(f.lower.process_session_repair(up, &bad).is_err());
    assert_eq!(
        f.lower
            .message_store
            .as_ref()
            .unwrap()
            .pending_repair(&up.to_bytes())
            .unwrap()
            .unwrap()
            .candidate
            .as_ref()
            .unwrap(),
        &original_candidate
    );
    f.lower.process_session_repair(up, &reply).unwrap();
    assert!(f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&up.to_bytes())
        .unwrap()
        .is_none());
    let activated = f.lower.sessions.get(&up).unwrap();
    assert_eq!(activated.session_id(), original_state.session_id());
    assert_eq!(activated.establishment_suite(), EstablishmentSuite::Unknown);
    let stored = f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&up.to_bytes())
        .unwrap()
        .unwrap();
    let restored = RatchetState::from_json(std::str::from_utf8(&stored).unwrap()).unwrap();
    assert_eq!(restored.session_id(), original_state.session_id());
    assert_eq!(restored.establishment_suite(), EstablishmentSuite::Unknown);
}

#[tokio::test]
async fn session_repair_valid_signature_tampering_cannot_replace_healthy_state() {
    let mut f = Fixture::new().await;
    let peer = f.lower.peer_id();
    let before = f
        .upper
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&peer.to_bytes())
        .unwrap()
        .unwrap();
    let pending = f
        .upper
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&peer.to_bytes())
        .unwrap()
        .unwrap()
        .outgoing
        .hash()
        .unwrap();
    for case in 0..13 {
        let mut forged = f.commit.clone();
        match case {
            0 => forged.nonce_a[0] ^= 1,
            1 => forged.nonce_b[0] ^= 1,
            2 => forged.generation += 1,
            3 => forged.old_commitment[0] ^= 1,
            4 => forged.expires_at = unix_seconds_now() - 1,
            _ => {
                if let B::Commit {
                    ephemeral,
                    otpk_id,
                    pq_ciphertext,
                    transcript,
                    confirmation,
                    ratchet_init,
                    offer,
                    ..
                } = &mut forged.body
                {
                    match case {
                        5 => *ephemeral = [0; 32],
                        6 => *otpk_id = None,
                        7 => *pq_ciphertext = None,
                        8 => transcript[0] ^= 1,
                        9 => confirmation[0] ^= 1,
                        10 => ratchet_init.header.dh = [0; 32],
                        11 => ratchet_init.ciphertext[0] ^= 1,
                        _ => offer.nonce_a[0] ^= 1,
                    }
                }
            }
        }
        let forged = resign(&forged, f.lower.identity.keypair());
        assert!(
            f.upper.process_session_repair(peer, &forged).is_err(),
            "case {case}"
        );
        assert_eq!(
            f.upper
                .message_store
                .as_ref()
                .unwrap()
                .load_session(&peer.to_bytes())
                .unwrap()
                .unwrap(),
            before
        );
        assert_eq!(
            f.upper
                .message_store
                .as_ref()
                .unwrap()
                .pending_repair(&peer.to_bytes())
                .unwrap()
                .unwrap()
                .outgoing
                .hash()
                .unwrap(),
            pending
        );
        assert!(f
            .upper
            .message_store
            .as_ref()
            .unwrap()
            .repair_receipt(&peer.to_bytes())
            .unwrap()
            .is_none());
    }
    let stranger = Identity::generate();
    assert!(f
        .upper
        .process_session_repair(stranger.peer_id(), &f.commit)
        .is_err());
    assert!(f
        .upper
        .process_session_repair(peer, &resign(&f.commit, stranger.keypair()))
        .is_err());
    assert!(f
        .upper
        .process_session_repair(peer, &f.commit)
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn session_repair_commit_sent_survives_deadline_restart_and_fresh_status_nonce() {
    let mut f = Fixture::new().await;
    let upper_peer = f.upper.peer_id();
    let lower_peer = f.lower.peer_id();
    // Responder committed, ACK lost; expiry metadata alone must never erase candidate.
    f.upper
        .process_session_repair(lower_peer, &f.commit)
        .unwrap()
        .unwrap();
    f.upper.sessions.clear();
    f.upper.message_store.take();
    f.upper.message_store = Some(MessageStore::open(f.ud.path(), [0; 32]).unwrap());
    let db = rusqlite::Connection::open(f._ld.path().join("messages.db")).unwrap();
    db.execute("UPDATE session_repair_pending SET expires_at=0", [])
        .unwrap();
    drop(db);
    f.lower.message_store.take();
    f.lower.message_store = Some(MessageStore::open(f._ld.path(), [0; 32]).unwrap());
    let mut pending = f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&upper_peer.to_bytes())
        .unwrap()
        .unwrap();
    assert!(pending.commit.is_some());
    assert_eq!(
        f.lower
            .message_store
            .as_ref()
            .unwrap()
            .due_session_repairs()
            .unwrap()
            .len(),
        1
    );
    let mut status = f.commit.clone();
    status.nonce_b = nonce();
    status.expires_at = unix_seconds_now() + 120;
    status.body = B::Status {
        commit_hash: f.commit.hash().unwrap(),
    };
    status = resign(&status, f.lower.identity.keypair());
    pending.outgoing = status.clone();
    f.lower
        .message_store
        .as_ref()
        .unwrap()
        .save_pending_repair(&pending)
        .unwrap();
    let reply = f
        .upper
        .process_session_repair(lower_peer, &status)
        .unwrap()
        .unwrap();
    let mut stale = reply.clone();
    if let B::StatusResult { query_nonce, .. } = &mut stale.body {
        query_nonce[0] ^= 1;
    }
    stale = resign(&stale, f.upper.identity.keypair());
    assert!(f.lower.process_session_repair(upper_peer, &stale).is_err());
    assert!(f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&upper_peer.to_bytes())
        .unwrap()
        .is_some());
    assert!(f
        .lower
        .process_session_repair(upper_peer, &reply)
        .unwrap()
        .is_none());
    assert!(f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&upper_peer.to_bytes())
        .unwrap()
        .is_none());
    assert_eq!(
        f.lower
            .message_store
            .as_ref()
            .unwrap()
            .session_anchor(&upper_peer.to_bytes())
            .unwrap()
            .unwrap()
            .generation,
        1
    );
}

#[tokio::test]
async fn session_repair_simultaneous_loss_has_one_coordinator_and_generation_never_rewinds() {
    let mut f = Fixture::new().await;
    let lower_peer = f.lower.peer_id();
    let upper_peer = f.upper.peer_id();
    let ack = f
        .upper
        .process_session_repair(lower_peer, &f.commit)
        .unwrap()
        .unwrap();
    f.lower.process_session_repair(upper_peer, &ack).unwrap();
    for (client, peer) in [(&mut f.lower, upper_peer), (&mut f.upper, lower_peer)] {
        client.sessions.remove(&peer);
        client
            .message_store
            .as_ref()
            .unwrap()
            .delete_session(&peer.to_bytes())
            .unwrap();
        client.start_session_repair(peer).unwrap();
    }
    let probe = f
        .upper
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&lower_peer.to_bytes())
        .unwrap()
        .unwrap()
        .outgoing
        .clone();
    let offer = f
        .lower
        .process_session_repair(upper_peer, &probe)
        .unwrap()
        .unwrap();
    let challenge = f
        .upper
        .process_session_repair(lower_peer, &offer)
        .unwrap()
        .unwrap();
    let commit = f
        .lower
        .process_session_repair(upper_peer, &challenge)
        .unwrap()
        .unwrap();
    assert_ne!(offer.nonce_a, f.offer.nonce_a);
    assert_ne!(challenge.nonce_b, f.challenge.nonce_b);
    let ack = f
        .upper
        .process_session_repair(lower_peer, &commit)
        .unwrap()
        .unwrap();
    f.lower.process_session_repair(upper_peer, &ack).unwrap();
    assert_eq!(
        f.upper
            .message_store
            .as_ref()
            .unwrap()
            .session_anchor(&lower_peer.to_bytes())
            .unwrap()
            .unwrap()
            .generation,
        2
    );
    let state = f
        .upper
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&lower_peer.to_bytes())
        .unwrap()
        .unwrap();
    assert!(f
        .upper
        .process_session_repair(lower_peer, &f.commit)
        .is_err());
    assert_eq!(
        f.upper
            .message_store
            .as_ref()
            .unwrap()
            .load_session(&lower_peer.to_bytes())
            .unwrap()
            .unwrap(),
        state
    );
}

#[tokio::test]
async fn session_repair_bad_aead_and_old_hello_never_create_reset_or_pending() {
    let (_ad, mut a, _bd, mut b) = established_pair().await;
    let peer = a.peer_id();
    let before = b
        .message_store
        .as_ref()
        .unwrap()
        .load_session(&peer.to_bytes())
        .unwrap()
        .unwrap();
    assert!(b.start_session_repair(peer).is_err());
    let mut sw = b.swarm.take().unwrap();
    for hello in [None, Some([5; 32])] {
        let payload = EncryptedPayload {
            ad_ver: 1,
            authored_at: None,
            recipient_prekey: None,
            x3dh_identity: None,
            x3dh_responder: None,
            dh: [7; 32],
            pn: 0,
            n: 0,
            ct: vec![9; 64],
            x3dh_eph: hello,
            otpk_id: None,
            kind: 0,
            ml_kem_ct: None,
            repair_tag: None,
        };
        let frame = ProtocolMessage::new_dm_expiring(
            b.peer_id().to_bytes(),
            peer.to_bytes(),
            payload.to_bytes().unwrap(),
            a.identity.keypair(),
            None,
            false,
            unix_seconds_now() + 600,
        )
        .unwrap();
        assert!(!b
            .process_incoming_dm(&mut sw, peer, &frame.to_bytes().unwrap())
            .is_applied());
        assert_eq!(
            b.message_store
                .as_ref()
                .unwrap()
                .load_session(&peer.to_bytes())
                .unwrap()
                .unwrap(),
            before
        );
        assert!(b
            .message_store
            .as_ref()
            .unwrap()
            .pending_repair(&peer.to_bytes())
            .unwrap()
            .is_none());
    }
    // A changed identity is a different contact, with no anchor or inherited trust.
    let stranger = Identity::generate();
    assert!(b
        .message_store
        .as_ref()
        .unwrap()
        .session_anchor(&stranger.peer_id().to_bytes())
        .unwrap()
        .is_none());
    a.config.pq_mandatory = true;
    let bundle = PrekeyResponse {
        prekey: None,
        x25519_public: *b.identity.x25519_public().as_bytes(),
        signature: b.identity.x25519_signature().to_bytes(),
        otpk: None,
        pq_prekey: None,
        suites: crate::core::identity::SUITE_CLASSICAL,
        capability_sig: Some(
            b.identity
                .sign_prekey_capability(crate::core::identity::SUITE_CLASSICAL, None, None)
                .to_bytes(),
        ),
    };
    assert!(a.validate_prekey_bundle(b.peer_id(), &bundle).is_err());
}

#[tokio::test]
async fn session_repair_failed_commit_never_installs_ram_candidate() {
    let mut f = Fixture::new().await;
    let lp = f.lower.peer_id();
    let up = f.upper.peer_id();
    let before = f.upper.sessions.get(&lp).unwrap().to_json().unwrap();
    let db = rusqlite::Connection::open(f.ud.path().join("messages.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fault BEFORE INSERT ON session_repair_commits BEGIN SELECT RAISE(ABORT,'fault'); END").unwrap();
    assert!(f.upper.process_session_repair(lp, &f.commit).is_err());
    assert_eq!(
        f.upper.sessions.get(&lp).unwrap().to_json().unwrap(),
        before
    );
    db.execute_batch("DROP TRIGGER fault").unwrap();
    drop(db);
    let ack = f
        .upper
        .process_session_repair(lp, &f.commit)
        .unwrap()
        .unwrap();
    let db = rusqlite::Connection::open(f._ld.path().join("messages.db")).unwrap();
    db.execute_batch("CREATE TRIGGER fault BEFORE INSERT ON session_repair_commits BEGIN SELECT RAISE(ABORT,'fault'); END").unwrap();
    assert!(f.lower.process_session_repair(up, &ack).is_err());
    assert!(!f.lower.sessions.contains_key(&up));
    assert!(f
        .lower
        .message_store
        .as_ref()
        .unwrap()
        .pending_repair(&up.to_bytes())
        .unwrap()
        .unwrap()
        .commit
        .is_some());
    db.execute_batch("DROP TRIGGER fault").unwrap();
    drop(db);
    f.lower.message_store.take();
    f.lower.message_store = Some(MessageStore::open(f._ld.path(), [0; 32]).unwrap());
    f.lower.process_session_repair(up, &ack).unwrap();
    assert!(f.lower.sessions.contains_key(&up));
}

/// A dial that fails takes the waiting frame with it. When the peer connects a
/// moment later, neither the frame nor the message may wait out its pause.
#[tokio::test]
async fn a_repair_lost_with_a_failed_dial_resumes_on_connection_and_releases_messages() {
    let mut f = Fixture::new().await;
    let (lower, upper) = (f.lower.peer_id(), f.upper.peer_id());
    let mut swarm = f.lower.swarm.take().unwrap();
    f.lower
        .try_send_or_queue(&mut swarm, upper, "waits".into())
        .unwrap();
    let db = rusqlite::Connection::open(f._ld.path().join("messages.db")).unwrap();
    let one = |sql| -> i64 { db.query_row(sql, [], |r| r.get(0)).unwrap() };
    let now = unix_seconds_now();
    f.lower.maintain_session_repairs(&mut swarm);
    f.lower.inflight_session_repair.clear(); // The dial failed.
    assert!(one("SELECT next_attempt FROM session_repair_pending") > now);
    let message = "SELECT next_attempt_at FROM dm_deliveries WHERE state='awaiting_keys'";
    assert!(one(message) > now);
    f.lower.maintain_session_repairs(&mut swarm);
    assert!(f.lower.inflight_session_repair.is_empty(), "still paused");
    f.lower.resume_session_repair(&mut swarm, upper);
    assert_eq!(f.lower.inflight_session_repair.len(), 1);

    let ack = f.upper.process_session_repair(lower, &f.commit).unwrap();
    f.lower
        .process_session_repair(upper, &ack.unwrap())
        .unwrap();
    let store = f.lower.message_store.as_ref().unwrap();
    assert!(store.pending_repair(&upper.to_bytes()).unwrap().is_none());
    assert_eq!(one(message), 0);
}

struct FixedKeys;
impl crate::storage::backup::ProfileKeys for FixedKeys {
    fn dek(&self, _: &str, _: &std::path::Path) -> Result<Option<SecretKey>> {
        Ok(Some(SecretKey::new([0; 32])))
    }
    fn create_dek(&self, _: &str, _: &std::path::Path) -> Result<SecretKey> {
        Ok(SecretKey::new([0; 32]))
    }
    fn identity(&self, _: &str, _: &std::path::Path) -> Box<dyn IdentityKeyStore> {
        Box::new(NoKey)
    }
    fn seals(&self) -> bool {
        false
    }
}
struct NoKey;
impl IdentityKeyStore for NoKey {
    fn load(&self) -> Result<Option<SecretKey>> {
        Ok(None)
    }
    fn create(&self) -> Result<SecretKey> {
        anyhow::bail!("not sealed in this test")
    }
}

/// The start of the program with the files in `home`.
async fn open_profile(home: std::path::PathBuf, like: &Config) -> P2PNode {
    let lock = ProfileLock::acquire(&home).unwrap();
    let identity = Identity::load_or_create(&lock).unwrap();
    let mut config = like.clone();
    config.data_dir = home;
    let source = crate::crypto::keyring::DekSource::Ephemeral;
    let mut node = P2PNode::new(config, identity, [0; 32], source, lock)
        .await
        .unwrap();
    node.start().await.unwrap();
    node
}

/// Which side leads depends on the random identities.
fn finish_repair(from: &mut P2PNode, to: &mut P2PNode, first: F) {
    let (fp, tp) = (from.peer_id(), to.peer_id());
    let mut frame = Some(first);
    for step in 0..8 {
        let Some(sent) = frame.take() else { break };
        frame = if step % 2 == 0 {
            to.process_session_repair(fp, &sent).unwrap()
        } else {
            from.process_session_repair(tp, &sent).unwrap()
        };
    }
    assert!(frame.is_none() && from.sessions.contains_key(&tp));
}

/// Files put back as they were a while ago encrypt with keys that are already
/// used: same key, zero nonce. The copy for an older version must not.
#[tokio::test]
async fn files_put_back_repeat_keys_and_the_copy_for_an_older_version_does_not() {
    use crate::protocol::group::GroupMessageEnvelope;
    const GROUP: [u8; 32] = [0x5A; 32];
    fn say(node: &mut P2PNode, peer: PeerId, text: &str) -> EncryptedPayload {
        let wire = node.try_encrypt_offline(peer, text).unwrap();
        crate::protocol::voice::open_wire(&wire).unwrap().1
    }
    fn say_to_group(node: &P2PNode, peer: PeerId, text: &str) -> GroupMessageEnvelope {
        let (store, until) = (node.message_store.as_ref().unwrap(), unix_seconds_now() + 600);
        let (me, key) = (node.peer_id().to_bytes(), node.identity.keypair());
        store.queue_group_message(&GROUP, &me, text.as_bytes(), key, until).unwrap();
        let waiting = store.outbox_get_for(&peer.to_bytes()).unwrap();
        let mut sent = waiting.iter().filter_map(|(_, body, _)| GroupMessageEnvelope::from_bytes(body).ok());
        sent.next_back().unwrap()
    }
    /// Texts that differ in the first letter, under one key and one nonce.
    fn one_keystream(a: &[u8], b: &[u8]) -> bool {
        let differ = |a: &[u8], b: &[u8]| a.iter().zip(b).filter(|(a, b)| a != b).count();
        a.len() == b.len() && differ(&a[..a.len() - 16], &b[..b.len() - 16]) == 1
    }

    let (ad, mut a, _bd, mut b) = established_pair().await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    a.identity.save(&a._profile_lock).unwrap();
    let members = [ap.to_bytes(), bp.to_bytes()];
    let store = a.message_store.as_ref().unwrap();
    store.group_create_atomic(&GROUP, "group", &members[0], &members, 1).unwrap();
    say_to_group(&a, bp, "the chain exists");

    let place = tempfile::tempdir().unwrap();
    let (files, copy) = (place.path().join("files"), place.path().join("copy"));
    std::fs::create_dir(&files).unwrap();
    for file in ["identity.json", "messages.db"] {
        std::fs::copy(ad.path().join(file), files.join(file)).unwrap();
    }
    let service = crate::storage::backup::Service::for_test(&FixedKeys);
    service.copy_for_older(ad.path(), &copy).unwrap();

    // The new version goes on.
    let wire = a.try_encrypt_offline(bp, "A message").unwrap();
    let sent = crate::protocol::voice::open_wire(&wire).unwrap().1;
    let mut swarm = b.swarm.take().unwrap();
    assert!(b.process_incoming_dm(&mut swarm, ap, &wire).is_applied());
    let sent_to_group = say_to_group(&a, bp, "A message");

    // The danger is real: this is what a plain copy of the folder does.
    let mut back = open_profile(files, &a.config).await;
    let again = say(&mut back, bp, "B message");
    assert_eq!((again.dh, again.n), (sent.dh, sent.n));
    assert!(one_keystream(&again.ct, &sent.ct));
    let again = say_to_group(&back, bp, "B message");
    assert_eq!(again.verify_pub, sent_to_group.verify_pub);
    assert_eq!(again.msg.index, sent_to_group.msg.index);
    assert!(one_keystream(&again.msg.ciphertext, &sent_to_group.msg.ciphertext));
    drop(back);

    let mut back = open_profile(copy, &a.config).await;
    assert_eq!(back.peer_id(), ap);
    let store = back.message_store.as_ref().unwrap();
    let history = store.get_conversation(&ap.to_bytes(), &bp.to_bytes(), 50);
    assert_eq!(history.unwrap().len(), 1, "what came before the copy");
    // Nothing can leave before both sides have agreed on a new session.
    assert!(back.try_encrypt_offline(bp, "B message").is_none());
    back.start_session_repair(bp).unwrap();
    let store = back.message_store.as_ref().unwrap();
    let first = store.pending_repair(&bp.to_bytes()).unwrap().unwrap();
    finish_repair(&mut back, &mut b, first.outgoing.clone());
    let wire = back.try_encrypt_offline(bp, "B message").unwrap();
    let new = crate::protocol::voice::open_wire(&wire).unwrap().1;
    assert_ne!(new.dh, sent.dh);
    assert!(b.process_incoming_dm(&mut swarm, ap, &wire).is_applied());
    let reply = b.try_encrypt_offline(ap, "reply").unwrap();
    let mut own_swarm = back.swarm.take().unwrap();
    assert!(back.process_incoming_dm(&mut own_swarm, bp, &reply).is_applied());

    let new = say_to_group(&back, bp, "B message");
    assert_ne!(new.verify_pub, sent_to_group.verify_pub);
    assert!(new.generation > sent_to_group.generation);
}

/// The copy has no receipts of messages. The first message of a conversation can
/// be opened without a session, with the signed prekey that the copy does keep, so
/// a keeper that offers it again must not make a second message of it.
#[tokio::test]
async fn the_same_first_message_after_a_restore_is_not_received_twice() {
    let (_ad, mut a) = node_with(Default::default()).await;
    let (bd, mut b) = node_with(Default::default()).await;
    let (ap, bp) = (a.peer_id(), b.peer_id());
    b.identity.save(&b._profile_lock).unwrap();
    cache_prekey(&a, &b.identity);
    cache_prekey(&b, &a.identity);
    let hello = a.try_encrypt_offline(bp, "only once").unwrap();
    let mut swarm = b.swarm.take().unwrap();
    assert!(b.process_incoming_dm(&mut swarm, ap, &hello).is_applied());

    let place = tempfile::tempdir().unwrap();
    let file = place.path().join("copy.me55backup");
    let service = crate::storage::backup::Service::for_test(&FixedKeys);
    let password = "correct horse battery";
    service
        .create(bd.path(), &file, password, false, false)
        .unwrap();
    drop((swarm, b));
    let home = place.path().join("restored");
    service.restore(&home, &file, password, false).unwrap();
    let mut b = open_profile(home, &a.config).await;
    assert_eq!(b.peer_id(), bp);
    let mut swarm = b.swarm.take().unwrap();
    let texts = |node: &P2PNode| {
        let store = node.message_store.as_ref().unwrap();
        let all = store.get_conversation(&bp.to_bytes(), &ap.to_bytes(), 50);
        all.unwrap().len()
    };
    assert_eq!(texts(&b), 1);
    assert!(!b.process_incoming_dm(&mut swarm, ap, &hello).is_applied());
    assert_eq!(texts(&b), 1);

    // Nor after the conversation has been repaired and goes on.
    let store = b.message_store.as_ref().unwrap();
    let waiting = store.pending_repair(&ap.to_bytes()).unwrap().unwrap();
    finish_repair(&mut b, &mut a, waiting.outgoing.clone());
    assert!(!b.process_incoming_dm(&mut swarm, ap, &hello).is_applied());
    assert_eq!(texts(&b), 1);
    let next = a.try_encrypt_offline(bp, "goes on").unwrap();
    assert!(b.process_incoming_dm(&mut swarm, ap, &next).is_applied());
    assert_eq!(texts(&b), 2);
}
