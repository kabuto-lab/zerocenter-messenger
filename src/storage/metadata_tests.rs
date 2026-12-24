use super::*;
use crate::protocol::{EnvelopeV2, ProtocolMessage};

fn open(dir: &tempfile::TempDir) -> MessageStore {
    MessageStore::open(dir.path(), [31; 32]).unwrap()
}
fn peer(key: &Keypair) -> Vec<u8> {
    key.public().to_peer_id().to_bytes()
}

#[test]
fn support_survives_restart_and_only_a_newer_proof_brings_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let bob = peer(&Keypair::generate_ed25519());
    assert_eq!(store.metadata_support(&bob).unwrap(), None);
    // An old client that never supported it is not a downgrade.
    let note = |store: &MessageStore, yes, at| store.metadata_note_support(&bob, yes, at).unwrap();
    assert_eq!(note(&store, false, 5), SupportChange::None);
    assert_eq!(store.metadata_support(&bob).unwrap(), None);
    assert_eq!(note(&store, true, 10), SupportChange::Learned);
    assert_eq!(note(&store, true, 11), SupportChange::None);
    drop(store);
    let store = open(&dir);
    assert_eq!(store.metadata_support(&bob).unwrap(), Some(true));
    assert_eq!(note(&store, false, 20), SupportChange::Withdrawn);
    assert_eq!(store.metadata_support(&bob).unwrap(), Some(false));
    // A message written before the withdrawal and delivered after it.
    assert_eq!(note(&store, true, 15), SupportChange::None);
    assert_eq!(store.metadata_support(&bob).unwrap(), Some(false));
    assert_eq!(note(&store, true, 21), SupportChange::Learned);
    // Voice keeps its own answer in the same table.
    let other = peer(&Keypair::generate_ed25519());
    store.voice_set_capability(&other, true).unwrap();
    assert_eq!(store.metadata_support(&other).unwrap(), None);
}

#[test]
fn aliases_are_stable_per_message_and_unrelated_between_messages_and_profiles() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let alias = |store: &MessageStore, drop: u8| peer(&store.mailbox_alias(&[drop; 32]).unwrap());
    let store = open(&dir);
    let first = alias(&store, 1);
    assert_ne!(first, alias(&store, 2));
    drop(store);
    assert_eq!(first, alias(&open(&dir), 1), "a retry after a restart");
    let stranger = MessageStore::open(other.path(), [32; 32]).unwrap();
    assert_ne!(first, alias(&stranger, 1), "nobody can recompute it");
}

#[test]
fn a_record_gets_an_alias_only_for_a_peer_that_accepts_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(&dir);
    let (alice, bob) = (crate::core::Identity::generate(), crate::core::Identity::generate());
    let now = chrono_time();
    let wire = |sealed: bool| {
        ProtocolMessage::new_v2_expiring(
            EnvelopeV2 {
                recipient: bob.peer_id().to_bytes(),
                recipient_prekey: sealed.then(|| bob.prekey_locator()),
                expires_at: now + 600,
                timestamp: now,
                deniable: false,
            },
            vec![7; 32],
            alice.keypair(),
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    };
    let own = alice.peer_id().to_bytes();
    let sign = |bytes: Vec<u8>, on| {
        let record = store
            .mailbox_sign_record(bytes, alice.keypair(), now, now + 600, on)
            .unwrap();
        record.validate(now, None).unwrap();
        record
    };
    let hidden = wire(true);
    assert_eq!(sign(hidden.clone(), true).sender, own, "support unknown");
    store
        .metadata_note_support(&bob.peer_id().to_bytes(), true, now)
        .unwrap();
    assert_eq!(sign(hidden.clone(), false).sender, own, "switched off");
    assert_eq!(sign(wire(false), true).sender, own, "names the sender anyway");
    let record = sign(hidden, true);
    assert_ne!(record.sender, own);
    // What a keeper keeps does not contain the author anywhere.
    let kept = serde_json::to_vec(&record).unwrap();
    let raw = &alice.keypair().public().try_into_ed25519().unwrap().to_bytes()[..];
    let in_json = serde_json::to_string(raw).unwrap();
    let in_json = in_json.trim_matches(['[', ']']).as_bytes();
    assert!(!record.wire.windows(raw.len()).any(|w| w == raw));
    for bytes in [&record.wire, &kept] {
        assert!(!bytes.windows(in_json.len()).any(|w| w == in_json));
    }
    store
        .metadata_note_support(&bob.peer_id().to_bytes(), false, now + 1)
        .unwrap();
    assert_eq!(sign(wire(true), true).sender, own, "after a withdrawal");
}
