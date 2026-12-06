use super::*;
use crate::crypto::megolm::{ReceiverChain, SenderChain};
use crate::protocol::{GroupControl, GroupId, GroupRow};
use libp2p::identity::Keypair;

struct Fixture {
    store: MessageStore,
    founder: Keypair,
    leaver: Keypair,
    me: Vec<u8>,
    gid: GroupId,
    _dir: tempfile::TempDir,
}

fn pid(key: &Keypair) -> Vec<u8> {
    key.public().to_peer_id().to_bytes()
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), [7; 32]).unwrap();
        let founder = Keypair::generate_ed25519();
        let leaver = Keypair::generate_ed25519();
        let me = pid(&Keypair::generate_ed25519());
        let gid = [63; 32];
        store
            .group_create_atomic(
                &gid,
                "team",
                &pid(&founder),
                &[pid(&founder), me.clone(), pid(&leaver)],
                0,
            )
            .unwrap();
        let mut chain = SenderChain::new();
        chain.encrypt(b"earlier message", b"test ad");
        store
            .my_sender_key_save(&gid, &chain.to_json().unwrap())
            .unwrap();
        let bundle = SenderChain::new().current_bundle();
        store
            .their_sender_key_install_atomic(
                &gid,
                &pid(&leaver),
                &ReceiverChain::from_bundle(&bundle).to_json().unwrap(),
                0,
                0,
                &bundle.verify_pub,
            )
            .unwrap();
        Self {
            store,
            founder,
            leaver,
            me,
            gid,
            _dir: dir,
        }
    }

    fn update(&self, added: Vec<Vec<u8>>, removed: Vec<Vec<u8>>, epoch: u64) -> GroupControl {
        GroupControl::new_membership_update(self.gid, added, removed, epoch, &self.founder).unwrap()
    }

    fn leave(&self, epoch: u64) -> GroupControl {
        GroupControl::new_leave(self.gid, pid(&self.leaver), epoch, &self.leaver).unwrap()
    }

    fn snapshot(&self) -> State {
        let mut members = self.store.group_members(&self.gid).unwrap();
        members.sort();
        State {
            group: self.store.group_get(&self.gid).unwrap(),
            members,
            sender: self.store.my_sender_key_load(&self.gid).unwrap(),
            receiver: self
                .store
                .their_sender_key_load(&self.gid, &pid(&self.leaver))
                .unwrap(),
            sender_watermark: self
                .store
                .their_sender_watermark_get(&self.gid, &pid(&self.leaver))
                .unwrap(),
            leave_watermark: self
                .store
                .group_leave_epoch_get(&self.gid, &pid(&self.leaver))
                .unwrap(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct State {
    group: Option<GroupRow>,
    members: Vec<Vec<u8>>,
    sender: Option<Vec<u8>>,
    receiver: Option<Vec<u8>>,
    sender_watermark: (u64, u64, Vec<u8>),
    leave_watermark: Option<u64>,
}

#[test]
fn create_group_rolls_back_incomplete_members_and_rejects_bootstrap_replay() {
    let f = Fixture::new();
    let gid = [64; 32];
    f.store
        .conn
        .execute_batch(
            "CREATE TEMP TRIGGER fail_member BEFORE INSERT ON group_members
         WHEN (SELECT COUNT(*) FROM group_members WHERE group_id = NEW.group_id) = 1
         BEGIN SELECT RAISE(ABORT, 'injected second member failure'); END;",
        )
        .unwrap();
    assert!(f
        .store
        .group_create_atomic(
            &gid,
            "team",
            &pid(&f.founder),
            &[f.me.clone(), pid(&f.leaver)],
            0
        )
        .is_err());
    assert!(f.store.group_get(&gid).unwrap().is_none());
    assert!(f.store.group_members(&gid).unwrap().is_empty());
    f.store
        .conn
        .execute_batch("DROP TRIGGER fail_member")
        .unwrap();

    let initial_members = f.store.group_members(&f.gid).unwrap();
    let remove = f.update(vec![], vec![pid(&f.leaver)], 1);
    f.store
        .group_apply_membership_update_atomic(&remove, &f.me)
        .unwrap();
    let before = f.snapshot();
    assert!(!f
        .store
        .group_create_atomic(
            &f.gid,
            "replayed name",
            &pid(&f.founder),
            &initial_members,
            0
        )
        .unwrap());
    assert_eq!(
        before,
        f.snapshot(),
        "bootstrap replay must not resurrect an evicted member"
    );
    assert!(f
        .store
        .group_create_atomic(&f.gid, "hijacked", &f.me, &initial_members, 0)
        .is_err());
    assert_eq!(before, f.snapshot());
}

#[test]
fn membership_commit_rolls_back_every_write_including_rotation() {
    for point in [
        "BEFORE INSERT ON group_members",
        "BEFORE DELETE ON group_members",
        "BEFORE DELETE ON their_sender_keys",
        "BEFORE UPDATE ON my_sender_keys",
        "BEFORE UPDATE ON groups",
    ] {
        let f = Fixture::new();
        let added = pid(&Keypair::generate_ed25519());
        let update = f.update(vec![added.clone()], vec![pid(&f.leaver)], 1);
        let before = f.snapshot();
        f.store.conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_membership {} BEGIN SELECT RAISE(ABORT, 'injected membership failure'); END;", point
        )).unwrap();
        assert!(
            f.store
                .group_apply_membership_update_atomic(&update, &f.me)
                .is_err(),
            "{point}"
        );
        assert_eq!(before, f.snapshot(), "{point}");
        f.store
            .conn
            .execute_batch("DROP TRIGGER fail_membership")
            .unwrap();
        assert!(f
            .store
            .group_apply_membership_update_atomic(&update, &f.me)
            .unwrap());
        let after = f.snapshot();
        assert_eq!(after.group.as_ref().unwrap().epoch, 1);
        assert!(after.members.contains(&added));
        assert!(!after.members.contains(&pid(&f.leaver)));
        assert!(after.receiver.is_none());
        assert_eq!(
            before.sender_watermark, after.sender_watermark,
            "retain anti-replay watermark"
        );
        let old_chain = SenderChain::from_json(before.sender.as_ref().unwrap()).unwrap();
        let new_chain = SenderChain::from_json(after.sender.as_ref().unwrap()).unwrap();
        assert_ne!(
            old_chain.current_bundle().verify_pub,
            new_chain.current_bundle().verify_pub
        );
        assert_eq!(new_chain.gen(), old_chain.gen() + 1);
        assert_eq!(new_chain.index(), 0);
        assert!(!f
            .store
            .group_apply_membership_update_atomic(&update, &f.me)
            .unwrap());
        assert_eq!(
            after,
            f.snapshot(),
            "a repeated delta must not rotate twice"
        );
    }
}

#[test]
fn membership_gap_cannot_skip_removal_and_ordered_retry_survives_restart() {
    let f = Fixture::new();
    let added = pid(&Keypair::generate_ed25519());
    let remove = f.update(vec![], vec![pid(&f.leaver)], 1);
    let add = f.update(vec![added.clone()], vec![], 2);
    let before = f.snapshot();
    assert!(f
        .store
        .group_apply_membership_update_atomic(&add, &f.me)
        .is_err());
    assert_eq!(before, f.snapshot());
    assert!(f
        .store
        .group_apply_membership_update_atomic(&remove, &f.me)
        .unwrap());
    let reopened = MessageStore::open(f._dir.path(), [7; 32]).unwrap();
    assert!(reopened
        .group_apply_membership_update_atomic(&add, &f.me)
        .unwrap());
    let members = reopened.group_members(&f.gid).unwrap();
    assert!(!members.contains(&pid(&f.leaver)));
    assert!(members.contains(&added));
    assert_eq!(reopened.group_get(&f.gid).unwrap().unwrap().epoch, 2);
    // This is a manual retry: automatic gap retrieval/buffering is still M09.
}

#[test]
fn membership_signature_and_epoch_bounds_fail_without_mutation() {
    let f = Fixture::new();
    let before = f.snapshot();
    let attacker = Keypair::generate_ed25519();
    let forged = GroupControl::new_membership_update(
        f.gid,
        vec![pid(&attacker)],
        vec![pid(&f.leaver)],
        1,
        &attacker,
    )
    .unwrap();
    assert!(f
        .store
        .group_apply_membership_update_atomic(&forged, &f.me)
        .is_err());
    let overflow = f.update(vec![], vec![pid(&f.leaver)], u64::MAX);
    assert!(f
        .store
        .group_apply_membership_update_atomic(&overflow, &f.me)
        .is_err());
    let ambiguous = f.update(vec![pid(&f.leaver)], vec![pid(&f.leaver)], 1);
    assert!(f
        .store
        .group_apply_membership_update_atomic(&ambiguous, &f.me)
        .is_err());
    assert_eq!(before, f.snapshot());
}

#[test]
fn leave_commit_is_atomic_and_unseen_old_leave_cannot_evict_rejoiner() {
    for point in [
        "BEFORE INSERT ON group_leave_watermark",
        "BEFORE UPDATE ON my_sender_keys",
    ] {
        let f = Fixture::new();
        let before = f.snapshot();
        let leave = f.leave(0);
        f.store.conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_leave {} BEGIN SELECT RAISE(ABORT, 'injected leave failure'); END;", point
        )).unwrap();
        assert!(f.store.group_apply_leave_atomic(&leave, &f.me).is_err());
        assert_eq!(before, f.snapshot());
        f.store
            .conn
            .execute_batch("DROP TRIGGER fail_leave")
            .unwrap();
        assert!(f.store.group_apply_leave_atomic(&leave, &f.me).unwrap());
        let after = f.snapshot();
        assert_eq!(after.leave_watermark, Some(0));
        assert!(!f.store.group_apply_leave_atomic(&leave, &f.me).unwrap());
        assert_eq!(after, f.snapshot());
    }
    let f = Fixture::new();
    let captured_leave = f.leave(0);
    f.store
        .group_apply_membership_update_atomic(&f.update(vec![], vec![pid(&f.leaver)], 1), &f.me)
        .unwrap();
    f.store
        .group_apply_membership_update_atomic(&f.update(vec![pid(&f.leaver)], vec![], 2), &f.me)
        .unwrap();
    let before = f.snapshot();
    assert!(f
        .store
        .group_apply_leave_atomic(&captured_leave, &f.me)
        .is_err());
    assert_eq!(
        before,
        f.snapshot(),
        "even a Leave never seen before the rejoin must be stale"
    );
    assert!(f
        .store
        .group_apply_leave_atomic(&f.leave(2), &f.me)
        .unwrap());
}

#[test]
fn self_removal_drops_our_sender_key_in_the_membership_commit() {
    let f = Fixture::new();
    f.store
        .group_apply_membership_update_atomic(&f.update(vec![], vec![f.me.clone()], 1), &f.me)
        .unwrap();
    assert!(f.store.my_sender_key_load(&f.gid).unwrap().is_none());
    assert!(!f.store.group_members(&f.gid).unwrap().contains(&f.me));
    assert_eq!(f.store.group_get(&f.gid).unwrap().unwrap().epoch, 1);
}
