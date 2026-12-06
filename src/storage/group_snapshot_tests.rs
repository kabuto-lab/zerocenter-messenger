use super::*;
use crate::core::Identity;

struct Fixture {
    dir: tempfile::TempDir,
    store: MessageStore,
    founder: Identity,
    me: Identity,
    other: Identity,
    group: GroupId,
}

impl Fixture {
    fn new(known: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = MessageStore::open(dir.path(), [19; 32]).unwrap();
        let founder = Identity::generate();
        let me = Identity::generate();
        let other = Identity::generate();
        let group = [91; 32];
        if known {
            store
                .group_create_atomic(
                    &group,
                    "crew",
                    &founder.peer_id().to_bytes(),
                    &[
                        founder.peer_id().to_bytes(),
                        me.peer_id().to_bytes(),
                        other.peer_id().to_bytes(),
                    ],
                    0,
                )
                .unwrap();
            store
                .my_sender_key_save(&group, &SenderChain::new().to_json().unwrap())
                .unwrap();
            let bundle = SenderChain::new().current_bundle();
            store
                .their_sender_key_install_atomic(
                    &group,
                    &other.peer_id().to_bytes(),
                    &ReceiverChain::from_bundle(&bundle).to_json().unwrap(),
                    0,
                    0,
                    &bundle.verify_pub,
                )
                .unwrap();
        }
        store
            .save_session(&founder.peer_id().to_bytes(), b"old outer")
            .unwrap();
        Self {
            dir,
            store,
            founder,
            me,
            other,
            group,
        }
    }

    fn snapshot(&self, epoch: u64, members: Vec<Vec<u8>>) -> GroupControl {
        GroupControl::new_membership_snapshot(
            self.group,
            "crew".into(),
            self.founder.peer_id().to_bytes(),
            members,
            epoch,
            self.me.peer_id().to_bytes(),
            self.founder.keypair(),
        )
        .unwrap()
    }

    fn members(&self) -> Vec<Vec<u8>> {
        vec![
            self.founder.peer_id().to_bytes(),
            self.me.peer_id().to_bytes(),
        ]
    }

    fn receive(&self, ctrl: &GroupControl, wire: &[u8], otpk: Option<i64>) -> Result<GroupCommit> {
        self.receive_from(ctrl, &self.founder, wire, otpk)
    }

    fn receive_from(
        &self,
        ctrl: &GroupControl,
        sender: &Identity,
        wire: &[u8],
        otpk: Option<i64>,
    ) -> Result<GroupCommit> {
        self.store.commit_received_group(
            GroupReceived {
                sender: &sender.peer_id().to_bytes(),
                recipient: &self.me.peer_id().to_bytes(),
                payload: wire,
                content: &ctrl.to_bytes()?,
                kind: 1,
                state: Some(ReceiveState::Active(b"new outer")),
                otpk_id: otpk,
                expires_at: chrono_time() + 600,
            },
            self.me.keypair(),
        )
    }

    fn counts(&self) -> Vec<i64> {
        [
            "groups",
            "group_members",
            "their_sender_keys",
            "their_sender_watermarks",
            "my_sender_keys",
            "contacts",
            "outbox",
            "dm_deliveries",
            "group_fanout",
            "dm_receipts",
            "my_otpks",
        ]
        .iter()
        .map(|table| {
            self.store
                .conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        })
        .collect()
    }
}

#[test]
fn valid_attacker_snapshot_cannot_replace_pinned_founder_and_uninvited_unknown_is_rejected() {
    let f = Fixture::new(true);
    let counts = f.counts();
    let attacker = GroupControl::new_membership_snapshot(
        f.group,
        "takeover".into(),
        f.other.peer_id().to_bytes(),
        f.members(),
        9,
        f.me.peer_id().to_bytes(),
        f.other.keypair(),
    )
    .unwrap();
    attacker
        .verify_snapshot(&f.other.peer_id().to_bytes(), &f.me.peer_id().to_bytes())
        .unwrap();
    assert!(f
        .receive_from(&attacker, &f.other, b"signed takeover", None)
        .is_err());
    assert_eq!(f.counts(), counts);
    assert_eq!(
        f.store.group_get(&f.group).unwrap().unwrap().founder_pid,
        f.founder.peer_id().to_bytes()
    );
    let f = Fixture::new(false);
    let counts = f.counts();
    assert!(f
        .receive(
            &f.snapshot(1, vec![f.founder.peer_id().to_bytes()]),
            b"not invited",
            None
        )
        .is_err());
    assert!(f
        .receive_from(
            &f.snapshot(1, f.members()),
            &f.other,
            b"forwarded snapshot",
            None
        )
        .is_err());
    assert_eq!(f.counts(), counts);
    assert!(f.store.group_get(&f.group).unwrap().is_none());
}

#[test]
fn local_add_rolls_back_invitation_keys_and_membership_together() {
    for (table, op) in [
        ("groups", "UPDATE"),
        ("group_members", "INSERT"),
        ("contacts", "INSERT"),
        ("outbox", "INSERT"),
        ("dm_deliveries", "INSERT"),
        ("group_fanout", "INSERT"),
        ("commit", ""),
    ] {
        let f = Fixture::new(true);
        let counts = f.counts();
        let newcomer = Identity::generate().peer_id().to_bytes();
        let founder = f.founder.peer_id().to_bytes();
        let add = GroupControl::new_membership_update(
            f.group,
            vec![newcomer.clone()],
            vec![],
            1,
            f.founder.keypair(),
        )
        .unwrap();
        if table == "commit" {
            f.store.conn.execute_batch("PRAGMA foreign_keys=ON;
                CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                CREATE TRIGGER fail_add AFTER INSERT ON outbox BEGIN INSERT INTO fault_child VALUES(1); END;").unwrap();
        } else {
            f.store.conn.execute_batch(&format!("CREATE TRIGGER fail_add BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT, 'add fault'); END;")).unwrap();
        }
        assert!(
            f.store
                .commit_local_group_control(
                    &add,
                    &founder,
                    f.founder.keypair(),
                    chrono_time() + 600
                )
                .is_err(),
            "{table}"
        );
        assert_eq!(f.counts(), counts, "{table}");
        assert_eq!(f.store.group_get(&f.group).unwrap().unwrap().epoch, 0);
        assert!(!f.store.group_members(&f.group).unwrap().contains(&newcomer));
        f.store
            .conn
            .execute_batch("DROP TRIGGER fail_add;")
            .unwrap();
        f.store
            .commit_local_group_control(&add, &founder, f.founder.keypair(), chrono_time() + 600)
            .unwrap();
        assert_eq!(f.store.group_get(&f.group).unwrap().unwrap().epoch, 1);
        assert!(matches!(
            GroupControl::from_bytes(&f.store.outbox_get_for(&newcomer).unwrap()[0].1).unwrap(),
            GroupControl::MembershipSnapshot { .. }
        ));
    }
}

#[test]
fn snapshot_installs_full_roster_once_and_preserves_key_state_on_equal_epoch() {
    let f = Fixture::new(false);
    let ctrl = f.snapshot(7, f.members());
    f.receive(&ctrl, b"first envelope", None).unwrap();
    let row = f.store.group_get(&f.group).unwrap().unwrap();
    assert_eq!(row.epoch, 7);
    assert_eq!(row.founder_pid, f.founder.peer_id().to_bytes());
    assert_eq!(f.store.group_members(&f.group).unwrap().len(), 2);
    let chain = f.store.my_sender_key_load(&f.group).unwrap().unwrap();
    let jobs = f
        .store
        .outbox_get_for(&f.founder.peer_id().to_bytes())
        .unwrap();
    assert_eq!(jobs.len(), 1);
    assert!(!f.receive(&ctrl, b"first envelope", None).unwrap().inserted);
    assert!(
        f.receive(&ctrl, b"new envelope identical roster", None)
            .unwrap()
            .inserted
    );
    assert_eq!(
        f.store.my_sender_key_load(&f.group).unwrap().unwrap(),
        chain
    );
    assert_eq!(
        f.store
            .outbox_get_for(&f.founder.peer_id().to_bytes())
            .unwrap()
            .len(),
        1
    );
    assert!(f.store.group_messages_get(&f.group).unwrap().is_empty());
}

#[test]
fn snapshot_cannot_rollback_tombstone_replace_founder_or_conflict_at_equal_epoch() {
    let f = Fixture::new(false);
    let old = f.snapshot(1, f.members());
    f.receive(&old, b"installed", None).unwrap();
    let mut conflicting = f.members();
    conflicting.push(f.other.peer_id().to_bytes());
    assert!(f
        .receive(&f.snapshot(1, conflicting), b"conflict", None)
        .is_err());
    let leave =
        GroupControl::new_leave(f.group, f.me.peer_id().to_bytes(), 1, f.me.keypair()).unwrap();
    f.store
        .commit_local_group_control(
            &leave,
            &f.me.peer_id().to_bytes(),
            f.me.keypair(),
            chrono_time() + 600,
        )
        .unwrap();
    assert!(f.store.my_sender_key_load(&f.group).unwrap().is_none());
    assert!(f.receive(&old, b"replayed old invitation", None).is_err());
    assert!(!f
        .store
        .group_members(&f.group)
        .unwrap()
        .contains(&f.me.peer_id().to_bytes()));
    let mut takeover = f.snapshot(2, f.members());
    if let GroupControl::MembershipSnapshot { founder_pid, .. } = &mut takeover {
        *founder_pid = f.other.peer_id().to_bytes();
    }
    assert!(f.receive(&takeover, b"different founder", None).is_err());
    f.receive(&f.snapshot(2, f.members()), b"new authorised re-add", None)
        .unwrap();
    assert!(f
        .store
        .group_members(&f.group)
        .unwrap()
        .contains(&f.me.peer_id().to_bytes()));
    assert!(f.receive(&old, b"older epoch", None).is_err());
}

#[test]
fn snapshot_gap_discards_old_receivers_keeps_watermarks_and_can_remove_local_member() {
    let f = Fixture::new(true);
    let watermark = f
        .store
        .their_sender_watermark_get(&f.group, &f.other.peer_id().to_bytes())
        .unwrap();
    f.receive(&f.snapshot(5, f.members()), b"gap snapshot", None)
        .unwrap();
    assert!(f
        .store
        .their_sender_key_load(&f.group, &f.other.peer_id().to_bytes())
        .unwrap()
        .is_none());
    assert_eq!(
        f.store
            .their_sender_watermark_get(&f.group, &f.other.peer_id().to_bytes())
            .unwrap(),
        watermark
    );
    let exclusion = f.snapshot(6, vec![f.founder.peer_id().to_bytes()]);
    f.receive(&exclusion, b"excluded snapshot", None).unwrap();
    assert!(f.store.my_sender_key_load(&f.group).unwrap().is_none());
    assert_eq!(f.store.group_get(&f.group).unwrap().unwrap().epoch, 6);
    assert!(f
        .receive(&f.snapshot(5, f.members()), b"stale after exclusion", None)
        .is_err());
    let create = GroupControl::new_create_group(
        f.group,
        "old".into(),
        f.founder.peer_id().to_bytes(),
        f.members(),
        0,
        f.founder.keypair(),
    )
    .unwrap();
    f.receive(&create, b"ancient CreateGroup", None).unwrap();
    assert!(!f
        .store
        .group_members(&f.group)
        .unwrap()
        .contains(&f.me.peer_id().to_bytes()));
    assert_eq!(f.store.group_get(&f.group).unwrap().unwrap().epoch, 6);
}

#[test]
fn snapshot_transaction_rolls_back_every_write_and_deferred_commit() {
    for known in [false, true] {
        let mut points = vec![
            ("dm_receipts", "INSERT"),
            ("groups", if known { "UPDATE" } else { "INSERT" }),
            ("group_members", if known { "DELETE" } else { "INSERT" }),
            ("my_sender_keys", "INSERT"),
            ("contacts", "INSERT"),
            ("outbox", "INSERT"),
            ("dm_deliveries", "INSERT"),
            ("group_fanout", "INSERT"),
            ("ratchet_sessions", "INSERT"),
            ("my_otpks", "DELETE"),
            ("commit", ""),
        ];
        if known {
            points.push(("their_sender_keys", "DELETE"));
        }
        for (table, op) in points {
            let f = Fixture::new(known);
            let otpk = f.store.add_my_otpk(&[1; 32], &[2; 32], &[3; 64]).unwrap();
            f.store.pop_unused_otpk().unwrap().unwrap();
            let before = f.counts();
            let old_chain = f.store.my_sender_key_load(&f.group).unwrap();
            let ctrl = f.snapshot(1, f.members());
            if table == "commit" {
                f.store.conn.execute_batch("PRAGMA foreign_keys=ON;
                    CREATE TABLE fault_parent(id INTEGER PRIMARY KEY);
                    CREATE TABLE fault_child(id INTEGER REFERENCES fault_parent(id) DEFERRABLE INITIALLY DEFERRED);
                    CREATE TRIGGER fail_snapshot AFTER INSERT ON dm_receipts BEGIN INSERT INTO fault_child VALUES(1); END;").unwrap();
            } else {
                f.store.conn.execute_batch(&format!("CREATE TRIGGER fail_snapshot BEFORE {op} ON {table} BEGIN SELECT RAISE(ABORT, 'snapshot fault'); END;")).unwrap();
            }
            assert!(
                f.receive(&ctrl, b"snapshot wire", Some(otpk)).is_err(),
                "known={known} {table}"
            );
            assert_eq!(f.counts(), before, "known={known} {table}");
            assert_eq!(f.store.my_sender_key_load(&f.group).unwrap(), old_chain);
            assert_eq!(
                f.store
                    .load_session(&f.founder.peer_id().to_bytes())
                    .unwrap()
                    .unwrap(),
                b"old outer"
            );
            let epoch = f.store.group_get(&f.group).unwrap().map(|row| row.epoch);
            assert_eq!(epoch, known.then_some(0));
            f.store
                .conn
                .execute_batch("DROP TRIGGER fail_snapshot;")
                .unwrap();
            // Reopen after the failed transaction before retrying the same wire.
            let Fixture {
                dir,
                store,
                founder,
                me,
                other,
                group,
            } = f;
            drop(store);
            let store = MessageStore::open(dir.path(), [19; 32]).unwrap();
            let f = Fixture {
                dir,
                store,
                founder,
                me,
                other,
                group,
            };
            f.receive(&ctrl, b"snapshot wire", Some(otpk)).unwrap();
            assert_eq!(f.store.group_get(&f.group).unwrap().unwrap().epoch, 1);
            assert_eq!(f.store.group_members(&f.group).unwrap().len(), 2);
        }
    }
}

#[test]
fn founder_add_persists_snapshot_before_keys_and_never_sends_old_history() {
    let f = Fixture::new(true);
    let founder = f.founder.peer_id().to_bytes();
    let newcomer = Identity::generate().peer_id().to_bytes();
    f.store
        .queue_group_message(
            &f.group,
            &founder,
            b"before join",
            f.founder.keypair(),
            chrono_time() + 600,
        )
        .unwrap();
    let add = GroupControl::new_membership_update(
        f.group,
        vec![newcomer.clone()],
        vec![],
        1,
        f.founder.keypair(),
    )
    .unwrap();
    f.store
        .commit_local_group_control(&add, &founder, f.founder.keypair(), chrono_time() + 600)
        .unwrap();
    let jobs = f.store.outbox_get_for(&newcomer).unwrap();
    assert_eq!(jobs.len(), 2);
    let invitation = GroupControl::from_bytes(&jobs[0].1).unwrap();
    invitation.verify_snapshot(&founder, &newcomer).unwrap();
    assert!(
        matches!(GroupControl::from_bytes(&jobs[1].1).unwrap(), GroupControl::SenderKeyDistribution { bundle, .. } if bundle.index == 1)
    );
    let remove = GroupControl::new_membership_update(
        f.group,
        vec![],
        vec![newcomer.clone()],
        2,
        f.founder.keypair(),
    )
    .unwrap();
    f.store
        .commit_local_group_control(&remove, &founder, f.founder.keypair(), chrono_time() + 600)
        .unwrap();
    assert!(f
        .store
        .outbox_get_for(&newcomer)
        .unwrap()
        .iter()
        .any(|(_, body, _)| matches!(
            GroupControl::from_bytes(body).unwrap(),
            GroupControl::MembershipUpdate { epoch: 2, .. }
        )));
}
