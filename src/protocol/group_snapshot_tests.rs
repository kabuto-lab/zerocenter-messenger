use super::*;

fn fixture() -> (Keypair, Vec<u8>, Vec<u8>, GroupControl) {
    let key = Keypair::generate_ed25519();
    let founder = key.public().to_peer_id().to_bytes();
    let recipient = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
    let ctrl = GroupControl::new_membership_snapshot(
        [47; 32],
        "private crew".into(),
        founder.clone(),
        vec![founder.clone(), recipient.clone()],
        7,
        recipient.clone(),
        &key,
    )
    .unwrap();
    (key, founder, recipient, ctrl)
}

#[test]
fn snapshot_roundtrip_canonical_order_and_outer_binding() {
    let (key, founder, recipient, ctrl) = fixture();
    let mut reversed = ctrl.clone();
    if let GroupControl::MembershipSnapshot { members, .. } = &mut reversed {
        members.reverse();
    }
    assert_eq!(
        ctrl.snapshot_signing_bytes().unwrap(),
        reversed.snapshot_signing_bytes().unwrap()
    );
    reversed.verify_snapshot(&founder, &recipient).unwrap();
    GroupControl::from_bytes(&ctrl.to_bytes().unwrap())
        .unwrap()
        .verify_snapshot(&founder, &recipient)
        .unwrap();
    assert!(
        ctrl.verify_signature().is_err(),
        "cannot verify without local recipient/DR context"
    );
    let stranger = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
    assert!(ctrl.verify_snapshot(&stranger, &recipient).is_err());
    assert!(ctrl.verify_snapshot(&founder, &stranger).is_err());
    let GroupControl::MembershipSnapshot { members, .. } = reversed else {
        unreachable!()
    };
    let same = GroupControl::new_membership_snapshot(
        [47; 32],
        "private crew".into(),
        founder,
        members,
        7,
        recipient,
        &key,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(ctrl).unwrap()["founder_sig"],
        serde_json::to_value(same).unwrap()["founder_sig"]
    );
}

#[test]
fn every_snapshot_field_and_domain_are_signed() {
    let (key, founder, recipient, ctrl) = fixture();
    let stranger = Keypair::generate_ed25519().public().to_peer_id().to_bytes();
    for field in [
        "ver",
        "group_id",
        "name",
        "founder_pid",
        "members",
        "epoch",
        "recipient_pid",
        "founder_sig",
    ] {
        let mut changed = serde_json::to_value(&ctrl).unwrap();
        changed[field] = match field {
            "ver" => 0.into(),
            "group_id" => serde_json::json!(vec![48; 32]),
            "name" => "changed name".into(),
            "founder_pid" | "recipient_pid" => serde_json::json!(stranger),
            "members" => serde_json::json!([founder, recipient, stranger]),
            "epoch" => 8.into(),
            "founder_sig" => serde_json::json!(vec![0; 64]),
            _ => unreachable!(),
        };
        let changed: GroupControl = serde_json::from_value(changed).unwrap();
        let GroupControl::MembershipSnapshot {
            founder_pid,
            recipient_pid,
            ..
        } = &changed
        else {
            unreachable!()
        };
        assert!(
            changed.verify_snapshot(founder_pid, recipient_pid).is_err(),
            "{field}"
        );
    }
    let create = GroupControl::new_create_group(
        [47; 32],
        "private crew".into(),
        founder.clone(),
        vec![founder.clone(), recipient.clone()],
        7,
        &key,
    )
    .unwrap();
    let GroupControl::CreateGroup {
        founder_sig: create_sig,
        ..
    } = create
    else {
        unreachable!()
    };
    let mut transplanted = ctrl;
    if let GroupControl::MembershipSnapshot { founder_sig, .. } = &mut transplanted {
        *founder_sig = create_sig;
    }
    assert!(transplanted.verify_snapshot(&founder, &recipient).is_err());
    assert_ne!(GROUP_SNAPSHOT_DOMAIN, GROUP_CTRL_DOMAIN_SEPARATOR);
    assert_ne!(GROUP_SNAPSHOT_DOMAIN, GROUP_CTRL_DOMAIN_SEPARATOR_V2);
}

#[test]
fn invalid_snapshot_rosters_and_limits_fail_before_signing() {
    let (key, founder, recipient, _) = fixture();
    for (name, members, epoch) in [
        ("".into(), vec![founder.clone()], 1),
        ("x".repeat(1025), vec![founder.clone()], 1),
        ("crew".into(), vec![], 1),
        ("crew".into(), vec![recipient.clone(); 257], 1),
        ("crew".into(), vec![recipient.clone(), recipient.clone()], 1),
        ("crew".into(), vec![vec![1, 2, 3]], 1),
        ("crew".into(), vec![recipient.clone()], u64::MAX),
    ] {
        assert!(GroupControl::new_membership_snapshot(
            [1; 32],
            name,
            founder.clone(),
            members,
            epoch,
            recipient.clone(),
            &key
        )
        .is_err());
    }
}
