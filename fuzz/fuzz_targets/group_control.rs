#![no_main]
//! Group control, group message envelope and the two recovery formats.
use libfuzzer_sys::fuzz_target;
use me55_fuzz::{key, peer, split, NOW};
use ME55_messenger::protocol::group_recovery::{
    founder_hint, RecoveryRequest, RecoveryResponse, RecoveryStatus,
};
use ME55_messenger::protocol::{GroupControl, GroupMessageEnvelope};

fn check(control: &GroupControl) {
    let me = peer(2);
    let _ = control.verify_signature();
    let _ = control.verify_membership_update(&peer(1));
    let _ = control.verify_skd(&peer(1));
    let _ = control.verify_snapshot(&peer(1), &me);
    let _ = founder_hint(control, &[3; 32]);
    let bytes = control.to_bytes().unwrap();
    assert_eq!(
        bytes,
        GroupControl::from_bytes(&bytes)
            .unwrap()
            .to_bytes()
            .unwrap()
    );
}

/// The same content with a correct signature: reaches the checks behind it.
fn resign(control: GroupControl) -> Option<GroupControl> {
    let key = key(1);
    Some(match control {
        GroupControl::CreateGroup {
            group_id,
            name,
            members,
            epoch,
            ..
        } => {
            let c = GroupControl::new_create_group(group_id, name, peer(1), members, epoch, &key)
                .ok()?;
            c.verify_signature().unwrap();
            c
        }
        GroupControl::MembershipUpdate {
            group_id,
            added,
            removed,
            epoch,
            ..
        } => {
            let c =
                GroupControl::new_membership_update(group_id, added, removed, epoch, &key).ok()?;
            c.verify_membership_update(&peer(1)).unwrap();
            c
        }
        GroupControl::MembershipSnapshot {
            group_id,
            name,
            members,
            epoch,
            recipient_pid,
            ..
        } => {
            let c = GroupControl::new_membership_snapshot(
                group_id,
                name,
                peer(1),
                members,
                epoch,
                recipient_pid.clone(),
                &key,
            )
            .ok()?;
            c.verify_snapshot(&peer(1), &recipient_pid).unwrap();
            c
        }
        GroupControl::SenderKeyDistribution {
            group_id,
            bundle,
            epoch,
            ..
        } => {
            let c = GroupControl::new_sender_key_distribution_signed(
                group_id,
                bundle,
                epoch,
                &peer(1),
                &key,
            )
            .ok()?;
            c.verify_skd(&peer(1)).unwrap();
            c
        }
        GroupControl::Leave {
            group_id, epoch, ..
        } => {
            let c = GroupControl::new_leave(group_id, peer(1), epoch, &key).ok()?;
            c.verify_signature().unwrap();
            c
        }
        GroupControl::RecoveryResponse { .. } => return None,
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    match mode % 5 {
        0 => {
            let Ok(control) = GroupControl::from_bytes(data) else {
                return;
            };
            check(&control);
            if let Some(control) = resign(control) {
                check(&control);
            }
        }
        1 => {
            let Ok(envelope) = GroupMessageEnvelope::from_bytes(data) else {
                return;
            };
            let bytes = envelope.to_bytes().unwrap();
            assert_eq!(
                bytes,
                GroupMessageEnvelope::from_bytes(&bytes)
                    .unwrap()
                    .to_bytes()
                    .unwrap()
            );
            let _ = ME55_messenger::protocol::voice::encode_group_body(&envelope);
        }
        2 => {
            let Ok(request) = serde_json::from_slice::<RecoveryRequest>(data) else {
                return;
            };
            let _ = request.verify(
                &request.requester,
                &request.responder,
                request.expires_at.saturating_sub(1),
            );
            if let Ok(signed) = RecoveryRequest::new(
                request.group_id,
                request.responder,
                request.need,
                &key(1),
                NOW,
            ) {
                signed.verify(&peer(1), &signed.responder, NOW).unwrap();
            }
        }
        3 => match serde_json::from_slice::<RecoveryStatus>(data) {
            Ok(RecoveryStatus::FounderHint { proof, .. }) => {
                let _ = founder_hint(&proof, &[3; 32]);
            }
            _ => {}
        },
        _ => {
            // A signed response to a fixed request, with control bytes from the fuzzer.
            #[derive(serde::Deserialize)]
            struct Input {
                need: ME55_messenger::protocol::group_recovery::RecoveryNeed,
                control: GroupControl,
                epoch: u64,
            }
            let Ok(input) = serde_json::from_slice::<Input>(data) else {
                return;
            };
            let Ok(request) = RecoveryRequest::new([3; 32], peer(1), input.need, &key(2), NOW)
            else {
                return;
            };
            let control = resign(input.control.clone()).unwrap_or(input.control);
            let Ok(response) = RecoveryResponse::new(&request, input.epoch, &control, &key(1))
            else {
                return;
            };
            let _ = response.verify(&request, &peer(1), &peer(2), NOW);
        }
    }
});
