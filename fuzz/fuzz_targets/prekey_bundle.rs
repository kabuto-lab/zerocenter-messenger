#![no_main]
//! PrekeyResponse as libp2p's CBOR codec decodes it, the checks that need no
//! node, and ML-KEM encapsulation to the key inside.
//! NOT covered: P2PNode::validate_prekey_bundle_at (private, needs a node).
use libfuzzer_sys::fuzz_target;
use libp2p::PeerId;
use me55_fuzz::{key, split, NOW};
use ME55_messenger::crypto::x3dh;
use ME55_messenger::network::{
    DirectMessageRequest, DirectMessageResponse, PrekeyRequest, PrekeyResponse,
};
use ME55_messenger::protocol::prekey::{capability_signing_bytes, SignedPrekeyRef};

fn check(bundle: PrekeyResponse) {
    let who = PeerId::from(key(1).public());
    let bytes = cbor4ii::serde::to_vec(Vec::new(), &bundle).unwrap();
    assert_eq!(
        bundle,
        cbor4ii::serde::from_slice::<PrekeyResponse>(&bytes).unwrap()
    );
    let _ = capability_signing_bytes(&bundle);
    if let Some(reference) = &bundle.prekey {
        let _ = reference.verify(&who, NOW);
        if let Ok(signed) = SignedPrekeyRef::new(reference.locator, &key(1)) {
            signed.verify(&who, reference.locator.issued_at).unwrap();
        }
    }
    let _ = ME55_messenger::crypto::session_repair::validate_public(&bundle.x25519_public);
    if let Some(pq) = &bundle.pq_prekey {
        if let Ok((ct, _)) = x3dh::pq_encapsulate(&pq.ek) {
            assert_eq!(ct.len(), x3dh::ML_KEM_CT_LEN);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    match mode % 5 {
        0 => {
            if let Ok(b) = cbor4ii::serde::from_slice::<PrekeyResponse>(data) {
                check(b);
            }
        }
        1 => {
            let _ = cbor4ii::serde::from_slice::<PrekeyRequest>(data);
        }
        2 => {
            if let Ok(r) = cbor4ii::serde::from_slice::<DirectMessageResponse>(data) {
                let _ = (r.is_applied(), r.is_durable());
            }
        }
        3 => {
            let _ = cbor4ii::serde::from_slice::<DirectMessageRequest>(data);
        }
        // The JSON form is what the store keeps on disk.
        _ => {
            if let Ok(b) = serde_json::from_slice::<PrekeyResponse>(data) {
                check(b);
            }
        }
    }
});
