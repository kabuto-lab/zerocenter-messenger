#![no_main]
//! Session repair frames: JSON, nested frames and the hex bundle inside.
use libfuzzer_sys::fuzz_target;
use me55_fuzz::{key, peer};
use ME55_messenger::protocol::session_repair::{
    transcript, RepairBody, RepairContext, RepairFrame, MAX_FRAME,
};

fuzz_target!(|data: &[u8]| {
    me55_fuzz::remember(data);
    // RepairCodec is private; it is exactly this size check plus from_slice.
    if data.len() > MAX_FRAME {
        return;
    }
    let Ok(frame) = serde_json::from_slice::<RepairFrame>(data) else {
        return;
    };
    let bytes = serde_json::to_vec(&frame).unwrap();
    assert_eq!(frame, serde_json::from_slice(&bytes).unwrap());
    let _ = frame.verify(
        &frame.sender,
        &frame.recipient,
        frame.expires_at.saturating_sub(1),
        true,
    );
    let _ = frame.hash();
    if let RepairBody::Commit {
        offer,
        challenge,
        ephemeral,
        otpk_id,
        pq_ciphertext,
        ..
    } = &frame.body
    {
        let _ = frame.matches_exchange(offer);
        let _ = challenge.verify(&challenge.sender, &challenge.recipient, 0, false);
        transcript(
            &offer.hash().unwrap(),
            &challenge.hash().unwrap(),
            ephemeral,
            *otpk_id,
            pq_ciphertext.as_deref(),
        );
    }
    // The same content correctly signed.
    let expires_at = frame.expires_at;
    if let Ok(signed) = RepairFrame::new(
        RepairContext {
            cause: frame.cause,
            recipient: frame.recipient,
            old_commitment: frame.old_commitment,
            generation: frame.generation,
            nonce_a: frame.nonce_a,
            nonce_b: frame.nonce_b,
            expires_at,
        },
        frame.body,
        &key(1),
    ) {
        signed
            .verify(
                &peer(1),
                &signed.recipient,
                expires_at.saturating_sub(1),
                false,
            )
            .unwrap();
        let again: RepairFrame =
            serde_json::from_slice(&serde_json::to_vec(&signed).unwrap()).unwrap();
        assert_eq!(again.hash().unwrap(), signed.hash().unwrap());
    }
});
