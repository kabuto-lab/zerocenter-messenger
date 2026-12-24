#![no_main]
//! Mailbox record, RPC and the length-prefixed CBOR codec that carries them.
use futures::io::Cursor;
use libfuzzer_sys::fuzz_target;
use libp2p::{request_response::Codec, StreamProtocol};
use me55_fuzz::{key, peer, split, NOW};
use sha2::{Digest, Sha256};
use ME55_messenger::network::mailbox_codec::MailboxCodec;
use ME55_messenger::protocol::mailbox::{
    MailboxRecord, MailboxRequest, MailboxResponse, RequestBody, ResponseBody, StoreReceipt,
};

const PROTOCOL: StreamProtocol = StreamProtocol::new("/ME55/mailbox/1.0.0");

fn sign(seed: u8, bytes: &[u8]) -> [u8; 64] {
    key(seed).sign(bytes).unwrap().try_into().unwrap()
}
/// Correct hash and signature over fuzzed content.
fn repair(record: &mut MailboxRecord) {
    record.sender = peer(1);
    record.drop_id = Sha256::digest(&record.wire).into();
    record.signature = sign(1, &record.signing_bytes());
}
fn frame(data: &[u8]) -> Cursor<Vec<u8>> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    Cursor::new(out)
}
fn request(io: &mut Cursor<Vec<u8>>) -> Option<MailboxRequest> {
    // Reading a request has time limits, so it needs a runtime.
    thread_local!(static RUNTIME: tokio::runtime::Runtime =
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap());
    RUNTIME.with(|runtime| {
        runtime.block_on(MailboxCodec::default().read_request(&PROTOCOL, io)).ok()
    })
}
fn response(io: &mut Cursor<Vec<u8>>) -> Option<MailboxResponse> {
    futures::executor::block_on(MailboxCodec::default().read_response(&PROTOCOL, io)).ok()
}
fn check_request(mut r: MailboxRequest) -> MailboxRequest {
    let mut out = Cursor::new(Vec::new());
    if futures::executor::block_on(MailboxCodec::default().write_request(
        &PROTOCOL,
        &mut out,
        r.clone(),
    ))
    .is_ok()
    {
        out.set_position(0);
        assert_eq!(request(&mut out).unwrap(), r);
    }
    let _ = r.verify(&r.requester, &r.keeper, NOW);
    if let RequestBody::Put { record } = &mut r.body {
        let _ = record.validate(NOW, None);
        repair(record);
    }
    if let RequestBody::Ack { ack } = &mut r.body {
        ack.recipient = peer(1);
        ack.signature = sign(1, &ack.signing_bytes());
    }
    r.requester = peer(1);
    r.keeper = peer(4);
    r.expires_at = NOW + 60;
    r.signature = sign(1, &r.signing_bytes());
    if r.verify(&peer(1), &peer(4), NOW).is_ok() {
        if let RequestBody::Put { record } = &r.body {
            let receipt = StoreReceipt::committed(record, &key(4), NOW).unwrap();
            MailboxResponse::new(&r, ResponseBody::Stored { receipt }, &key(4), NOW)
                .unwrap()
                .verify(&r, &peer(4), NOW)
                .unwrap();
        }
    }
    r
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, data)) = split(data) else {
        return;
    };
    match mode % 5 {
        0 => {
            if let Some(r) = request(&mut frame(data)) {
                check_request(r);
            }
        }
        1 => {
            let Some(mut r) = response(&mut frame(data)) else {
                return;
            };
            // Answer to each kind of request, correctly signed by the keeper.
            for body in [
                RequestBody::List {
                    recipient: peer(1),
                    after: 0,
                    upper: None,
                    limit: 128,
                },
                RequestBody::Get {
                    locator: ME55_messenger::protocol::mailbox::DropLocator {
                        sender: peer(1),
                        recipient: peer(2),
                        drop_id: [5; 32],
                    },
                },
                RequestBody::GetAck {
                    locator: ME55_messenger::protocol::mailbox::DropLocator {
                        sender: peer(1),
                        recipient: peer(2),
                        drop_id: [5; 32],
                    },
                },
            ] {
                let Ok(q) = MailboxRequest::new(peer(4), body, &key(1), NOW) else {
                    return;
                };
                let _ = r.verify(&q, &peer(4), NOW);
                if let ResponseBody::Record { record } = &mut r.body {
                    repair(record);
                }
                r.version = 1;
                r.operation = q.body.operation();
                r.keeper = peer(4);
                r.requester = peer(1);
                r.nonce = q.nonce;
                r.request_hash = q.signed_hash();
                r.signature = sign(4, &r.signing_bytes());
                let _ = r.verify(&q, &peer(4), NOW);
            }
        }
        2 => {
            let _ = request(&mut Cursor::new(data.to_vec()));
        } // raw frame, prefix included
        3 => {
            let _ = response(&mut Cursor::new(data.to_vec()));
        }
        _ => {
            if let Ok(record) = MailboxRecord::new(data.to_vec(), &key(1), NOW) {
                record.validate(NOW, Some(&peer(1))).unwrap();
            }
        }
    }
});
