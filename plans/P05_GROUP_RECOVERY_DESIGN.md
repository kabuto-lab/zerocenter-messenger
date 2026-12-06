# P05 Durable group dependencies and authenticated recovery

Prepared after approved P04 and explicitly approved by the owner in this session.
Implementation is tracked in COMPLETION_STATUS.md. This approval does not cover
P06–P08 changes. No new stable build is published.

## Receive and acknowledgement

Add a bounded encrypted-at-rest dependency inbox. After outer DR authentication,
an otherwise valid control/SKD/group message that lacks membership or a sender
chain may commit its outer DR, bootstrap OTPK and encrypted dependency blob in
one transaction. It is not yet displayed and has no applied receipt. Ordinary
cryptographic/authentication failures still leave committed ratchet state intact.

Change direct response from bool to `Applied | Deferred { retry_after } |
Rejected { reason }`. Responses remain Noise-authenticated and request-bound.
Only Applied deletes outbox and means recipient application commit. Deferred
means durable waiting, retains original wire bytes/TTL, exposes a separate local
state and does not exhaust the ordinary transport-failure budget. Recheck is
bounded (5–300s) until the original expiry. Rejected overload does not advance DR.
An applied buffered message creates the normal receipt; the next retransmission
receives Applied without decrypting again. No unsolicited fake delivery ACK.

Schema v6: dependency inbox, outstanding recovery requests and nonce replay
ledger, plus delivery state/priority fields. Full buffered bodies, peer IDs,
requests and correlation material use existing DEK AEAD. Equality tags use a
dedicated `ME55-group-dependency-v1` domain; no plaintext content or new keys in
logs. Indexable group IDs/expiry/size share the existing metadata tradeoff.
Initial limits: 256 entries / 8 MiB globally, 32 entries / 1 MiB per peer,
256 KiB per control, and no expiry extension. Quota rejection rolls back the
whole attempted receive. Dedup happens by authenticated canonical payload tag.

## Recovery channel and authority

Add request-response `/ME55/group-recovery/1.0.0`. Requests contain version,
group ID, requested state (roster or sender chain), known epoch, requester,
target sender/chain/index when relevant, 32-byte random nonce and short expiry.
Sign length-prefixed canonical fields under `ME55-group-recovery-v1`; bind the
requester to the authenticated Noise peer. Persist outstanding nonce/expected
responder/group so restart does not accept unsolicited responses.

This channel carries requests and bounded status/routing hints only. Snapshot
and SKD secrets continue through pairwise DR. A founder may answer only for a
current member; a chain owner may release keys only to a current member of the
exact permitted epoch. A non-founder cannot issue a roster. For an unknown
group it may supply an existing founder-signed creation/snapshot as a routing
hint; validate that signature but never install a snapshot bound to someone
else. Ask the proven founder, who independently checks the current requester.

Deliver the reply as an outer-DR `RecoveryResponse { ver, nonce, group_id,
epoch, recipient, expires_at, control, sender_sig }` wrapper. Its signature under
`ME55-group-recovery-response-v1` binds the version, nonce, signer/recipient,
group/epoch/expiry and SHA256 of the exact inner control bytes (length-prefix
all variable fields).
Require a live matching request and correct responder, recipient, group/epoch
and inner founder/SKD signature. This wrapper domain/version must not be
confused with existing GroupControl signatures. Replay ledgers expire
with requests. Bound global/per-peer outstanding requests, reply sizes and rate;
back off missing/offline authorities rather than trusting arbitrary members.

## Ordering and keys

Recovery has a durable priority lane independent of a blocked application job.
It cannot steal a first-message hello: persist and send the original bootstrap
first; after a Deferred bootstrap the receiver has committed DR state and may
decrypt later recovery controls while application content waits. Preserve every
prepared ciphertext; never re-encrypt a transport retry.

Future epoch SKDs wait for the founder-authorized roster at that epoch. Add
explicit epoch and chain identity/generation to new group message envelopes so
dependencies are unambiguous. Bind these fields into a new versioned group
associated-data/signature domain (`ME55-group-msg-v2`); ratchet/KDF, nonce and
chain evolution algorithms remain unchanged. Sender/recipient membership is
rechecked when draining the buffer, not just when it arrived. Removed members
cannot be revived by old messages, snapshots or requests.

An original SKD job remains durable until it was actually applied. Missing-key
recovery first prioritises that same queued wire to the entitled recipient.
For repair of an absent receiver blob, retain a durable epoch/gen/key/index
watermark updated atomically with every accepted group message. A nonce-bound
replacement bundle may never rewind it. There is no archive of past chain keys
and no reconstruction of erased keys: if the original distribution is gone and
the current bundle is already past the required index, report an explicit
`history_key_unavailable` outcome for that old payload. Fresh subsequent traffic
may recover; old ciphertext is not silently re-encrypted or claimed delivered.
This distinguishes reordering of valid pending jobs from actual key destruction.

The drain loop re-evaluates dependencies after each committed roster/key event,
dedups by receipt, emits history events only after application commit and
persists enough state to resume after crash. Buffer overflow/expiry/member
removal become explicit terminal results. No busy retry loop or disk eviction
that silently claims application success.

## Compatibility and files

This changes response encoding, GroupControl/envelope fields and group message
authentication layout. Negotiate only direct-message/5.0.0, with no v4 fallback;
keep group-recovery explicitly versioned. P04 v4 was never a stable release.
Prepared v4 group-message jobs cannot be re-encrypted or mislabeled as v5:
preserve them and history with `protocol_upgrade_requires_resend` for explicit
user handling. Unchanged DM/control wire can be retained where formats and
authentication are identical. Test this migration rather than inferring it from
the transport identifier. P06–P08 may need further approved transitions.

Expected files: protocol/group and group recovery types/tests; crypto/megolm
versioned signature/AD selection; network/behaviour and codecs; storage inbox,
watermark and delivery migration/helpers/tests; core receive/outbox/recovery
coordinator; Tauri/webbridge delivery DTOs; audit documents and completion journal.

## Acceptance

- Permutations of snapshot/delta/SKD/message, epoch 2 before 1, duplicate input,
  missing initial state, and restart at every transition converge automatically.
- Applied versus Deferred survives process death and lost responses. Recovery
  controls bypass blocked application work without losing the sole hello.
- Unknown/removed peers, wrong signer/recipient/nonce/group/epoch/chain, replay,
  old key/index, invalid AEAD, and cross-protocol signature transplant fail closed.
- Buffer/request limits, expiry, vanished founder/member and real key loss have
  bounded, visible outcomes. No archived past keys or changed committed ratchet
  on authentication failure.
- Fault-inject inbox/DR/OTPK/receipt/history/chain/outbox/nonce writes and COMMIT;
  reopen before retry. Cover source v4 queue migration and no fallback.
- Run full lib, TCP group/e2e/forced-relay, profile ownership and platform checks.
  Physical Android and production networks remain separate P24 acceptance.
