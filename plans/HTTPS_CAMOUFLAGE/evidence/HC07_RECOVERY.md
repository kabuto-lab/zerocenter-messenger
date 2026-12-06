# HC07 — WSS recovery, policy replacement and durable delivery

Date: 2026-10-29. F04 VERIFIED for the local scope; executed checks only.
Evidence root: `target/https-camouflage-validation/HC07/finish-20261029/`.

## Changes

- A failed carrier retains strict mode and the durable queue. Status distinguishes
  the installed policy/guard (`strict_active`) from usable authenticated routes
  (`transport_degraded`), and exposes one bounded typed failure code. TLS, HTTP,
  Noise and expected-peer failures do not invoke application session repair.
- `NodeCoordinator::restart` retains owner leases, stops and awaits the prior
  worker, drops its profile lock/sockets and clears its queued commands before
  starting the replacement. Repeated restarts coalesce; replacement failure stays
  Failed without a Legacy fallback. Android foreground lifetime is unchanged.
- `transport-settings.json` is a separate, bounded, non-secret file. Missing policy
  migrates to Legacy; invalid/unknown policy fails closed. Same-directory atomic
  replacement preserves the old file on a failed write. UI/runtime wiring is F05.
- Existing relay retry uses positive jitter and a maximum75 s delay. The F03 fix
  rotates endpoints of one PeerId without racing multiple reservations, retains
  independent peers and rejects stale listener callbacks.

## Executed checks

| Check | Result | Log |
|---|---|---|
| Runtime owner, restart/release races and ProfileLock | 11/11 PASS | lib-core__runtime_owner__tests-3.log |
| Settings migration, malformed input and failed atomic replacement | 2/2 PASS on Windows | lib-transport_settings-3.log |
| Typed nested error classification and existing delivery retry control | 2/2 PASS | lib-transport_failure-3.log |
| Actual Legacy→WSS→Legacy replacement, failed replacement, same identity/queue | 2/2 PASS | test-https_policy_switch-4.log |
| Real TLS1.2, missing ALPN, HTTP403, refused TCP and malformed Noise failures | 3/3 PASS | test-https_transport_errors-4.log |
| Existing TLS/WS/admission bounds with exact certificate failure category | 8/8 PASS | test-https_transport_security-4.log |
| Forced WSS circuits, alternate endpoint/same identity and exact WrongPeerId status | 3/3 PASS | test-https_circuit-4.log |
| Signed different-peer standby failover; cold restart of both clients | 2 PASS; separate quota case failed | lib-https_recovery_tests-4.log |
| Final failover + both-client cold restart + actual512KiB circuit-cap recovery | 3/3 PASS, 94.68 s | recovery-final-8payloads-1.log + .exit |
| Actual lost Stored/AckStored returns, 2 keepers, client/keeper restarts, exact wire and ACK intents | 1/1 PASS, 62.13 s, exit0 | mailbox-loss-debug-1.log + .exit |
| Same lost-return fixture through the original Legacy transport | 1/1 PASS, 40.94 s, exit0 | mailbox-loss-legacy-1.log + .exit |
| 20 records committed to 2 distinct keepers, both keeper restarts | 1/1 PASS | mailbox-two_distinct_keepers_commit_twenty_records_and_serve_after_sender_disconnect_and_both_restart-2.log |
| Keeper commit failure returns no storage receipt | 1/1 PASS | mailbox-keeper_commit_failure_closes_rpc_without_returning_a_storage_receipt-2.log |
| Actual offline application catch-up and recipient ACK across both client restarts | 1/1 PASS | mailbox-offline_application_catchup_and_recipient_ack_survive_both_client_restarts_without_sender_online-2.log |

The initial command used an incorrect feature name and did not compile anything
(`*-1.log`). The next compile exposed a private upstream WebSocket error type;
the vendored library now publicly exports that existing enum. Error classification
wraps WebSocket failures before Noise upgrade, retaining their concrete cause
through libp2p error wrappers (`*-2.log`). No error display text is parsed.

The first socket replacement test used a2 s refused-connect deadline. Windows
exceeded this deadline even after the old listener had closed (`*-3.log`). The
corrected test rebinds the exact old port and separately observes disappearance
of the established peer connection. No production deadline/check was weakened.

Mailbox rows above run with `ME55_TEST_MAILBOX_WSS=1`; both keeper and client use
the real strict TLS1.3/WSS stack. The first return-loss fixture froze TCP before a
new mailbox substream had negotiated, so PUT never reached the keeper. The failed
log is retained. A fixed-category trace (`stored`, `already_stored`, `ack_stored`)
now records durable-response readiness immediately before queueing it for send.
The fixture's scoped subscriber closes the opaque TCP return gate at that point.
There is no production fault API or synthetic ACK; no IDs, keys or payloads enter
the trace. Actual DB commits, blocked return bytes and replayed intents are checked.

The initial quota workload delivered34 of40 payloads before its45 s per-message
ACK assertion timed out (555.33 s total). It is FAIL; the two successful recovery
cases in that same log do not make the batch PASS. A diagnostic rerun retained
the same production quotas and timeout, and polled the small delivery snapshot
instead of repeatedly decrypting the growing full history. It delivered payloads
00–32, with circuit reopen about4–5 s after each actual512 KiB exhaustion, then
failed after468.50 s. `quota-debug-1.log:397–401` records real
`Remote reported resource limit exceeded` refusals at425–450 s. This matches the
separate, unchanged libp2p circuit rate limiter: burst30, one token restored per
120 s (not30 tokens per interval). The next token was outside the45 s assertion.
The targeted byte-cap recovery fixture therefore uses8 payloads, still requiring
actual512 KiB exhaustion, newly accepted circuits, every application commit and
ACK, exactly-once history/receipts, and zero raw fallback. It does not alter the
production quotas or retry schedule. The final combined rerun passed3/3 in94.68 s:
7 actual byte-cap closures,8 accepted circuits and all8 payloads committed and
ACKed once. Production limiter exhaustion remains a visible queued state;
the failed stress diagnostic is not relabelled PASS.

## Scope

All profiles, keys, certificates and messages are synthetic. No browsers or live
servers are involved. Proxy counters measure sockets/tasks owned by those fixtures;
they are not a process-wide OS handle census. Phase-specific dial budgets and
broader resource measurements are F06. Physical network changes remain external
device acceptance, distinct from local abrupt cuts and process restart tests.
