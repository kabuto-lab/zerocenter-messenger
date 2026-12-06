# HC10 — Lost Applied after durable recipient commit

2026-10-29. **IMPLEMENTED; EXECUTION PENDING**. The test below uses isolated
synthetic profiles and loopback WSS. No browser is involved. Production
cryptography, durable state transitions, retry thresholds and timeout policy
are unchanged.

## Reproduction

From `E:\__Qwen1\ME55`, after obtaining the shared build slot:

```powershell
$env:CARGO_INCREMENTAL = '0'
cargo test --locked --no-default-features --features https-transport --lib lost_applied_after_receiver_commit_survives_both_cold_restarts_without_duplicate_history -- --nocapture --test-threads=1
```

Save stdout/stderr and the actual exit code under
`target/https-camouflage-validation/HC10/finish-20261029/`.

Source: `src/core/https_recovery_tests.rs`, test
`lost_applied_after_receiver_commit_survives_both_cold_restarts_without_duplicate_history`.

## Fault boundary and required assertions

Two real P2PNode workers establish WSS/TLS, Noise identity and a hybrid
X25519+ML-KEM session, then exchange warm bidirectional application messages.
Only the sender can dial the receiver through an opaque TCP forwarding gate.
The receiver's scoped tracing observer uses the existing post-COMMIT
`Decrypted DM from` event for a single synthetic marker. This synchronous event
occurs after the receive transaction and before `process_incoming_dm` returns
Applied to the normal request-response behaviour. It closes only the proxy's
receiver-to-sender direction. It does not inject or replace protocol responses.

The test requires the existing `DM response sent to` event and actual encrypted
bytes blocked in the bounded 16 KiB proxy return buffer. It separately reads the
recipient store and checks the exact ciphertext-bound receipt, one history row,
the committed ratchet state and original expiry. The sender must still be
unacknowledged. Thus TLS acceptance or transport ResponseSent alone cannot pass
as delivery.

The gate then closes both real sockets, permanently discarding the held bytes.
Both application workers are stopped and awaited; ProfileLock release is
checked. Before and after both cold profile restarts, the test requires identical
identities, prepared wire bytes, encrypted-at-rest outbox blob, suite, creation
time, TTL, sender session, committed receiver session and receipt set. The proxy
keeps its public origin while rebinding to the restarted receiver's private
listener; no global route or real profile is modified.

After reconnection, the production durable retry must receive Applied, keep the
same receiver history row ID and expiry, leave both session snapshots and the
receipt set unchanged, and preserve the previously acknowledged warm message.
No session repair rows may appear. Every observed carrier must start with TLS
record byte 0x16, including the new carrier after both restarts; both nodes must
retain the strict boundary. The ACK deadline remains the existing 45 seconds.

## Result ledger

| Check | Result |
|---|---|
| Rust formatting and changed-file whitespace check | PASS |
| Compile and actual WSS fault/restart execution | PENDING; no runtime success claimed |
| Production code or cryptographic changes for this test | None |

The final execution log and source hash will be recorded after the coordinated
test run. This report covers lost Applied. Stored/AckStored return-loss and
receiver commit-failure evidence remain in their existing HC07 reports/tests.
