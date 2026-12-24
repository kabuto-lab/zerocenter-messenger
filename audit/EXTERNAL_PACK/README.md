# ME55: package for an external security audit

Prepared inside the project (release stream R8), based on commit `13532c2`.
Nothing here was sent to anybody. All file:line references point to that commit.

| File | What is inside |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Processes, trust boundaries, protocols, data at rest |
| [THREATS.md](THREATS.md) | Attackers, what is claimed, what is not |
| [INVARIANTS_MAP.md](INVARIANTS_MAP.md) | Properties that must hold, with file:line and a test |
| [BUILD_AND_TEST.md](BUILD_AND_TEST.md) | How to build, test and fuzz without contacting our servers |
| [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | What we already know is weak or open |

The long documents stay the primary description: [CRYPTO.md](../CRYPTO.md),
[THREAT_MODEL.md](../THREAT_MODEL.md), [INVARIANTS.md](../INVARIANTS.md),
[SELF_AUDIT.md](../SELF_AUDIT.md). [README.md](../README.md) of `audit/` is
older (May 2026) and wrong in places, for example it says there is no post-quantum
part. Where it disagrees with this package, this package and the code win.

## What we would like to be reviewed, in this order

1. Session opening: X3DH with ML-KEM-768, simultaneous opening, repair of a lost
   session (`src/core/node.rs`, `src/core/session_repair.rs`,
   `src/protocol/session_repair.rs`, `src/crypto/x3dh.rs`).
2. Double Ratchet and its commit order: nothing is confirmed to the sender before
   it is on disk (`src/crypto/ratchet.rs`, `src/storage/session_recovery.rs`).
3. Groups: founder signature, epochs, sender keys and their recovery
   (`src/protocol/group.rs`, `src/storage/group_delivery.rs`,
   `src/storage/group_dependencies.rs`, `src/crypto/megolm.rs`).
4. Offline storage ("keeper"): receipts, acknowledgements, quotas
   (`src/protocol/mailbox.rs`, `src/storage/keeper.rs`).
5. Outer transport: WSS with TLS 1.3 and admission of addresses
   (`src/network/https_transport/`, `vendor/libp2p-websocket/`, `vendor/soketto/`).

Out of scope unless you find it interesting: libp2p itself, SQLite, the OS secret
stores, attacks that need root on the device.

## Rules of engagement

- Test only against your own local nodes. The public relay serves real people.
- The package contains no keys, passwords, server access or user data. If you find
  any in the repository, that is a finding: tell us first.
- Report privately to the maintainer who gave you this package. Do not open a
  public issue for an unfixed problem.
