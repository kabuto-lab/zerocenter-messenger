# HC00 Baseline Report

Date: 2026-10-28 Europe/Moscow  
Run ID: `20261028-180605`  
Evidence: `E:\__Qwen1\ME55\target\https-camouflage-validation\HC00\20261028-180605\`  
Git HEAD: `6036ab936fef5f260ca5b0804da3a3a9df5416ee` (dirty tree; HEAD alone is not source identity)

## Source identity

| Item | Value |
|---|---|
| source-manifest files | 226 |
| source-manifest aggregate SHA256 | `40bf19200768d208596bbe20d5513c8dbfc1a598dec35047d866f384527e777c` |
| SOURCE_SNAPSHOT compare | checked 192, mismatched 0, missing 0 |
| git status | 154 short lines; 316 with untracked (`git-status-*.txt`) |
| Secrets/profiles excluded | yes (`.jks`, keystore, `.env`, profiles, `messages.db`, binaries) |

## Toolchain inventory

| Tool | Version |
|---|---|
| rustc / cargo | 1.96.0 (stable-x86_64-pc-windows-msvc) |
| targets | aarch64-linux-android, x86_64-linux-android, armv7, i686-android, x86_64-pc-windows-msvc, linux-gnu hosts |
| Node | v24.16.0 |
| Java | OpenJDK 11.0.16.1 LTS |
| NDK | present under `%LOCALAPPDATA%\Android\Sdk\ndk` |
| tauri-cli | 2.11.2 |
| adb devices | `emulator-5554` **offline** |
| Disk E: | ~12.1 GB free (tight for large rebuilds; prefer F:/C: for oversized temps if needed) |

## Baseline tests (this run — not recycled old ledger numbers)

| Command | Exit | Result |
|---|---|---|
| `cargo test --lib --features webbridge --locked` | 0 | **384 passed** / 0 failed (~71.6s) |
| `cargo test --test two_node_e2e --test relay_recovery --test profile_ownership --locked` | 0 | profile 4/4; relay 3 pass + 1 ignored live; two_node 21/21 |
| `cargo check --lib --features gui,webbridge --locked` | 0 | ok |
| `node tests/ui_revision_resync.cjs` | 0 | ok |
| `cargo test --test mailbox_keeper_e2e --locked` | 101 | 5 pass, **1 fail**, 1 ignored live |

### Preexisting / recorded failure (not HC transport)

- `forty_bidirectional_offline_messages_and_group_onboarding_keys_payloads_catch_up_with_senders_stopped` timed out on durable outbox/replica convergence (`deadline has elapsed`). Logged under `mailbox-keeper-e2e.log`. Treat as **preexisting debt** for B06; do not silently “fix” by deleting profiles or weakening the test during transport work. Live ignored test remains NOT_RUN.

## Code / doc discrepancies (transport-relevant)

1. **Android profile**: `src/mobile.rs` hardcodes profile `"main"` + `Config::default()` (relay_only=false). Handoff sometimes still mentions `default`. Transport must not create/wipe profiles to pass tests.
2. **No HTTPS swarm carrier yet**: Cargo.toml libp2p features lack websocket/tls; only optional `tokio-tungstenite` for local webbridge IPC.
3. **relay_only ≠ https-only**: does not block CLI/raw seeds or raw listener.
4. **RelayRecovery constructed before signed seed load**: WSS endpoints must rebuild effective relay/keeper routes after discovery.
5. **P15/P16 runtime present** in tree (NodeCoordinator, NodeRuntime, FGS 10min). P17 partial UI revision present. COMPLETION_STATUS header may lag tail sections.
6. **Current PUB artifacts** (Orbit theme rebuild, not HTTPS): EXE SHA256 `6fe92d47…c79f06`, APK `c24d0879…25c2be` — recorded in `artifact-hashes.txt`. Not HTTPS-feature builds.

## Warnings observed

- `unexpected_cfgs` for `cfg(mobile)` on host lib tests.
- crate name `ME55_messenger` non_snake_case.

## External blockers after HC00 preflight

See updated `EXTERNAL_BLOCKERS.md`. Live SSH/DNS/cert/second origin remain **UNKNOWN** until HC13 inventory. Emulator offline → physical/device acceptance NOT_RUN until device online.

## Product mutations this step

None (evidence + docs only).

## Next

HC00 **VERIFIED**. Proceed HC01 design freeze without waiting for DNS/phones.
