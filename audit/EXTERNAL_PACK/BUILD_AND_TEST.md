# Build, test and fuzz, all offline

Nothing here contacts our servers. Use throwaway local nodes only.

## Toolchain

- Rust stable 1.96.0 builds and tests the product. Windows needs the MSVC
  toolchain (`vcvars64.bat`); `browser-tls` also needs CMake, Ninja, NASM, git
  and libclang for BoringSSL.
- Fuzzing needs a recent nightly and `cargo-fuzz` (libFuzzer). On Windows MSVC
  the fuzz binary also needs the ASAN runtime DLL next to it on `PATH`.
- `cargo install cargo-audit cargo-deny` for the dependency checks.

## Features

| Feature | What it adds |
|---|---|
| (default) | CLI node, TCP + relay transport |
| `gui` | Tauri desktop app, pulls `browser-tls` |
| `browser-tls` | BoringSSL WSS client with a fixed browser profile; implies `https-transport` |
| `https-transport` | WSS (TLS 1.3) outer transport and address admission |
| `webbridge` | Local WebSocket bridge for the Ubuntu Touch shell |

Review against what is shipped: `--features browser-tls,webbridge` (desktop adds
`gui`). The default build has no WSS and no bridge.

## Build and test

```
cargo build  --locked --features browser-tls,webbridge
cargo test   --locked --lib   --features browser-tls,webbridge
cargo test   --locked --tests --features browser-tls,webbridge
cargo clippy --all-targets    --features browser-tls,webbridge
```

The `tests/` directory drives real `P2PNode` pairs over loopback TCP with mDNS,
bootstrap and relay off, an ephemeral DEK and a per-test temp directory. Good
places to start: `tests/two_node_e2e.rs`, `tests/mailbox_keeper_e2e.rs`,
`tests/relay_recovery.rs`. UI logic is tested as Node VM fixtures,
`tests/ui_*.cjs` with `node --check dist/app.js`; `tests/ui_security.cjs` needs a
browser and is not part of the headless run.

## The R8 findings

Reproductions are in `tests/security_redteam.rs`, each `#[ignore]` with a reason,
because they state the wanted behaviour and are expected to fail on this code:

```
cargo test --test security_redteam -- --ignored --test-threads=1 --nocapture
```

Each test prints the measured numbers (oracle answers, how many connections or
drops were accepted). See `plans/RELEASE_100/reports/R8.md` for the finding
behind each one and the proposed fix.

## Fuzzing

The `fuzz/` crate has its own workspace and lockfile and does not change the
product. One target per external parser: `envelope`, `group_control`, `mailbox`,
`session_repair`, `prekey_bundle`, `voice`, `manifest`, `transport_settings`,
`webbridge`.

```
# from the repository root; on Windows MSVC add --no-include-main-msvc to `fuzz build`
cargo +nightly fuzz build
cargo +nightly run --manifest-path fuzz/Cargo.toml --bin seed_corpus -- fuzz/corpus
cargo +nightly fuzz run envelope -- -rss_limit_mb=2048 -max_total_time=3600
```

A target decodes untrusted bytes, re-encodes and checks the round trip, and
asserts the security property of that parser, for example that a forged ratchet
message leaves the receiver state unchanged. In R8 the built binaries
were started directly on Windows; `cargo fuzz run` itself was not tried there. The first byte of each input selects
a sub-mode inside the target.

## Dependencies

```
cargo audit
cargo deny --locked check          # uses deny.toml at the repo root
```

`deny.toml` lists every license present in the active graph and why it is
allowed, denies unknown registries and sources, and warns on duplicate versions.
The advisory results of this commit are written up in the report and in
KNOWN_LIMITATIONS.
