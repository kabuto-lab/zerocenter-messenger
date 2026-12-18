# Pinned libp2p-websocket adaptation

Upstream: `libp2p-websocket` **0.43.2**, Rust libp2p project.
Archive: https://static.crates.io/crates/libp2p-websocket/libp2p-websocket-0.43.2.crate
Archive SHA-256: `85b953b6803a1f3161a989538974d72511c4e48a4af355337b6fb90723c56c05`.
The archive was already in the local Cargo cache; copied source and normalized
Cargo.toml are from that version. Upstream license: MIT; retained source notices
and LICENSE-MIT accompany the adaptation. The default build adds no production
dependencies; feature `browser-tls` does, see below.

`upstream.patch` records every change to upstream source, including added files;
`../soketto/upstream.patch` does the same for soketto 0.8.1 (archive SHA-256
`2e859df029d160cb88608f5d7df7fb4753fd20fdfb4de5644f3d8b8440841721`). The root `[patch.crates-io]` selects this copy; never edit the Cargo cache.

## Reasons and changes

- Upstream `tls::Config` has private connectors and no conversion from custom
  rustls config. Its three safe-default version builders are pinned explicitly
  to TLS 1.3, `http/1.1` ALPN and disabled early data. Both handshakes require
  negotiated `http/1.1`. WebPKI and hostname verification stay enabled.
- The TLS error API exposes certificate, policy and unavailable categories by
  inspecting concrete rustls errors. Missing ALPN has an explicit policy error;
  downstream status does not infer TLS causes from display-message substrings.
- Upstream applies `max_data_size` on accepted connections only. The dialled
  connection now applies both frame and assembled-message limits too.
- The server compares the upgrade request path exactly with the listener path.
  Wrong paths return 404; invalid upgrades return 400, without forwarding bytes
  to Noise. No compression extensions are registered.
- Soketto's client response buffer has no byte limit. `HandshakeIo` bounds
  headers to 16 KiB before the parser allocates additional chunks, tracks a
  delimiter split across reads, and preserves subsequent WS bytes unchanged.
  Soketto also has its own tighter request-header bound.
- The byte-stream adapter refuses text data. Control frames remain internal.
  Binary writes are emitted as separate messages of at most 64 KiB; a pending
  write above 1 MiB is refused. The existing quicksink permits one pending action
  and provides backpressure. The configured 1 MiB receive bound is unchanged.

ME55 additionally wraps the **combined** WSS and paired relay-client transport
in admission; this crate's plain WS capability is used only by explicitly
privileged loopback ingress and isolated fixtures.

## Validation and limits

Root tests: `cargo test --locked --offline --features https-transport --test
https_transport_security -- --test-threads=1`, existing `https_wss_spike`, and
the application/circuit tests in the HC04 evidence directory. Execution results
are recorded there, not inferred from source. Header/frame limits and TLS tests
are local synthetic fixtures; they do not prove public ingress availability or
browser fingerprint equivalence. The application transport currently has a
30-second aggregate deadline; separate DNS/TLS/WS phase budgets require their
own evidence and are not claimed here.

## Feature `browser-tls`

Without it the client is rustls with TLS 1.3 only, as described above. With it the
client ClientHello and the Upgrade headers follow one pinned browser profile:
Chromium 160.0.8195.19 for Windows, WebSocket connection. Everything that defines
the fingerprint is in **`src/browser.rs`** and nowhere else. Both HTTPS clients of
the application (WSS carrier, discovery download) go through `tls::Config::connect`.
The server side is rustls in both builds.

Kept in both builds: WebPKI chain, hostname and validity time (the same rustls
verifier and roots; BoringSSL's own trust decision is replaced, not disabled),
mandatory ALPN `http/1.1`, no 0-RTT, no session resumption, all deadlines and size
limits. Different: TLS 1.2 is offered, because browsers offer it, and refused in
the certificate callback, before any application byte. `permessage-deflate` is
offered and a server that accepts it is refused, since it is not implemented.

Dependencies (only with the feature): `boring`, `boring-sys`, `tokio-boring` =5.6.1
(Cloudflare; Apache-2.0 / MIT / MIT OR Apache-2.0) with BoringSSL compiled from
source (Apache-2.0), `brotli-decompressor` (BSD-3-Clause/MIT), `foreign-types` and
`tokio-util` (MIT). Build tools: CMake, Ninja,
NASM, libclang, git. `build/env.ps1` prepares a PowerShell session for Windows and,
with `-Android`, for the NDK; it downloads nothing.

### Updating the browser profile

Do this when stable Chrome is about four major versions ahead, or at once when a
security release of BoringSSL/`boring` appears. An outdated profile is itself a sign.

1. Take the current stable version from https://chromiumdash.appspot.com/releases.
2. Read at that tag: `net/socket/ssl_client_socket_impl.cc` (options, ciphers,
   groups, signature algorithms), `net/socket/client_socket_pool.cc` (WebSocket
   ALPN), `net/base/features.cc` (defaults), `net/websockets/websocket_stream.cc`
   (headers) and `net/data/ssl/chrome_root_store/root_store.textproto`
   (`trust_anchor_id`, sorted bytewise).
3. Edit the constants in `src/browser.rs`, including the major version in all four
   `USER_AGENT` strings. If needed, raise the three `boring*` versions together.
4. `cargo test --features browser-tls --test https_transport_security` fails and
   prints the new JA4. Compare it with an independent published value or a capture
   of the same version: the test also derives the page-load JA4, which is the one
   normally published (https://github.com/FoxIO-LLC/ja4). Only then change the pins.
5. Run the remaining `https_*` tests and the Android build.

### Trust-store update 2026-12-15

The root crate now requires webpki-roots >=1.0.10 (locked 1.0.12), using its
native pki-types TrustAnchor representation. rustls-webpki is locked to 0.103.16.
This removes the old 0.25 root store; browser-tls still uses the same WebPKI
verification, so the distrust update applies to both client profiles.
The regenerated upstream.patch applies with `git -c core.autocrlf=false apply`
to the verified 0.43.2 archive. README.ME55.md and upstream.patch itself are
provenance records outside the source delta.

### Android C++ runtime, 2026-12-16

Android builds must link the full NDK `c++_shared` runtime. BoringSSL uses C++17
optional/variant and STL algorithms; linking only `c++abi` can produce a shared
library with unresolved strong imports which builds successfully but fails at
`System.loadLibrary`. Tauri copies `libc++_shared.so` into each ABI in the APK.
The NDK r27.2 runtime used here has 16 KB-aligned LOAD segments.

Run `ops/https/check-android-runtime.ps1 -Apk <file> -Ndk <ndk>`: it resolves all
strong imports through packaged libraries and public minimum-API NDK stubs,
and checks LOAD alignment for every packaged library. Product Android builds
run this check automatically. A signed APK with valid ZIP/ABI/alignment alone
does not establish that the Android loader can open it; native cold-start and
resume checks are also required before handing it off.
