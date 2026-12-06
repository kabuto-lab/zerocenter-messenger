# Pinned libp2p-websocket adaptation

Upstream: `libp2p-websocket` **0.43.2**, Rust libp2p project.
Archive: https://static.crates.io/crates/libp2p-websocket/libp2p-websocket-0.43.2.crate
Archive SHA-256: `85b953b6803a1f3161a989538974d72511c4e48a4af355337b6fb90723c56c05`.
The archive was already in the local Cargo cache; copied source and normalized
Cargo.toml are from that version. Upstream license: MIT; retained source notices
and LICENSE-MIT accompany the adaptation. No new production dependencies.

`upstream.patch` records every change to upstream source plus the added handshake
adapter. The root `[patch.crates-io]` selects this copy; never edit the Cargo cache.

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
