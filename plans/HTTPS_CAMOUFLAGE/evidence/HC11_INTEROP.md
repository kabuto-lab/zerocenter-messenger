# HC11 — Interop / migration (local)

2026-10-29. Evidence: `target/https-camouflage-validation/HC11/finish-20261029/`.

## Executed

| Check | Result | Log |
|---|---|---|
| WSS application (DM/ACK/group) | 2/2 PASS | interop-wss-1.log |
| WSS circuit (forced + wrong PeerId) | 3/3 PASS | interop-wss-1.log |
| Legacy↔HttpsOnly policy switch + failed replace | 2/2 PASS | interop-wss-1.log |
| Feature-off lib suite | 404/404 PASS | legacy-lib-1.log/.exit |
| Feature-off DM bidirectional | 1/1 PASS | legacy-dm-1.log/.exit |
| F06 discovery/PEX/Identify/DCUtR guards | PASS (HC10) | discovery-f06-2 |
| Lost Applied WSS fault | PASS (HC10) | lost-applied-1 |

## Matrix notes

- New WSS↔WSS application + forced circuit: PASS (lab TLS).
- HttpsOnly does not dial raw defaults / PEX elevation: PASS (F06).
- Feature-off Legacy unchanged: PASS (404 lib + DM).
- Android↔Windows over **public** origin: NOT_RUN — blocked by HC13 (compromise + missing second origin). Emulator policy/persist covered in HC08.
- Old incompatible app protocol refusal: covered by existing protocol tests in lib suite; no v3/v7 fallback added.

## Status

HC11 LOCAL_VERIFIED. Cross-network/public-origin cells → EXTERNAL_PENDING (HC13/HC15).
