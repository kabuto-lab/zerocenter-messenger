# HC05 — Ingress configs (local / source-verified)

Date: 2026-10-28.

## Delivered (not live-deployed)

| Artifact | Path |
|---|---|
| Nginx transport location | `ops/https/nginx-transport.conf` |
| Ops runbook | `ops/https/RUNBOOK.md` |
| Example manifest with `https_endpoints` | `ops/https/manifest-https-endpoints.example.json` |

## Verified locally

- Config files written; **no** `nginx -t` / reload on VPS this step (SSH UNKNOWN).
- Does not rewrite global nginx.conf; additive location only.
- Controlled 426 without Upgrade; no `$arg_*` proxy_pass.

## NOT RUN

Live dual-origin install on 45.9.40.37 / 46.21.250.147; cert renewal hooks; multi-client quota under loopback XFF.

## FINISH preparation (2026-10-28; F02 not accepted yet)

Actual Windows nginx 1.31.8 syntax check of the existing template: **FAIL**, exit 1:
`client_header_buffer_size directive is not allowed here` (inside location).
Log: `target/https-camouflage-validation/HC05/finish-20261028/nginx-before-validation.log`.
Downloaded official local test tool from `https://nginx.org/download/nginx-1.31.8.zip`;
SHA256 `fbb1501009be34655cc238d460714cf20391b639013f4c73859813d7938783fd`.
No production mutation, no nginx service installed, no browser launched.

### F02 implementation and syntax check

The repaired exact location and new `nginx-http-limits.conf` pass native nginx
`-t`, exit 0; `nginx-after-validation.log` in the same evidence directory.
HTTP-only header directives were removed from location scope. GET/H1/Upgrade,
query and early-data refusals precede the fixed loopback proxy. Cookies, auth,
forwarded-IP and compression headers are stripped. Edge quotas use socket IP;
the backend exemption applies only to its explicit loopback WS path, retaining
Noise peer and global relay limits. Runtime tests are pending, not claimed PASS.

The same process supports Legacy raw plus explicit WS, while strict mode opens
only the explicitly configured loopback backend. Identify requires a wrapper
because upstream independently advertises listen addresses. Public Legacy raw
routes must remain available to old clients; they cannot be replaced by WSS-only
reservation addresses. Private/backend listeners remain excluded.

Build environment: after E: fell below 2 GiB, only generated `target/debug` was
moved to `F:/ME55-https-build-20261028/debug`; its original E: path is a junction.
Move completed with exit 0; sources, profiles and evidence remained on E:.
No generated artifacts were deleted, and over 38 GiB was released on E:.
`ops/https/preflight.sh` passed `bash -n` (exit 0), not yet run on infrastructure.

### F02 executed runtime results — LOCAL_VERIFIED

All logs below: `target/https-camouflage-validation/HC05/finish-20261028/`.
Commands used `cargo test --locked --offline --features https-transport`.

| Test selection | Result | Log |
|---|---|---|
| `--lib ingress_ -- --test-threads=1 --nocapture` | 6/6 PASS, exit 0 | `ingress-lib-1.log` |
| `--test https_ingress_quotas --test https_ingress_advertisements -- --test-threads=1 --nocapture` | 2/2 PASS, exit 0 | `quotas-advertisements-1.log` |
| `--test https_ingress -- --ignored --test-threads=1 --nocapture` | 2/2 PASS, exit 0; 30.49 s | `nginx-integration-1.log` |

Actual quota measurement: baseline 61 fresh identities -> 60 reservations accepted,
1 denied; explicit ingress -> 61 accepted. One identity's third concurrent
reservation remains denied; an independent client still succeeds. Deterministic
reservation and circuit token buckets retain peer burst30 and all global caps.

Real Identify publishes only configured public routes and withdraws removed routes
while the backend remains bound. Real raw-only relay clients receive both safe raw
and WSS reservation advertisements, exclude the backend, and establish a raw circuit.
Synthetic public advertisements in this test are payload only, never network targets.

Native nginx + actual P2PNode verifies TLS1.3/101, original root/unknown-path 401,
non-upgrade426, wrong-method405, oversized-header refusal, binary-only TEXT refusal,
bounded incomplete TLS handshake, strict-only loopback WS listener, public WSS
reservations for two outbound clients, recipient DM history/ACK, reload, backend502
and automatic queued delivery after restart with the same identity/profile.
The second test commits messages over raw and WSS into one Legacy node's history.
Sanitized nginx configs/access/error logs are retained in `nginx-<port>/`; no
temporary certificate private key or profile was exported.

Live hosts/certificate renewal and real keeper role smoke remain F08. F02 does not
claim external-network isolation tests, production capacity, 15-minute idle, or
full process RSS/backpressure bounds; those are covered separately or remain marked.
