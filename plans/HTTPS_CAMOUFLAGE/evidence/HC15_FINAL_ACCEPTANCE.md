# HC15 — Final acceptance (honest)

Updated 2026-11-02. Package status: **SINGLE_ORIGIN_LIVE; SIGNED_PUBLISH_PENDING**.

## What PASS locally

- Carrier TLS1.3+WSS+Noise+Yamux; admission; signed discovery before dial
- Application DM/ACK/group/circuit over WSS (lab)
- Local nginx ingress quotas/reload/outage recovery
- Recovery/failover/mailbox return-loss; lost Applied fault
- Adversarial TLS/WS/negotiation/PEX/DCUtR guards
- Short HC09 smoke + TLS443 lab filter
- Interop: Legacy lib 404 + DM; policy switch
- F09 Windows EXE + universal APK with `https-transport`

## Update 02.11.2026 (owner rescope + finish pass)

- Live **single** origin on **46.21.250.147**: WSS path smoke TLS1.3/426/101 — see HC13_SINGLE_ORIGIN_46.md.
- **Off-box WSS+Noise Identify PASS** from Windows via hosts DNS override — see `hc15-finish-20261102/HC15_OFFBOX_WSS_IDENTIFY.md`.
- 45.x deferred; dual-origin still **NOT PASS**.
- Unsigned single-origin `https_endpoints` candidate prepared; **live signed publish still 0** until owner key.
- Exact sign/publish commands: `hc15-finish-20261102/SIGN_AND_PUBLISH.md`.

## What is NOT PASS

| Item | Reason |
|---|---|
| Live dual HTTPS origins | Out of scope / 45 deferred — honest single-origin only |
| Signed https_endpoints publication | Pending owner maintainer key; candidate UNSIGNED |
| Browser indistinguishability | NOT_TESTED / not a claim |
| Full 30/100/900 measurement | Opt-in quiet phase NOT_RUN |
| Physical Android / cross-network | Emulator only for APK path; public dual origin absent |
| HC08-L01 Activity finish/relaunch | Known FAIL |
| Windows native input acceptance | Capture/geometry NOT_RUN |
| External P22 audit | Open |

## Claims refused

No country-wide DPI bypass, IP hiding, Chrome equality, or secret public path.
No dual-origin PASS. No invented signing key.

## Next human ops

1. **OWNER ONLY:** provide path to existing bootstrap manifest signing private key, **or** run `me55-tools sign` yourself — see `hc15-finish-20261102/SIGN_AND_PUBLISH.md`. Never copy the key to a VPS.
2. After sign: `validate-manifest` then `update-manifest.sh` on 46 (expected current `6eb717aa…`).
3. Second hostname+cert origin still deferred with 45; do not claim dual.
4. Optional: incident response on 45.9.40.37 remains a separate IR track.
