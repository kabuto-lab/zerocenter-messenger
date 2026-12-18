# Signed HTTPS endpoints — publication preparation

The live `manifest.json` remains unchanged until both F08 ingress smoke tests pass.
The unsigned `manifest-https.example.json` uses reserved example hostnames. It is
schema documentation, not a usable discovery file or a signed release artifact.

Retain JSON version 1, existing raw `bootstraps` and compatible mailbox `roles`.
Add `https_endpoints` only for public origins whose TLS certificate, exact WS path,
Noise PeerId, reservation, application ACK and backend restart have been verified.
Use DNS A-labels (punycode for IDNs), port 443, and the canonical path
`/me55/transport/v1`. The host is normalized to lowercase only after signature
verification. Each endpoint needs 1–4 distinct roles from `bootstrap`, `relay`,
`mailbox`, `ingress`; a mailbox endpoint must match an existing signed keeper
capability by PeerId and limits. Limits: 16 routes, 8 distinct HTTPS peers. Multiple
routes for one keeper still represent one receipt identity.

Build new manifests with `me55-tools build-manifest` from a node list
(`ops/https/nodes.example.json`); it applies the client's rules and refuses the
compromised 45.9.40.37. `manifest-https-46-candidate.UNSIGNED.json` and the example
above are historical: they still list that server, so never sign or publish them.
The path may differ per origin; new ones use a neutral path (see ops/https/RUNBOOK.md).

Generate the multiaddr with the typed encoder, never by appending a raw path:

```text
me55-tools https-address --host PRIMARY_DNS_ALABEL --peer EXPECTED_PEER_ID
me55-tools sign --key OWNER_PRIVATE_KEY_OUTSIDE_REPOSITORY --in CANDIDATE_JSON
me55-tools validate-manifest --in CANDIDATE_JSON
```

`validate-manifest` uses the compiled production public pin, original JSON bytes,
detached signature, current time, runtime grammar, role and size checks. It does
not fetch URLs, read the signing key, change the pin or publish files. The older
`verify` command checks only a signature and also supports non-manifest provenance
records; it is not a substitute for this schema validation.

F08 must preserve the current public JSON and signature as a rollback pair, sign
locally with the existing owner key, deploy the verified JSON/signature pair, and
fetch/verify both exact public HTTPS URLs without following redirects. Never copy
the private signer to a VPS. Existing deployment scripts and nginx application
routes remain in effect; this document does not authorize an unrelated DNS change.

Strict startup precedence is explicit configured routes, then current verified
signed roles. Empty explicit relay/keeper lists permit those signed roles. No
hardcoded raw fallback, cached PEX, DNSADDR or Identify response can grant a new
HTTPS origin. An explicit `--no-default-bootstrap` disables the manifest fetch.
The missing/unavailable/invalid manifest case leaves a durable queue and no signed
routes; explicit valid WSS routes remain usable. Legacy discovery retains its
prior raw fallback order and accepts the additive field via the frozen-parser test.

No signed cache is introduced. Every startup fetches and verifies current bytes
when default discovery is enabled. Signed authority expires before a new dial and
also cancels a pending handshake at expiry or replacement. A still-valid signed
manifest may be replayed until expiry: no persistent anti-rollback counter or
stronger freshness guarantee is claimed.
