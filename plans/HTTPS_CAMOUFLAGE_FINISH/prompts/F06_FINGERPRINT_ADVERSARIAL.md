# F06 — Fingerprint lab + adversarial (HC09 + HC10)

Читай `HC09_FINGERPRINT_EVIDENCE.md` и `HC10_ADVERSARIAL_TESTS.md`.

## Сделать

1. HC09: измерения ClientHello/ALPN/WS headers vs ordinary browser — **без** claim PASS
   на indistinguishability; uTLS out of scope. PCAP/dissection если tool есть, иначе
   endpoint-proven TLS1.3 + честный blocker.
2. HC10: negative/injection — wrong CA/hostname/time, giant frames, redirect-http,
   PEX raw elevation, DCUtR trigger under HttpsOnly, dial spy (no socket on deny),
   fault/EOF/cancel deadlines, queue/RSS bounds.
3. Evidence `HC09_*.md` + `HC10_*.md`. Затем **F07**.