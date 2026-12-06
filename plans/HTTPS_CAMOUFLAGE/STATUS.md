# HTTPS camouflage — журнал исполнения

Дата подготовки: 28.10.2026 Europe/Moscow.
Статус пакета: **SINGLE_ORIGIN_EDGE_LIVE (46)** + off-box WSS+Noise Identify PASS;
signed `https_endpoints` publish **PENDING owner key**; dual-origin **NOT PASS**.
HC00–HC12 локально закрыты; HC13/HC15 evidence: `hc15-finish-20261102/`.

## Состояние существующего проекта

- HEAD исторический; дерево dirty (ожидаемо для HC).
- `https-transport` feature + WSS spike + admission/policy wired.
- Product `gui` feature now includes `https-transport` (02.11.2026); runtime policy default still Legacy.
- Live primary (owner): **46.21.250.147** only; 45.x deferred/DOWN; dual-origin not claimed.
- mailbox 40-bi preexisting FAIL (HC00); не transport regression.

## Очередь

| Шаг | Статус | Evidence / следующий результат |
|---|---|---|
| HC00 | VERIFIED | evidence/HC00_BASELINE_REPORT.md; run `20261028-180605` |
| HC01 | VERIFIED | design/HC_DESIGN.md + CHANGE_MAP.md + DECISION_LOG.md |
| HC02 | VERIFIED | evidence/HC02_SPIKE.md; libp2p-websocket 0.43.2; 3 spike + 4 unit PASS; PCAP NOT RUN |
| HC03 | VERIFIED | evidence/HC03_POLICY.md; admission 7 PASS; CLI `--transport`; dial/listen/bootstrap guards |
| HC04 | VERIFIED | evidence/HC04_SWARM.md — DM/ACK/group/circuit/security PASS; feature-off lib 383 + DM 1 PASS |
| HC05 | LOCAL_VERIFIED | evidence/HC05_INGRESS.md — real nginx DM/ACK/reload/outage, quota61, Legacy circuit and public Identify PASS; live rollout F08 |
| HC06 | VERIFIED | evidence/HC06_DISCOVERY.md — signed-before-first-dial, exact origin authority, invalid/302 no I/O, samePeer route recovery PASS; publication F08 |
| HC07 | VERIFIED | HC07_RECOVERY.md: recovery3/3 incl. actual512KiB cap, failover/cold restart; mailbox return-loss WSS+Legacy PASS; policy replacement2/owner11/typed failures3/security8/circuit3 PASS |
| HC08 | LOCAL_VERIFIED / NATIVE_PARTIAL | HC08_WINDOWS_ANDROID.md + HC08_ANDROID_NATIVE.md: actual EXE/APK/update/policy/budget600.010s/resume PASS scope; UI18/JUnit11; forced Activity finish/relaunch FAIL HC08-L01, Windows input/config recreation NOT_RUN |
| HC09 | LOCAL_VERIFIED | HC09_FINGERPRINT_REPORT.md — short smoke+TLS443 filter PASS; Full 30/100/900 NOT_RUN; browser equality NOT_TESTED |
| HC10 | LOCAL_VERIFIED | HC10_ADVERSARIAL.md + HC10_APPLIED_LOSS.md — compile fix, TLS/carrier/negotiation/discovery/lost-Applied PASS |
| HC11 | LOCAL_VERIFIED | HC11_INTEROP.md — WSS+Legacy regressions |
| HC12 | LOCAL_VERIFIED | HC12_REVIEW.md — ops Critical host compromise |
| HC13 | **SINGLE_ORIGIN_EDGE_LIVE (46)** | HC13_SINGLE_ORIGIN_46.md — 45 deferred |
| HC14 | LOCAL_VERIFIED | HC14_BUILD_DELIVERY.md — F09 Win+APK; Linux cross fail/not shipped |
| HC15 | **SINGLE_ORIGIN_LIVE; PUBLISH PENDING** | hc15-finish-20261102 — off-box WSS Identify PASS; unsigned candidate; dual NOT PASS |

## Записи шагов

### HC02 (2026-10-28)
Carrier: WSS(DNS(TCP))+Noise+Yamux via libp2p-websocket 0.43.2. Spike tests PASS.
D02 ACCEPTED. PCAP deferred (no tshark). Next: HC03.

### HC03 (2026-10-28)
Admission pure validator + Config/CLI + connect/listen/bootstrap/relay filters.
HttpsOnly start still blocks raw listen until HC04 WSS stack. Next: HC04.
