# HTTPS camouflage — доводка до конца (пакет FINISH)

Дата пакета: 28.10.2026. Корень кода: `E:\__Qwen1\ME55`.

## Зачем этот пакет

Исходный пакет `plans\HTTPS_CAMOUFLAGE` уже частично исполнен. Здесь — **только
незакрытое**: от прикладного WSS-swarm до live ingress, релизных EXE/APK с
`https-transport` и честной приёмки. Не переписывай HC00–HC03 с нуля.

## Обязательное чтение перед F01

1. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\STATUS.md`
2. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\EXTERNAL_BLOCKERS.md`
3. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\01_EXECUTION_CONTRACT.md`
4. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\03_DECISIONS_AND_WIRE_CONTRACT.md`
5. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\04_ACCEPTANCE_MATRIX.md`
6. `E:\__Qwen1\ME55\plans\HTTPS_CAMOUFLAGE\design\HC_DESIGN.md`
7. Evidence: `HC02_SPIKE.md`, `HC03_POLICY.md`, `HC04_SWARM.md`, `HC05_INGRESS.md`, `HC06_DISCOVERY.md`

## Уже VERIFIED / PARTIAL (не ломай)

| Область | Статус |
|---|---|
| Carrier libp2p-websocket 0.43.2, spike tests | VERIFIED |
| TransportPolicy + admission + CLI `--transport` | VERIFIED |
| P2PNode WSS ConnectionEstablished (lab TLS) | VERIFIED (connect only) |
| ops/https nginx templates | PARTIAL (не на VPS) |
| manifest `https_endpoints` parse/bounds | PARTIAL (startup order не доведён) |
| Default product builds (`gui` APK/EXE) | **с** `https-transport` (02.11.2026); policy default Legacy |

## Очередь FINISH

| ID | Файл | Закрывает |
|---|---|---|
| F01 | prompts/F01_SWARM_APPLICATION.md | HC04 remainder: DM/ACK/circuit/group over WSS |
| F02 | prompts/F02_INGRESS_HARNESS.md | HC05 local ingress + quotas evidence |
| F03 | prompts/F03_DISCOVERY_STARTUP.md | HC06 effective WSS routes before first dial |
| F04 | prompts/F04_RECOVERY.md | HC07 failover/recovery wire |
| F05 | prompts/F05_WINDOWS_ANDROID.md | HC08 runtime + builds with feature |
| F06 | prompts/F06_FINGERPRINT_ADVERSARIAL.md | HC09+HC10 |
| F07 | prompts/F07_INTEROP_SECURITY.md | HC11+HC12 |
| F08 | prompts/F08_LIVE_ROLLOUT.md | HC13 dual live ingress + signed publish |
| F09 | prompts/F09_RELEASE_ARTIFACTS.md | HC14 EXE/APK/Linux + instructions |
| F10 | prompts/F10_FINAL_ACCEPTANCE.md | HC15 acceptance + blockers honesty |

После каждого Fxx сразу следующий. Не останавливайся на «готово к ревью».