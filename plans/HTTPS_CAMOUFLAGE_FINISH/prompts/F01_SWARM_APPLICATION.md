# F01 — Прикладной обмен по WSS (добить HC04)

Корень `E:\__Qwen1\ME55`. Прочитай `HTTPS_CAMOUFLAGE\prompts\HC04_SWARM_INTEGRATION.md`
и `evidence\HC04_SWARM.md`. Connect уже PASS — **не считай HC04 закрытым**.

## Сделать

1. Lab harness: два (лучше три) `P2PNode` с shared temp CA, `HttpsOnly`,
   `https_lab_ports`, без mDNS/DCUtR/raw.
2. Двусторонний DM: hybrid/prekey → первое сообщение → ответ → второй ratchet send →
   recipient commit ACK. Доказательство через application history/API, не transport echo.
3. Forced relay circuit: оба клиента только через WSS-relay hop; wrong Noise PeerId → отказ.
4. Cold third peer: onboarding + минимум group payload.
5. Feature-off Legacy regression: существующие e2e/lib пути не сломаны.
6. Evidence: `plans\HTTPS_CAMOUFLAGE\evidence\HC04_SWARM.md` (дописать) + команды/exit codes.
   Обнови оба STATUS. Затем **сразу F02**.

## Запреты

Не менять ciphertext schemas, PQ policy, DEK/profiles. Браузеры не открывать.