# HC11 — Совместимость, миграция маршрутов и прикладная доставка

Корень `E:\__Qwen1\ME55`. Общий HC contract действует; браузеры запрещены.
HC10 → этот шаг → HC12. Подтверждение каждого теста/файла не запрашивать.

## Цель и входы

HTTPS carrier сохраняет существующую прикладную семантику между поддерживаемыми
клиентами. Читай tests/two_node_e2e.rs,relay_recovery.rs,mailbox_keeper_e2e.rs,
profile_ownership.rs, нынешние fixtures, frozen protocols и builds/config settings.

## Матрица

1. New WSS ↔ new WSS через один ingress и через разные ingress/relay routes.
   Forced circuit обязателен: запрети raw/mDNS/DCUtR, проверь оба local hops capture.
2. New WSS ↔ current v8 raw client через dual-stack relay. Успех приложений допустим,
   но legacy leg не назван HTTPS. Внешний route compatibility не protocol downgrade.
3. Old incompatible app protocol ↔ new: bounded refusal, history/outbox сохранены,
   upgrade-needed observable. Не включать direct v3/v7 fallback ради зелёного теста.
4. Feature off legacy ↔ legacy, raw Scramble paired key ↔ raw Scramble; mismatch
   отказывает, а не меняет transport. Strict+obfs конфликт проверяется явно.
5. Android ARM64 ↔ Windows, Windows↔Windows; available emulator отдельно от actual
   device. Настоящая связь через public origin после HC13 будет повторена HC15.

## Прикладные сценарии

- Fresh first contact без тёплой DR: prekey/hybrid establishment,100 сообщений с
  bidirectional bursts, одинаковые timestamps и очереди; verify actual history/ACK.
- 20A→B+20B→A при выключенном peer/sender, две distinct keeper replicas, fetch/ACK
  после restart, exact immutable wire/expiry. Используй развитую existing fixture,
  не подменяй её40 raw records без расшифровки приложением.
- Cold3-node group: signed onboarding/roster, SKD, payload/reply, offline member,
  reorder/duplicate/recovery, member changes в прежнем contract.
- Lost ACK/COMMIT failure, both restart, mixed direct/mailbox replay, prekey rotation
  и existing session repair/policy upgrade regressions. Transport failures сами по
  себе не создают repair и не повышают suite.
- Existing profile upgrade → same PeerId/DEK/history/queue. Transport config addition
  без database wipe/new profile. Existing APK signature compatibility before install.

## Платформенная проверка

Взять native Windows candidate и Android build из того же source snapshot, указать
device/OS/network. Test CA допустима лишь в test harness; actual APK production path
проверяет real certificate. Если устройство недоступно, закрыть host/local network
и cross-build части, physical items EXTERNAL_PENDING; продолжить HC12.
Не разблокировать сборку global allow cleartext или trust-all certificate config.

## Deliverables и non-goals

`evidence/HC11_INTEROP.md`, mode×platform×protocol matrix, regression logs, wire hash
comparison, upgrade observations, список внешних повторов HC15. Не повторная реализация
P02–P13, не повышение обещаний Android background или production readiness.

## Acceptance

M01–M06 и relevant R/O/B checks на доступных средах PASS; все combinations имеют
expected outcome, отказ старого protocol — корректный tested result. No false ACK,
no duplicate application commit, unchanged crypto/TTL. STATUS обновлён, перейти HC12.
