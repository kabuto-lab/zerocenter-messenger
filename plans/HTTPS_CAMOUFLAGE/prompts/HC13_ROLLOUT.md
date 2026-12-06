# HC13 — Развернуть два ingress и опубликовать проверенное discovery

Корень `E:\__Qwen1\ME55`. Прочитай общий HC execution contract и rollout ADR.
Единое разрешение покрывает описанные изменения на собственных ME55-узлах.
Браузеры запрещены. Один SSH-вызов за сообщение, результат до следующего вызова.
HC12 verified candidate → этот шаг → HC14. Не менять чужие сервисы/NS/корневой auth.

## Цель и входы

Два независимо доступных HTTPS origins до существующих distinct relay/keeper peers.
Читай ops/bootstrap и новые ops/https полностью, source/binary manifest, local ingress
tests, актуальный signed manifest и публичную signing provenance. Signer key не выводить.

## Read-only preflight

1. Существующие SSH `lescov`45.9.40.37 и `zomro`46.21.250.147: host verification,
   systemd units, actual binary/profile/PeerId, nginx ownership/version/locations,
   listener443/loopback ports, filesystem permissions, free resources, current health.
   Inventory report редактировать так, чтобы не вывести credentials/nginx secrets.
2. Проверить DNS/AAAA/A, valid certificate SAN/chain/expiry и права настройки для
   каждого origin. Existing этоии.рф — разрешённый домен, **не доказательство** ready
   standby domain. Не использовать чужой домен, fake cert или тот же gateway как
   якобы независимый standby. DNS access искать только в разрешённом рабочем контексте.
3. При отсутствии второго hostname/cert: подготовить exact DNS record/CSR/ACME plan
   и local configs; записать EXTERNAL_PENDING. Не покупать domain и не менять NS.
   Продолжить независимые build/ops tasks; aggregate missing facts сообщить один раз.

## Последовательное deployment

4. Сверить Linux candidate с final source hash, feature flags и host libc. Existing
   service profile/DEK/PeerId сохраняются. Backup stopped-consistent state только
   для recovery evidence; automated rollback не восстанавливает старую БД.
5. Standby сначала: versioned binary/config, same existing process/profile with
   additional loopback WS listener и explicit WSS advertised address. Validate
   systemd/nginx config до reload/start. Только narrow path/vhost changes.
6. Explicit endpoint smoke: TLS/ALPN/cert, expected Noise peer, reservation, actual
   DM/ACK и keeper commit/read; raw legacy endpoint по-прежнему работает где разрешён.
   Root app/auth/manifest paths неизменны. Verify FD/RSS/logs/no secret output.
7. При error безопасно вернуть compatible binary/config, сохраняя current DB.
   Если schema incompatibility неожиданно возникла — stop affected service и
   roll-forward; другой keeper жив. Не делать blanket DB restore/identity regeneration.
8. Primary аналогично после standby acceptance. Не останавливать оба одновременно.
   Провести bounded failover primary unavailable→standby на тестовых клиентах;
   no raw fallback у strict, exact queued message eventually Applied.
9. Только теперь создать новый full JSON с validated HTTPS endpoints; сохранить
   legacy raw seeds/roles compatibility. Sign exact bytes локально, проверить подпись
   existing pin, отправить только public JSON+.sig, publish atomic validated pair
   существующим безопасным version/CAS механизмом. Raw secret key никогда не VPS.
10. Fresh clients fetch/verify **published** pair и с первого dial идут WSS. Если
    publication/signature pair race — bounded reject/retry, не unsigned fallback.

## Operational acceptance

Проверить reload/cert renewal path на staging или безопасной точной конфигурации,
не отменяя действующий сертификат. Указать rotation/expiry мониторинг manual runbook,
не создавать новую cron/automation без отдельного запроса. Manifest renewal не равен
certificate renewal. Historical expiry из P12 нельзя выдавать за текущую после update.

## Deliverables / non-goals

`evidence/HC13_DEPLOYMENT_RECEIPT.json` + operations report: source/binary/config
hashes,PeerIds,origins,units,backup refs,health/failover evidence,published pair hashes,
expiry,rollback conditions. Никаких паролей/приватных key files. Не public stable
release, не DNS перенос сайта, не нагрузочная атака на VPS.

Если оба origins и discovery проверены — HC13 VERIFIED. Если внешних полномочий/
данных не хватает — EXTERNAL_PENDING с готовым пакетом, не полусработавшим default.
Далее HC14 без нового разрешения на локальную сборку.
