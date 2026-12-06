# HC06 — Подписанное обнаружение HTTPS endpoints без downgrade

Корень `E:\__Qwen1\ME55`. Прочитай общий HC contract, design и STATUS. Всё внутри
пакета разрешено; браузер запрещён. HC05 → этот шаг → HC07.

## Цель и входы

Client узнаёт WSS origins/roles по существующему owner trust anchor и использует
их с **первого** dial. Читай bootstrap.rs/tests, seed_recovery, relay_recovery,
config/effective_* и node constructor/start, mailbox trusted peers, me55-tools,
ops bootstrap publish/update scripts и текущий JSON. Private signer читать не надо.

## Реализация

1. Additive optional `https_endpoints` по D08, serde defaults только для отсутствия
   capability. Сохрани JSONversion1/raw fields для legacy parser; если код выявляет
   реальную несовместимость, ADR с отдельным endpoint/version и compatibility test,
   не незаметный bump всего manifest, который старые binary отвергнут.
2. Строго проверь origin/path/PeerId/roles/bounds/dedup/canonical IDNA. Endpoint role
   mailbox согласуется с подписанным keeper capability и установленными limits.
   Не наследуй keeper authority из PEX/DNS/Identify. Один peer с двумя URL остаётся
   одним хранителем и одним vote/receipt identity.
3. Fetch JSON+.sig по точным HTTPS URLs без redirection; не ослабить pin/signature,
   max64KiB, times,SemVer. Body chunked/no Content-Length ограничивается тоже.
   Невалидная подпись → error, не использование неподписанного payload.
4. Restructure startup minimally: загрузить policy/discovery before RelayRecovery
   constructor и keeper route scheduling. Старый `DEFAULT_RELAYS`4001 не имеет
   права выполнить хотя бы один first dial в strict, пока manifest загружается.
5. Effective endpoints для seeds/relay/mailbox строятся согласованно из typed map
   PeerId→routes/capabilities. Current configured explicit values имеют documented
   precedence; `--no-default-bootstrap` не делает скрытый fetch public host.
6. Для временно отсутствующего manifest: valid signed cache или проверенные
   WSS hardcoded capabilities/explicit config по design. Нет raw fallback strict.
   Если cache добавлен, сохранять original bytes+sig атомарно с повторной validation
   при load; не создавать лишнюю migration MessageStore только для public config.
7. Не обещай anti-rollback без persistent monotonic trust state. Still-valid replay
   ограничение описать; expired cache запрещён, last-known-good не вечный.
8. Публикацию только подготовить: signed schema example, validation tool и compatibility
   fixtures. Настоящие WSS URLs/signature update — после HC13 smoke на каждом сервере.

## Проверки

Valid new/old manifest; unknown field ignored старым parser; forged signature,
changed path/host/peer, expired/futuretimes, duplicate endpoint/duplicate keeper,
unsupported version/role, invalid limits, semver enforcement, oversized chunked
body, JSON+.sig version mismatch,302 downgrade. Counts доказывают, что redirected
host не запрошен. Startup trace first packet исключительно допустимый WSS.

Test invalid/missing/old cache + existing queued messages: данные не удаляются,
пользователь видит недоступность. Explicit isolation configs не выходят в public
сеть. Legacy binaries по frozen parser продолжают видеть прежние raw bootstraps.

## Не входит

Ротация maintainer trust anchor, перенос приватного signer на VPS, новые application
signatures/domains, автоматическое изменение чужих DNS records, public rollout.

## Deliverables / acceptance

Parser/validator/bootstrap reordering/cache if selected, bounded tests, schema/ops
docs, evidence D01–D06/P03/first-dial. Публичный JSON пока не меняется. После VERIFIED
обнови STATUS и выполняй HC07, не спрашивая «можно подписывать позже?».
