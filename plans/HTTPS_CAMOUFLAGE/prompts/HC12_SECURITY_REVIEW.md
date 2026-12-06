# HC12 — Read-only security review, исправления и проверенный candidate

Корень `E:\__Qwen1\ME55`. Общий HC contract и согласованный scope обязательны.
Browser запрещён. HC11 → этот шаг → HC13. Read-only review phase сначала, затем
минимальные исправления в рамках уже выданного разрешения; повторного gate не нужно.

## Цель и входы

Проверить всю transport change set независимо от авторских предположений. Прочитай
baseline→current diff, все изменённые файлы целиком, audit invariants/crypto/threat
model, upstream adaptation diff, effective policy/manifest/ops, полный acceptance ledger.

## Read-only review checklist

1. Нет изменения DR/X3DH/ML-KEM/megolm/sealed KDF/AD/signature/OTPK logic, wire IDs,
   receipt binding/TTL/schema ради carrier. Любой такой diff объяснить; случайный
   отклонить узкой коррекцией своего diff, не удаляя чужой parallel work.
2. Noise остается authenticating expected peer, TLS остается authenticating domain.
   Сертификат не заменяет PeerId, HTTP101 не application ACK, origin role не keeper trust.
3. Ultimate strict policy охватывает all implicit dials/listeners/IPv6/DCUtR/circuit
   addresses/startup/restart/mode switch. Никакого lower-priority raw OrTransport bypass.
4. TLS hostname/CA/time/version/ALPN и redirects; test roots/insecure helper не доступны
   production mode. Ни uTLS/Browser name, ни port443 не являются проверкой TLS.
5. WS/HTTP parser/reassembly/queue/timeouts bounded на клиенте и сервере. Parent
   cancellation завершает child tasks. Fork patch не меняет unrelated upstream code.
6. Ingress fixed upstream, no remote control/webbridge exposure, narrow auth override,
   правильные external addresses, edge/IP и backend/peer quota boundaries.
7. Manifest exact bytes signature, endpoints/roles binding, expiry/cache/race,
   explicit owner config precedence, no hidden authority from PEX/DNS.
8. Android profile/keyring/runtime/10min contract, feature/build settings, UI status
   actual connection vs chosen option. Нет fallback на новый профиль/ephemeral DEK.
9. Ops deployment/rollback сохраняют current identity/database, local signer stays
   local, secrets отсутствуют в logs/pcap/export artifacts; renewal не ломает trust.
10. Claims соответствуют observations; устаревшие docs помечены/исправлены точечно.
    Internal review не независимый внешний security audit из старого P22.

## Findings и исправления

Используй формат: ID,severity,file:line,claim,evidence,impact,falsification,
reproduction,verdict,fix,test. Каждую finding попытайся опровергнуть исходниками и
воспроизводимой проверкой. Не навешивай «verified» на гипотезу.
Review report сохраняется до редактирования. Затем исправь confirmed Critical/High
и существенные Medium, добавь regression, повтори затронутые tests. Остатки с
обоснованием не скрывать. Нельзя объявить policy bypass acceptable residual.

Если отдельный агент недоступен, выполни логически отдельный review-pass сам и
честно назови его self-review; не выдумывай независимого аудитора. Если user/instructions
разрешили delegation, изолируй ответственность и не давай нескольким агентам править
node.rs/Cargo.lock одновременно. Само наличие пакета не требует запускать рой.

## Не входит

Перепроектирование E2E, расширение scope на чужие сервисы, публичное развертывание
до завершения review, фиктивный внешний аудит или автоматическое закрытие старого P22.

## Deliverables / acceptance

`evidence/HC12_REVIEW.md`, findings ledger + resolutions, final candidate source
manifest, verified Linux build for deployment, matched native build/check results,
updated audit statements. Нет известных HC Critical/High, каждый обязательный
technical gate имеет PASS либо явный external requirement без ложной маркировки.

Нет public mutation в read-only review. После исправлений зафиксируй candidate,
обнови STATUS и приступи HC13. Если live access объективно отсутствует — подготовь
HC13 пакет и выполняй независимые local candidate работы HC14.
