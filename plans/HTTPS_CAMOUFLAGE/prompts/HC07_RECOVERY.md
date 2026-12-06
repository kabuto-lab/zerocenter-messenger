# HC07 — Восстановление WSS, relay и durable доставки

Корень `E:\__Qwen1\ME55`. Соблюдай общий HC contract и frozen design, не повторяй
approval. Браузеры запрещены. HC06 → этот шаг → HC08.

## Цель и входы

После разрыва TLS/WS, смены IP/сети и отказа ingress messenger сам восстанавливает
маршрут и доставку, сохраняя original bytes/TTL/receipts. Читай relay_recovery,
seed_recovery,tcp_recovery,node event loop,mailbox sender/receiver,delivery/status.

## Реализация

1. Endpoint failure categories приводят к bounded reconnect уже существующего
   coordinator, не независимым таймерам каждого слоя. Разделить DNS/TLS/WS/Noise,
   reservation timeout, circuit cap и application deadline.
2. Retry по candidate routes сохраняет expected PeerId/capability/policy. Один
   упавший route не блокирует standby; одинаковый peer/different path не считается
   новой keeper replica. DNS re-resolution сохраняет original host/SNI.
3. Смена соединения не означает session loss. BadAEAD/transport error не вызывает
   repair reset или создание новых ratchet keys. Повторяется только уже разрешённый
   exact ciphertext с прежними expiration и suite proof.
4. Старые ListenerId/ConnectionId и поздние callbacks не инвалидируют новый
   reservation. При закрытии одного connection из нескольких status остаётся
   корректным. Отсутствие reservation не уничтожает confirmed application receipt.
5. Nginx idle/reload, TLS close_notify, abrupt TCP reset, DNS outage, backend restart,
   relay byte/time quota: bounded восстановление без user restart и message loss.
6. Handshake cancellation освобождает сокеты/tasks и занятые слоты. User shutdown
   или Android budget прекращают retry; runtime reacquire запускает только один worker.
7. Сообщения в разных lifecycle состояниях отображают actual queued/stored/applied,
   а не accepted carrier. Pending bytes и ACK intent переживают reconnect/restart.

## Проверки

Адаптируй existing `relay_recovery` fixtures к WSS: dead first ingress, relay restart,
expired listener event, unavailable primary. Сразу после разрыва поставь сообщение
в очередь, сохрани wire/hash/expiry, дождись recipient commit через standby.

Сценарии: warm connection interrupted во время prekey/DM/ACK, sender restart,
receiver restart, lost keeper Stored/AckStored response, pending page/fetch, same
peer multiple routes. Fault hooks commit failure подтверждают отсутствие false ACK.
С circuit data cap512KiB добейся закрытия и повторного маршрута, не поднимай лимит
в тесте только для удобного зелёного результата.

Network change в local harness моделируй proxy/network namespaces без изменения
пользовательских routes. Полноценный Wi-Fi/mobile/VPN на устройствах — HC11/HC15.
Все strict attempts проверяются packet/admission trace, включая recovery period.

## Не входит

Новые retry semantics прикладной криптографии, re-encryption старого outbox, продление
TTL, отмена existing PQ policy, бесконечные Android foreground retries.

## Deliverables / acceptance

Recovery integration + регрессии, measured backoff/task/FD counts, original-wire
comparison, evidence R03/R04/R06/M03–M06. Каждый failure имеет bounded resolution
или честный persistent pending status; нет raw fallback. Обнови STATUS, продолжай HC08.
