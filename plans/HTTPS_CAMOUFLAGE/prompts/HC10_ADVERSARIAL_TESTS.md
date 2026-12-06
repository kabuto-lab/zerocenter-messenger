# HC10 — Негативные тесты и попытки обойти transport policy

Корень `E:\__Qwen1\ME55`; HC execution contract/frozen design обязательны.
Пакет уже разрешён, browser запрещён. HC09 → этот шаг → HC11.

## Цель и входы

Опровергни claim «https-only всегда остаётся HTTPS и не портит durable messaging».
Прочитай весь изменённый transport/policy/discovery/ingress/recovery код и current
acceptance traceability. Создай воспроизводимые проверки реально опасных границ.

## Матрица атаки на собственный стенд

1. Адреса: malicious PEX/raw4001+443, Identify/Kad response raw, manual Connect,
   mailbox address, raw reservation candidates, nested circuit, wrong terminal PeerId,
   IPv6, trailing/encoded path tricks, IDNA confusion, explicit conflicts.
2. Startup timing: raw defaults раньше manifest, corrupt/expired/missing cache,
   unavailable signed server, callback после policy switch, восстановление listener
   из старого mode, reconnect старой generation. Assert no network I/O to denied peer.
3. TLS/HTTP: wrong SAN/CA/time, certificate replacement, TLS1.2-only server, unexpected
   ALPN,302/307 downgrade, HTTP200HTML вместо101, malformed accept key, giant/chunked
   headers/body, incomplete handshake. Никакого снятия checks или raw retry.
4. WS: fragmented large message, tiny-frame flood, ping/pong flood, text frames where
   binary expected, half-close/truncated frame, partial writes/Pending, concurrent
   streams, stalled reader/writer. Memory/FD/tasks/queues bounded на **обоих концах**.
5. Trust: valid TLS malicious ingress↔wrong Noise peer, replay signed manifest within
   stated window, malformed role/keeper limits, samekeeper twoURLs→not two receipts,
   headers spoofing identity/IP, PROXY preamble на неподдерживаемый backend.
6. Application faults: receiver write/commit failure, lost Applied/Stored/AckStored,
   transport break между local commit и ACK send. Sender сохраняет exact bytes;
   receiver не добавляет duplicate history; TLS acceptance не становится delivered.
7. Operations: proxy reload, backend down, primary down, circuit byte/duration limit,
   quota exhaustion одним peer, expiration/resume, shared loopback aggregate quotas.

## Метод

Используй isolated synthetic profiles/networks/known targets. Для assertions нужны
реальные network hit counters/pcap и application DB queries, не просто mock функции
`is_allowed` теми же условиями, которыми она написана. Memory tests опираются на
ограничения allocation/reassembly до giant allocation, а не только process RSS.
Property-based/fuzz harness допустим для собственного endpoint parser/adapter;
не fuzz production VPS и не добавляй dependency без проверяемой пользы.

Каждая найденная проблема: reproduction, expected/observed, boundary, минимальный
fix, targeted regression. После fixes повтори affected tests и update source hash.
Не превращай отказ TLS в тишину, скрывающую потерянную очередь.

## Не входит

Тесты чужой инфраструктуры, обновление криптопримитивов, пересборка UI дизайна,
снижение thresholds или отключение negative cases для зелёного CI.

## Deliverables / acceptance

Полная negative suite + bounded network/fault harness; `evidence/HC10_ADVERSARIAL.md`
с P01–P06/T03–T09/R05/M03–M06 evidence и исправлениями. Не остаётся known bypass,
unbounded allocation или false application ACK. Непроверенное — NOT_RUN с причиной,
не «вероятно безопасно». STATUS → HC11, без ожидания нового approval.
