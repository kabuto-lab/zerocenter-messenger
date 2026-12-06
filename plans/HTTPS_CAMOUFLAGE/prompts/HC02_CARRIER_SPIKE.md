# HC02 — Доказать carrier, API, лимиты и платформенную сборку

Корень `E:\__Qwen1\ME55`; общий контракт HC обязателен, работа уже разрешена.
Никаких браузеров. Предусловие HC01; после проверенного результата — HC03.

## Цель

Выбрать ровно одну production-пригодную WSS byte-stream реализацию на основании
настоящего duplex/TLS/negative теста, а не компилирующегося псевдокода.

## Входы

Frozen HC design, Cargo.toml/lock, network/mod/tcp_recovery/scramble traits,
libp2p0.53.2 builder sources, primary sources compatible websocket implementation.
Сначала читать фактическую выбранную crate version; в обзоре проверена0.43.0,
не предполагай без проверки, что любые0.43.x имеют одинаковые API/bugs.

## Реализация

1. Добавь обоснованную `https-transport` feature и минимальные dependencies; зафиксируй
   diff lockfile, license/native build implications. Не включай websocket через
   GUI/webbridge feature по случайности и не обновляй весь libp2p major.
2. Изолированный стенд: собственная temporary CA, leaf для controlled hostname,
   явный test trust store, TLS server/ingress и два независимых процесса/actors.
   Production verify untouched, test CA не попадёт в стандартные roots/artifacts.
3. Собери carrier в правильном порядке WS(DNS(TCP)); внутри future byte stream для
   Noise. Настрой TLS1.3/ALPNhttp1.1/no redirects/no compression/no0RTT.
4. Проверь limits **client receive и server receive**. Upstream listener-only cap
   не закрывает dial case. Если не хватает публичного API, по D02 реализуй минимальную
   versioned patch или bounded adapter; сохрани upstream hash и объяснение diff.
5. Тестовый payload — синтетические random bytes разных размеров, одновременно
   bidirectional, chunk boundaries не совпадают. Проверяй digest и byte count.
6. Fault harness: short writes, Pending, slow reader, fragmented WS, control frames,
   EOF при частичном frame, TLS close, отмена на DNS/TCP/TLS/WS, excess headers,
   giant fragmented message, flooded ping. Deadlines и queue/RSS bounds обязательны.
7. Отдельно неправильный hostname/CA/time certificate и302→http/чужойorigin. Должен
   быть отказ до любой application активности, не unsafe retry.
8. Сними pcap на стороне внешнего client→ingress. Докажи TLS ClientHello/ServerHello,
   negotiated version/ALPN, отсутствие multistream plaintext перед TLS. Парсинг raw
   pcap grep-ом не заменяет protocol dissection; header TLS record version0x0303
   сам по себе не означает TLS1.2. Внутренний TLS1.3 content подтверждается endpoints.
9. Проверь feature build Windows/Linux/Android ARM64 с actual TLS dependency chain.
   Full APK ещё HC08/HC14, но carrier должен cross-compile уже сейчас.

## Не входит

Интеграция всех P2PNode flows, public deployment, новый TLS/WS protocol, браузерные
отпечатки, E2E changes. Spike должен стать foundation production module, а не
несвязанный пример, который выбрасывается и переписывается другими API.

## Deliverables

Carrier module/adapter, meaningful tests и local harness; `evidence/HC02_SPIKE.md`,
versioned dependency decision, PCAP metadata/digests, command logs/platform checks,
table limits actually enforced per direction. Приватные test keys отдельно от
доставляемого evidence; никакие реальные ключи/сообщения не захватывать.

## Acceptance

T01–T09 применимые части PASS; concurrent exact bytes/close корректны; TLS1.3+ALPN
доказаны, hostname не потерян, TLS/redirect failure не делает downgrade. Max memory
на bounded stream измерена. Feature off baseline компилируется. Открытый client-side
allocation bug нельзя перенести в production под пометкой «upstream limitation».

Уточни HC design выбранным implementation contract, обнови STATUS, продолжи HC03.
