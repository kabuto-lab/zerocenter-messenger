# P11–P13: immutable mailbox и долговечные хранители

Статус: пользователь явно разрешил весь пакет ответом «делай», включая keeper
rollout на обоих узлах. Повторный gate P11/P12/P13 в этом объёме не нужен. Исполнять
P11, P12, P13 последовательно, с отдельными доказательствами каждого этапа.

## Причина и границы

Сейчас drop/ACK ключи делят один sender/recipient/slot или session/slot. Несколько
сообщений и два направления могут перезаписать друг друга. Provider discovery
зависит от sender; MemoryStore не подтверждает хранение при выключенном sender.
Курсор последнего часа не доказывает успешную обработку всех сообщений.

Выбирается отдельный append-only mailbox protocol с двумя закреплёнными
хранителями. DHT остаётся discovery, но перестаёт быть доказательством хранения
переписки. Mutable head/vector под одним Kad key не используется как источник
полноты: concurrent PUT не должен перезаписывать индекс чужого сообщения.

Пакет не меняет X3DH/DR/Megolm/KDF, ciphertext сообщения, envelope/AD/sealed v2,
prekey v2, direct/8 или repair/3. Он вводит новый mailbox wire, подписи служебных
записей и схемы хранения. Старые ciphertext не перешифровываются; срок не растёт.

## Одна новая линейка wire

Новый request-response `/ME55/mailbox/1.0.0`, без fallback на lossy mailbox v1.
CBOR с length-prefix и лимитом frame 512 KiB до decoding/allocation. Wire bytes
кодируются byte string; bounded visitor проверяет длину до выделения памяти.
Максимум исходного ProtocolMessage wire — 256 KiB. Больший prepared job остаётся
доступен direct, получает явную offline_record_too_large, а не обрезается.

Операции: Put / List / Get / Ack / GetAck. Ответы различают Stored, AlreadyStored,
QuotaExceeded, Expired, Rejected, NotFound; Stored не означает recipient ACK.
Nonce каждого запроса 32 байта OsRng, response связан с запросом и keeper PeerId.
Не более 16 общих и 4/peer запросов одновременно; timeout 15 s, retry 5–300 s.
Не больше 128 идентификаторов на List page и 16 одновременных record fetch.
Валидация и квоты действуют до дорогого разбора внутреннего ProtocolMessage.

### Immutable record и общая идентичность

`drop_id = SHA256(exact_original_wire)` — прежний drop_discriminator, не новый
независимый идентификатор plaintext. Record содержит version=1, sender PeerId,
recipient PeerId, drop_id[32], original authored_at/expires_at, exact wire и
Ed25519 signature publisher. Два направления явно разделены обоими PeerId.
Ключ record: SHA256(`ME55-mailbox-record-key-v2` || LP(sender) || LP(recipient)
|| drop_id). Здесь LP — BE64(length) || bytes; числа — BE64, version — BE32.

Подпись: `ME55-mailbox-record-signature-v2` || BE32(version) || LP(sender) ||
LP(recipient) || drop_id || BE64(authored_at) || BE64(expires_at) || LP(wire).
Keeper проверяет signature, PeerId и Noise publisher binding, точный hash,
outer recipient/timestamp, TTL <= 7 суток и future skew <= 120 s. Для новой записи
expiry равен envelope expiry; при переносе legacy ограничивается также прежним
stored expiry (минимум двух), никогда не превосходит envelope expiry. Эта меньшая
граница входит в publisher signature, receipt и recipient ACK; wire не меняется.
Recipient дополнительно unseal/verify/AEAD проверяет исходный envelope и равенство
действительного sender с publisher. Ни индекс, ни keeper не обходят PQ policy.

Все DM/control/group поступают в существующий общий receive pipeline. Existing
dm_receipt_tag (`ME55-inbox-receipt-v1`, оба peer и canonical encrypted payload)
сохраняется: direct/mailbox/replay дают одну историю и одну смену DR/OTPK/group.
Разные JSON представления одного payload не создают второй plaintext. Drop ID
используется для транспорта, receipt identity — для application commit.

## Индекс без competing mutable head

Keeper принимает каждый валидный record независимо. В общей транзакции создаёт
record и append-only index entry с уникальным монотонным received_seq. Повтор
идентичных bytes возвращает прежний entry; иной record с тем же ключом отклоняется.
Резервирование seq и вставка не разделены; overflow отказывает до мутации.

List авторизован recipient PeerId и связан с конкретным keeper. Первый запрос
фиксирует snapshot upper_seq; страницы возвращают записи after_seq < seq <= upper.
Concurrent append относится к следующему проходу, а не перезаписывает страницу.
Нет предположения, что пустой ответ одного keeper означает отсутствие сообщения.
Подписанный List request использует `ME55-mailbox-list-v1`, keeper/recipient,
nonce, after/upper и page limit; ответ — `ME55-mailbox-list-result-v1`, тот же
context и полный список entry. Get/GetAck связывают keeper, tuple/drop_id и nonce
домены `ME55-mailbox-get-v1` / `ME55-mailbox-get-ack-v1`; Noise requester должен
быть sender или recipient указанной записи. Нет публичного обхода всех inbox.

Keeper DB имеет постоянный public db_epoch[32] и собственный namespace cursor.
Cursor привязан к keeper PeerId/epoch/recipient. При смене epoch либо регрессе
head выполняется повторный bounded scan с durable dedup, а не пропуск диапазона.
Злонамеренный keeper может скрывать данные; никакая подпись не доказывает полноту.

## P12: durability, квоты и репликация

Хранители: существующие primary 45.9.40.37 и standby 46.21.250.147, разные PeerId
и профили. Новый явный `--mailbox-keeper`; клиентский профиль не становится
хранителем автоматически. Приёмка и развёртывание — после проверки локального
пакета, с backup/rollback и сохранением identity/DEK на каждом узле.

Отдельный keeper.db, schema version 1. Signed record/receipts/index bodies
шифруются прежним DEK AEAD; equality indices — HMAC-SHA256 под DEK с отдельными
доменами `ME55-keeper-recipient-index-v1`, `ME55-keeper-publisher-index-v1`,
`ME55-keeper-record-index-v1`. Исходные public wire не выводятся в логи. Linux
DEK остаётся 0600 в профиле: защита от root/пользователя сервиса не заявляется.

Quotas до вставки: 128 MiB и 16,384 records глобально; 16 MiB/recipient;
4 MiB/publisher; 2 MiB/directed pair; 256 KiB/wire; 64 requests/minute/peer
с burst 16. Учитываются actual bytes record+index+receipt, а не только plaintext.
Состояние quota/insert/index/receipt фиксируется вместе. Отказ квоты не ACK и
не удаляет sender job. WAL/checkpoint и максимальный размер DB ограничены;
expired cleanup не реже минуты, read/put/ack дополнительно проверяют expiry.
ACK tombstones сохраняются до original expiry, иначе retry мог бы воскресить drop.

Sender публикует неизменный record отдельно обоим закреплённым keepers. После
durable commit каждый выдаёт подпись `ME55-keeper-store-receipt-v1`, связывающую
keeper, sender/recipient, drop_id, hash signed record, original expiry и commit
time. Требуются две независимые Stored receipts для статуса replicated. Одна
receipt означает partial storage. Keeper не обещает более ранний retention как
полный original expiry. Межсерверное relay без исходной publisher подписи не
разрешено; автоматическое доверие неизвестным хранителям не вводится.

Public manifest получает необязательный roles field (по умолчанию пустой),
где явно подписаны keeper capabilities/record limits; decoder остаётся bounded.
Hardcoded keeper fallback — только два проверенных узла. No PEX keeper trust.
Старый клиент может игнорировать roles, но не становится совместимым с новым
mailbox протоколом. Ключ подписи manifest остаётся только на компьютере владельца.

Гарантия: если record committed хранителем и тот доступен до original expiry,
receiver может получить record без sender. Два receipt уменьшают зависимость
от одного хранителя, но не гарантируют доступность/честность обоих. Реальные
48 часов с выключенным sender — отдельная обязательная приёмка P24.

## P13: catch-up, dependency и ACK после commit

Recipient сохраняет обнаруженные entry в bounded durable fetch queue. List cursor
двигается в той же транзакции, где все возвращённые entry получили durable jobs
или уже доказанный receipt. Пустая страница/ошибка/timeout не продвигает курсор.
Сохранённый fetch job не означает application Applied и не удаляет record.

Get payload сохраняется/обрабатывается через существующие P02/P03/P05/P06/P08
проверки. Deferred group dependency удерживает job до recovery и последующего
Applied; Rejected/Unknown suite не превращаются в положительный ACK. Правило
stale bootstrap и committed dedup применяется одинаково direct/offline.

После общей транзакции DR + OTPK + group/history + receipt создаётся durable ACK
intent. Подпись recipient: `ME55-mailbox-recipient-ack-v2` || BE32(2) ||
LP(recipient) || LP(sender) || drop_id || BE64(original expires_at) || Applied=1.
Keeper и sender проверяют именно recipient key/tuple/hash/expiry/domain. Чужой
ACK, другой drop, перестановка направления, Deferred или wire v1 не удаляют job.
Подтверждение сохраняется и повторяется до receipt/expiry после обоих рестартов.
GetAck позволяет sender, вернувшемуся позже, закончить тот же durable delivery.

Keeper Stored и recipient Applied — разные DTO/состояния. Publication retry имеет
bounded backoff до исходного expiry; исчерпание direct budget само по себе не
удаляет подтверждённую offline replica. Долгое ожидание получает явный outcome,
не бесконечный немой generic retry и не ложный «доставлено». Прочтение не выводится
из mailbox ACK. Полный пользовательский UI статусов остаётся P17.

## Client schema v10 и переход

Одна атомарная v9→v10 миграция MessageStore: immutable mailbox jobs, replica
receipts, keeper/epoch cursors, fetch tasks и ACK intents; индексы, bounds,
foreign-key/unique ограничения. Bodies и suite proofs под прежним DEK AEAD,
equality tags разделены назначением. Новая очередь проверяет P08 actual suite,
не выводит Hybrid из настройки/manifest/наличия PQ key. Sender job связывает
scope/id/tuple/drop_id/wire hash/original expiry в защищённой metadata.

Существующие valid local drops/outbox сохраняют exact wire. Новый expiry равен
минимуму stored expiry и исходного envelope expiry; никогда now+7 суток при retry.
Проверенная старая suite metadata переносит прежнее значение, NULL — Unknown.
Неразбираемый/неподдерживаемый legacy job сохраняется с requires_resend/error,
а не пропадает и не получает выдуманный suite. History/PeerId/session не заменяются.
Старые lossy DHT keys больше не используются для новых put/poll; их чужие значения
не считаются новым keeper receipt или recipient ACK. Старая локальная история и
durable application receipts продолжают работать.

## Исполнение и доказательства

Уточнения реализации P13 (27.10): fetch identity включает keeper/epoch и HMAC(record key + original transport expiry), а sequence служит навигацией. Это сохраняет backlog при откате keeper DB с повторным sequence. Пустая предварительная таблица P11/P12 обновляется без потери данных; неизвестное непустое состояние сохраняется с отказом. Cursor двигается в общей транзакции со всеми fetch jobs. Receipt для ACK использует прежний dm_receipt_tag и исходный envelope expiry; Stored и SQL-флаг Applied сами по себе недостаточны.

Пакетный обратный сценарий обнаружил недостающий P07 путь: responder без полного prekey bundle не мог подготовить ответ уже выключенному инициатору. После durable Applied/Deferred подписанный SignedPrekeyRef из существующего hello сохраняется в зашифрованном SessionAnchor (serde default None для старых данных) вместе с прежним generation floor. Он используется только для адресации ответа существующей проверенной DR, не создаёт capability bundle и не устанавливает/повышает PQ suite. Подпись, срок и отсутствие отката проверяются; новый X3DH по-прежнему требует полный проверенный bundle. Сохранённые ratchet/ciphertext, wire и схемы не меняются. Ошибка записи задерживает ACK, повтор существующего receipt восстанавливает запись без нового application commit.

- P11: canonical record/keys/signatures/codec, v10 jobs, append-only index contract,
  reference bounded keeper, минимум 20 сообщений в каждом направлении в одном slot,
  concurrent/reordered/duplicate PUT, invalid index/signature/ACK; общий dedup.
- P12: durable keeper DB/quotas/replica receipts, write+COMMIT fault matrix,
  process/keeper restart, quota exhaustion/expiry, два независимых узла, sender off.
- P13: durable discovery/fetch/ACK lifecycle, concurrent pagination, dependency,
  dropped responses, both-restart, mixed direct/mailbox replay, immutable TTL,
  сеть ПК↔keeper↔ПК. После этого обновить source manifests и записи M12/M14/M06.
- Для каждого этапа актуальные lib/TCP/fault проверки, Windows GUI/webbridge,
  Android ARM64 check, strict Clippy относительно долга P21. Браузер не открывать.
- Новый EXE/APK/стабильный релиз и физические 48 часов не выдаются за выполненные.

Объём разрешения: перечисленный новый wire/canonical domains, client v10 и
keeper schema1, protocol/network/storage/core/API/tests, bootstrap roles и
проверенное развёртывание keeper service на обоих уже управляемых relay с откатом.
Утверждение этого общего пакета не требует отдельного повторного gate на файл
или P12/P13, если реализация сохраняет описанные границы; изменения конструкций
шифрования или новый неподписанный discovery потребуют нового отдельного дизайна.

## Канонический RPC layout (реализация P11)

Transport: BE32(length) + один CBOR object + EOF; frame <= 512 KiB, wire как byte
string <= 256 KiB, peer bytes <= 80, List <= 128. Trailing bytes отвергаются.
Подписи считаются по явному binary layout, не по порядку полей CBOR. Все LP=BE64.
Request: op-domain || BE32(1) || LP(requester) || LP(keeper) || nonce[32] ||
BE64(request expiry <= now+120) || LP(body). Op 0..4 = Put/List/Get/Ack/GetAck;
domains ME55-mailbox-{put,list,get,ack,get-ack}-v1. Body начинает op byte:
Put = signed record hash; List = LP(recipient), BE64(after), has_upper byte,
BE64(upper_or_zero), BE16(limit); Get/GetAck = LP(sender), LP(recipient), drop_id;
Ack = hash(ACK signing bytes || signature). Signed record hash использует тот же
hash(signing bytes || signature). Noise requester обязателен на входе keeper.

Response: ME55-mailbox-{op-name}-result-v1 || BE32(1) || op byte || LP(keeper) ||
LP(requester) || nonce || hash(request signing bytes || signature) || LP(body).
Body 0 Stored / 1 AlreadyStored: LP(receipt signing bytes), receipt signature;
2 Page: epoch[32], BE64(after/upper/count), каждый entry = BE64(sequence),
LP(sender), drop_id, record_key, BE64(expiry), BE32(wire_len); 3 Record = signed
record hash; 4 Ack = signed ACK hash; 5 AckStored = signed ACK hash; 6 NotFound;
7 Rejected = reason byte 0 Invalid / 1 Quota / 2 Expired / 3 CursorReset /
4 Disabled / 5 RateLimited. Проверяется соответствие ответа операции, nonce,
точному request hash и Noise keeper, а не только корректность подписи.
