# P06: burst-init и восстановление прежней личной сессии

Пакет явно разрешён владельцем по ENTITY.md §9 и общему контракту
COMPLETION_PROMPTS.md. Исполнение учитывается в COMPLETION_STATUS.md.
Ротация prekey/PQ cutover P07/P08 остаются отдельно.

## Первый пакет и одновременная отправка

Сохранять первоначальный hello вместе с ciphertext/TTL; повторять только эти
байты. Существующий persist-before-send сохраняется. Burst можно подготовить
для офлайн-доставки целиком: ожидание интерактивного ACK перед каждым следующим
plaintext не вводится, иначе sender-offline приёмка P12/P13 не выполнится.

При одновременном bootstrap остаётся детерминированный выбор по PeerId. Победитель
сохраняет активную сессию, а успешно аутентифицированный bootstrap проигравшего
создаёт отдельную receive-only ветку для уже подготовленных пакетов этого burst.
Сейчас throwaway выбрасывается после первого сообщения, поэтому последующие
подготовленные ciphertext проигравшей стороны читать нечем.

Новая ветка содержит только receiving chain/skipped keys/счётчик и фиксированный
DH header этой первой цепочки. Она не хранит sending chain, root key и DH private,
не выполняет новые DH ratchets и никогда не становится активной сессией.
Для mailbox polling она также сохраняет прежний secret session_id как
зашифрованный addressing token, без раскрытия на wire; это не root/message key.
Полученные/пропущенные ключи расходуются по прежнему алгоритму, прошлые уже
израсходованные ключи не архивируются. MAX_SKIP=1000, до одной ветки на peer,
до 64 веток / 16 MiB на профиль; срок до исходного expiry bootstrap, максимум
7 дней без продления. Повторный bootstrap подтверждённой сессии не создаёт ветку.
После исчезновения ветки старый пакет получает явный исход, а не новый ciphertext.

Кандидат активной или receive-only сессии сохраняется с history/dependency,
receipt и OTPK одной транзакцией. Неуспешная проверка/запись не меняет ни одну
ветку. Дедуп Applied/Deferred проверяется до decrypt; P05 ACK и группы сохраняются.

## Repair при потере только session-state

Автоматический repair разрешён для прежнего PeerId, когда локальная БД помнит
установленную сессию, но её blob действительно отсутствует/не читается. BadAEAD,
таймаут, чужой/старый hello при здоровой сессии сами по себе не разрешают reset.
Смена PeerId/ключа контакта — отдельное состояние проверки, без переноса alias
или доверия на новый ключ. Полная потеря БД вместе с repair-ledger не объявляется
эквивалентом потери одного blob.

Добавить `/ME55/session-repair/1.0.0`, ограниченные подписанные Probe/Offer/
Challenge/Commit/Status. PeerId связывается с Noise; обе стороны подписывают
domain-separated канонические поля: version, subtype, обе личности, прежний
session commitment, монотонный repair generation, два случайных nonce32,
expiry, все prekey/ephemeral/OTPK/PQ поля и hash transcript. Переменные поля LP.
Один координатор по порядку PeerId устраняет одновременные предложения.

Offer/Challenge только создают долговечные pending records, здоровую сессию не
заменяют. Свежий X3DH/hybrid использует проверенные signed prekeys и capability
policy из общей функции establishment; repair не получает отдельного classical
bypass. Невалидные/нулевые DH inputs и обязательный, но отсутствующий PQ — отказ.
Старые X3DH/DR KDF не меняются; для repair дополнительно получить новый SK через
HKDF-SHA256(IKM=X3DH SK, salt=SHA256(transcript), info=`ME55-session-repair-root-v1`).
Свежие nonce и transcript исключают повторное получение прежней сессии.

Commit включает Ed25519 подпись и key-confirmation HMAC нового SK с отдельным
доменом. Только проверенный Commit под живым challenge позволяет responder
атомарно заменить сессию, сохранить generation/commit hash/receipt и consume OTPK.
Initiator сохраняет encrypted candidate/Commit до отправки и активирует после
подписанного подтверждения того же transcript. Утрата ответа не создаёт новый
Commit: повтор идентичен и идемпотентен, новый Status challenge возвращает
подписанное доказательство уже committed generation/hash.

До Commit pending expiry <=120s. После commit_sent кандидат нельзя удалять по
этому таймауту: он переживает crash и хранится до подтверждения/явного разрешения
конфликта. Одна pending repair на peer, до 16 на профиль, кадры <=16 KiB,
rate/backoff 5–300s. Generation ledger живёт отдельно от ratchet blob, не убывает
и не забывается с истечением nonce. Старый/другой transcript не сбрасывает current.

Новые repaired payload несут repair transcript tag; он включён в версионированный
DR associated data. Принимать его можно только для matching pending/active repair.
Снятый/подменённый tag ломает AEAD. Старые неподтверждённые wire jobs от заменённой
сессии сохраняются неизменными с `session_replaced_requires_resend`/uncertain
delivery; они не шифруются заново с прежним ID. Неотправленные plaintext intents
можно подготовить после завершения repair. Уже applied/deferred старые payload
по-прежнему отвечают по своему durable receipt без повторного отображения.

## Совместимость, домены и файлы

Schema v7: branch state, known-session/repair generation anchor, encrypted
pending repair candidate/transcript, committed transcript receipt и очереди.
Все новые secret/peer/correlation blobs — существующий DEK AEAD; индексные
HMAC с новым `ME55-session-repair-index-v1`. Алгоритм at-rest не меняется.

Новые домены: `ME55-session-repair-v1` (подпись с subtype),
`ME55-session-repair-confirm-v1` (key confirmation с направлением/ролью),
`ME55-session-repair-root-v1` (HKDF), `ME55-session-repair-ad-v1` (repaired AD),
`ME55-session-commitment-v1` (односторонний hash внутреннего session_id).
Сам secret session_id для DHT адресации на wire не передаётся.

Несовместимый контракт: direct-message/6.0.0 без fallback. Нормальные legacy
DM/control/group-v2 ciphertext сохраняются, когда их прежний authentication
layout остаётся применим к той же активной сессии; repair не пытается decrypt
их новым SK. P07/P08 должны согласовать окончательную неопубликованную протокольную
линейку до выпуска; промежуточные v4/v5/v6 не объявляются стабильными релизами.

Файлы пакета: protocol/message и новый session_repair; crypto/ratchet receive-only
helper и новый repair KDF/confirmation helper; network behaviour/codec; storage
миграция/branch/repair/outbox; core receive/establishment/repair coordinator;
Tauri/webbridge outcome DTO, тесты и audit/план. Новые ключи владельца не нужны.

## Проверки

- Потеря первого hello/ACK, одновременные burst 20+20, перестановка пакетов,
  restart обоих клиентов и offline batch без перешифрования уже prepared wire.
- Потеря только ratchet blob, обе роли repair, одновременные Probe, смерть
  процесса до/после каждого commit и утрата Commit/Status/подтверждения.
- Валидная чужая подпись, старые nonce/generation/transcript, changed identity,
  изменённый AD, low-order DH, PQ downgrade и replay не меняют healthy state.
- Fault injection всех новых записей и COMMIT; квоты/expiry; branch не принимает
  новый DH header и не используется для send; групповые P05 atomic/ACK invariants.
- Full lib, TCP/e2e/relay, profile ownership, Windows GUI, Android ARM64, webbridge.
  Физическая приёмка и внешний аудит остаются P24/P22.
