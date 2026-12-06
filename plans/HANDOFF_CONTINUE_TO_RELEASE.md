# Продолжение ME55 до устанавливаемого Windows и Android мессенджера

Промпт для передачи следующему ИИ. Точка передачи: 27 октября 2026 года, около 19:50, Europe/Moscow. Рабочая папка: `E:\__Qwen1\ME55`. Далее текст обращён непосредственно к исполнителю; его можно целиком передать в новую сессию с доступом к этому репозиторию.

## 1. Твоя задача и ожидаемый результат

Продолжай существующую разработку ME55 до фактически работающей устанавливаемой пары Windows EXE + Android ARM64 APK. Пользователь должен запустить приложение на компьютере, установить APK на телефон и обмениваться личными и групповыми сообщениями, включая предусмотренную офлайн-доставку и восстановление после перезапуска. Обе темы, Lumen и Orbit, должны работать в настоящем приложении с настоящими данными.

Главная очередь — `plans/COMPLETION_PROMPTS.md`. Главный журнал — `plans/COMPLETION_STATUS.md`. Продолжай с первого незавершённого этапа: сейчас это P15. P01–P14 уже завершены в зафиксированном объёме; заново их реализовывать не требуется. Порядок дальнейшей работы: P15 → P16 → P17 → P18 → P19 → P20 → P21 → P22 → P23 → P24 → P25. Зависимости и независимые работы указаны в исходной очереди.

Не ограничивайся планом, рассуждениями, аудитом или ответом «могу продолжить». Выполняй код, проверки, настоящие сборки, исправления и документацию. Доводи доступный результат до конкретных EXE/APK с известным происхождением. Если окончательный stable-выпуск упирается в устройство, постоянный ключ подписи, внешнее заключение или разрешение публикации, подготовь всё остальное, зафиксируй точную зависимость и предъяви пригодный тестовый кандидат с честным статусом.

Пользователь устал от длительной работы над протоколом без устанавливаемой пары. Сейчас приоритет — закончить уже согласованный Android-блок, свести UI с ядром и собрать проверяемые артефакты. Не начинай новое проектирование мессенджера, смену стека, новые платформы или большую реконструкцию криптографии без конкретной необходимости. Исправляй подтверждённые дефекты и закрывай критерии очереди.

14 закрытых этапов из 25 — это счётчик задач, а не 56% доказанной готовности продукта. Не выдавай такой процент за оценку оставшегося времени или надёжности.

## 2. Непереговорные инструкции пользователя

1. **Не открывать браузеры.** Не создавать, не обновлять и не переключать встроенные или внешние браузерные вкладки. Не запускать headless browser/Playwright под видом проверки без окна. Для просмотра давать ссылку и сообщать, что её можно просмотреть вручную. Допустимы CLI, исходниковые проверки, Node VM без браузера, HTTP/TCP/WS и проверки нативного приложения. Tauri-приложение и реальная Android Activity нужны для предусмотренных native/runtime испытаний; они не дают разрешения открывать отдельный браузер.
2. Windows-пути пользователю показывать как `E:\...` или `E:/...`, начиная с буквы диска. Не добавлять слеш перед буквой диска. Если Markdown искажает drive-letter ссылку, дать путь обычным текстом/кодом.
3. Сохранять имеющиеся изменения. Дерево сильно dirty, содержит важные untracked продуктовые файлы. Не делать `reset --hard`, `clean`, массовый `restore`, stash или замену всего дерева старым архивом.
4. Уже выданные разрешения действуют. Не спрашивать повторно разрешение на P11–P13 или P15–P16 и на каждый файл внутри согласованного пакета.
5. Для новых изменений crypto/wire/at-rest соблюдать реальный gate `ENTITY.md` и общего контракта. Обычные исправления UI, сборок и документации не превращать в отдельные согласования.
6. Не писать другим людям и не отправлять сообщения в соседние чаты без прямого поручения. Не создавать новые пользовательские чаты ради внутренних подзадач. При разрешённой делегации использовать её для независимых задач с явным владением файлами; не допускать одновременной правки одного crypto/storage участка несколькими исполнителями.
7. Не публиковать новый stable-релиз автоматически. Подготовка тестового кандидата разрешена очередью; публичная публикация требует уже имеющегося полномочия или отдельного окончательного решения владельца.
8. Не обещать скрытый мониторинг, автоматическое возвращение через 48 часов или фоновую работу ИИ без реально созданного и разрешённого механизма.
9. Краткие русскоязычные обновления по ходу работы: что установлено, что проверяется, какой следующий конкретный результат. Не оставлять пользователя без содержательного обновления дольше примерно минуты. Не заменять работу повторением плана.

## 3. Что прочитать в начале

Сначала прочитай этот документ полностью, затем актуальные файлы, а не всю историю диалогов подряд:

- `ENTITY.md` — рабочая конституция, особенно §6/§9 и правила SSH.
- `plans/COMPLETION_PROMPTS.md` — общий контракт и P15–P25 полностью.
- `plans/COMPLETION_STATUS.md` — актуальная таблица и последние записи P13/P15.
- `plans/P15_P16_ANDROID_RUNTIME_DESIGN.md` — **уже разрешённый** конкретный пакет.
- `plans/MASTER_PLAN.md`, `plans/APK_PLAN.md`, `plans/ANDROID.md` — сверить незакрытые условия.
- `audit/INVARIANTS.md`, `audit/CRYPTO.md`, `audit/THREAT_MODEL.md`, `audit/SELF_AUDIT.md` — перед затрагиванием соответствующих границ.
- `PRODUCT.md`, `DESIGN.md`, `prototypes/me55-3921/PRODUCT.md`, `DESIGN.md`, `AGENTS.md` — при UI-работе. Проверить существование и область действия локальных инструкций.
- `ops/bootstrap/OPERATIONS.md` и `target/completion-validation/P12/deployment-receipt.json` — только если нужна инфраструктура.

Исторические документы не все актуализированы. Например, корневой PRODUCT ещё упоминает direct-message/3.0.0 и отсутствие полного delivery API. **Текущий runtime — direct-message/8.0.0**, API и гарантия P13 уже расширены. Используй PRODUCT для канона продукта, а протокол/схему проверяй по коду и свежему журналу. P20 должен устранить такие расхождения.

Старые отметки «готово», скриншоты и майско-июньские проверки не заменяют октябрьские исходники и результаты. Читай старые сессии только для конкретно недостающего факта.

## 4. Проверенное состояние на момент передачи

Git HEAD: `6036ab936fef5f260ca5b0804da3a3a9df5416ee`. Он **не описывает** всю проверенную версию: поверх много tracked/untracked изменений. Не называй HEAD идентификатором финальной сборки.

P13 frozen source:

- canonical SHA256: `e124ef50abada828bbe124f9988def5c014de67eed1f5cd835aa8689aa8014b7`;
- 150 runtime/build/test файлов, 2 337 135 байт;
- `target/completion-validation/P13/source-manifest.json`;
- `target/completion-validation/P13/source-final.tar`.

При подготовке передачи все файлы из этого manifest были повторно проверены по SHA256: **расхождений не было**. После снимка появился только отдельный черновик P15, описанный ниже; он не входит в P13 и не участвует в его проверках.

Новый stable Windows EXE и новый stable Android APK **ещё не собраны**. Старые файлы в `release/Lumen-Orbit-2026-10-27/` включают старые пакеты 1–4, не содержат нынешние P02–P13 и несовместимы с новой линейкой протокола. Не предлагай их пользователю как результат текущей работы.

Последний просмотр `adb devices -l` при передаче показал пустой список. Проверенных физических Android сейчас нет. Отдельный adb daemon запущен обычной командой inventory; это не запущенный эмулятор. Cargo/rustc в этот момент уже не работали.

## 5. Уже выданные разрешения

Пользователь последовательно разрешил:

- Исполнять `COMPLETION_PROMPTS.md` с P01 до завершения, вести прогресс, браузер не открывать.
- P03 по `plans/P03_GROUP_DELIVERY_DESIGN.md`.
- P04 по `plans/P04_ONBOARDING_DESIGN.md`.
- P05 по `plans/P05_GROUP_RECOVERY_DESIGN.md`.
- P06 по `plans/P06_SESSION_RECOVERY_DESIGN.md`.
- P07 по `plans/P07_PREKEY_ROTATION_DESIGN.md`.
- P08 по `plans/P08_PQ_POLICY_DESIGN.md`.
- Создать bootstrap maintainer key; использовать принадлежащий ему домен этоии.рф; найти SSH-доступ в прежнем контексте `_EXP1` и создать резервный relay на Zomro.
- **Общий пакет P11 → P12 → P13** по `plans/P11_P13_MAILBOX_DESIGN.md`, включая mailbox/1.0.0, client schema10, keeper schema1 и проверенное развёртывание на 45.9.40.37/46.21.250.147 с безопасным откатом. Ответ был «делай». Пакет завершён.
- **Общий пакет P15–P16** по `plans/P15_P16_ANDROID_RUNTIME_DESIGN.md`. Последний прямой ответ: **«Разрешаю P15–P16 по дизайну»**. Разрешение включает один Android node для Activity/Service, application context, сохранение Keystore/профиля, честные состояния, уведомления и **до 10 минут фоновой синхронизации после ухода из экрана приложения**, затем catch-up при открытии. Wire и алгоритмы шифрования сохраняются.

Не переноси разрешение создать bootstrap key на новый постоянный APK signing identity: это разные ключи и разные последствия для обновлений. Не считай согласованную инфраструктуру разрешением менять чужие сервисы, DNS произвольных доменов или публиковать непроверенный релиз.

## 6. Краткая карта уже выполненных этапов

| Этап | Что уже сделано |
|---|---|
| P01 | Сверены требования, аудит M01–M37, исходная база, тулчейн и внешние условия. |
| P02 | Durable DM history/outbox/delivery states, атомарный recipient commit ACK, typed API, schema4. |
| P03 | Atomic group fanout/receive, общий DR/OTPK/history/receipt commit, cold 3-node/fault/restart; schema5. |
| P04 | Подписанный полный roster, founder/recipient binding, onboarding, epochs/tombstones, несовместимая wire-линейка. |
| P05 | Durable group dependency buffer, Applied/Deferred/Rejected, подписанный nonce recovery, schema6. |
| P06 | Receive-only collision branch, двухnonce repair с key confirmation, сохранение старой сессии до commit, schema7. |
| P07 | 8+1 фиксированных prekey generations, operands/selectors, atomic identity save, scheduler, schema8. В P13 исправлен путь сохранения signed return address. |
| P08 | Mandatory hybrid по умолчанию, реальная proven suite, запрет silent classical fallback, PolicyUpgrade, schema9. |
| P09 | Общие defaults, relay/listener/seed recovery и bounded retries; forced-circuit проверки. |
| P10 | Pinned owner key, подписанный HTTPS bootstrap, два реальных relay, проверенные лимиты и live restart/default circuit. |
| P11 | Immutable mailbox record/RPC/codec, encrypted jobs/migration schema10, append-only keeper index, bounded storage. |
| P12 | Opt-in keeper services, автоматические две verified replicas без false delivered, Linux build и реальное развёртывание обоих узлов. |
| P13 | Durable catch-up/cursor/fetch/ACK intents, общий application receive/dedup, legacy DHT cutover, 40 actual offline DM + group, controlled-clock 48h. |
| P14 | Private localhost webbridge: token, Origin, limits, bounded command lifetime, raw WS + Node VM checks. |
| P15 | Только начат. Есть непротестированный, неподключённый черновик coordinator. |
| P16–P25 | Открыты; конкретные критерии ниже и в исходной очереди. |

Статус VERIFIED относится к описанному коду и тестам. Он не означает физическую приёмку телефонов, внешний аудит или наличие финальных бинарников.

## 7. Точные доказательства P13

Каталог: `target/completion-validation/P13/`.

Пройдено:

1. `cargo test --lib --features webbridge --locked` — **374 passed**, 63.29 секунды runtime. Вместе с компиляцией шаг занял 102.03 секунды.
2. `cargo test --test two_node_e2e --test relay_recovery --test profile_ownership --locked` — **21 TCP +3 relay/seed +4 profile**, все passed; шаг 124.83 секунды.
3. `forty_bidirectional_offline_messages_and_group_onboarding_keys_payloads_catch_up_with_senders_stopped` — passed, **189.00 секунды**: 20 DM A→B, 20 B→A, sender выключен, группа/onboarding/SKD/payload/reply, оба keeper, restart, затем direct duplicate replay без дубля истории.
4. Остальные mailbox TCP — **5 passed, 1 operator-only ignored, 1 batch-filtered**, 70.28 секунды; включает single-message sender-off + оба client restart + recipient ACK и отсутствие false delivered.
5. `cargo check --features gui,webbridge --all-targets --locked` — passed, 44.10 секунды.
6. `cargo ndk -t arm64-v8a check --lib --features gui --locked` — passed, 43.86 секунды. Это **не APK** и не доказательство Android mobile_entry/runtime.
7. `cargo clippy --all-targets --features webbridge --locked` — exit0 с прежним долгом. После удаления нового type-complexity предупреждения выполнен `clippy-verified.log`: **17 lib /23 lib-test warnings**, новых receive/return-key замечаний нет. Это не строгий `-D warnings` pass.
8. `git diff --check` — passed перед финальной фиксацией P13.

Всего P13: **374 библиотечных, 30 сетевых и 4 profile проверки**. Не называй сумму 34 «сетевыми»: четыре из них — ownership/profile.

Основные логи:

- `lib-final.log`, `network-final.log`;
- `application-batch-reply-fix.log`;
- `mailbox-regression-final.log`;
- `windows-final.log`, `android-final.log`;
- `clippy-verified.log`;
- `validation-results.json`;
- `source-manifest.json`, `source-final.tar`.

Ранние `*-first`, `application-diagnostic.log`, `application-batch.log` содержат промежуточные ошибки. Они не актуальный итог. Не удаляй их и не пересказывай как незакрытый дефект без проверки финального исправления.

Не перезаписывай P11/P12/P13 frozen manifests и tar новыми исходниками. Для P15 и следующих этапов создавай новый каталог доказательств.

## 8. Текущие протоколы и обязательные инварианты

Проверить строки ещё раз в коде перед выпуском; на передаче:

- direct: `/ME55/direct-message/8.0.0`;
- session repair: `/ME55/session-repair/3.0.0`;
- prekey: `/ME55/prekey/2.0.0`;
- mailbox: `/ME55/mailbox/1.0.0`;
- group recovery: `/ME55/group-recovery/1.0.0`;
- client/messages schema: **10**;
- keeper schema: **1**;
- AEAD-at-rest framing version: **1**.

Сохраняй следующие свойства:

- Только фактический успешный application commit позволяет положительный recipient ACK.
- Local saved, keeper Stored, recipient committed и remote read — разные понятия. Remote read receipt не реализуется переименованием локального unread cursor.
- Retry уже подготовленного сообщения использует **те же wire/ciphertext**, прежний expiry и тот же record identity. Не шифровать старый intent ещё раз при транспортном retry.
- Persist advanced ratchet до отправки; не откатывать профиль/счётчики после отправки и не сбрасывать сессию по BadAEAD.
- Старый DR сохраняется до подтверждённого repair commit; actual establishment suite нельзя выводить из настройки, наличия PQ key или manifest.
- Mandatory hybrid default не имеет silent classical fallback. Unknown legacy suite остаётся Unknown до доказанного восстановления.
- Group authority/founder/recipient/epoch/tombstones и SignedPrekeyRef signatures/floors сохраняются.
- Ограничивать размеры, число задач, retained keys, retries и время хранения. Не заменять bounded queues бесконечными.
- Не логировать plaintext, DEK, private identity, repair confirmation keys, signing keys или bridge tokens. Старые debug/console plaintext места отдельно проверить в P22; наличие их в прежнем коде не делает их допустимыми для выпуска.
- Новый wire version/KDF/domain separator не вводится ради обычного refactor. Если требуется новая несовместимость — конкретный дизайн и предусмотренный gate.

## 9. Устройство mailbox после P13

Основные файлы:

- `src/protocol/mailbox.rs`, `mailbox_rpc.rs`, `mailbox_bytes.rs`, tests;
- `src/network/mailbox_codec.rs`, `src/network/behaviour.rs`;
- `src/storage/mailbox_v2.rs`, `mailbox_receive.rs`, `mailbox_receive_work.rs`, tests;
- `src/storage/keeper.rs`, `keeper_tests.rs`;
- `src/core/mailbox_v2.rs`, `src/core/mailbox_receive.rs`, `src/core/node.rs`;
- `tests/mailbox_keeper_e2e.rs`.

Immutable record подписывает publisher, связывает sender/recipient/drop_id/original wire/deadline. Record wire cap 256 KiB; RPC frame cap 512 KiB. Codec использует строгую length-prefix/CBOR/EOF проверку и shared semaphore16 для frame readers. `MailboxCodec` теперь не unit struct: использовать `MailboxCodec::default()`.

Keeper — отдельная `keeper.db`, долговечный DEK и стабильный PeerId. Put сохраняет record/index/StorageReceipt одной транзакцией; ответ выдаётся после commit. Индекс append-only с sequence, db_epoch и snapshot upper. ACK превращает payload в tombstone до исходного expiry; sender может получить signed recipient ACK через GetAck.

Client:

- `mailbox_jobs`, `mailbox_replicas`: exact-wire sender jobs и подписи разных trusted keeper.
- `mailbox_cursors`: encrypted cursor, keeper/recipient/epoch/after/upper binding.
- `mailbox_fetch`: durable pending/deferred fetch; identity **keeper + epoch + HMAC(record key + transport expiry)**. Sequence не является единственной идентичностью: keeper restore может повторить sequence.
- `mailbox_ack_intents`: durable recipient ACK для конкретного keeper/record/deadline; повтор после crash безопасен.
- Cursor продвигается в той же транзакции, что все задания страницы. Empty page не перепрыгивает неизвестный backlog. Epoch/sequence regression сохраняет старые pending records.
- P11/P12 резервировали предварительную пустую fetch table. P13 мигрирует только пустую старую форму. Неизвестная непустая предварительная таблица сохраняется с fail-closed отказом, не очищается.

Полученный record проходит тот же `process_incoming_dm`, что direct. Для sealed обязателен match фактически раскрытого sender и signed publisher. Общий receipt HMAC связывает обоих peers и canonical EncryptedPayload; P13 не создаёт отдельное пространство dedup.

`mailbox_ack_committed_fetch` требует реальный `dm_receipts` с **исходным envelope expiry**, а не произвольный SQL-флаг Applied. После этого ACK intent и удаление fetch выполняются одной транзакцией. При Deferred ACK нет, задание остаётся. При write/COMMIT failure задания и история восстанавливаются без раннего ACK.

Legacy DHT mailbox put/poll/provider callbacks из runtime удалены. Старые local tables/APIs оставлены для миграций и regression fixtures; не возвращай lossy DHT head как active transport.

Trusted keeper берётся из явной конфигурации или подписанных roles/дефолтов, не из неподписанного PEX. Обычный node без `--mailbox-keeper` не обещает durable storage.

Ограничения keeper: 128 MiB/16384 records global, 16 MiB recipient, 4 MiB publisher, 2 MiB pair, 64 requests/min peer +burst16, capped rate map. WAL guard 8 MiB, bounded expiry cleanup. Не снимай лимиты ради прохождения burst test.

### Важное исправление обратной офлайн-отправки

P13 batch обнаружил, что responder с уже существующей DR мог не иметь полного prekey bundle инициатора, поэтому требовал fetch от выключенного peer. Исправлено в `src/storage/prekey_rotation.rs`, `session_recovery.rs` и wrapper `process_incoming_dm`:

- После durable Applied/Deferred подписанный `x3dh_identity: SignedPrekeyRef` из hello сохраняется в encrypted `SessionAnchor.return_prekey` и прежний generation floor.
- Для старого JSON `serde(default)` даёт None.
- Это **reply address существующей проверенной DR**, не новый capability bundle и не доказательство PQ suite.
- Подпись, срок, generation/public reuse/floor проверяются. Для нового X3DH нужен прежний полный verified bundle.
- Store failure задерживает ACK; повтор уже записанного receipt восстанавливает return address без нового history/DR apply.
- Добавлены proof/restart/fault tests; сохранённые ratchet bytes и подготовленные ciphertext не меняются.

### Не повторить ложный timeout теста

Sender jobs имеют persisted exponential backoff 5…300 секунд и чередуют Put refresh/GetAck. Ранний single-message тест ждал 35 секунд и останавливался до очередного GetAck, хотя ACK уже лежал у keeper. Отдельный ACK budget расширен до 95 секунд. Batch budgets учитывают quota/backoff. Не обнуляй production backoff и не снимай лимиты, чтобы ускорить тест. Если тест снова падает, сначала установить, на какой SQL-state/phase и при каком next_attempt.

## 10. Живая инфраструктура и её границы

Оба узла уже развёрнуты и проверены. Не надо снова искать сервер в соседних сессиях.

| Свойство | Primary | Standby |
|---|---|---|
| SSH profile | `ssh lescov` | `ssh zomro` |
| IPv4 | `45.9.40.37` | `46.21.250.147` |
| TCP | `4001` | `4001` |
| PeerId | `12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9` | `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1` |
| Unit | `me55-bootstrap.service` | `me55-relay@standby.service` |
| Profile | `/var/lib/me55/.local/share/ME55/relay-server` | `/var/lib/me55-standby/ME55/relay-standby` |
| P12 backup | `/var/backups/me55/p12-20261027T150342Z.OGcPvT` | `/var/backups/me55/p12-20261027T150323Z.4Ozmdv` |

SSH key paths уже заданы локальными profiles; не печатай приватные ключи. Root-доступ использовался для unit/deployment; сами сервисы работают как непривилегированный `me55`.

Текущий **deployed P12** source hash:
`33a6df189b9b7b19650fbaef19d3cfdd62191caf9c23277082a170107c3a4059`.

Linux binary SHA256:
`33de1d7f9ce0b018ab232c86d3bd413ef61e7b2f5ae5c239c1bf8224a5c0fa1b`.

146 файлов/2 289 661 байт, locked release CLI build на WSL Ubuntu24.04, Rust1.98.1. Primary glibc2.39 совместима с build host. Binary: `target/completion-validation/P12/ME55-linux`, на VPS `/opt/me55/versions/<source-hash>/ME55`.

Service hardening: MemoryMax536870912, TasksMax128, LimitNOFILE4096, UMask0077, ProtectHome, ProtectSystem strict, NoNewPrivileges, restart on failure. Stable identity/DEK сохранены. Оба `--mailbox-keeper`, messages schema10, keeper schema1, active+boot-enabled на момент P12 acceptance. Исторические PID из receipt не считать текущим health check.

Live проверено: две distinct Stored receipts, sender transport выключен, SIGKILL обоих процессов, systemd restart и exact-wire List/Get — passed70.51s. Default forced-circuit DM с настоящим recipient ACK — passed26.10s. Это не физические 48 часов и не PC↔Android acceptance.

P13 client source не развёртывался на keeper без необходимости: API mailbox/1.0.0 совместим с P12. Не заменяй production бинарники при каждой клиентской правке.

### HTTPS bootstrap и ключ

URL: `https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json`, рядом `manifest.json.sig`. Это ASCII IDNA для этоии.рф. Другие me55.network/bootstrap.me55.network ранее были NXDOMAIN; не возвращай их без нового факта.

Публичный pinned Ed25519 anchor:
`bb3a2bf77ac4b9c797ca0d1db5d17c8deacb479a0de5b3e467ff94f50963977b`.

Manifest928B SHA256:
`6eb717aa4232b10795b6436f3981e40c0c1c85a4c7b382e458499222b17f7c03`.

Raw64B signature SHA256:
`3b2be1d2c9e8d7f169cb7f8f5b566369775b5fb7fe2b411c4d5ada3346d3468c`.

Две signed keeper roles, maxRecord262144, retention604800. Expiry опубликованной версии: **26.11.2026 12:46:42 UTC**. При продолжении после этой даты manifest надо штатно обновить, а не выключать проверку срока.

Приватный bootstrap signer хранится вне repo:
`C:\Users\a\.me55\maintainer\bootstrap-20261027-df7bf335\bootstrap-signing.key`.
Не читать/печатать его содержимое; использовать существующий `me55-tools sign` только при необходимости подписать конкретный подготовленный manifest. Ключ не загружался на VPS. Это **не APK keystore**.

Public provenance: `ops/bootstrap/maintainer-public.json` и `.sig`. Реально опубликованная pair сохранена в `ops/bootstrap/manifest.json`/`.sig`. Версионированная публикация: `/srv/me55-bootstrap/current`. Publication backup: `/var/backups/me55/manifest-p12-20261027T150800Z.sV1z0C`.

### Не допустить опасного rollback

Актуальные ops: `ops/bootstrap/install-keeper.sh`, `update-manifest.sh`, primary unit, relay template, OPERATIONS.

Успешное P12 развёртывание использовало installer SHA `1c98a562d0695174a2666fa12350b95bd18e45631231fe1ebea24e57e8b1df0a`. Rollback при нём не выполнялся. Впоследствии исправлен потенциально опасный rollback helper; **актуальный** installer SHA:
`6e56261ff5759f048071d0a06b6f05c6d3d5b4f8197786c1630ee4061f520c18`.

Новая логика восстанавливает unit/binary, **сохраняя текущую БД и identity**. Если schema advanced и старый binary несовместим, сервис остаётся stopped до совместимого roll-forward. Нельзя автоматически залить старый messages.db/identity поверх текущей личности: это откат ratchet counters и риск nonce/key reuse.

Старый helper остался в frozen tar/remote staging как историческое свидетельство. Не запускать его для нового rollout; сначала использовать актуальный helper из repo. Не удалять архивы ради косметической чистоты.

По SSH соблюдай правило проекта: **одна shell-команда/инвокация за сообщение, следующая после результата**. SCP uploads и зависимые deploy/health действия — последовательно. Не менять посторонние services, DNS, nginx или сертификаты.

## 11. P15 начат ровно в следующем состоянии

Создан файл **`src/core/runtime_owner.rs`**. Он:

- **не зарегистрирован** в `src/core/mod.rs`;
- **не компилировался и не тестировался**;
- ссылается на `runtime_owner_tests.rs`, которого **ещё нет**;
- не подключён к `mobile.rs`, JNI, Kotlin, Tauri или Keystore;
- не меняет поведение нынешнего приложения;
- не входит в P13 frozen snapshot.

Не считай P15 выполненным и не представляй этот файл как готовый coordinator.

Черновик содержит:

- `NodeCoordinator`, `RuntimePhase`, `RuntimeStatus`;
- `WorkerFactory` с node command receiver, GuiEvent sender и ready oneshot;
- bounded proxy commands32, per-node commands32/events64, broadcast256;
- watch snapshot lease owners, максимум64; token0 для Service, положительные tokens для видимых Activity;
- один worker JoinHandle, ожидание abort completion перед release/restart;
- Starting/Running/Stopping/Stopped/Failed, generation и явный acquire для нового старта после failure;
- drop unavailable commands вместо переноса команды в другую generation;
- observer события с признаком видимой Activity.

Сначала прочитай и проверь этот черновик. Его корректность не доказана описанием. Доработай API/ошибки/cleanup при необходимости. В частности, проверь конкурентные leases, start во время stop, закрытие всех handles, блокировку/ошибку observer, bounded command lifetime, завершение/panic worker, stale ready и отсутствие второго ProfileLock. Не создавай новый runtime на каждый onCreate.

В этой сессии **не создан** `runtime_owner_tests.rs`, не подключён Android context bridge, не изменены production Android entry/Service/Keystore/UI. Следующий шаг начинается именно здесь.

## 12. P15 как довести до приёмки

Реализуй уже согласованный `P15_P16_ANDROID_RUNTIME_DESIGN.md`.

### Process coordinator

- Один process-owned Tokio Runtime с явным владельцем; Tauri использует его handle.
- Activity и Service приобретают/освобождают независимые leases. Уход одного владельца не останавливает node другого.
- Один настоящий node/SQLite/ProfileLock; competing starts объединяются.
- Остановка завершается до нового старта. Старое завершение не меняет статус новой generation.
- Инициализация identity/DEK только после ProfileLock. Повреждённый существующий профиль не «чинить» созданием новой личности.
- Stable proxy UI не копит команды навсегда при Starting/Failed/Stopped; command send/reply имеют ограниченный срок и понятный результат.
- Process event consumer живёт независимо от Activity; UI resubscribe/snapshot не создаёт duplicate notification consumers.
- Закрытие/пересоздание UI не теряет durable pending и не оставляет бесконечные forwarder tasks/AppHandle cycles.

### JNI application context

- Добавь process bridge с JavaVM и GlobalRef **application context**, полученным через `getApplicationContext()`.
- Не держать Activity GlobalRef как вечный Context. Нельзя зависеть от живой Activity при cold Service restart.
- Service загружает существующую native library и может создать coordinator/node без запуска Tauri webview.
- `Context.getFilesDir()` должен возвращать прежний путь profile/default. Убрать опасную смену в `/data/local/tmp`/эвристику при реальном Android сбое контекста: ошибку нужно показать, не открыть другой профиль.
- Учесть JNI attach/detach, pending exceptions, local/global refs, Kotlin native signatures и ProGuard/R8 keep rules.

### Keystore

Файлы: `src/crypto/keyring.rs`, `src/mobile.rs`, будущий context module; не переписывай AES.

- Сохранить AES-256-GCM KEK, alias `ME55-dek-kek-{profile}` и существующий60B framing `iv||ct||tag`.
- При наличии wrapped blob и отсутствии alias — явный отказ до создания новой KEK.
- При существующей защищённой БД и отсутствии blob — явный отказ с сохранением файлов.
- Запись wrapped blob: приватный temp, write_all/sync_all, atomic rename; сохранить fingerprint gate.
- Не разрешать silent ephemeral fallback.
- Проверить create/reopen/wrap/unwrap, повреждение/недоступность ключа только на отдельном disposable профиле.
- Windows GUI keyring failure тоже должен быть видимым и понятным; не ограничиться записью в консоль, которой у GUI может не быть.

### Фактические файлы для изучения

- `src/mobile.rs`: сейчас runtime создаётся и забывается; bootstrap из Tauri setup hook; app-private path JNI через tao.
- `src/crypto/keyring.rs`: JNI backend зависит от tao Activity context; existing ensure_kek до чтения blob требует fail-closed проверки утраты alias.
- `src/gui/app.rs`: mpsc state, GuiEvent forwarder и round_trip. На передаче round_trip не имеет полного reply timeout.
- `src/gui/android_notify.rs`: Activity context и DM notification из UI forwarder; перенести process ownership, проверить lifecycle/privacy.
- `gen/android/app/src/main/java/network/me55/app/MainActivity.kt`.
- `gen/android/app/src/main/java/network/me55/app/ME55Service.kt`.
- `gen/android/app/src/main/AndroidManifest.xml`, `app/build.gradle.kts`, ProGuard rules.

Не теряй существующие корректные методы при переписывании: например, в ME55Service уже есть обе перегрузки `onTimeout`; проблема должна проверяться по текущему коду, не по устаревшему пересказу.

### Проверки P15

Сначала host tests coordinator: один worker на concurrent start, lease release, start/stop гонка, failure, повторный start, закрытый proxy, timeout, сохранение ProfileLock. Затем actual Android build с cfg(mobile), затем runtime на доступном emulator/device.

Сценарии: Activity recreation, Activity закрыта, Service повторно стартует, Service холодно восстанавливается после process death, два конкурирующих старта, startup failure, недоступный Keystore. В каждом случае либо ровно один настоящий node с прежней identity, либо понятный отказ. Notification сама по себе не доказывает node.

Если эмулятор/телефон отсутствует, закрывай весь доступный код/host/build объём и отмечай runtime отдельно. Не утверждай «Android lifecycle проверен» по cargo check.

## 13. P16 допустимый фон и уведомления

Согласован контракт: видимая Activity удерживает node; после ухода в фон Service получает **до10 минут** для ограниченного outbox/catch-up. Это не бессрочный приём. Повторный intent в фоне не продлевает бюджет. При timeout/budget Service освобождает владельца; без UI node останавливается. После открытия приложение восстанавливается из durable DB/cursors.

Действующие SDK на передаче: package `network.me55.app`, compileSdk36, minSdk24, targetSdk36. Проверь реальный merged manifest.

Официальные источники для повторной проверки требований, без открытия браузерного UI:

- https://developer.android.com/develop/background-work/services/fgs/timeout
- https://developer.android.com/develop/background-work/services/fgs/service-types

У dataSync на Android15+ есть общий лимит6ч/24ч и callback `onTimeout(int,int)`. Не объявляй dataSync вечным каналом и не выбирай phoneCall/mediaPlayback/remoteMessaging лишь для обхода ограничений. RemoteMessaging в документации описывает continuity между устройствами, а не универсальное разрешение любому messenger бесконечно работать.

Service startup/timeout/permission error не должны оставлять ложный Connected. Отдельно различать Running node, наличие сети/relay, наличие удалённого адресата и recipient commit. Обычный kill и force-stop — разные условия. Не добавлять BOOT_COMPLETED обход dataSync restrictions или бессрочный wake lock.

Уведомление:

- Один process consumer и корректный channel/permission path.
- Понятное starting/running/failed состояние persistent notification.
- Lock screen — общий текст; переписка не раскрывается вопреки настройкам.
- Immutable PendingIntent с проверенной DM/group целью открывает нужный разговор.
- Переход по уведомлению сохраняет текущий черновик, не подменяет другой чат запоздалым ответом.
- Denied POST_NOTIFICATIONS обрабатывается честно; отсутствие уведомления не называется успешным уведомлением.

Приёмка: screen-off, Doze, FGS timeout, отказ permissions, Wi-Fi↔мобильная сеть, process/Activity/Service recreation, возвращение в приложение. Эмулятор и реальные OEM телефоны фиксируются раздельно.

## 14. P17 синхронизация истории и UI

Продолжай shared `dist/` и реальные Tauri/webbridge APIs. Не подменять backend демоданными.

- Связать DM/group UI с устойчивыми history/outbox IDs и реальными delivery states.
- Реализовать **revision-based snapshot/resync**, обнаруживающий пропуск событий/ревизии. Одна подписка до snapshot и polling timer сами по себе не заменяют эту гарантию.
- Восстановление после overflow bounded event queue, reconnect/focus/Android resume.
- Cursor pagination групп и DM: одинаковые timestamps, устойчивый порядок, expiry, previews, unread cursors, aliases.
- Сохранность draft и scroll position при смене чата/пагинации/ошибке отправки.
- Защита от A→B→A: поздний ответ/error/status из A не меняет B.
- Retry не создаёт новый message; объяснима partial group delivery.
- Пустая группа до первого сообщения присутствует в списке.

Использовать backend/storage tests и Node VM/DOM fixtures без браузера. Фактическую визуальную/runtime приёмку проводить разрешёнными native/manual способами. Тесты должны ловить потерю revision/старые ответы, а не только повторять реализацию.

## 15. P18 точный канон Lumen и Orbit

Нужны **две темы одного compact UI**, не три разных продукта. Vector убрать/не возвращать.

Общее:

- Local JetBrains Mono с кириллицей и локально поставляемые официальные VK SVG; без CDN зависимости для шрифта/иконок.
- Верхняя строка: «Чаты», «Все», непрочитанные, плюс, поиск. Search раскрывается влево, освобождая место под ввод.
- Имя компактно над аватаром, время под ним; preview до3 строк, максимально полезный текст.
- Unread badge слева с небольшим заходом на аватар, сдержанный и читаемый.
- Нижние вкладки: Чаты/Группы/Контакты/Профиль. Статус отражает настоящий node/network state.
- Чередование строк **светлее зелёным / темнее зелёным** в обеих темах. Первая видимая строка светлее; section headers не сбивают порядок; filter/search пересчитывают последовательность. Selected/pressed сохраняют зелёную основу.

Lumen: светлая объёмная porcelain-тема, мягкое тактильное приподнятие, аккуратные тени/свет.

Orbit: почти чёрный прохладный насыщенный тёмно-зелёный/сине-зелёный фон, большое сдержанное diffused gradient light spot, мягкая глубина и лёгкая прозрачность header/tab bar. Последнее уточнение пользователя требует премиальный спокойный минимализм, хорошую читаемость и физичность через мягкий свет/тени; **не грубые старые embossed/inset кнопки**. Не возвращать плоский серый фон или агрессивный неоморфизм.

Проверить все настоящие экраны, sheets/modals, ID/QR, verification contact, loading/empty/error, 320/390/430/768/1280 ширины, 200% текст, клавиатуру, focus restore, screen-reader labels, touch targets, reduced motion и Android safe insets/keyboard. При frontend работе использовать применимые design skills, сохраняя утверждённый канон. Браузер не открывать.

Исходниковая/CSP/XSS проверка не называется визуальной приёмкой. Если ручной просмотр ещё нужен, дать ссылку и точный список непроверенного.

## 16. P19 один запуск и отсутствие скрытого VPN bypass

Важный ещё не исправленный участок:

- Root `start-me55-new-ui.bat` и `start-me55-gui-relay.bat` запускают target/release/ME55AGUI.exe с profile main.
- `PUB/PC/me55-launch.ps1` **автоматически добавляет /32 VPN bypass**, может поднимать права, запускает локальную копию ME55AGUI.exe и не обеспечивает полноценный reversible own-route lifecycle.
- `bats/gui.bat` использует profile alice/другой binary и старый hardcoded WebView2 путь `C:\Users\a3\...`.
- `bats/me55-public.bat` использует profile me/ещё один путь. Другие alice/bob/carol scripts могут быть тестовыми — инвентаризировать и явно отделить от поддерживаемых пользовательских launcher.

Ничего из этого нельзя автоматически «исправить» объединением/удалением реальных профилей. Определи один canonical artifact/config source и явный профиль для поддерживаемого запуска, обозначь старые копии. Убедись, что shortcuts не открывают разные личности без объяснения.

Default launch не меняет routes и следует системному VPN. Bypass только отдельный явный opt-in с объяснением, минимальной привилегией helper и очисткой **только собственных** маршрутов при exit/error. Не удалять пользовательские routes по одному совпадению prefix. Relay recovery должен работать без bypass.

Диагностика: source/build ID, artifact SHA/profile/protocol/schema, реальный node/relay state, pending count и последняя ошибка без содержимого сообщений и секретов. Проверить portable path с пробелами, отсутствие binary, отказ прав, VPN change. Не запускать unsafe legacy launcher ради теста.

## 17. P20 миграции и честная документация

Проверить полный поддерживаемый путь старых схем к10 на тестовых копиях: repeated startup, interruption, write/COMMIT failure, wrong DEK, corrupted identity, unsupported future schema/downgrade. Старая версия должна отказаться, а не перезаписать новую БД.

Не считать SQLite backup восстановимым переносом Android-профиля без доступной прежней Keystore KEK. Не советовать uninstall/delete profile как универсальную починку.

Актуализировать CRYPTO/INVARIANTS/THREAT_MODEL/SELF_AUDIT/README/планы/PRODUCT по коду. Разделить DM forward secrecy, group sender chains, sealed sender metadata и transport obfuscation. Исправить ложное обещание forward secrecy sender certificate. Описать retention, mandatory hybrid, несовместимость старых wire, Android10min background contract, key loss, verifying identity и отсутствие remote read receipt.

Каждый FIXED должен иметь актуальный тест и границу свойства. Не переводить реальный P0/P1 в «ограничение v1» ради закрытия плана.

## 18. P21 настоящие build gates

- Закрыть известный fmt/Clippy долг реальными обоснованными правками. Не выключать весь lint и не оставлять continue-on-error.
- Зафиксировать нужный тулчейн, features и locked зависимости.
- Unit/e2e/profile/fault/migration/forced relay/UI-security checks должны быть обязательными.
- Реально собирать Windows GUI и Android APK с gui feature; отдельно CLI и webbridge.
- `cfg(mobile)` в настоящем Android build обязателен. Plain cargo ndk check может не включить `src/mobile.rs`; это не проверка нового mobile entry.
- Убедиться, что Tauri embedded dist действительно соответствует последнему HTML/CSS/JS, а не старому release cache.
- Разделить unsigned PR jobs и protected signing. Stable signing job должна падать при отсутствии требуемого ключа/сертификата; нынешний Gradle graceful unsigned fallback нельзя выдавать за release gate.
- Встроить диагностический source ID или надёжно связать его с manifest полного снимка. Не называть dirty HEAD точным происхождением.
- Не заявлять byte-for-byte reproducibility без сравнения артефактов; заявить проверяемое происхождение, если доказано только оно.

Baseline P13 Clippy:17 lib/23 lib-test warnings. В частности, cfg(mobile) check-cfg, историческое имя crate, docs, scramble enum/type/style, conversions. Не меняй crypto semantics ради lint. План P21 позволяет согласованное форматирование всего продукта; до этого не размазывай косметический diff без необходимости.

## 19. P22 безопасность и внешний аудит

Зафиксировать candidate source snapshot и пройти все37 M, обязательные F/WP остатки, Android M0–M6. Повторить исходные воспроизведения и новые границы: nonce/persist, AEAD failure, forged receipt, authority/epoch/replay, repair/PQ downgrade, prekey rotation, DEK/Keystore, mailbox quotas/abuse, bridge token/Origin, UI XSS/CSP и launcher privacy.

На подтверждённый дефект — конкретный воспроизводимый пример и regression test; затем исправление и зависимые проверки. Не оставлять открытые P0/P1 или обязательные P2 незаметно.

Внутренняя проверка, даже несколькими ИИ, **не заменяет независимый внешний аудит**, который записан обязательным в ROADMAP. Подготовь audit pack без секретов. Не отправляй его третьим лицам без поручения. При ожидании заключения отдельно фиксировать внутренний pass и external-review dependency. Изменить обязательность внешнего аудита может только явное решение владельца.

## 20. P23 EXE и APK из одного снимка

После внутренних проверок собрать реальную устанавливаемую пару из одного полного снимка с текущими группами, UI и Android coordinator. Если внешний аудит ожидается, допустим честно помеченный тестовый кандидат; это не stable.

Постоянный Android release signing key/certificate **пока не подтверждён**. Старый APK имел `CN=ME55 Throwaway`; успешный apksigner не превращает throwaway в постоянный релизный ключ. Bootstrap signer не подходит для APK. Проверить continuity с установленной версией. Не генерировать новый постоянный signing identity молча, если это ломает upgrade существующего package.

Windows Authenticode: ранее отсутствовал; не выдумывать подпись. Для APK зафиксировать certificate fingerprint и v2/v3 verification. Проверить package, ABI, ELF16K alignment, min/targetSdk, versionName/versionCode. Согласованно повысить версии перед candidate build.

Candidate package должен содержать:

- фактический Windows GUI EXE и Android ARM64 APK;
- manifest с SHA256 каждого файла и полным source snapshot ID;
- Rust/NDK/JDK/Gradle/Tauri toolchain versions, features, lockfile hash;
- действующие wire/schema versions;
- signing certificate/status и результаты проверок;
- поддерживаемый launcher, инструкции установки/обновления, ограничения Android/retention;
- локальные fonts/icons и их лицензии;
- предыдущий кандидат отдельно, без перезаписи пользовательских профилей.

Реальная fresh install и upgrade проверяются на тестовых профилях с сохранением identity/history/pending. В отсутствие постоянной подписи тестовую сборку можно подготовить и честно обозначить; полный stable P23 остаётся незакрытым.

Не надо ждать внешнего заключения/двух телефонов, чтобы впервые собрать доступный тестовый EXE/APK после готовности исходников. Но нельзя выдавать его за принятый стабильный выпуск.

## 21. P24 реальные устройства и время

Нужны точные хеши кандидата, Windows на отдельной сети/NAT и минимум два физических Android: агрессивный OEM background management и актуальная ОС с FGS-ограничениями.

Сценарии:

- Первый DM в обе стороны,100 пронумерованных сообщений.
- Холодная группа минимум из3 участников, add/remove/re-add, SKD/epoch, partial delivery.
- Offline burst, reorder/duplicates, sender выключен.
- Restart clients/relay/keeper, process/Activity/Service recreation.
- Wi-Fi↔mobile, VPN switch без неразрешённого bypass, forced relay без direct/mDNS shortcuts.
- Screen-off, Doze, timeout, denied notifications, возврат в UI.
- Fresh install/upgrade, длинная история, aliases/unread/drafts, QR, экранная клавиатура, две темы и доступность.
- **Реальные48 часов offline**, sender выключен, keeper restart, в пределах исходного retention. Controlled clock тест P13 это не заменяет.

У каждой проверки: device/OS/network, hashes, scenario, outcome и evidence. Если оборудования нет, точно обозначить ожидающий внешний ресурс и продолжать независимую подготовку. Не притворяться, что WSL/TCP/emulator заменили реальные телефоны.

После любого исправления пересобрать candidate и повторить затронутые gates; финальный smoke должен идти на окончательных binary hashes.

## 22. P25 выпуск и определение завершения

Завершение — не запись25 промптов и не процент.

Полная стабильная первая версия считается завершённой, когда:

1. Все обязательные M/F/WP/Android требования сведены с реализацией и свежими проверками.
2. Нет открытых обязательных дефектов безопасности/сохранности данных.
3. EXE/APK собраны из зафиксированного snapshot и соответствуют проверенным assets.
4. Подписи/continuity известны и приняты, hash manifest приложен.
5. Реальная матрица P24 выполнена на этих hashes, включая48h.
6. Внешний аудит получен и обязательные находки устранены либо владелец явно изменил это условие с сохранением записи.
7. Документация установки/обновления/диагностики и ops актуальна.
8. Публикация выполнена только в разрешённый канал и проверена скачиванием/hash/signature; если разрешения пока нет — готов весь пакет, требуется только окончательное решение.

Если остались внешние условия, финальная формулировка: «Тестовый кандидат подготовлен; стабильный выпуск не завершён», затем точный список ожидающего. Не останавливать доступную разработку из-за отсутствия внешнего условия, но и не закрывать его фиктивно.

## 23. Рабочие команды и окружение

PowerShell, cwd `E:\__Qwen1\ME55`. На хосте уже есть Rust/Cargo1.96.0, cargo-ndk4.1.2, tauri-cli2.11.2, Android targets/NDK27.2.12479018. Проверить versions при необходимости; не переустанавливать всё по старой инструкции.

Перед тяжёлыми Cargo командами:

```powershell
$env:CARGO_INCREMENTAL = '0'
```

Основные проверки после связанного существенного изменения:

```powershell
cargo test --lib --features webbridge --locked
cargo test --test two_node_e2e --test relay_recovery --test profile_ownership --locked
cargo test --test mailbox_keeper_e2e --locked
cargo check --features gui,webbridge --all-targets --locked
cargo clippy --all-targets --features webbridge --locked
```

После P21 дополнительно обязательны strict fmt/Clippy gates и настоящие сборки. Не повторять весь дорогой набор после текста/одной косметической правки без причины; проверять затронутую границу, затем общий набор на завершённый связанный пакет.

Android:

```powershell
$env:ANDROID_HOME = 'C:\Users\a\AppData\Local\Android\Sdk'
$env:ANDROID_NDK_HOME = 'C:\Users\a\AppData\Local\Android\Sdk\ndk\27.2.12479018'
$env:JAVA_HOME = 'C:\Program Files\AndroidStudio\jbr'
cargo ndk -t arm64-v8a check --lib --features gui --locked
cargo tauri android build --apk --target aarch64 --features gui
```

Tauri CLI2.11 Android build по умолчанию release; проверить `--help`, не добавлять несуществующий `--release`. Debug задаётся отдельно. Gradle signing поведение описано в `plans/ANDROID_SIGNING.md`; прочитай реальные настройки, не выводи keystore.properties в чат.

Windows GUI build как отправная точка:

```powershell
cargo build --release --features gui --bin ME55AGUI --locked
```

Проверь актуальные `[[bin]]`, Tauri config и supported packaging перед выпуском. Не запускай старый автоматически обходящий VPN launcher ради smoke.

Python для служебных скриптов:
`C:\Users\a\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe`.

Node:
`C:\Program Files\nodejs\node.exe`.

ADB:
`C:\Users\a\AppData\Local\Android\Sdk\platform-tools\adb.exe`.

Шрифты/иконки и UI syntax/security проверять исходниками и Node VM. Браузер не запускать.

## 24. Дисциплина изменений и сохранения доказательств

- Сначала `git status --short` и целевые `rg`/`rg --files`/чтения. Не читать всю огромную историю вместо конкретного кода.
- Независимые read/check команды можно объединять/выполнять параллельно, но зависимые изменения, approvals, SSH и deployments — последовательно.
- Если работаешь несколькими агентами в рамках разрешённых правил, явно назначить файлы/ответственность и запретить откат чужих изменений. Делегация — инструмент ускорения, не отдельная обязательная стадия для каждого исправления.
- Не печатать большие бинарники/base64, приватные key blobs, passwords, identity.json или production переписку.
- Многострочный код/описания передавать безопасным файлом/structured argument. Не подставлять JSON как shell escaping; PowerShell `$()`/backticks могут исполниться.
- Сохранять exit code сразу после команды до Get-Content/другой команды. Иначе легко получить ложный успех.
- Python использовать UTF-8 явно: Windows default encoding может быть CP1251.
- Не переиспользовать `$HOME`, `$home`, `$CODEX_HOME` как служебные переменные.
- При filesystem destructive action на Windows сначала проверить абсолютную разрешённую цель; не собирать Remove/cmd строки из непроверенного вывода. Обычно удаления вообще не нужны.
- При helper Start-Process использовать Hidden, если не требуется видимое нативное приложение пользователю.
- Перед P21 форматировать только затронутые новые Rust модули через `rustfmt --edition 2021 --config skip_children=true ...`, не весь node/store tree автоматически.
- Вести stage-specific logs/manifests в `target/completion-validation/P15/`, P16 и далее; итог в `plans/COMPLETION_STATUS.md`.
- Для следующего полного candidate snapshot включить **все реально влияющие источники**, в том числе Kotlin/manifest/Gradle из `gen/android`, launcher/packaging и runtime assets. Прежний P13 snapshot не включает generated Android tree, потому что на этом этапе он не менялся. Для APK P15–P23 такая граница уже недостаточна.
- Исключать secrets, local profiles, caches и build outputs. Фиксировать separately публичные ops manifest/signature и production binary source.
- Не менять прошлый frozen snapshot после нового кода: сохранять новый ID и соответствующие проверки.

## 25. Первые конкретные действия после принятия промпта

1. Подтверди коротко, что продолжаешь с P15 и не открываешь браузер; не пересказывай весь этот документ пользователю.
2. Прочитай текущие instructions/status/design и проверь dirty tree. Если после передачи появились изменения, сохранить их и разобраться только в затронутом участке.
3. Прочитай `runtime_owner.rs`, создай отсутствующие tests, подключи модуль и доведи host coordinator tests. Не запрашивай повторный gate P15–P16.
4. Подключи процессный runtime/Application context/Service к настоящему node, сохраняя profile path и KeyStore identity. Добавь bounded UI command lifetime и единый event/notification consumer.
5. Реализуй10min background contract, privacy и navigation notifications, проверь actual Android cfg(mobile)/Gradle build, затем доступный runtime.
6. Зафиксируй P15/P16 по фактически выполненным критериям; runtime/hardware ожидания не прятать в VERIFIED без оговорённого раздельного учёта.
7. Закрой P17–P21, собери пригодную для испытаний EXE/APK пару и manifest. Продолжай P22–P25 по условиям, не прекращая доступную работу из-за внешнего ожидания.
8. В финальном результате дай точные пути EXE/APK, SHA256, статус подписи, что проверено на этих файлах и что действительно осталось. Не предлагай старые артефакты и не объявляй проект завершённым по числу закрытых строк.

Начинай работу. Основной ориентир — надёжная устанавливаемая пара и доказанная сохранность данных, с минимальным количеством лишних согласований и без новых кругов абстрактного проектирования.
