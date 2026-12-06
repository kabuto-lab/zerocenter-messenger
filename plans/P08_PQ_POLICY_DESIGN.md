# P08: единая PQ policy и проверяемый suite сессии

Статус: пользователь явно разрешил весь этот пакет P08. Повторный gate для
перечисленного объёма не требуется; прогресс — COMPLETION_STATUS.md.

## Проблема и цель

Сейчас pq_mandatory проверяет fetched bundle и P06 repair, но обычный inbound
hello может не содержать ML-KEM ciphertext, обычный initiator допускает fallback
при ошибке encapsulation, а восстановленный RatchetState не хранит suite.
Нельзя считать прежний DR hybrid по наличию PQ key в кеше или по включению
настройки. Все DM, group control/content, offline/collision ветки должны
проходить одно правило перед передачей/принятием application content.

В этом пакете HybridX25519MlKem768 означает гибридный establishment, а не
постквантовый Double Ratchet: последующие DH-ratchet шаги остаются X25519.
Ed25519/Noise и group signatures также не становятся постквантовыми.

## Конфигурация и переход

- Default для новой линейки: pq_mandatory=true в общем Config для Windows,
  Android, CLI и webbridge. CLI сохраняет --pq-mandatory и получает явный
  --allow-classical, конфликтующий с ним. Отсутствующий сериализованный флаг
  означает новый default; явно сохранённое false остаётся явным optional.
- Optional разрешает classical только без обязательного требования/сохранённого
  PQ pin этого peer. Если предложен проверенный PQ key, ошибка encapsulation
  всегда завершает подготовку ошибкой, в том числе optional. Не допускается
  попытка второй, classical ветки после сбоя PQ.
- Изменение настройки не меняет метку старой сессии. Mandatory блокирует новые
  application sends/receives по Classical и Unknown. Immutable wire, созданный
  раньше без подтверждённого suite, не объявляется hybrid задним числом.
- Для известной Classical/Unknown сессии разрешён отдельный authenticated
  PolicyUpgrade через механизм repair ниже. Пока он не завершён, прежний DR
  сохраняется, новые plaintext intents ждут. BadAEAD/таймаут/старый hello сами
  по себе не дают права начать upgrade или reset.
- Старые prepared jobs Unknown/Classical в mandatory получают
  pq_policy_requires_resend с сохранением bytes/history/expiry. После перехода
  на hybrid автоматического перешифрования/повторной отправки не происходит.
  Старые receipt/dependency dedup могут подтверждать уже принятые bytes до
  policy gate, не расшифровывая новый content и не подменяя suite.

## Проверяемое состояние

Ввести EstablishmentSuite: Unknown / ClassicalX25519 / HybridX25519MlKem768.
Отсутствующее поле старых RatchetState/ReceiveOnlyChain/anchor/candidate читается
как Unknown. Общие crypto constructors без доказанного establishment дают
Unknown; core устанавливает suite только из успешно проверенного handshake.
Скачанный capability, pin, текущая настройка и наличие PQ private сами по себе
не являются доказательством suite.

У initiator Hybrid выставляется только после успешных encapsulation и hybrid
X3DH derivation. У responder — после valid ML-KEM decapsulation, hybrid X3DH и
успешного первого DR AEAD. Классическая ветка явно Classical. Receive-only
ветка наследует suite аутентифицированного losing bootstrap. DH-ratchet шаги и
перезапуски сохраняют его. Candidate/anchor/receipt устанавливаются с тем же
suite только в общей транзакции P06, RAM — после commit.

Schema v9: добавить DEK-encrypted suite metadata BLOB к prepared outbox и
mailbox_drops, отсутствие означает Unknown. Запись связывает suite со scope,
row id, recipient, SHA256 точных wire bytes, исходным expiry и mailbox slot;
перенос metadata между строками или подмена wire не повышают suite. Suite
в encrypted ratchet/branch/anchor/pending сохраняется под прежним DEK AEAD.
Подготовка ciphertext + DR + suite записи очереди атомарна, в том числе для
групп. Отдельный durable peer capability/hybrid watermark предотвращает откат
после установленной PQ capability/успешного hybrid; отсутствие или SQL error
не трактовать как разрешение downgrade. Existing PQ pin сохраняется.

Миграция не угадывает suite из старых заголовков, не заменяет identity/PeerId,
не перешифровывает прежние message ciphertext и не восстанавливает старые keys.
Исторические записи сохраняются; Unknown остаётся Unknown до нового доказанного
establishment. V9 migration/fence и последующие prepare/receive/repair записи
проверить fault injection по всем writes и deferred COMMIT.

## Единые пути проверки

Создать общий policy/validated-bundle helper и явные typed outcomes. Fetched
bundle, verified persisted cache и repair используют одну проверку ref/сроков,
capability presence/signature, suites, low-order X25519, OTPK, ML-KEM length/signature
и monotonic PQ pin. В crypto передаётся тот же проверенный snapshot, без смешения
с более старым in-memory PQ/OTPK кешем. Expired prekey по-прежнему требует refresh.

Проверить все места RatchetState creation/restore, offline prepare, group fanout,
обычный bootstrap, simultaneous-init loser, pending receives, stored branch,
repair candidate/activation, outbox transport и mailbox publish/receive. При
mandatory ни один запрещённый plaintext не сохраняется в history и ни один
application ciphertext не отправляется; control repair/status разрешён.
Сбой policy/crypto/DB не удаляет и не помечает consumed private OTPK и не продвигает здоровый DR. Резервирование served при выдаче bundle отдельно от consumed.

PQ ciphertext presence первого hello уже связана с P07 DR AD; suite выводится
из успешной криптографической ветки, а не из неподписанного заявления на wire.
Алгоритмы ML-KEM/X3DH/DR, текущие chain KDF, sealed v2 и домены envelope/AD v2
не изменяются. Если для enforcement потребуется поле suite на payload, оно
потребует отдельного явно описанного AD/layout, а не молчаливой правки этого
дизайна; базовое решение такого поля не требует.

## Authenticated policy upgrade и wire

В signed repair context v3 добавить cause: StateLoss / PolicyUpgrade и требование
Hybrid для PolicyUpgrade. Причина входит в новый canonical layout и signature
ME55-session-repair-v3; оба nonce, ids, old commitment, generation, expiry,
Offer/Challenge bundle и подтверждения P06 остаются обязательными. Transcript
включает новый подписанный context; root/confirmation/repair AD KDF P06 неизменны.

PolicyUpgrade инициируется только собственной mandatory policy для известного
не-Hybrid DR/anchor. Оба пира используют свежие PQ и X25519 contributions,
проверенные saved prekey operands P07, два nonce и key confirmation. Optional
контрагент может завершить hybrid upgrade; classical Commit при этой причине
недопустим у обеих сторон. Идентичный уже committed запрос только возвращает
receipt. Старый healthy DR не удаляется до успешной общей транзакции замены.
StateLoss сохраняет прежнее требование подлинной потери blob на инициирующей
стороне. Подписанный remote exchange ограничен существующим anchor/generation;
незнакомый peer или новый PeerId не наследует trust.

Переход линейки: direct-message/8.0.0 и session-repair/3.0.0 без negotiation
fallback; prekey/2.0.0 и envelope/DR AD v2 сохраняются (их layouts не меняются).
Старый repair v1/v2 не создаёт новой сессии. Его exact durable receipts и ранее
commit-sent кандидаты могут разрешаться только matching ACK/свежим nonce-bound
status с прежним hash/signature layout. Unknown/classical candidate после такого
подтверждения остаётся соответствующим suite: mandatory удерживает application
traffic до отдельного hybrid upgrade. Не удалять unresolved candidate по timeout.

## Наблюдаемость и объём

Delivery/Tauri/webbridge DTO должны различать pq_required, pq_encapsulation_failed,
pq_invalid_ciphertext, pq_session_upgrade_required, pq_policy_requires_resend и
awaiting_pq_upgrade_confirmation. Ошибки не превращать в успешный send или
бесконечный тихий generic retry. Полный пользовательский lifecycle — P17;
текущие APIs уже должны возвращать конкретный результат. Логи без plaintext,
private keys, shared secrets, SID и bearer tokens.

Файлы: core/config, node и общий policy helper; crypto/ratchet и receive-only
metadata; protocol/session_repair и bounded codec; storage/store, delivery,
group delivery и session recovery; entry/mobile/GUI/webbridge config/DTO при
необходимости общего default; tests; CRYPTO/INVARIANTS/THREAT_MODEL и планы.

## Матрица приёмки

- Mandatory/optional × fresh/cache/restart × inbound/outbound × OTPK/no OTPK.
- Valid/absent/stripped capability/PQ ciphertext, signed malformed EK,
  encapsulation/decapsulation failure: запрещённые ветки не отправляют и не
  принимают content, не меняют DR/history/OTPK/pin и дают typed outcome.
- Прежние Classical и Unknown в обоих режимах, смена настройки, immutable
  старые jobs и подтверждённый hybrid upgrade; suite никогда не переименовывается.
- P07 ротация обеих сторон/retained selectors; hybrid normal/repair/offline,
  collision receive-only и group fanout; restart и потеря ACK до/после commit.
- Valid-signature cause/nonce/suite tampering; replay старого Commit/Status,
  неизвестный peer, healthy BadAEAD; unresolved legacy candidates.
- Fault/migration/rollback bounds, реальные TCP DM/group/repair/relay,
  Windows GUI/webbridge, Android ARM64, strict Clippy относительно P21 и manifest.

Пакет не выпускает EXE/APK, не меняет production, не создаёт release signing
key и не заменяет P22/P24. Запросить разрешение на этот конкретный пакет до
изменения продуктовых crypto/wire/at-rest файлов.
