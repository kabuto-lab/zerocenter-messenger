# P07: полная ротация подписанного prekey

Статус: пакет явно разрешён пользователем по ENTITY.md §9 и общему контракту
COMPLETION_PROMPTS.md. Разрешение относится ко всему описанному пакету P07;
P08 policy/cutover остаётся отдельным gate. Прогресс — COMPLETION_STATUS.md.

## Что исправляется

F31b имеет две независимые оси: responder выбирает собственный прежний ключ,
а DH2 использует именно public operand инициатора на момент подготовки hello,
не его более свежий cached prekey. Sealed sender тоже должен расшифровываться
после ротации. Старый WP-K-SPEC с одним previous и trial только в bootstrap
недостаточен для нескольких ротаций, sealed и P06 repair.

## Сроки и ограничения

- Общая максимальная поддерживаемая жизнь envelope — 7 суток от исходного
  timestamp, без продления при retry. Это предел обработки ключей и сообщений,
  не обещание семисуточной доступности keeper: реальная retention/48-часовая
  доставка остаётся P12/P13/P24.
- Новый prekey имеет фиксированные issued_at и send_until=issued_at+7 суток.
  Подготовка нового hello/seal после send_until требует свежего signed bundle.
  Уже prepared ciphertext остаётся неизменным до своего первоначального expiry.
- Старый secret хранится до accept_until=send_until+7 суток. Поэтому даже пакет,
  подготовленный в последнюю разрешённую секунду использования ключа, имеет
  полный допустимый срок доставки. Ранняя ручная ротация не уменьшает этот срок.
- Scheduler — каждые 7 суток; после пропуска нескольких периодов создаётся один
  новый ключ. Не создаются фиктивные промежуточные поколения. Не более 8 retained
  старых ключей плюс current. Дополнительная ручная ротация при заполненном
  кольце отклоняется до освобождения места, без удаления ещё допустимого ключа.
- Удаление по фиксированному accept_until, zeroization при drop; нет бессрочного
  архива и продления grace через загрузку/retry. Времена и поколения проверяются,
  backward clock не уменьшает поколение и не переписывает старые сроки.

## Identity и атомарная запись

В identity.json добавить версионированное ограниченное кольцо SignedPrekey
(generation, issued_at, send_until, accept_until, secret/public/signature).
Ed25519 identity/PeerId и ML-KEM identity key не заменять. Перенести имеющиеся
current/previous без создания новой личности; старым записям без времён один раз
назначить фиксированный migration grace в 7 суток. Проверять matching secret/pub,
подписи, дубли поколений, пределы кольца; malformed identity не регенерировать.

Ротация создаёт candidate Identity, сохраняет целиком через существующий
atomic-write/flush/replace под ProfileLock и только после успеха меняет RAM.
Ошибка записи сохраняет прежнее состояние; crash оставляет прежнюю или новую
валидную полную identity. Scheduler включается последним, после всех receive paths.

## Wire, cache и подбор ключа

PrekeyResponse v2 несёт подписанные generation/issued_at/send_until вместе с
public, OTPK/PQ и capability. Новый canonical domain ME55-prekey-cap-v2 включает
все эти поля с LP переменными полями. Базовый ME55-prekey-v1 над public может
сохраняться: его layout не меняется; security decisions о generation/expiry
опираются только на новую подпись capability. Schema v8 хранит verified metadata
и монотонный cache watermark. Старый cache без v2 proof обновляется перед новой
подготовкой; существующий DR не объявляется потерянным и не сбрасывается.

FirstMessageHello/EncryptedPayload несут обе стороны establishment: подписанный
public operand инициатора и locator responder prekey (generation+public+сроки).
Responder выбирает соответствующий ещё допустимый собственный secret. Нет
подмены operand свежим cache и нет reset по неудачному decrypt. Эти hello metadata
связать с первым DR AEAD через ME55-x3dh-hello-ad-v2. Общий ME55-dm-ad-v2 связывает исходные timestamp/expiry, kind и sealed selector, включая deniable режим; обычные DR/X3DH chain KDF
не изменять. Невалидные/low-order public inputs отклоняются до принятия.

Sealed envelope v2 имеет locator ключа получателя, нужный до unseal. Новый
ME55-sealed-sender-v2 KDF salt и AD связывают recipient и locator. Подписи новых
envelope используют ME55-dm-v2 / ME55-sealed-dm-v2 с однозначным LP layout,
включая version, selector и payload. Выбор ключа ограничен собственным кольцом;
чужое поколение/истёкший selector не запускает новую сессию.

Переход: /ME55/direct-message/7.0.0, /ME55/prekey/2.0.0,
/ME55/session-repair/2.0.0, без negotiation fallback. Repair v2 подписывает новый
bundle под ME55-session-repair-v2. Repair root/confirmation/AD KDF P06 сохраняются:
их layouts не меняются, новый transcript уже включает v2 metadata. Offer/Challenge
используют собственный ключ, указанный в сохранённом Offer, даже если scheduler
успел ротировать current до Challenge/Commit.

Legacy prepared bytes не перешифровывать. V1 envelope допускается только для
durable dedup и неизменившейся активной сессии с прежним authentication layout;
для старого sealed v1 разрешён ограниченный unseal по допустимым собственным
retained keys. Legacy неподтверждённые hello без необходимого operand/locator
получают protocol_upgrade_requires_resend с сохранением history/bytes/TTL.
Старые схемы подписи не проверяют новые поля: v1/v2 явно разделены. Определённые
исходы expired_prekey/unknown_prekey_generation/awaiting_fresh_prekey передаются
через текущие outcome DTO; UI оформление — P17. Дениабельный режим не ослабляет
AEAD binding first hello. Полная PQ policy/cutover — отдельный P08 gate.

## Файлы и проверки

Объём: core/identity + новый prekey lifecycle helper, core/node и repair,
protocol/message, network/behaviour/prekey codec, crypto/sealed и hello AD helper,
storage cache/schema/outbox, entry/mobile при необходимости единого старта,
Tauri/webbridge DTO, тесты, CRYPTO/INVARIANTS/THREAT_MODEL и планы.

Матрица: обе оси ротации по отдельности и одновременно; delayed first/sealed
на send_until/accept_until; минимум три пропущенных периода; ранняя ручная
ротация и заполнение кольца; offline sender, immutable retry, пустой OTPK pool;
repair между Offer и Commit при ротации; stale cache, неверный gen/public/sig,
просроченный/future envelope, low-order DH и подменённый selector/AD; legacy queue
и active ciphertext. Fault/kill до и после atomic replace и schema commit.

Финально: lib + real TCP/group/relay/profile, Windows GUI/webbridge, Android ARM64,
strict Clippy относительно зарегистрированного долга P21, source manifest.
Физические устройства и внешний аудит остаются P24/P22. Этот пакет не выпускает
EXE/APK, не меняет production и не создаёт новых ключей владельца.
