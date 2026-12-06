# Архитектурный brief: настоящий HTTPS carrier для ME55

Срез исходников: 28.10.2026. Это архитектурный анализ и программа реализации,
а не заявление о готовом WSS. См. `SOURCE_SNAPSHOT.json` для хешей и
`05_SOURCE_MAP.md` для точек входа. Сетевая инфраструктура описана по сохранённым
ops/evidence; её состояние сегодня не проверялось SSH/deployment-командами.

## 1. Главный вывод и переработка исходной идеи

Рекомендуемый первый выпуск — **WebSocket поверх настоящего TLS до своего ingress**,
далее существующий libp2p Noise/Yamux, relay и прикладные сообщения ME55.
Серверный ingress — обычный reverse proxy перед WS-listener существующего relay,
а не новый messaging backend и не универсальный TCP/CONNECT proxy.

Нужно решить четыре разных задачи: корректный carrier, запрет утечки на другие
transports, подписанное обнаружение допустимых ingress и эксплуатация двух узлов.
Без второго и третьего пунктов галочка «HTTPS» не гарантирует HTTPS даже первому dial.
Пятый самостоятельный вопрос — сетевой fingerprint; стандартный rustls/WSS
не обязан выглядеть как Chrome, а одинаковый ClientHello не доказывает неотличимость.

В исходном задании исправлено:

| Было | Почему недостаточно | Принято |
|---|---|---|
| TLS 1.3 + желательно uTLS | Две разные стоимости/гарантии; Go uTLS не drop-in в Rust Android | WSS обязателен; fingerprint измеряется, browser clone не обещается |
| WS или H2 | Это разные handshakes/ALPN и реализации | RFC6455 HTTP/1.1; H2/8441 вне первого выпуска |
| Добавить transport | Авто-discovery и circuit dials могут обходить выбор | Enforced policy на всём egress и admission |
| Fallback без маскировки | Молча раскрывает протокол на блокируемой сети | Только явный legacy/compat режим, strict не откатывается |
| Собственный bridge | Риск создать open proxy и второй identity/DB owner | Nginx TLS/HTTP, тот же WS-enabled relay process |
| Scramble не работает в relay | Смешивает inner circuit stream и внешнее соединение с relay | Раздельно описаны hop transport и end-to-end circuit |
| Скрытый URL / общий ключ | URL из публичного manifest известен проверяющему | Noise-auth + quotas; active-probe resistance не заявляется |
| Просто сделать client build | Не охватывает Android lifecycle, ingress, DNS, release flags | Отдельные HC08/HC13/HC14/HC15 |
| Старый handoff как состояние | Файлы уже изменены поздней сессией | Новый baseline по коду, не восстановление старого черновика |

## 2. Карта системы: слои и владельцы состояния

```text
dist/app.js (локальный UI Lumen/Orbit)
    │ Tauri invoke/event; опционально localhost authenticated webbridge
    ▼
src/gui/app.rs / src/webbridge.rs
    │ NodeCommand + oneshot; GuiEvent + snapshot/revision
    ▼
Android: process NodeCoordinator ← Activity lease + Service lease
Desktop: entry.rs создаёт node и каналы напрямую
    ▼
P2PNode: один владелец identity/ProfileLock, swarm и application processing
    ├─ OUT: intent → X3DH/PQ policy/DR or group encryption → durable exact wire
    ├─ IN: verify sender/session/AEAD → atomic DR+history/group+receipt commit → ACK
    ├─ SQLite MessageStore/keeper store под существующим DEK
    └─ Swarm behaviours: prekey / DM / repair / group recovery / mailbox
          └─ multiplexed substreams: Yamux
                └─ authenticated secure stream: Noise XX + expected PeerId
                      ├─ direct TCP + optional Scramble
                      ├─ proposed: TLS/WSS TCP carrier
                      └─ circuit transport over an authenticated relay connection
```

E2E не является просто ещё одним byte-layer после storage. Подготовка и durable
receive являются ветвями application state machine; transport доставляет их
неизменяемые байты. Ни nginx, ни carrier не получают ratchet/group keys/DEK.

`NodeCoordinator` существует сейчас, зарегистрирован в `core/mod.rs`, имеет host
tests. `android_ctx.rs`, `NodeRuntime.kt`, Service leases и 10-минутный бюджет уже
написаны. Последний раздел COMPLETION_STATUS сообщает 382 library tests и P15
EXE/APK candidates; в этой задаче тесты заново не запускались. Заголовок журнала
и HANDOFF местами отстают. P17 имеет частичный revision resync; это не законченный UI.

Наблюдаемая дополнительная несовместимость handoff: текущий `mobile.rs` выбирает
профиль `main`, прежний дизайн описывал `default`. Это не повод тихо переключать
профиль или удалять старый: HC00/HC08 фиксируют текущую схему и отдельную проблему
преемственности, transport не вправе создавать новый профиль для успешного теста.

## 3. Текущий wire path по исходникам

`P2PNode::start`, `src/core/node.rs:417` и далее:

1. Windows: `RecoverableTcp` с port reuse и однократным retry AddrInUse на новом
   source port до передачи upgrade bytes. Остальные платформы: tokio TCP.
2. `.and_then(...)` выбирает `MaybeScrambled::Plain` или `scramble_handshake`.
3. `.upgrade(V1Lazy).authenticate(noise::Config::new(kp))`.
4. `.multiplex(yamux::Config::default())` → `(PeerId, StreamMuxerBox)`.
5. DNS wrapper; Android использует явный `ResolverConfig::cloudflare()`.
6. `with_relay_client(Noise,Yamux)` добавляет circuit transport.
7. `Behaviour`, idle timeout 24 часа, raw listener `/ip4/0.0.0.0/tcp/<port>`.
8. `load_bootstrap_seeds`, maintain relay reservations и seed retries.

На проводе обычный direct path:

```text
TCP → [Scramble handshake/framing if obfs_key] → multistream/Noise → Yamux → ME55 RPC
```

Нет включённых libp2p `websocket` или `tls` features. QUIC выключен. Cargo.lock
фиксирует libp2p **0.53.2**, core **0.41.3**, multiaddr **0.18.2**.
`tokio-tungstenite 0.24.0` используется optional `webbridge`: это локальный IPC,
**не** сетевой транспорт swarm. Обёртывание webbridge в nginx не решает задачу и
создаёт удалённую поверхность управления личным node.

### Прямой и relay-пути нельзя смешивать

```text
A --outer authenticated connection--> R <--outer authenticated connection-- B
A ========== inner Noise/Yamux circuit through R ========================== B
```

Scramble стоит на **raw TCP transport**. Если A→R или B→R использует эту ветвь,
он действует уже на внешнем hop при одинаковом obfs_key у соответствующих узлов.
Отдельный inner circuit stream не проходит заново через raw TCP wrapper. Поэтому
фраза ROADMAP «obfs работает только после DCUtR» неполна. С общим obfs_key только
у A/B обычный публичный R без этого ключа вообще не обязан принять scrambled hop.
Для WSS строгая гарантия относится к локальному внешнему hop A→R и B→R; о сети
другого legacy клиента нельзя заявить такую же гарантию без его обновления.

### Прикладной wire сохраняется

| Компонент | Реальная версия сейчас | Что остаётся |
|---|---|---|
| DM | `/ME55/direct-message/8.0.0` | Applied/Deferred/Rejected, commit ACK |
| Prekey | `/ME55/prekey/2.0.0` | подписанные bundle/operands/PQ capability |
| Session repair | `/ME55/session-repair/3.0.0` | два nonce, key confirmation, no reset on BadAEAD |
| Group recovery | `/ME55/group-recovery/1.0.0` | подписи, epochs, nonce, bounded dependencies |
| Mailbox | `/ME55/mailbox/1.0.0` | immutable record/receipt/index/recipient ACK |
| Discovery | `/ME55/kad/1.0.0`, Identify | кандидаты адресов, не доверие keeper |
| Storage | client schema10 / keeper schema1 по предыдущему ledger | без transport-driven migration |

Сам по себе новый transport не требует bump DM до v9: payload/AD/подписи/codec
не меняются. Это отдельная capability/address-линейка. При реальном изменении
прикладных байтов нельзя «сохранить номер для совместимости»; здесь таких изменений
не требуется и пакет их не предусматривает.

### Доставка и восстановление

`core/mailbox_v2.rs`: keeper peer проверяется отдельно; sender готовит immutable
record, получает receipts от разных PeerId. `core/mailbox_receive.rs`: durable
pages/cursors/fetch tasks, обработка через общий application receive, ACK intent
после durable receipt. Две записи на разных URL одного PeerId не являются двумя
независимыми replica. TLS/WS receipt/HTTP101 тем более не являются delivery ACK.

`relay_recovery.rs` строит circuit multiaddr из relay address + `/p2p-circuit` +
целевого peer, независимо повторяет listener и recipient dials. `seed_recovery.rs`
собирает CLI → signed → hardcoded → PEX → DNS candidates. DNS допускается после
наблюдаемых отказов старших кандидатов. Поведение не учитывает HTTPS policy сейчас.

`relay_only` выключает mDNS и DCUtR, но сам по себе **не** запрещает CLI/raw seeds,
прямые обращения к keeper или raw listener. Использовать его как https-only нельзя.

## 4. Discovery и инфраструктура: что есть, чего нет

Signed HTTPS manifest:
`https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json`, detached `.sig`.
Pin — настоящий Ed25519 public key; версия JSON1, time/size/semver checks,
до 32 seeds и 8 keeper roles. Существующий parser допускает неизвестные поля,
но требует `version == 1`. `seed_address` проверяет наличие TCP и один конечный
PeerId, а не точную грамматику разрешённого HTTPS transport.

Два записанных узла:

| Узел | Адрес / SSH | PeerId / unit |
|---|---|---|
| primary | 45.9.40.37:4001 / lescov | 12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9 / me55-bootstrap.service |
| standby | 46.21.250.147:4001 / zomro | 12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1 / me55-relay@standby.service |

Сервисы сохраняют отдельные identity/DEK/profiles. По ops deployed P12 source
отличается от нынешнего client source; нельзя считать их одним snapshot. Новый
Linux binary нужен для WS listener, существующий публичный 4001 сохраняется для
legacy interop. TLS443 и WS listener ещё не подтверждены. У standby неизвестен
пригодный hostname+certificate; голый IP443 не подменяет эту зависимость.

На существующем сайте только два точных manifest locations обходят app auth.
Новый transport location нельзя поместить внутрь auth redirect flow. Нельзя
отключать авторизацию всего сайта. Два URL на primary, один из которых проксирует
standby, сохраняют общий входной fault domain и не дают полноценного WSS failover.

`fetch_signed_manifest` сейчас создаёт reqwest Client с default redirect policy.
Для HTTPS-трека нужна явная same-origin HTTPS/no-redirect policy на JSON и `.sig`;
подпись не защищает метаданные самого запроса и не запрещает cleartext redirect.
Кэш валидного manifest сейчас не даёт оснований обещать persisted anti-rollback.
Существующие checks ограничивают возраст/expiry; replay ещё действующего подписанного
manifest остаётся ограничением, если не реализована отдельная монотонная модель.

Ещё один integration trap: `RelayRecovery` создаётся из `effective_relays()`
до `load_bootstrap_seeds`; последняя обновляет mailbox roles, но не пересобирает
relay candidates. Добавить WSS только в bootstraps недостаточно: первый relay dial
и последующие keeper dials должны получить один согласованный effective policy.

## 5. Реальные ограничения зависимостей

Проверены локальные исходники libp2p0.53.2 и архив compatible
libp2p-websocket0.43.0 (см. primary sources/hash). Это **ещё не новая зависимость**:
архив прочитан отдельно, Cargo.lock не менялся. HC02 проверяет реально выбранный
patch release заново, не переносит автоматически ограничения одной версии на другую.

- `WsConfig` требует **WS(DNS(TCP))**, а не DNS(WS(TCP)). Иначе наружный DNS resolver
  заменит имя IP-адресом до WSS и испортит SNI/hostname verification.
- В 0.43.0 WSS dial требует DNS name; `/ip4/.../wss` не поддержан. Современные
  `/tls/ws` примеры из другой версии не обязаны работать здесь.
- `Protocol::Wss(path)` и `Ws(path)` уже существуют в multiaddr0.18.2; нестандартный
  path имеет специальное сериализованное представление. Создавай адрес typed API,
  проверяй display/parse/percent-encoding roundtrip, не конкатенируй `/wss/path`.
- `SwarmBuilder::with_websocket` создаёт собственный DNS/TCP; его system resolver
  не следует применять на Android без проверки platform branch.
- В просмотренной версии max incoming data по умолчанию **256 MiB**. `set_max_data_size`
  явно применяется в listener builder; dial path создаёт connection без того же
  setter. Нужен отрицательный тест большого frame/message **с обеих сторон**.
- TLS builder 0.43.0 использует safe defaults/root store и не предоставляет явную
  публичную установку произвольного client config для TLS versions/ALPN. Нельзя
  написать несуществующий setter по памяти; HC02 решает через проверенную совместимую
  версию, минимальную локальную адаптацию или bounded adapter на существующем WS crate.
- Упоминание native zlib в документации не равно доказательству нужды новой системной
  библиотеки: проверить cargo feature tree выбранной версии и настоящий Android build.
- Cargo.lock уже содержит rustls/ring. Старый комментарий про QUIC/MSVC не доказывает,
  что всякая TLS-библиотека сейчас несобираема, и не разрешает включить QUIC заодно.

Таким образом HC02 — не игрушечный echo, а проверка необходимых API/limits и сборки
Windows/Linux/Android до расширения event loop. Если стандартный transport недостаточен,
сохраняется публичный контракт RFC6455/Noise; не пишется собственный TLS или crypto.

## 6. Целевая схема

```text
Windows / Android
  application E2E ciphertext, exact existing wire
  ME55 RPC over Yamux over Noise (authenticates expected relay/peer)
  WebSocket binary byte stream (bounded, backpressure)
  TLS 1.3, WebPKI hostname/chain/time verification, TCP443
             │ public network sees TLS + domain/IP/length/timing
             ▼
nginx on owner origin:443, HTTP/1.1 Upgrade on exact versioned path
  terminates only outer TLS; fixed upstream, no arbitrary CONNECT targets
             │ loopback WS, never publicly advertised
             ▼
same ME55 relay/keeper process + same PeerId / profile / DEK
  ├─ relay circuit → other peer, existing inner Noise + application E2E
  └─ mailbox RPC → existing durable keeper store / signed receipts
```

Клиенту не нужен локальный публичный сертификат: он исходяще подключается к relay,
получает reservation и принимает circuit через это соединение. Телефон не запускает
nginx/sidecar Go и не получает новый background service. Сервисы remote relay не
используют пользовательский NodeCoordinator, это обычные headless node процессы.

Nginx не расшифровывает внутренний Noise, но TLS terminal видит HTTP path, сетевые
метаданные и передаваемые Noise bytes. Relay как участник hop Noise знает PeerId,
protocol negotiation и relay routing. Keeper видит signed publisher/recipient/size/
time. HTTPS не добавляет метадатную анонимность или PQ authentication.

### Три режима

- `legacy`: текущее явно выбранное TCP(+Scramble) поведение; не назван HTTPS.
- `https-only`: WSS443 к разрешённым ingress и circuit через них; никаких raw dials
  или fallback. Недоступность ingress → очередь/ошибка, а не снятие защиты.
- `https-preferred`: опциональный compatibility mode с явным согласием настройки
  на fallback, отличимым UI/status. Его можно не выпускать, если нет полной матрицы.

Серверный dual-stack не обязывает клиент делать auto-downgrade. Новый transport не
откатывает текущую protocol suite: старые v3/v4/v7 clients не получают downgrade v8.
Существующий v8 клиент с raw TCP может общаться через тот же dual-stack relay, но его
локальный hop остаётся raw; это отмечается как mixed-route, не «всё HTTPS».

### Где policy должна действовать

CLI config, GUI IPC connect, bootstrap/PEX/DNSADDR, mDNS, Kad-generated dial,
Identify адреса, relay reservations и returned external addresses, mailbox Put/
List/Get/Ack, retry timers, direct listener, `dial_as_listener`/DCUtR, startup/restart,
late address injection, переключение policy при уже существующих raw connections.
Проверять только строки на входе CLI недостаточно; raw transport branch должен быть
физически недоступен strict-клиенту и отклонять неразрешённый address до I/O.

DNS — отдельный канал. Нынешний Android `cloudflare()` это обычная DNS-конфигурация,
не автоматически DoH (комментарий bootstrap неточен). Strict гарантия касается
application P2P egress; resolver policy/допустимые DNS исключения записываются явно.
Для сети «только443 вообще» понадобится проверенный DoH/pinned-resolution вариант
с сохранением hostname, иначе этот более сильный сценарий не объявляется пройденным.

## 7. Threat-model delta

| Угроза | Сейчас | Целевой результат и остаток |
|---|---|---|
| Простейшая сигнатура multistream/Noise | Raw виден; Scramble меняет bytes | TLS handshake снаружи, Noise внутри encrypted application data |
| Блокировка всего non-TLS | Scramble выглядит случайным, не HTTPS | Настоящие TLS1.3/WSS443 проходят определённый лабораторный фильтр |
| TLS fingerprint classifier | Нет HTTPS carrier | rustls может отличаться от Chrome; измерение, без абсолютных claims |
| IP/SNI/domain block | IP виден | По-прежнему виден; нужны доступные origins, не победа над IP block |
| Active probing | Документы переоценивают Scramble | Public WSS endpoint обнаружим, Noise/quotas сдерживают злоупотребление |
| Malicious ingress | Сейчас relay metadata observer | Outer TLS не authority для сообщений; Noise PeerId + application checks |
| Malicious discovery/fallback | Signed seeds + raw fallback | Signed endpoint binding + local strict policy + no-cleartext redirects |
| Sizes/timing/long lived flow | Частичный padding/jitter | TLS не скрывает паттерн; no claim of browser browsing pattern |
| Endpoint compromise | Ключи доступны владельцу процесса | Не решается transport; не меняем модель локальных секретов |
| WebSocket memory/slow-client DoS | Carrier отсутствует | Двусторонние лимиты, timeout, backpressure, соединения/FD/RSS budgets |

Конкретная неверная формулировка THREAT_MODEL §G: «without obfs_key a prober gets no
handshake response». В `scramble_handshake` listener после чтения 32 bytes отвечает
своим representative **до** проверки shared key (строки 600–605, derivation позже).
Это опровергает именно no-response claim; не доказывает взлом E2E или полную сигнатуру
ME55. HC09/HC12 исправляют документацию и при необходимости добавляют проверку claim,
не переписывают Scramble crypto ради HTTPS.

## 8. Риски эксплуатации

1. `NewListenAddr` сейчас безусловно рекламирует listener как external у relay-server.
   После добавления loopback WS это будет неверно. Публичный WSS multiaddr должен
   задаваться отдельно и попадать в reservation; private/unspecified listener — нет.
2. Reverse proxy делает backend remote IP одинаковым (127.0.0.1). Текущие relay
   per-IP quotas могут превратиться в одну общую квоту для всех клиентов. Тестировать
   edge IP limits отдельно от Noise per-peer/global, не доверять client XFF и не
   прокидывать PROXY protocol в неподдерживающий parser.
3. Nginx default idle/read timeout способен обрывать длительный WS. Согласовать
   application ping, proxy timeout и Android budget; не лечить всё бесконечным wake lock.
4. Same-origin приложение с auth может отдавать302/HTML вместо101. Не follow-redirect
   до login, не отдать cookies/credentials клиента, не отключить корневой auth.
5. Сертификаты нужно обновлять без смены PeerId/профиля/DEK. SPKI leaf pin не заменяет
   существующий maintainer pin и требует отдельного lifecycle; MVP использует WebPKI
   плюс подписанный endpoint+expected Noise PeerId.
6. Одновременные TLS, HTTP, Noise timeout/reconnect не должны сбрасывать DR, менять
   исходные queued bytes или создавать второй runtime/profile owner.
7. Ошибка live rollout оставляет старый работающий endpoint и текущую БД; downgrade
   binary допускается только при совместимости со схемой. Backup не ratchet rewind.
8. Проверка только localhost исключает DNS/cert/NAT/Android/port443 ограничения.
   Стенд и внешняя приёмка отмечаются раздельно.

## 9. Открытые решения и критерии завершения

HC01/HC02 закрывают carrier API/TLS/ALPN/limits, exact typed address/path и bounded
resolver implementation. HC06 фиксирует backwards-compatible manifest extension.
HC13 устанавливает существование второго независимого hostname/cert и DNS access.
HC08/HC14 уточняют текущую release/signing/profile configuration, не регенерируя ключи.

Измеримые обязательные критерии находятся в `04_ACCEPTANCE_MATRIX.md`: реальный
PCAP TLS/ALPN, отрицательные cert/peer/redirect тесты, полное отсутствие raw P2P egress
в strict, WSS relay и keeper после crash/restart, unchanged wire/hash/TTL, ACK после
commit, обе поддерживаемые платформы, ограниченный Android background, два ingress,
финальные artifacts/hash/signing status. Лабораторный DPI-ish фильтр доказывает только
прохождение описанного фильтра, не всей реальной национальной DPI-инфраструктуры.

Внешние источники и версии приведены в `06_PRIMARY_SOURCES.md`. Код и сохранённые
evidence имеют приоритет перед историческими marketing/readme statements.
