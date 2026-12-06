# HC01 — Зафиксировать дизайн, роли и контракт транспорта

Корень `E:\__Qwen1\ME55`. Прочитай общий `01_EXECUTION_CONTRACT.md` из HC-папки;
пакет уже поручен целиком. Браузер не открывать, новый пофайловый gate не создавать.
Предусловие HC00; следующий шаг HC02. Это инженерный freeze, не запрос разрешения.

## Цель и входы

Свести `02_ARCHITECTURE_BRIEF.md`, `03_DECISIONS_AND_WIRE_CONTRACT.md`, baseline report
и `04_ACCEPTANCE_MATRIX.md` в конкретный implementation contract. Прочитать целиком
затрагиваемые config/transport/seed/relay/mailbox startup paths и совместимые upstream
API. Сверить crypto invariants, не проектировать их заново.

## Решения, которые нужно закрыть

1. Запиши sequence для direct-to-ingress и relayed end-to-end, отдельные TLS/Noise/
   application trust boundaries. Оставь raw4001 только server dual-stack/explicit legacy.
2. Утверди mandatory WSS/RFC6455/H1.1, TLS1.3, ALPN, отсутствие0-RTT/compression,
   exact proposed path, typed endpoint fields и сериализацию Multiaddr. H2/uTLS
   остаются явно исключёнными из первого выпуска, а не тайным незавершённым пунктом.
3. Определи `TransportPolicy` semantics и precedence persisted setting/CLI/explicit
   endpoints/signed discovery/default. Реши deterministic migration missing setting.
   Строгий режим сохраняется при failure; его успех не зависит от наличия raw branch.
4. Выпиши все dial/listen/address admission sites, включая implicit Behaviour dials,
   cached addresses и old active connections. Покажи, где находится ultimate guard
   до network I/O; high-level filters дополняют его, не заменяют.
5. Определи discovery startup order: policy → signed endpoints → effective config →
   RelayRecovery/keeper/seed initialization. Сохрани roles authority по PeerId.
6. Прими budgets/typed errors/cancellation из decisions либо обоснуй конкретные иные.
   Отдельно оба направления WS memory, ограничение handshake tasks и Android wakeups.
7. Спроектируй fixed loopback ingress одного existing relay process, отдельный
   advertised WSS address, backend/edge quotas, path/auth isolation shared nginx.
8. Опиши вариант additive JSON1 endpoints с legacy parser fixture. Не повышай
   min_client_version без причины; transport capability не app protocol downgrade.
9. Выдели DNS exception и hostile443-only DNS case. Определи platform resolver
   adaptation, сохрани hostname через resolution. Не называй Cloudflare config DoH.
10. Составь ownership map модулей, small change order и тесты по acceptance IDs.
    Новые модули — предложения с проверкой коллизий имён; не раздувай node.rs ещё
    одной тысячей строк. Cargo feature должен доходить до GUI/Android/Linux.

## Не входит

Массовая реализация, серверные мутации, новая схема сообщений/БД/КDF, смена identity,
Chrome impersonation, новый generic proxy, отдельный messenger backend.

## Deliverables

`plans/HTTPS_CAMOUFLAGE/design/HC_DESIGN.md`, decision log со статусом каждого Dxx,
`design/CHANGE_MAP.md`, exact limits/error table, tests traceability. Единственное
допустимое условно открытое внутреннее решение — carrier library adaptation HC02;
оно имеет конечные варианты и proof requirements, не общий «исследовать дальше».

## Acceptance

- По design можно реализовать каждый публичный config/input/transport endpoint.
- Есть тест на каждый policy bypass path, cert/PeerId mismatch и proxy-limit риск.
- Чётко отличены user authorization, технический verification gate и внешний ресурс.
- Не предлагается менять payload bytes, original TTL, ACK semantics или DEK.
- Каждый неизвестный hostname/DNS credential помечен неизвестным, без фиктивного URL.

Обнови STATUS и переходи HC02 самостоятельно. Отправка design пользователю допустима
как progress link, но не ждать подтверждения уже разрешённого transport-пакета.
