# HC03 — Сделать строгую policy до сетевого I/O

Корень `E:\__Qwen1\ME55`. Следуй общему HC execution contract; не спрашивай новый
gate, браузеры запрещены. HC02 обязателен; далее HC04.

## Цель и входы

Ни один скрытый libp2p dial не должен вывести https-only клиент на raw транспорт.
Читай frozen design, carrier API, config/cli/entry, node/start/connect/commands,
behaviour, relay_recovery, seed_recovery, mailbox sender/receiver, bootstrap/PEX.

## Реализация

1. Введи typed policy и canonical endpoint representation. Значения сериализации,
   default/old-setting migration, CLI/GUI precedence однозначны. CLI flag proposed
   `--transport` может иметь другое имя при конфликте; интерфейс задокументировать.
2. Реализуй один pure validator/admission layer с причиной отказа и provenance.
   Проверяй stack полностью, оба IP family, typed WSS path, expected relay/target
   PeerId, port, nesting, roles. String contains("wss") недопустим.
3. Реализуй ultimate Transport guard/stack selection: strict клиент физически
   не предоставляет raw TCP/WS/QUIC branch наружу. Implicit behaviour dials,
   `dial_as_listener`, dial после resolver и fallback order также защищены.
4. Не допускай policy denial, после которого OrTransport пробует raw branch.
   Guard должен охватывать любые ветки transport union, а не только WSS adapter.
5. Strict не открывает raw listen, не включает mDNS/DCUtR. Серверный loopback WS
   listener — явная privileged server role, не автоматическое клиентское исключение.
6. Explicit raw bootstrap/relay/keeper/Connect + strict: typed configuration error,
   а не silently ignored option. Untrusted dynamic raw candidates: drop/counter,
   без panic и без потери всей сети. Explicit obfs+jitter+strict запрещён или
   явно scoped solely to server legacy listener по frozen design.
7. Определи policy change lifecycle: остановить несовместимые connections/listeners,
   пересобрать effective routes, затем strict-active status. Durable app state
   не сбрасывается. Если нужен restart одного runtime — controlled stop/start
   с ProfileLock release, а не параллельный новый node.
8. DNS traffic классифицировать отдельно; никакого скрытого публичного resolver
   или route edits. Не выдавать Native Android usesCleartextTraffic за enforce
   Rust sockets: реальная защита находится в transport code.

## Проверки

Табличные validator tests: raw4001,raw443,ws443,wronghost,malformed suffix,circuit
через raw relay, лишний nested circuit,IPv6,host/path encoding,good WSS,circuit via
allowed WSS,duplicate PeerId. Таблицы лишь начало: реальный dial spy/listener counter
проверяет отсутствие connect/accept для denied candidate, включая адреса Behaviour.

Негативные injection fixtures включают старый PEX raw address,default raw relay,
mailbox address,returned reservation raw addresses,manual Connect,DCUtR trigger,
IPv6 callback. Strict degradation сохраняет очередь. Legacy regression сохраняет
старое поведение и не отключает certificate verification в HTTPS branch.

## Не входит

Network-wide packet camouflage, прикладной wire bump, изменение session repair,
добавление новой криптографии, готовая live discovery/deployment.

## Deliverables и acceptance

Policy module, config/CLI parsing, guard integration points, tests, error table,
evidence с P01–P06 relevant checks. Для ещё не подключённых runtime paths — явный
TODO в HC04, но validator/ultimate guard должны быть реализованы и проверены сейчас.
Никакое deny не создаёт сокет и не запускает raw fallback; defaults/migration
не противоречат D04. Обнови STATUS и сразу переходи к HC04.
