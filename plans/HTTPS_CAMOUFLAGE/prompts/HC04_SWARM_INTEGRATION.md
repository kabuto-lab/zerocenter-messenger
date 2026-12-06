# HC04 — Подключить carrier к настоящему libp2p swarm

Корень `E:\__Qwen1\ME55`; прочитай HC contract, текущий STATUS и frozen design.
Единое разрешение действует; браузеры запрещены. HC03 → этот шаг → HC05.

## Цель и входы

Реальный P2PNode передаёт существующие prekey/DM/group/repair/mailbox через WSS.
Читай полностью node start и event handling, network behaviour/mod, tcp_recovery,
relay_recovery, config, созданные carrier/policy модули, соответствующие e2e fixtures.

## Реализация

1. Вынеси transport construction в компактный network module, сохранив конкретные
   libp2p0.53.2 trait bounds. Обе ветви возвращают совместимый PeerId/StreamMuxerBox.
   Carrier находится ниже `.authenticate(noise)`; WS соединение ещё не trusted peer.
2. Legacy path сохраняет RecoverableTcp/Scramble и existing source-port recovery.
   HTTPS path использует правильное DNS placement/host verification; не оборачивай
   весь OrTransport внешним DNS, стирающим hostname у WSS branch.
3. Один existing identity keypair используется для Noise на обоих listeners.
   Сохрани relay client transport/Behaviour pairing; случайный relay::client::new
   второй раз создаст несвязанные части и недопустим.
4. Реализуй client outbound WSS, server loopback WS listener, явные external WSS
   addresses и strict listener admission. Стандартный raw listen не открывается
   в strict, а RelayRecovery не восстанавливает его автоматически позднее.
5. Пропусти manual Connect, seed, keeper, circuit reservation/dial через policy.
   Behaviours и retry получают адреса выбранной transport capability. Не исправляй
   ошибку connecting relay сменой expected destination PeerId на relay PeerId.
6. Обнови NewListenAddr/ExpiredListenAddr/ListenerClosed обработку по роли listener.
   Loopback WS не рекламируется как external; relay reservation содержит real public
   адреса. Ready socket, accepted reservation и connected contact остаются разными.
7. Status/diagnostics получают effective transport и failure category, не plaintext.
   Не называй peer online по успешному HTTP101/TLS handshake или bootstrap fetch.
8. Если один peer имеет TCP/WSS endpoints, dedup по identity для trust/replicas,
   но сохрани несколько route candidates для failover. Address suffix canonical.

## Проверки

Собери настоящий local ingress harness с test TLS origin и P2PNode fixtures.
Два fresh peer без mDNS/DCUtR/raw network должны обменяться DM в обе стороны:
hybrid/prekey, первое сообщение, ответ, второй ratchet send, recipient commit ACK.
Затем forced relay circuit через WSS у обоих клиентов; wrong Noise peer test.
Добавь третьего cold участника и минимум onboarding+group payload.

Сопоставь transport trace с T01–T10/P01–P04/R01–R02. Используй existing application
queries/history; transport echo не evidence DM. Зафиксируй source hash и exact
wire/expiry before and after route choice. Feature-off legacy tests проходят.

## Не входит

Изменение encrypted schemas, versioned message protocols, создание другого keeper
storage, HTTP messaging API, re-encryption в proxy. Не чинить P17 дизайном транспортных
статусов: только минимальная диагностика и будущая UI wiring HC08.

## Deliverables / завершение

Production transport integration, listener role model, tests/fixtures и
`evidence/HC04_SWARM.md`. Реальные Noise auth+application commit подтверждены по WSS,
strict не поднимает raw listener и не обходит policy через implicit dials. В STATUS
отдели работающий local ingress от ещё не развёрнутого public. Продолжай HC05.
