# HC09 — Измерить camouflage и ограничить claims доказательствами

Корень `E:\__Qwen1\ME55`. Общий HC contract обязателен; работа уже поручена.
Браузер запрещён даже для reference capture. HC08 → этот шаг → HC10.

## Цель и входы

Доказать реальный TLS/WSS и прохождение конкретного лабораторного фильтра; попытаться
опровергнуть более сильные утверждения. Читай THREAT_MODEL/CRYPTO/INVARIANTS relevant
sections, scrape-free primary sources, carrier/ingress, effective configs/pcap HC02.

## Работа

1. Определи observer locations: client public interface, nginx TLS terminator,
   loopback backend, relay, keeper. Что видно каждому: IP/DNS/SNI/ALPN/timing/length,
   HTTP path только TLS terminal, PeerIds/routing roles у relay/keeper.
2. Capture исключительно синтетический controlled workload: ≥30 cold handshakes,
   ≥100 сообщений, idle≥15min desktop, reconnect/switch ingress. Укажи clock/network/
   TLS library versions, cert config, sampling, source hashes. Никаких real message
   payload/TLS session secrets в distributable evidence.
3. Измерь negotiated TLS/ALPN, ClientHello extension order/ciphers/groups (JA3/JA4
   при корректном инструменте), record/packet sizes и направления, handshake/idle/
   ping intervals, SNI, byte overhead/latency/RSS относительно legacy same workload.
   Если инструмента нет, минимальный TLS dissector evidence без выдуманного JA4.
4. В isolated namespace/filter стенде блокируй raw P2P, разрешай описанный TLS443 и
   явно resolver exceptions. Докажи, что ordinary raw fails, WSS application DM
   succeeds. Это тест конкретной модели, не проверка любого DPI провайдера.
5. Контроль active probe: normal HTTPS request, malformed/well-formed WS Upgrade,
   Noise negotiation без owner contact relationship. Signed public URL известен:
   обнаружимость сервиса допустима в принятой модели, её нельзя скрыть словом secret path.
6. Прочитай `scramble_handshake` reply-before-key sequence и исправь неверное
   утверждение audit docs «without obfs_key no handshake response». Для вывода
   используй точную falsification, не называй это сломанным application encryption.
7. Refute claim «неотличим от Chrome→Cloudflare». Rustls fingerprint, WS use vs page
   navigation, домен/IP/ASN/cert, long-lived pattern, runtime-specific headers и
   active probing — отдельные distinguishers. Сравнивать с Chrome только при наличии
   предоставленного lawful reference pcap той же эпохи; браузер сам не запускай.
   Если reference отсутствует, claim остаётся unproven, а не подтверждённым.
8. uTLS/H2/ECH/cover traffic оцени как отдельные future ADR options с ценой Android/
   native deps/update burden. Не добавляй их для закрытия invented success metric.
   Не вводи псевдо-браузерный User-Agent как «защиту» и random jitter как доказательство.

## Не входит

Offensive scanning чужих систем, массовый public stress, claims о невидимости,
новые crypto/key schemes, имитация чужого origin, автоматический запуск браузера.

## Deliverables

`evidence/HC09_FINGERPRINT_REPORT.md`, sanitized capture index/hashes, exact lab
filter definition/reproduction commands, performance table, обновлённые честные
claims в audit/docs. Каждый claim: observed/refuted/not-tested + scope.

## Acceptance

T01/T02/F01–F04 доступны как проверяемые evidence; снаружи valid TLS, внутри реальная
доставка. Нет ложного Chrome equality, country-wide bypass, IP hiding или secret
public endpoint. Unknown physical/battery measurements не PASS. STATUS → HC10.
