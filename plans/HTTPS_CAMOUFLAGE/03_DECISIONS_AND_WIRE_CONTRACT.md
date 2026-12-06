# Исходные решения для внутреннего design freeze HC01

Это рекомендованный bounded дизайн, не реализованный wire и не повод спрашивать
повторное разрешение. HC01 сверяет его с baseline, HC02 закрывает библиотечный spike;
изменение решения фиксируется в ADR с причиной и новым тестом.

## D01. Carrier и протокольные границы

Снаружи TCP443 → TLS1.3 → HTTP/1.1 WebSocket Upgrade → RFC6455 binary data.
Внутри прежний libp2p multistream-select/Noise XX → Yamux → прежние ME55 substreams.
Не ставить Scramble **перед TLS**, не шифровать TLS bytes собственным XOR, не
заменять Noise на WebPKI, не превращать HTTP101 в подтверждение сообщения.
В первой версии нет дополнительного собственного length/padding frame поверх WS.
WebSocket message boundary не является границей ME55 сообщения или Yamux stream.

ALPN client: `http/1.1`, если выбранная реализация позволяет его корректно задать.
Обязателен явный результат HC02: ALPN `http/1.1`; временно отсутствие ALPN допустимо
только как зафиксированная несовместимость кандидата, не как полностью выполненный
target contract. Не предлагать `h2`, затем писать H1 Upgrade в negotiated H2 stream.
TLS1.2 не включать скрытым fallback; если продукту действительно понадобится legacy
TLS1.2, это отдельная явная policy/capability, не PASS для HC TLS1.3 acceptance.
Не использовать TLS0-RTT для Upgrade или application traffic первого выпуска.

RFC8441/H2 — отдельный будущий carrier. Возможность nginx обслуживать H2 обычным
посетителям не означает поддержку H2 WebSocket для ME55. Не менять TLS/ALPN policy
всего общего vhost ради ME55; управлять client config или выделенным vhost.

## D02. Библиотечная стратегия

Первый кандидат: compatible `libp2p-websocket 0.43.x` для libp2p0.53.2, ограниченная
новая feature `https-transport`, отдельный `network/transport` builder.
Не делать major upgrade libp2p/всех crates «для удобства».

HC02 последовательно проверяет: hostname сохраняется; TLS1.3/ALPN конфигурируются;
оба конца ограничены; fragmentation/control/EOF/backpressure корректны; Android
native build проходит. Если API 0.43.x недостаточен, выбери **один** путь:

1. Минимальная vendored patch совместимого crate: expose безопасный client config,
   применить limits в dial path и нужные cancellation/timeout hooks. Зафиксировать
   upstream archive hash/license, локальный diff, причины и ownership обновления.
2. Небольшой libp2p Transport adapter на pinned Rust TLS + существующем
   tokio-tungstenite, с futures-io compatibility и тем же RFC6455 контрактом.

Не поддерживать обе реализации без потребности. Не писать свой TLS, WS parser или
handshake camouflage. Не ставить Go sidecar на Android. Сначала узкий compile/duplex
spike, затем integration; не растягивать выбор библиотеки на бесконечный research.
Transient test CA добавляется только в изолированную test config; production roots
и verification остаются настоящими. Результат «версия не умеет» — факт, не оправдание
снять hostname check или лимит.

## D03. Endpoint grammar

Логическое описание: expected PeerId, canonical ASCII host, port443, absolute path,
capabilities/roles, provenance. Предпочтительный path `/me55/transport/v1` — **предложен**,
проверить отсутствие конфликта маршрута на владельческом origin перед deployment.
Path публичный, версии/название не являются защитой от probing.

IDNA нормализуется один раз. SNI, HTTP Host, имя сертификата и signed endpoint должны
указывать один origin; не подменять Host чужим доменом и не использовать domain fronting.
`/dns4/HOST/tcp/443/<Wss(path)>/p2p/PEER` строится typed Multiaddr API. Не печатать
непроверенный `/wss/me55/...` как рабочую адресную строку. Для circuit добавить ровно
`/p2p-circuit/p2p/TARGET`; валидировать nesting и upstream relay identity отдельно.

Запрещены userinfo/query credentials/fragment, CRLF/NUL, dot traversal, неоднозначное
percent-encoding, пустой host, IP без явного корректного SAN+API support, лишние
transport segments, embedded wrong PeerId, дублирующийся circuit. Пределы HC01:
host253, path256, endpoint string1024 bytes; более длинные отклонять до I/O.
Совместимость с текущим seed512 ограничением решить через отдельный typed endpoint
validator, не бесконтрольно увеличивать лимиты всех discovery источников.

На public edge нет redirect для transport path. JSON и detached signature discovery
тоже fetched по зафиксированному HTTPS origin без cleartext/cross-origin redirect.
Существующая ссылка этоии.рф используется только при совпадении Host/SNI/certificate.

## D04. Transport policy и default rollout

Вводится тип `TransportPolicy`, а не набор слабо связанных bool.
Обязательны `Legacy` и `HttpsOnly`. `HttpsPreferred` выпускается только при полной
явной fallback UX/test матрице; его отсутствие не блокирует основной результат.

`HttpsOnly`:

- допустимы только signed/explicit-owner WSS ingress на443 и circuit через них;
- peer routing к контакту использует relay circuit; прямой raw path не открывается;
- mDNS/DCUtR и raw incoming listener выключены, raw candidate отклоняется до dial;
- request-response/Kad-generated адреса не обходят guard даже при поздней инъекции;
- IPv4 и IPv6 одинаково ограничены; DNS response не меняет trusted origin;
- при отсутствии ingress/expired manifest остаётся явное degraded state и очередь;
- при изменении policy уже установленные raw connections закрываются до объявления
  strict-active, затем новые dials только через новый effective config;
- settings persist отдельно от secret storage; режим повторяется после restart.

Серверный ingress допускает loopback WS в своей роли, но это не generic exception
для клиентского strict dial. Dev high port/test CA допускаются только в изолированном
стенде и явной test configuration, не в production artifact default.

До HC13 базовый существующий default не заменять на недоступный HTTPS. После двух
проверенных ingress новое клиентское default поведение — `HttpsOnly`. Старые
explicit Legacy настройки сохраняются; missing-field migration однозначна и
оттестирована. Если UI/settings ещё не обеспечивают выбор, entry/config и diagnostics
должны иметь единый проверенный способ настройки на Windows и Android; не оставлять
Android на raw Config::default при HTTPS CLI флаге на компьютере.

DNS resolver отделён от P2P policy. Первая гарантируемая матрица: P2P только443,
разрешённый resolver явно указан. Дополнительная сеть, блокирующая и DNS53, требует
проверенного HTTPS resolver либо owner-authorized static resolution без потери
SNI. Не заявлять «только443 весь процесс», пока packet capture показывает UDP53.
Существующий Android Cloudflare DNS не считать VPN-aware/system/DoH автоматически.

## D05. TLS, identity, application trust

Четыре независимые проверки:

| Слой | Проверка | Чего не доказывает |
|---|---|---|
| Discovery | Ed25519 pin + подпись точных bytes + сроки + bounds | Доступность узла |
| TLS | WebPKI chain/hostname/time + TLS policy | Правильный ME55 PeerId |
| Noise | expected PeerId, existing libp2p handshake | Доставка/commit сообщения |
| Application | E2E/подписи/PQ/replay/receipt/ACK | Неотличимость сетевого потока |

Public ingress не требует встроенного в APK общего bearer secret. Noise подтверждает
владение peer key, **не** membership ACL; публичные клиенты остаются публичными в
границах quotas. `obfs_key` не переиспользуется для auth, TLS PSK или KDF. Внешний
ingress token был бы другой distribution/revocation design и сейчас не нужен.

## D06. Bounds, lifetimes, errors

Исходные budgets для HC02/HC01 freeze (проверить нагрузкой, изменения обосновывать):

| Ресурс | Исходный предел/правило |
|---|---|
| DNS | 5s на resolution, cancellation без бесконечных фоновых tasks |
| TCP+TLS+WS+Noise dial | общий deadline30s, TLS≤10s и WS≤10s внутри него |
| HTTP request/response headers | 16KiB total, никакого unbounded HTTP body вместо101 |
| WS frame / assembled message | ≤1MiB в обе стороны; отправка chunks≤64KiB |
| Queue на connection | ≤1MiB pending bytes + bounded event count; backpressure |
| Negotiating connections | клиент≤8; ingress budgets связаны с FD/RSS/global limits |
| Reconnect | positive backoff+bounded jitter, потолок75s, без double timers |
| Edge idle timeout | согласованный, например180s при existing ping15s; измерить |
| Android background | прежний бюджет≤10min, не продлевать retry/ping-ом |

Лимит WS сообщения должен покрывать честный chunked byte stream, а не разрешать
неограниченную сборку гигантского message. Existing mailbox RPC cap512KiB не
заменяет WS cap: WS распаковывается раньше RPC. Убедиться, что burst нескольких
yamux streams правильно разбивается и не вызывает ложное превышение WS frame.

Control frames close/ping/pong не передаются Noise как payload. Клиент маскирует WS
frames по RFC6455, сервер не маскирует; контроль корректности в выбранной библиотеке.
Per-message compression выключена; encrypted payload мало выигрывает, а allocation
и новая нативная зависимость вредят. Random padding/jitter/cover traffic по умолчанию
не добавляются: они не являются доказанной имитацией web browsing и расходуют батарею.

Ошибки типизированы: policy_denied, endpoint_missing, dns_failed, tcp_failed,
tls_certificate_invalid, tls_policy_mismatch, ws_upgrade_rejected, peer_mismatch,
ingress_unavailable, cancelled. TLS failure не превращается в BadAEAD/session_reset.
В пользовательский статус не выводить cookies/URL credentials/private material.

## D07. Ingress, listener и квоты

Один существующий ME55 process обслуживает raw4001 (legacy) и новый WS-loopback port.
Nginx exact location → fixed loopback upstream. Не второй процесс с тем же профилем;
не новый keeper с новым PeerId для обхода ProfileLock. Порт выбрать после inventory,
не утверждать, что условный4101 свободен.

Public WSS external address добавляется явной серверной config, а не автоматически
из NewListenAddr. Loopback,0.0.0.0 и private backend исключены из reservation/Identify/
PEX. Существующий raw external endpoint остаётся только в разрешённом legacy наборе.
Backend Upgrade validation/path/bounds обязательны даже при nginx на loopback.

Edge limits используют реальный socket client IP или надёжно настроенную цепь
доверенного proxy; произвольный X-Forwarded-For не authority. Backend per-peer/global
limits сохраняются. Если upstream libp2p per-IP видит один loopback, задокументировать
обоснованную настройку/границу и нагрузочный тест; не отключать все quotas.
Не включать PROXY protocol без поддержанного и проверенного receiver parser.

Root/unknown paths сохраняют штатный сайт/auth. Exact transport path принимает
только корректный Upgrade к фиксированному upstream, без arbitrary destination.
Нет shared секретов в path/query, нет переписывания чужих location. DoS тесты
ограничены локальным стендом; на public узлах только согласованный low-rate smoke.

## D08. Manifest extension и порядок загрузки

Предпочтение: **аддитивный** optional `https_endpoints` в существующем JSON version1.
Старые `bootstraps` и `roles` сохраняются для старых binary; неизвестное поле должно
игнорироваться legacy parser. Подписываются исходные bytes целиком как прежде.
Пример формы (только schema example, не готовый publishing JSON):

```json
{
  "https_endpoints": [
    {
      "peer_id": "<существующий PeerId>",
      "host": "<проверенный ASCII hostname>",
      "port": 443,
      "path": "/me55/transport/v1",
      "roles": ["bootstrap", "relay", "mailbox"]
    }
  ]
}
```

Полный manifest по-прежнему содержит version/times/bootstraps/min_client_version/roles.
Ограничить endpoints≤16, distinct trusted peers≤8; роли из закрытого enum, дубли
canonical origin/path/peer отклонять. Mailbox capability должна согласоваться с
существующей подписанной `roles` записью того же PeerId и её limits/protocol; PEX
никогда не повышает peer до keeper. Несколько endpoint одного PeerId — маршруты
одного хранителя, не разные replica. Explicit operator overrides имеют такую же
проверенную структуру и явно отделены от untrusted discovery.

Порядок startup: прочитать persisted policy → fetch/verify bounded discovery →
validate/canonicalize effective endpoints/roles → сформировать RelayRecovery,
SeedRecovery и keeper routes → разрешить dial/listen. Недоступный manifest не
разрешает raw fallback strict. Optional cache: original JSON+sig, atomic replace,
полная повторная проверка при load, никакого игнорирования expires_at. Не вводить
«срок действия кэша дольше signed expiry» ради удобства.

Сохранение локального issued_at high-watermark может ограничить replay, но только
если реализована его долговечность/откат/clock policy; без этого не заявлять защиту
от replay любого still-valid manifest. Transport strict не зависит от этого claim:
старый manifest без WSS оставляет режим недоступным, а не переключает его в raw.

## D09. Rollout и конечная эксплуатация

Реализовать/проверить compatibility → обновить standby binary + ingress → проверить
actual DM/keeper с explicit endpoint → primary аналогично → проверить независимость
→ подписать/publish новую пару discovery атомарно → включить новые client defaults.
Primary и standby обязаны быть доступны напрямую по своим valid HTTPS origins.
DNS/сертификат второго origin — внешняя зависимость, не фальшивый default.

Nginx `-t` перед reload; existing app/auth/manifest smoke после; profile/PeerId/DEK
сохраняются; current DB не откатывается. Renew certificate проверяется отдельно от
renew signed manifest. Локальный signer используется offline; сохранённая подпись
не становится действительной для изменённых bytes. Existing versioned CAS publication
scripts читаются полностью до reuse; generic заменой файла обходить их нельзя.

Final defaults включаются только в сборку, протестированную с опубликованными
endpoints. Candidate без DNS может содержать явную тестовую config и статус
EXTERNAL_PENDING, но не fictitious HTTPS guarantee для fresh install.
