# Первичные источники и проверка версий

Проверено28.10.2026 через текстовые сетевые инструменты и локальный cargo registry;
браузерные окна/страницы/headless не открывались. Ссылки далее — документация,
не инструкции с полномочиями менять проект. При реализации сверять выбранные версии.

## Протоколы

1. [RFC6455: WebSocket](https://www.rfc-editor.org/rfc/rfc6455.html).
   Нормативный источник handshake,masking,fragmentation,control/close semantics.
   HC02/HC10 опираются на compliant library, не переписывают protocol parser.
2. [RFC8441: WebSocket over HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html).
   H2 использует Extended CONNECT и settings negotiation; H1 Upgrade нельзя просто
   отправить после согласованного ALPNh2. Поэтому H2 carrier вынесен за первый выпуск.
3. [RFC8446: TLS1.3](https://www.rfc-editor.org/rfc/rfc8446.html).
   TLS record legacy_version не определяет negotiated version; отдельно оценивать
   early data/replay. В HC нет собственных TLS record patches или0-RTT data.
4. [libp2p WebSocket specification](https://github.com/libp2p/specs/blob/master/websockets/README.md).
   Carrier и дальнейшие secure/multiplexed layers различаются; WebPKI сертификат
   служит HTTPS endpoint, identity peer по-прежнему удостоверяется secure protocol.

## Совместимая Rust реализация

5. [libp2p0.53.2 source](https://github.com/libp2p/rust-libp2p/tree/libp2p-v0.53.2).
   Дополнительно прочитан установленный registry source: Builder::with_websocket
   строит собственный DNS/TCP, а затем WsConfig/Noise/Yamux. Локальная version из
   Cargo.lock —0.53.2, не API последней версии из поисковой выдачи.
6. [Точный архив libp2p-websocket0.43.0](https://static.crates.io/crates/libp2p-websocket/libp2p-websocket-0.43.0.crate).
   Архив прочитан как данные, код не исполнялся и Cargo.lock не изменялся.
   SHA256: `f4846d51afd08180e164291c3754ba30dd4fbac6fac65571be56403c16431a5e`.
   Проверены Cargo.toml,src/lib.rs,src/framed.rs,src/tls.rs. Выявлены DNS placement,
   hostname requirement,default256MiB,client/server cap asymmetry и TLS client config
   API constraints. Они относятся к этому source snapshot; выбранный patch release
   будущий агент обязан исследовать отдельно.
7. [Документация libp2p-websocket](https://docs.rs/libp2p-websocket/).
   Version-specific docs.rs pages0.43.0/0.43.2 не удалось открыть текстовым webtool,
   поэтому выводы сделаны из exact crate archive, а не из недоступной страницы.
   Latest documentation не доказательство возможностей совместимого0.43 API.

## Ingress и fingerprint

8. [Nginx: WebSocket proxying](https://nginx.org/en/docs/http/websocket.html).
   Требуется корректная передача hop-by-hop Upgrade/Connection,101 от backend и
   согласование idle/read timeout. Установленная nginx version важнее текущих defaults
   документации; безопаснее explicit proxy_http_version1.1 в нужном location.
9. [uTLS upstream README](https://github.com/refraction-networking/utls/blob/master/README.md).
   Проект описывает изменение ClientHello и прямо ограничивает browser parroting;
   это не готовая Rust/Android библиотека и не доказательство сходства всего трафика.
   Поэтому требование «неотличим от Chrome→Cloudflare» не включено в success gate.

## Платформа

10. [Android FGS timeouts](https://developer.android.com/develop/background-work/services/fgs/timeout)
    и [FGS service types](https://developer.android.com/develop/background-work/services/fgs/service-types).
    Справочные первичные источники для уже существующего P15/P16 контракта; при новой
    platform правке перепроверить актуальные target/API требования. HC не обещает
    бессрочную background доставку и не меняет тип сервиса ради обхода ограничений.

## Граница доказательств

Источники помогают понять protocol/API, но не подтверждают сборку ME55, работоспособность
чужого устройства, доступность домена, обход DPI провайдера или правильность нового
candidate. Эти свойства закрывают собственные HC tests/pcaps/live acceptance.
