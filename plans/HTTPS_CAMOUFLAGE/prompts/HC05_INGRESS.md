# HC05 — Подготовить HTTPS ingress и его эксплуатацию

Корень `E:\__Qwen1\ME55`. Общий HC contract обязателен, согласование пакета уже
есть; browser запрещён. Предусловие HC04; следующий HC06. Public rollout будет HC13.

## Цель и входы

Production-пригодный fixed-destination TLS/WebSocket ingress, проверенный на local
Linux стенде. Читай ops/bootstrap/*.sh и units полностью перед reuse; nginx-manifest
locations, OPERATIONS, relay quotas в behaviour, actual WS listener implementation.
Не исполняй старые deploy scripts без понимания profile rollback.

## Реализация

1. Добавь `ops/https/` конфигурации, read-only preflight, versioned deployment и
   rollback runbook. Existing nginx предпочтителен; не устанавливай конкурирующий
   reverse proxy на занятый443 и не перезаписывай global nginx.conf.
2. Exact transport location: fixed loopback upstream, explicit HTTP1.1, Upgrade/
   Connection handling, bounded headers/body/handshake timeouts, buffering off для
   duplex, no accidental caching/compression/redirect, appropriate idle/read timeout.
3. Нельзя `proxy_pass $arg_target`, arbitrary CONNECT, arbitrary Host routing,
   публичный debug/admin/IPC upstream. Plain request на transport path получает
   контролируемый HTTP отказ; root/unknown сохраняют штатное поведение сайта.
4. Auth bypass только в точном ME55 location при необходимости; не отключать auth
   у всего домена. `Authorization`/cookies другого приложения не передавать в node.
   Browser Origin не auth для public native P2P; backend Noise/quotas обязательны.
5. Same process/same profile/same PeerId: разрешённый raw listener и WS listener
   обслуживаются одним swarm. Loopback port выбирается после проверки, не hardcode
   как будто свободен. Public ingress→loopback hop не выходит на внешний интерфейс.
6. TLS key permissions, chain, expiry/renewal hooks, nginx reload и current-worker
   draining прописаны. Полная сеть между двумя серверами не считается loopback:
   если пришлось split ingress/backend, этот hop также требует authentication/
   encryption и отдельного ADR; предпочтение co-location без новой доверенной сети.
7. Раздели per-IP edge limits и Noise per-peer/global relay quotas. Продемонстрируй
   эффект loopback aggregation на реальных libp2p limits; исправь узко без общего
   отключения лимитов. XFF только из доверенного proxy, не авторизует PeerId.
8. Configure public external WSS address явно. Reservation не отдаёт127.0.0.1,
   0.0.0.0 или private WS backend. Не добавляй непроверенные endpoints в live manifest.
9. Ops health различает cert validity, HTTP transport availability, Noise expected
   peer, reservation, keeper durable write/read. Простого HTTP200 недостаточно.

## Проверки

Nginx config validation + local TLS/WS smoke с реальным node; normal root/auth
не изменились. Wrongpath/non-upgrade/text/giantheaders/slowloris/idle/reload/backend
down ведут к bounded refusal/recovery. Local multi-client quota test показывает,
что один шумный клиент ограничен, а остальные не потеряли весь backend из-за127.0.0.1.
Ограниченные synthetic load только в local harness, не атака на public VPS.

Проверь response metadata не отдаёт credentials/internal destinations, доступ к
backend port с внешнего namespace закрыт, reload не меняет identity/DB. Запиши
RSS/FD/timeout бюджеты и observed failures; не называй их unlimited service.

## Deliverables / non-goals

Ops templates/scripts, local test harness, integration evidence, rollout/rollback/
renewal runbook. Не переносить другие сайты, не покупать домены, не заводить второй
мессенджерный backend, не обновлять публичную инфраструктуру до HC12 review.

## Acceptance

R02/R05 и относящиеся TLS/DoS/ops criteria PASS локально. Сохранить deploy-ready diff
с явными placeholders для ещё неизвестного standby hostname. Обновить STATUS, HC06.
