# Приёмка: обязательные утверждения, фальсификация, доказательства

Для каждой строки исполнитель записывает PASS/FAIL/NOT_RUN, source hash, команду,
лог/pcap artifact и ограничения среды. Наличие тестового файла не равно PASS.
Внешняя/физическая строка не закрывается unit test или устным предположением.

## Carrier / TLS / policy

| ID | Проверка | Требуемое доказательство |
|---|---|---|
| T01 | TCP443 снаружи начинает настоящий TLS, без libp2p preamble | PCAP + dissector ClientHello/ServerHello, negotiated TLS1.3 |
| T02 | HTTP1.1 WS handshake соответствует ALPN | Client/edge evidence ALPN http/1.1,101; отсутствие H2/H1 mismatch |
| T03 | Неверные CA, SAN, expired/not-yet-valid cert отклоняются | Реальные TLS endpoints negative matrix, ноль Noise/application acceptance |
| T04 | Правильный cert, неправильный Noise PeerId отклоняется | Controlled rogue backend, очередь сохранена, no application commit |
| T05 | WS/manifest redirects не выходят из разрешённого HTTPS origin |302→http/другойhost/path, hit counters показывают отсутствие redirected request |
| T06 | Partial read/write, Pending, cancel, close, ping/pong, fragmentation | Двусторонний exact-byte digest, no lost/duplicated bytes, bounded completion |
| T07 | Oversize frame/message/header не OOM | Негативные клиентский и серверный тесты, RSS/queue upper bounds |
| T08 | Backpressure медленного reader | Pipelined many streams, memory plateau, cancellation освобождает FD/tasks |
| T09 | WSS(DNS(TCP)) сохраняет hostname | IDN/ASCII, wrong host, DNS answer variation, certificate checks |
| T10 | Feature-off и legacy builds работают как раньше | Compile/test matrix; no silent activation of WSS/defaults |
| P01 | Strict исключает любой raw P2P dial/listen | Packet capture + deny harness; raw TCP,ws,UDP/QUIC,IPv6 candidates, no SYN/listen |
| P02 | Late implicit dial не обходит guard | Kad/request-response/relay-returned/PEX/Identify/CLI injection exercises |
| P03 | Strict при недоступном WSS остаётся strict | Shutdown both ingress; no raw retry, persistent visible queued/error state |
| P04 | Policy switch закрывает старые raw connections | Established legacy→strict lifecycle, no falsely strict status during overlap |
| P05 | DNS policy честная | Capture resolver traffic; UDP53 exception declared,443-only variant отдельно |
| P06 | Invalid combination не игнорируется | strict+obfs/raw address/disabled feature/public ws → typed startup/config refusal |

## Relay / discovery / keeper

| ID | Проверка | Требуемое доказательство |
|---|---|---|
| R01 | Два cold клиента получают WSS circuit reservation | Реальный P2PNode, both local hops WSS, DM без прямого fallback |
| R02 | Backend listen address не external | Reservation/Identify/cache inspection: нет loopback/unspecified WS |
| R03 | Primary fail → standby без restart клиента | Pending DM/ACK доходит, old bytes/hash/expiry сохранены |
| R04 | Nginx reload/idle/relay crash | Bounded reconnect без storm; тот же PeerId и current DB |
| R05 | Proxy quotas не объединяют всех клиентов ошибочно | Multi-client local load, edge limits + backend peer/global counters |
| R06 | Relay byte/duration cap отрабатывает с recovery | Не «успех» после исчерпания512KiB; retry нового circuit и no duplicates |
| D01 | Signature/expiry/min-version/pin неизменны | Tamper/truncated signature/invalid time/floor fixtures negative |
| D02 | Old parser читает аддитивный manifest | Frozen legacy schema/verification fixture; старые raw routes не сломаны |
| D03 | Roles не приобретаются через PEX/адрес | Conflicting peer/capability/limits/duplicate-identity tests |
| D04 | First dial использует effective HTTPS config | Instrumented startup, first packet capture, no early DEFAULT_RELAYS4001 |
| D05 | Два URL одного PeerId не две replica | Two receipts accounting + duplicate endpoint matrix |
| D06 | Cache не продлевает signed expiry | Restart valid/expired/corrupt cache; no cleartext fallback |
| M01 | 20+20 offline DM, sender stopped | Actual application history, two distinct keeper receipts, WSS paths |
| M02 | Group onboarding/SKD/payload/reply при offline member | Cold3-node existing fixture over WSS, coherent roster/no duplicates |
| M03 | Direct+mailbox replay одна application запись | Shared receipt proof, original history IDs, no false delivered |
| M04 | COMMIT failure не ACK | Existing fault hooks over carrier; sender remains pending |
| M05 | Fetch/cursor/ACK restart и lost response | Both endpoint restarts + keeper restart; bounded durable recovery |
| M06 | Route change не меняет crypto bytes | Before/after exact wire hash/expiry; no replacement DR/identity |

## ОС, fingerprint, release

| ID | Проверка | Требуемое доказательство |
|---|---|---|
| O01 | Windows настоящий GUI использует policy | Native build/run + actual IPC/status; CLI-only check недостаточен |
| O02 | Android настоящий APK включает transport/mobile | Actual cargo tauri android build, APK lib/ABI/features manifest |
| O03 | Activity recreation / Service cold start | Native device/emulator evidence, один node/ProfileLock, persisted policy |
| O04 | Background≤10min, resume catch-up | Native timestamps, stop/restart contracts; no added FGS/wakelock bypass |
| O05 | Wi-Fi↔mobile/VPN switch | Устройства в разных сетях, повторная DNS/TLS, no route edits, strict preserved |
| O06 | Upgrade сохраняет профиль и signing continuity | Real candidate fingerprint/package/version, history/PeerId/DEK check |
| F01 | Есть testable censorship model | Описанный lab filter пускает WSS и блокирует raw, applied same workloads |
| F02 | Claims ограничены evidence | JA3/JA4 где доступно,ALPN,SNI,length/timing; no universal DPI claim |
| F03 | Active prober обнаруживает или не обнаруживает endpoint | Local probe report; public signed URL не выдаётся за секрет |
| F04 | Нет browser fingerprint «из воздуха» | Browser не запускался; reference capture только предоставленный, иначе NOT_RUN |
| B01 | Windows/Linux/Android source один | Source manifest включает untracked,dist,gen/android,ops,Cargo.lock |
| B02 | HTTPS feature в фактических binaries | Build flags + runtime diagnostic + route smoke, не только cargo check |
| B03 | Подписи/хеши указаны честно | SHA256,apksigner certificate,Authenticode; throwaway≠stable |
| B04 | Два независимых production ingress | Separate reachable origins/hosts; primary-off test сохраняет standby |
| B05 | Сертификат и manifest renewal не ломают peer | Staged renewal/reload + verification; local signing key не копирован |
| B06 | Нет регрессии общего продукта | Existing lib/network/profile/webbridge suites, documented preexisting debt |
| B07 | Review устранённые Critical/High | Reproducible findings, repair/regression evidence; internal≠external audit |

## Численные performance baselines

HC02 и HC09 фиксируют одинаковую машину, RTT/loss/payload/число соединений и comparison
legacy vs WSS. Минимум30 cold handshakes,100 application messages с распределением
размеров, idle наблюдение≥15min на desktop, reconnect burst с обоими ingress.
Считать p50/p95,bytes,peak RSS,FD/task counts, handshake failures; не делать сильные
статистические выводы из одного потока. Ограничения машины/TC/network shaping записать.

Для локального здорового стенда ориентир:100/100 committed messages без duplicates,
не более одного bounded reconnect state на endpoint, отсутствие линейного роста RAM
при backpressure, завершение handshake в установленный30s deadline. Нельзя повышать
пределы или выкидывать slow samples, чтобы получить PASS. Remote SLO зафиксировать по
измеренному каналу отдельно; мобильная батарея требует реального device measurement.

## Контроль длительной доставки

Если transport меняет keepalive/retry/retention paths, повторить controlled-clock48h
как regression и long lived connection test. Полная физическая48h проверка старого
P24 остаётся обязательной для заявления о готовом мессенджере; elapsed fake clock
не выдаётся за двое суток. HTTPS-трек не продлевает retention и не сокращает P24.

## Уровни финального результата

- `SOURCE_VERIFIED`: реализация/локальные negative/network/build проверки закрыты.
- `LIVE_TRANSPORT_VERIFIED`: дополнительно оба реальных ingress и signed discovery.
- `DEVICE_ACCEPTANCE_VERIFIED`: дополнительно реальные Windows↔Android/сети/lifecycle.
- `HC_COMPLETE`: все обязательные строки применимой матрицы PASS; no hidden blockers.

Если отдельное требование неприменимо (например HttpsPreferred не выпускается),
нужен N/A с design rationale, не подмена неудобного обязательного теста. Нет устройств
или DNS — NOT_RUN/EXTERNAL_PENDING. Старый P22 внешний аудит и общий P25 не закрываются
тем, что HC имеет internal security review.
