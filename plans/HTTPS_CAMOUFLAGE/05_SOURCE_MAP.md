# Карта проверенных исходников и обязательного повторного чтения

Пути ниже относительно `E:\__Qwen1\ME55`. Строки — ориентиры среза28.10.2026;
symbol/search + SHA из SOURCE_SNAPSHOT важнее неизменности номеров после правок.
Проведён архитектурный разбор transport/discovery/runtime/delivery boundaries,
а не новый полный криптоаудит каждого алгоритма. Runtime тесты в ходе подготовки
промптов не запускались; cited старые результаты явно взяты из журнала.

| Файл / symbol | Что подтверждено | Значение для HC |
|---|---|---|
| Cargo.toml, Cargo.lock | libp2p0.53.2,core0.41.3,multiaddr0.18.2; websocket off | Новая feature/dependency должна быть совместима |
| src/core/node.rs::P2PNode::start (около417) | TCP→optionalScramble→Noise→Yamux; внешний DNS; relay builder | Главная точка замены transport construction |
| node.rs::NewListenAddr (около1004) | Relay-server adds every listener as external | Нельзя рекламировать loopback WS |
| node.rs::connect_to_peer / NodeCommand::Connect | Прямой swarm.dial | Нужен strict admission до I/O |
| node.rs::ConnectionEstablished | PEX writeback/provenance, connection tracking | Route не равно peer presence, policy-switch cleanup |
| node.rs::handle_behaviour_event | mDNS candidates,Kad,RR,Identify,ping | Implicit address paths / testing |
| node.rs::process_incoming_dm (около2261) | Общий application receive entry | Carrier не меняет commit/ACK/return-prekey semantics |
| src/core/config.rs | raw DEFAULT_RELAYS,relay_only,effective_relays/keepers | Новый typed policy и startup precedence |
| src/cli.rs; src/entry.rs (около116) | Config создаётся из flags,relay_only=false | Нельзя ограничиться новой CLI строкой |
| src/core/relay_recovery.rs::new/maintain/dial_recipient | Bounded retry/listeners/circuit addresses | WSS prefix должен сохраняться на retry/reservation |
| src/core/seed_recovery.rs::load_bootstrap_seeds | CLI/signed/hardcoded/PEX/DNS,roles mutation | Инициализация RelayRecovery сейчас раньше discovery |
| src/network/tcp_recovery.rs::RecoverableTcp | Windows AddrInUse retry before upgrade | Сохранить legacy behaviour, не raw downgrade |
| src/network/behaviour.rs::Behaviour::new | DM8,prekey2,repair3,group-recovery1,mailbox1;Toggle | Transport feature не прикладной wire bump |
| behaviour.rs relay_config | Byte/time/global/per-peer quotas | Reverse proxy меняет IP aggregation |
| src/network/bootstrap.rs::fetch_signed_manifest | reqwest10s,64KiB,default redirects | Нужна strict HTTPS redirect policy |
| bootstrap.rs::seed_address | TCP present + one finalPeerId,≤512 | Не достаточно как WSS grammar validator |
| bootstrap.rs::verify_manifest_bytes | Ed25519 raw body,JSON1,times,floor,roles | Сохранять trust checks, additive endpoints |
| src/network/bootstrap_tests.rs | Shape/signature/time/semver tests | Расширить negative/old parser/startup matrix |
| src/network/scramble.rs::scramble_handshake (575–660) | Listener replies representative до shared-key derivation | Исправить no-response active-probe claim |
| scramble.rs::MaybeScrambled/ScrambleStream | futures-io,framing/jitter/directional keys | Не ставить wrapper перед TLS; не менять crypto |
| src/core/mailbox_v2.rs::trusted_mailbox_peers | Dedup peer,config roles,seed address parse | Origins не новые keeper identities |
| mailbox_v2.rs::maintain_mailbox_sender | add_peer_address/send_request,immutable job | Скрытый dial должен соблюдать strict |
| src/core/mailbox_receive.rs::maintain_mailbox_receiver | List/fetch/ACK scheduling | Recovery/route change регрессии |
| src/storage/mailbox_receive*.rs | Durable cursor/fetch/receipt gate/ACK tasks | Сохранять metadata/exact wire/TTL |
| src/storage/mailbox_v2.rs; src/storage/keeper.rs | client jobs,keeper schema1/quotas | Новый carrier не новый storage backend |
| src/network/mailbox_codec.rs | RPC bounds ниже WS parse | RPC cap не заменяет WS allocation cap |
| src/protocol/mailbox*.rs | Signed records/RPC/receipts | TLS result не delivery proof |
| src/core/pq_policy.rs; src/storage/pq_policy.rs | Actual suite enforcement/proofs | Нельзя изменить route fallback на crypto fallback |
| src/crypto/{ratchet,x3dh,megolm,sealed_v2}.rs | Application crypto boundaries | Изменения в HC не требуются |
| src/storage/store.rs::commit_received_dm_state | Transactional state/history/receipt | E2E fault fixtures должны работать over WSS |
| src/crypto/keyring.rs; src/core/profile.rs | DEK/profile ownership | No newprofile/wipe/ephemeral workaround |
| src/mobile.rs | Process runtime/coordinator,profile main,Config::default | Shared mobile transport setting required |
| src/android_ctx.rs | Application context/JavaVM | Native lifecycle/config/DNS без Activity ownership |
| src/core/runtime_owner.rs/tests; core/mod.rs | Реальный зарегистрированный coordinator | Старый handoff draft description устарел |
| gen/android/.../NodeRuntime.kt,MainActivity.kt,ME55Service.kt | Leases,budget10min,onTimeout | HTTPS не новый FGS и не вечный retry |
| gen/android/app/build.gradle.kts,Manifest.xml | SDK36,ARM APK,sign config,cleartext attr | Actual Rust socket guard + actual APK build |
| src/gui/app.rs; dist/app.js | IPC/roundtrip/revision/status/partialP17 | Minimal settings/status без общего redesign |
| src/webbridge.rs; webbridge_auth.rs | Local authenticated IPC,optionalWS | Не публиковать это как network transport |
| tests/two_node_e2e.rs | Actual DM/group/fault/repair/PQ cases | Adapt existing semantic scenarios |
| tests/relay_recovery.rs | Failed seed/relay restart/forced circuit | Same behaviours через WSS |
| tests/mailbox_keeper_e2e.rs | Actual40bidirectional offline +group/catch-up | Не заменить raw keeper echo |
| .github/workflows/ci.yml | Старые jobs без полной GUI/mobile matrix | Добавить HTTPS feature validation |
| ops/bootstrap/OPERATIONS.md | Два deployedP12 peers,profiles,units,publish/rollback | Read-only факты до HC13, currenthealth UNKNOWN |
| ops/bootstrap/install-keeper.sh | Сохранение current profile при rollback | Не выполнять старый DB restore pattern |
| ops/bootstrap/nginx-manifest.conf | Only2exact auth bypass locations | Новый location должен быть узким |
| ops/bootstrap/manifest.json | JSON1/raw4001/roles/expiry | Не опубликованные WSS origins |
| plans/COMPLETION_STATUS.md tail | P15/P16 tests/candidates,partialP17 | История содержит более свежие сведения, чем header |
| plans/HANDOFF_CONTINUE_TO_RELEASE.md | P01–P14 evidence/permissions | Не руководство восстанавливать старый P15 draft |
| PRODUCT.md,DESIGN.md | Lumen/Orbit канон; product wire text устарел | Не трогать дизайн, claims сверять с code |
| ENTITY.md §9 | Старое пофайловое согласование | Прямой новый scoped user request покрывает HC |
| audit/*; plans/ROADMAP.md | Модель угроз/инварианты/исторические Fxx | Устаревший claim не доказательство current guarantee |

## Upstream, изученный отдельно от Cargo.lock

- Локально: `C:\Users\a\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\libp2p-0.53.2\src\builder\phase\websocket.rs`.
- Локально: тот же registry, `multiaddr-0.18.2\src\protocol.rs` / `from_url.rs`.
- Архив libp2p-websocket0.43.0: источники перечислены в06; извлечённые **текстовые**
  research copies находятся в `target/https-camouflage-research/` (не product dependency).
  `framed.rs:41` — default256MiB; listener builder примерно448–453; dial path примерно
  309–375; parse WSS hostname примерно473–523; `tls.rs:72–89,136–145` — client API.

Эти copies можно заново получить из exact archive/hash. Не импортируй research файлы
в src автоматически и не выдавай их за установленную уже patched dependency.
Первоначальный пользовательский текст сохранён в `ORIGINAL_REQUEST.txt` для traceability.
