# ME55 — мастер-план: от текущего состояния до подписанного APK

> Продолжение от 27.10.2026: [25 промптов до первой стабильной версии](COMPLETION_PROMPTS.md).
> Очередь учитывает октябрьский аудит M01–M37, пакеты из `RELIABILITY_WAVE0.md`,
> рабочие Lumen/Orbit, испытания Windows/Android и выпуск. Исторические статусы
> ниже не заменяют актуальную проверку; создание очереди не означает выполнение этапов.

> Исполнение очереди: [COMPLETION_STATUS.md](COMPLETION_STATUS.md). На 27.10.2026
> P01–P14 подтверждены в описанном объёме. Оба public relay/keeper обновлены; signed manifest и live restart проверены. P13: 40 actual offline DM в обе стороны, группа, recipient ACK и controlled-clock 48h passed. P15–P16 разрешены единым пакетом и выполняются. Физический Android и новый stable EXE/APK ещё не приняты.

> Сквозной план «harden → ship Android», объединяющий результаты swarm-аудита
> (3 раунда, 24 подтв. находки) и Android-трек (`plans/APK_PLAN.md` / `plans/ANDROID.md`).
> Создан 2026-06-08. Источник истины по статусу — этот файл + `audit/SELF_AUDIT.md`.

## Контракт автономии (выбран заказчиком 2026-06-08)

| Кто | Что делает |
|---|---|
| **Человек (заказчик)** | (1) Провижининг тулчейна — M0 (rustup + Android Studio SDK/NDK/JDK), без него тут нет build/test/commit. (2) **Гейт каждой крипто/wire-правки** (TLA Level 3). (3) Ops: VPS под relay, генерация `MAINTAINER_PUBKEY`, SSH. (4) git-коммиты (нет git на машине). |
| **Swarm / ассистент (макс. автономия после M0)** | Планирование, рой-анализ/дизайн (Workflow), написание **не-крипто** кода без поштучного гейта, регресс-тесты, прогон `cargo test --lib`, доки, scaffolding Android-обвязки. Крипто/wire — пишет, но коммит/применение после гейта. |

**Жёсткое правило (ENTITY §8):** ни одна крипто/wire-правка не уходит в дерево без (а) гейта человека и (б) зелёного `cargo test --lib`. До M0 любой код — черновик, не верифицирован.

---

## Фаза 0 — База и провижининг

| Шаг | Владелец | Блокер? | DoD |
|---|---|---|---|
| **0.1** Записать все 24 находки в `audit/SELF_AUDIT.md` (F13+), расширить scope §27/§17/§G | ассистент (автономно, без тулчейна) | нет | находки зафиксированы с `file:line`, severity, fix-направлением |
| **0.2** Провижининг: rustup + `aarch64-linux-android` target + Android Studio (SDK/NDK/JDK) + `cargo-tauri`/`cargo-ndk` | **человек** | **ДА** — всё ниже ждёт | `cargo build` и `cargo test --lib` (119/119) идут локально |
| **0.3** Зафиксировать зелёную базу desktop: `cargo test --lib` 119/119 | ассистент | нет (после 0.2) | базовый прогон зелёный, снимок до правок |

> До 0.2 ассистент может: писать черновики правок, гонять рой (read-only), писать доки/тесты «вслепую». Верификация — только после 0.2.

---

## Фаза H — Hardening (24 находки → 7 work-packages)

Порядок — по severity и кластеру первопричины. Каждый WP = один TLA-инкремент с гейтом.
Каждый WP **обязан**: сохранить `cargo test --lib` зелёным + **добавить регресс-тест**, пиннящий фикс.

### WP-G — Group-control authority §25 ⚠️ ПЕРВЫМ (1 Critical + 3 High + 1 Low)
- **Находки:** C1 founder-takeover; H1/H2 SKD install без watermark; H3 Leave-replay; R1-L7 GroupControl version lever + unsigned SenderKeyDistribution.
- **Файлы:** `core/node.rs` (`process_group_control` арки CreateGroup/SenderKeyDistribution/Leave), `storage/store.rs` (`group_upsert`; новый watermark-стейт), `protocol/group.rs`.
- **Суть фикса:** founder_pid **write-once** per group_id (`group_get`-precheck / INSERT-OR-IGNORE); per-(group,sender) `(epoch,index)` watermark для SKD-install; per-(group,member) last-Leave-epoch; epoch-монотонность во всех арках; подписать `SenderKeyDistribution`.
- **Wire/at-rest:** ⚠️ да — бамп group-control домен-сепаратора (напр. `ME55-group-ctrl-v2`) + `ver` поле; миграция схемы (`storage-migration`, PRAGMA user_version).
- **Рой:** `crypto-sentinel` + `wire-protocol-architect` дизайн → `red-team` верификация фикса (что takeover закрыт).
- **Гейт:** крипто+wire → человек. **DoD:** PoC-takeover из C1 больше не проходит (регресс-тест); SKD/Leave-replay отбиваются.

### WP-W — PQ-downgrade hardening (1 High + 1 Medium)
- **Находки:** R1-H1 `pq_prekey`-strip fails-OPEN; R1-M5 prekey proto-id capability.
- **Файлы:** `network/behaviour.rs` (PrekeyResponse), `core/node.rs` (X3DH hello/derive), `crypto/x3dh.rs`.
- **Суть:** свернуть transcript-hash полного PrekeyResponse (вкл. наличие `pq_prekey`) в HKDF info/salt X3DH → strip даёт другой SK и fail-closed; **либо** подписанная capability-аттестация. Расширить scope §27 в доках.
- **Wire:** ⚠️ да — бамп `/ME55/prekey/<ver>` или X3DH info. **Рой:** `crypto-sentinel` дизайн → `red-team`. **Гейт:** человек.
- **DoD:** strip `pq_prekey` → сессия НЕ встаёт молча классической (регресс-тест).

### WP-K — Key & session lifecycle (1 High + 1 High + 1 Medium)
- **Находки:** R1-H2 ephemeral-DEK silent fallback; R3-3 signed-prekey не ротируется; R3-4 offline-outbox не persist'ит сессию.
- **Файлы:** `crypto/keyring.rs` + `entry.rs` (fail-closed/`--allow-ephemeral-dek`); `core/identity.rs` + `node.rs` (ротация signed-prekey: current+previous, расписание); `node.rs` `try_send_or_queue` (persist_session до постановки ciphertext).
- **Связь с Android:** desktop-половина DEK-фикса здесь; Keystore-бэкенд — в Android M4.
- **Wire/at-rest:** prekey-ротация — additive; DEK-фикс меняет поведение запуска, не формат.
- **Гейт:** крипто → человек. **DoD:** keyring-недоступен → hard-fail (не тихий ephemeral); prekey ротируется; рестарт-then-drain продолжает ту же сессию.

### WP-N — Network trust hardening (2 High + 1 Low)
- **Находки:** R3-1 PEX poisoning/eclipse; R3-2 open relay; R3-7 `min_client_version` inert.
- **Файлы:** `core/node.rs` (PEX writeback в `ConnectionEstablished`; min-version проверка), `network/behaviour.rs` (relay `Config` ACL), `storage/store.rs` (peer_cache schema: source/per-/24 cap).
- **Суть:** writeback **только outbound-dial к проверенному seed**; ранг PEX **ниже** подписанного манифеста; cap per-/24; relay-reservation ACL (контакт-лист / obfs-token); читать и применять `min_client_version`.
- **Wire:** нет (поведение discovery). **Рой:** `network-transport` дизайн → `red-team` (eclipse-сценарий). **Гейт:** транспорт — лёгкий гейт (не крипто-ядро).
- **DoD:** 50 Sybil-inbound не вытесняют seed'ы; relay не форвардит произвольным пирам.

### WP-R — Ratchet/megolm auth & persist ordering (2 Medium)
- **Находки:** R1-M3 `try_skipped` mutation-before-auth; R1-M4 zero-nonce reuse при persist-fail.
- **Файлы:** `crypto/ratchet.rs` (`try_skipped`: peek → decrypt → remove **только** на Ok); `core/node.rs` + `crypto/megolm.rs` (persist **до** отправки; persist-fail = hard send-fail).
- **Wire:** нет. **Гейт:** крипто → человек. **DoD:** deniable-mode инъекция не выселяет skipped-ключ; persist-fail не отправляет ciphertext.

### WP-S — Storage & mailbox durability (1 Medium + 1 Medium + 2 Low)
- **Находки:** R1-M6 F12 неатомичная миграция; R2-M1 mailbox ACK не аутентифицирован; R2-L1 mailbox TTL без `expires`; R3-8 session-count неограничен.
- **Файлы:** `storage/store.rs` (атомарная миграция; idle-session sweep), `core/node.rs` + `network/mailbox.rs` (recipient-signed ACK-токен; `kad::Record.expires`).
- **Wire:** ACK-токен — additive (домен-сепаратор новый). **Рой:** `storage-migration` + `network-transport`. **Гейт:** лёгкий. **DoD:** подделанный ACK отвергается; миграция идемпотентна; сессии выселяются по idle.

### WP-D — Docs & hygiene (2 Low + 2 Info)
- **Находки:** R2-L2 sealed HKDF info namespace; R2-I1 scramble §17 doc-drift; R3-Info chmod→Windows ACL (Windows — основная платформа!); §27 doc scope.
- **Файлы:** `crypto/sealed.rs` (const rename), `audit/INVARIANTS.md` §17/§27, `core/identity.rs` (Windows DACL в `save()`).
- **Гейт:** const-rename — крипто (домен-сепаратор!) → человек; доки — автономно. **DoD:** доки сходятся с кодом; identity.json защищён и на Windows.

---

## Фаза A — Android (после Фазы H; детали в `plans/APK_PLAN.md`)

| Веха | Что | Связь с Фазой H |
|---|---|---|
| **M0** | Тулчейн зелёный, ядро линкуется под `aarch64` | = Шаг 0.2 (общий) |
| **M1** | Каркас Tauri-mobile (`mobile_entry_point`, перенос `dist/`) | — |
| **M2** | Нода на телефоне + DM по LAN (mDNS) | — |
| **M3** ★ | Relay-VPS развёрнут + интернет Android↔ПК (4G→relay→ПК) | нужен `MAINTAINER_PUBKEY` из WP-N |
| **M4** | Android Keystore DEK-бэкенд | **дополняет WP-K** (desktop-половина уже сделана) |
| **M5** ⚠ | Приём в фоне (foreground Service) — самая трудная | — |
| **M6** ★ | Продуктизация + **подписанный APK** + финальный `red-team`-проход | повторный swarm-audit включает фиксы Фазы H |

---

## Критический путь (end-to-end)

```
Фаза 0:  0.1(findings)║автономно   0.2(provision)═человек ─► 0.3(green base)
                                                  │
Фаза H:  WP-G(Critical) ─► WP-W,WP-K,WP-N(High) ─► WP-R,WP-S(Medium) ─► WP-D
         (каждый: TLA + крипто-гейт + регресс-тест + cargo test --lib зелёный)
                                                  │
Фаза A:  M0(=0.2) ─► M1 ─► M2 ─┬─► M3 ★ интернет-связь (нужен MAINTAINER_PUBKEY ← WP-N)
                               └─► M4(Keystore ← WP-K) ─► M5(фон) ─► M6 ★ подписанный APK
```

- **Можно параллелить:** не-крипто WP (WP-N transport, WP-S storage, WP-D docs) идут роем параллельно крипто-WP, которые гейтятся последовательно.
- **Ранний демо-результат:** M3 (Android↔ПК через интернет). **Финал:** M6.

---

## Сквозные дисциплины

1. **Регресс-гейт:** после каждого WP/M — `cargo test --lib` (база 119/119) + новые тесты фикса. Красный тест = стоп.
2. **Wire-бампы дёшево СЕЙЧАС:** userbase нет (`MAINTAINER_PUBKEY` placeholder), поэтому WP-G/WP-W/WP-S wire-изменения делать до релиза, пока нет требования обратной совместимости.
3. **Swarm-чекпойнты (ENTITY §9.1):** дизайн каждого крипто-WP — рой `find→adversarial verify`; перед M6 — финальный `Swarm, audit:` повторно по изменённым модулям.
4. **Гейт человека:** крипто/wire-файлы — подтверждение перед записью; транспорт/storage/доки — лёгкий гейт или автономно.
5. **Без git тут:** ассистент правит файлы; коммиты/пуш — человек (author `kabuto-lab` / `hdart.ru@gmail.com`, `-c safe.directory`).
7. **Координированный wire-bump (интеграция всех WP — батчить В ОДИН).** Четыре правки меняют wire/at-rest деривацию; пре-релиз (нет userbase) их надо свести в ОДИН протокол-версионный бамп, а не 4 флаг-дея: (a) WP-G — `GROUP_CTRL_DOMAIN_SEPARATOR_V2` + `ver:u32` + подписанный SKD; (b) WP-W — `/ME55/prekey/2.0.0` + `pq_mandatory` + capability-поля; (c) WP-K — `x3dh_identity_pub` в FirstMessageHello (DH2-операнд); (d) WP-D F26 — переименование sealed HKDF-info (`ME55-sealed-key-nonce-v1`). Все четыре проходят крипто-гейт ВМЕСТЕ, один регресс-прогон, одна запись «v2 wire» в ROADMAP. Последовательность гейтов: миграционная лестница (§6) → подписи/домен-сепараторы → node.rs enforcement-арки → wire-поля → регресс-тесты 119+.

6. **Аллокация версий миграций (выявлено WP-N design):** независимый дизайн WP столкнул номера — WP-G и WP-K оба брали `1→2`. Канон: **WP-G `1→2`** (group watermarks) → **WP-K `2→3`** (dek_fingerprint / prekey_gen / key_transitions) → **WP-N `3→4`** (peer_cache columns). Применять лестницей в `store.rs::open`, каждый шаг гейтится `< target` и идёт по порядку (v1-БД проходит все), номер не перепрыгивать — иначе пропущенный предшественник тихо не выполнится.

---

## Трекер статуса

- [x] 0.1 SELF_AUDIT.md (F13–F36 записаны 2026-06-08; F1 помечен RESOLVED) ✅
- [x] T1/B5 черновик Android-манифеста (`plans/android-manifest-snippet.xml`) ✅
- [x] 0.2 Провижининг тулчейна ✅ (2026-06-08: Rust 1.96 + 4 android targets, NDK r27c, JDK21 JBR, SDK API36, VC++ msvc; env set)
- [x] 0.3 Зелёная база ✅ **`cargo test --lib` = 145/145** (не 119 — дерево выросло)
- [~] WP-G Group authority (Critical) — design CONVERGED + **IMPL IN PROGRESS** (storage substrate done, 152/152 green):
   - Step 1 ✅ `group_upsert` founder write-once + epoch MAX
   - Step 2 ✅ watermark tables + atomic `user_version 1→2` migration + accessors (`their_sender_watermark_get`/`install_atomic`/`group_leave_epoch_*`) + `group_forget` cascade / `their_sender_key_delete` retain
   - Step 3 ✅ megolm `gen` counter + `SenderChain::rotated()` + `current_bundle` carries gen (153/153; serde-default backward-compat verified)
   - Step 4 ✅ group.rs signed-SKD: `DOMAIN_V2`/`VER_CURRENT`, SKD `ver`+`skd_sig`, `canonical_skd_bytes`, `new_sender_key_distribution_signed`, `verify_skd` (anti-re-attribution, returns signed (epoch,gen)), verify_signature SKD→BadSignature; transitional unsigned ctor kept (154/154)
   - Steps 5-8 ✅ node arms wired: CreateGroup loud-reject (F20) · SKD arm verify_skd→epoch-floor→chain-identity gate→install_atomic (F21/F22) · Leave epoch gate (F23) · send sites emit signed SKD + `rotated()`
   - Step 9 ✅ gate decision extracted to pure `skd_gate_decision` + 5 adversarial tests (bootstrap/replay/advance/rotation/stale)
   - **✅ WP-G COMPLETE — all 9 steps implemented & verified. `cargo test --lib` 159/159; aarch64 cross-build green. Critical founder-takeover + F19/F21/F22/F23 closed.** ~~Residual: 2-node e2e integration test (M2+).~~ **✅ 2-node e2e DONE (2026-06-09, `tests/two_node_e2e.rs`):** `group_create_and_message` drives founder CreateGroup write-once install on the receiver + signed SenderKeyDistribution + megolm group message end-to-end across two real swarms — the residual design-only verification couldn't close. SELF_AUDIT updated.
- [~] WP-W PQ-downgrade — **design RESOLVED** (`plans/WP-W-SPEC.md`); F13 reclassified High→Medium (Noise-transport); needs §4 deployment decision (pq_mandatory default?). **IMPL IN PROGRESS** (160/160): Step 1 ✅ identity capability-signing (`prekey_capability_signing_bytes`/`sign_prekey_capability` + strip-detectable test) · Steps 2-3 ✅ PrekeyResponse `suites`+`capability_sig` fields + responder signs. Steps 4-6 ✅: initiator verify (`capability_consistent` bit↔field + cap-sig); TOFU pin (`is_pq_downgrade`, reuses persisted pq-prekey); `pq_mandatory` flag (`--pq-mandatory`, default off) closes full-strip-to-legacy. **✅ WP-W COMPLETE** — 164/164, aarch64 cross green; F13/F17 closed (SELF_AUDIT updated). Residual: `/ME55/prekey/2.0.0` protocol-id deferred (config reject already fails closed); flip `pq_mandatory` default→on = recommended cutover (deployment call)
- [~] WP-K Key/session lifecycle — **IMPL IN PROGRESS** (`plans/WP-K-SPEC.md`, 166/166): Steps 1-3 ✅ F14 fail-closed DEK (`DekHandle`/`DekSource`, `--allow-ephemeral-dek` opt-in, hard-fail default; entry threads it). Steps 1-5 ✅ **F14** fail-closed DEK + fingerprint gate (committed `51c2616`). **F31a** ✅ rotation mechanism (`rotate_signed_prekey` current/previous + zeroize + gen, serde; 169/169). **F32** ✅ offline-outbox persists session before queuing. aarch64 cross green. WP-K spec §8 = status+design.
   - **DEFERRED — F31b** (gated core-handshake): wire-carried `x3dh_identity_pub` DH2 operand + responder current/previous trial + rotation scheduler. Changes X3DH + first-message wire; needs a 2-node integration test (lib suite can't cover). Design ready in WP-K-SPEC §8. Until then the signed prekey still doesn't rotate (F31 not closed).
   - **F33** = accepted v1 limitation (identity key not revocable; documented in SELF_AUDIT). KeyTransition record = future.
   - Remaining-small: F14 GUI error-surface on windowless ME55AGUI.
- [x] WP-N Network trust — **IMPLEMENTED** (174/174, aarch64 cross green): F29 PEX-eclipse core (peer_cache provenance + outbound-only recent_good + per-/24 cap + trim prefer-outbound + node gating); F35 min_client_version (`client_below_floor` + `--enforce-min-version`); F30 relay amplification bounds (`max_circuit_bytes`/duration/per-peer caps). Seed-rank (manifest>PEX) deferred — moot while MAINTAINER_PUBKEY=0 (WP-N-SPEC §7). Commit pending.
- [x] WP-R Ratchet/megolm ordering — **IMPLEMENTED** (175/175, aarch64 cross green): F15 `try_skipped` peek-then-remove-on-Ok (+ forged-skipped regression test); F16 `persist_session→bool` + persist-before-send hard-fail at all emission sites (encrypt_and_send_existing, deliver_kind_to_member, megolm group_send, offline try_encrypt_offline). Commit pending.
- [x] WP-S Storage/mailbox — **IMPLEMENTED** (182/182, aarch64 cross green): F18 F12-backfill+`user_version=1` bump now one `unchecked_transaction` (crash-atomic); F24 recipient-signed mailbox ACK (Ed25519 over `recipient‖sender‖slot‖SHA-256(wire)`, new domain `ME55-mailbox-ack-token-v1`, `mailbox_drop_by_id` + verify-before-act in `handle_mailbox_ack_result`, per-drop discriminator defeats same-slot cross-drop replay); F25 `Record.expires=now+DEFAULT_DROP_TTL` on all 4 put sites; F36 idle-session eviction in cleanup tick (`evict_idle_sessions`, persist-before-evict) made mailbox-poll-aware (`poll_mailbox_slots` enumerates persisted sessions from disk via `persisted_session_ids`, restore-on-demand for outbound). Commit pending.
- [x] WP-D Docs/hygiene — **IMPLEMENTED** (186/186, aarch64 cross green): F26 sealed `HKDF_INFO`→`ME55-sealed-key-nonce-v1` (namespaced domain separator, +pin/roundtrip tests); F27 NTOR info named consts `NTOR_INFO_D2L`/`L2D` + INVARIANTS §17 reconcile (zc→ME55, code↔doc pinned); F28 deniable-sealed mismatched-sender regression test (auth rests on ratchet AEAD, not sealed sender); §27 doc extended to PrekeyResponse-level pq strip + WP-W resolution; Windows owner-only DACL on `identity.rs::save` via `icacls /inheritance:r` under cfg(windows) (+cfg(windows) test). Commit pending.

**▶ HARDENING DESIGN PHASE COMPLETE (2026-06-08):** all 7 WP specs on disk (G/W/K/N/R/S/D), each adversarially design-verified + consolidated. Implementation of ALL of them blocked on M0 (`provision.ps1`) + crypto-gates. Next autonomous step requires the toolchain — design envelope fully spent.
- [x] M1 (✅ эмулятор) · [~] M2 (**протокол-логика ✅ in-process 2-node e2e** `tests/two_node_e2e.rs`: DM X3DH-bootstrap + двунаправленный ратчет + группа; on-device LAN/mDNS — за железом) · [~] M3 ★ (relay вписан, эмулятор подключился к VPS; живой DM not yet) · [x] M4 (✅ эмулятор: DEK round-trip) · [x] M5 (✅ эмулятор: фон-Service+уведомление; killer'ы — реальный девайс) · [~] M6 ★ (пайплайн подписи ✅; **адаптив-UI ✅**; **QR PeerId ✅ эмулятор**; **crypto-sentinel аудит M4/M5 — CHISTO (7/7 инвариантов HOLD, 0 Crit/High/Med)**; осталось: 2-device smoke + реальный релизный ключ)

**▶ 2-NODE E2E ИНТЕГРАЦИОННЫЙ ТЕСТ ✅ (2026-06-09, `tests/two_node_e2e.rs`).** Закрыта давняя residual-дыра (WP-G DoD + WP-K-SPEC §8): впервые два полных `P2PNode` гоняются над реальным libp2p-TCP-транспортом и проверяется, что сообщение расшифровывается на втором узле. Узлы — эфемерный `127.0.0.1:0`, mDNS/bootstrap/relay выключены, DEK `Ephemeral` + tempdir, встречаются только через явный `Connect` (никакой продакшн-инфры). 3 теста, все зелёные с первого прогона (10.6с): (1) `dm_roundtrip_bootstraps_x3dh` — A→B первое сообщение прогоняет prekey-fetch→X3DH→ратчет→request-response→at-rest в обе стороны; (2) `dm_bidirectional_and_second_message` — ответ + второе сообщение шагают двойной ратчет в обеих ролях; (3) `group_create_and_message` — CreateGroup (WP-G F20 write-once founder install на получателе) + подписанный SenderKeyDistribution + megolm-сообщение группы e2e. Добавлены 2 не-крипто/не-wire `NodeCommand` (`QueryListenAddrs`/`QueryConnectedPeers`, структурные read-only oneshot — детерминированное ожидание bind/connect вместо flaky-sleep). Гейты: `cargo test --lib` 189/189, `cargo test --test two_node_e2e` 3/3, `cargo build --features gui` ✅, `cargo ndk -t arm64-v8a build --lib` ✅. Урок: реализация+тесты ловят то, что design-only верификация не может — здесь подтверждено, что group-authority Critical-зона (WP-G) реально работает сквозь два узла.

**▶ Финальный security-пасс M4/M5 ✅ CLEAN (2026-06-09, crypto-sentinel):** аудит новой Android-крипто-поверхности — все 7 инвариантов HOLD, 0 Critical/High/Medium. M4 Keystore DEK: at-rest формат/AEAD/32-байтный DEK неизменны (KEK оборачивает ТОЛЬКО DEK, не at-rest строки; свежий provider-IV на каждый wrap; raw DEK не пишется на диск; framing length-checked); fail-closed (`allow_ephemeral=false`); `DekSource::AndroidKeystore` durable в fingerprint-gate. M5: уведомление несёт только base58 PeerId (`GuiEvent::DmReceived{peer}` структурно без body) — плейнтекст не утекает; JNI panic/exception-guarded. 2 Info-заметки (KEK-create гонка benign при single-shot bootstrap; dek.kek integrity корректно компонуется с fingerprint-gate). Покрывает APK_PLAN §4 (security-пасс перед M6) для дельты этой сессии.

**▶ M5 фон-приём ✅ (2026-06-08, эмулятор):** Kotlin `ME55Service` (foreground, `FOREGROUND_SERVICE_TYPE_DATA_SYNC`, LOW-постоянное уведомление, START_STICKY, `onTimeout` под Android-15 cap) пинит процесс — нода живёт в процессе Activity на leaked-runtime, Service не даёт её убить. Манифест: `FOREGROUND_SERVICE(_DATA_SYNC)`, `POST_NOTIFICATIONS`, `WAKE_LOCK`; запуск из `MainActivity.onCreate` + runtime-запрос POST_NOTIFICATIONS (API33+). Входящий DM → системное уведомление через JNI (`src/gui/android_notify.rs`, tao `main_android_context`, no-op off-Android) из GuiEvent-forwarder'а. **Бонус-фикс:** `mobile.rs::android_profile_dir` теперь через JNI `Context.getFilesDir()` (TMPDIR-эвристика была неписучей → нода падала на boot). Проверено на эмуляторе: Service foreground, уведомление видно, **процесс пережил KEYCODE_HOME** (pid стабилен, нода активна в logcat). Desktop 189/189 + gui build + APK. **Не проверено (реальный девайс):** входящий-DM-уведомление E2E, Doze/battery-exemption UX (не добавлен `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`), вендорские killer'ы, `MulticastLock` для LAN. Лимит v1: нода в процессе Activity (не отдельный процесс) — переживает фон, но не force-kill. Сборка свежего installable debug-APK требует `--debug` (без него обновляется только release). Коммит pending.

**▶ M3 relay (2026-06-08, частично):** существующий VPS-relay заказчика `45.9.40.37:4001` (PeerId `12D3KooWQ643…`, из `bats/*-public.bat`) ЖИВ (TcpTest OK). `mobile.rs` теперь дозванивается на него (`relay_addrs`), эмулятор Pixel 10 Pro **успешно подключился к relay через интернет** (logcat: `Connected to: 12D3KooWQ643… via Dialer /ip4/45.9.40.37/tcp/4001`, `Listening on circuit-relay …/p2p-circuit`). **Живое сообщение ПК↔Android ещё не проведено** — упёрлись в (а) тайминг сети эмулятора (ME55 дёргает relay сразу после boot, до поднятия сети → «Network unreachable», нужен retry/чистый рестарт) и (б) PowerShell-синтаксис запуска ПК-GUI. ПК-сторона: `target/release/ME55AGUI.exe --profile me --no-mdns --relay /ip4/45.9.40.37/...`. Остаток M3: довести живой DM + проверить offline-доставку через DHT-mailbox.

**▶ M6 адаптив-UI (2026-06-08, эмулятор):** `dist/index.html` сделан responsive — `@media (max-width:768px)`: одна колонка + **нижняя навигация** (in-flow flex-колонка, иконки 💬 Чаты / 👥 Группы / ➕ Контакт / ＋ Группа), вкладки переключают список contacts↔groups, чат открывается оверлеем с back-стрелкой. **Важный урок: `position:fixed` Android WebView НЕ рисует надёжно** — навбар сделан как обычный flow-элемент (`.app-container` flex-column, nav = последний `flex:0 0 58px` ребёнок). Desktop не тронут (правила только в media-query; `.pane{display:contents}` сохраняет 2-колоночный сайдбар). **Грабля сборки: `generate_context!()` вшивает `dist/` НА ЭТАПЕ КОМПИЛЯЦИИ крейта — правка только `dist/` без изменения `.rs` НЕ переэмбедит (mtime-touch не инвалидирует fingerprint; нужен контент-правка `.rs` ИЛИ `cargo clean -p`).** Проверено тапом по эмулятору (Чаты↔Группы переключаются). Desktop `cargo test --lib` 189/189 + `cargo build --features gui`. Коммит pending.

**▶ ON-DEVICE (ЭМУЛЯТОР) ПРОВЕРКА M1+M4 (2026-06-08).** Запущен headless x86_64-эмулятор (AVD `me55_test`, Android 14, WHPX). Первый прогон подписанного APK **упал** (SIGABRT) — эмулятор поймал цепочку из 4 реальных багов, которые сборка/кросс не ловят:
  1. **node bootstrap до Tauri-init** — `mobile.rs` дергал Keystore до старта Tauri → перенесено в `on_ready`-хук внутри `setup`-замыкания (каналы создаются заранее).
  2. **`tokio::spawn` в `setup`** (GuiEvent forwarder, `gui/app.rs:103`) паниковал на Android (нет tokio-контекста на main-потоке) → `tauri::async_runtime::spawn`.
  3. **`ndk_context` НИКОГДА не инициализируется** Tauri/wry/tao (подтверждено по исходникам crate'ов + tauri#13267) → Keystore-код берёт `JavaVM`+Activity `Context` из tao `main_android_context()` (bounded-poll, fail-closed); `ndk-context` dep удалён.
  4. **libp2p DNS читает `/etc/resolv.conf`** (нет на Android, `libp2p-dns:129`) → `node.rs` cfg-гейт: Android = `ResolverConfig::cloudflare()`, desktop = `.with_dns()`.
  **РЕЗУЛЬТАТ (доказано логами+скриншотом):** нода стартует, libp2p **listening**, mDNS up; **M4 DEK round-trip на устройстве** (run1 «Generated DEK and wrapped via Keystore KEK» → run2 «Unwrapped DEK via Android Keystore KEK» = `dek.kek` пишется и читается через Keystore KEK); скриншот — полный ME55 UI (sidebar, живой Peer ID, «Connected», Add Contact/New Group/input). Desktop `cargo test --lib` 189/189 + `cargo build --features gui` + aarch64 cross — зелёные. Файлы: `mobile.rs`/`gui/app.rs`/`crypto/keyring.rs`/`core/node.rs`/`Cargo.toml`. Коммит pending. **Остаётся: реальный телефон (StrongBox, killer'ы), M2 LAN (mDNS через NAT эмулятора капризен), M3 relay, M5 фон.**

**▶ ФАЗА A НАЧАТА (2026-06-08).**
- **M1 ✅ Tauri-mobile каркас** — `[lib] crate-type=["staticlib","cdylib","rlib"]`; `#[cfg(all(mobile,feature="gui"))] mobile_entry_point` в `src/mobile.rs` (Android app-private profile-dir, no CLI/REPL, ephemeral DEK до M4); Tauri-builder вынесен в общий `gui::build_app::<R>()` (desktop+Android — один invoke_handler, без дрейфа); `tauri.conf.json` identifier→`network.me55.app` + сгенерированы иконки (`cargo tauri icon`); `cargo tauri android init` ✅ → `gen/android/` gradle-проект (compileSdk36/minSdk24, namespace network.me55.app); **debug APK собран** `cargo tauri android build --debug --apk --target aarch64 --features gui` → `gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk` (~326MB, unstripped debug .so; `lib/arm64-v8a/libME55_messenger.so`, dist/ вшит через custom-protocol). Desktop зелёный: `cargo test --lib` 186/186 + `cargo build --features gui` ОК. `gen/` под .gitignore (регенерится из tauri.conf) — коммитим только src-дельту. **DoD на устройстве (ставится/открывается на реальном телефоне) НЕ проверен — нет подключённого устройства/эмулятора; это требует железа пользователя.** Android-build ОБЯЗАН идти с `--features gui` (tauri/gui опциональны). Коммит `156ff95`.
- **M4 ✅ Android Keystore DEK (код)** — `keyring` вынесен в `[target.'cfg(not(target_os="android"))']`; Android-ветка (`jni`+`ndk-context`) в `crypto/keyring.rs::load_or_create_dek` (сигнатура +`data_dir: &Path`): non-exportable AES-256-GCM **KEK** в `AndroidKeyStore` (alias `ME55-dek-kek-<profile>`, StrongBox при `FEATURE_STRONGBOX_KEYSTORE`, иначе TEE) **оборачивает** 32-байтный DEK → blob `iv‖ct‖tag` (60B) в `data_dir/dek.kek` (temp+rename); распаковка на старте. At-rest формат БАЙТ-В-БАЙТ прежний (меняется только защита DEK). Новый durable `DekSource::AndroidKeystore` (+`is_durable()`); store fingerprint-gate трактует его как durable (только `Ephemeral` пропускает gate). `mobile.rs` снял M1-stopgap (`allow_ephemeral=false`, fail-closed). Desktop `cargo test --lib` 189/189 (+3 теста: framing roundtrip / wrong-len reject / durability), `cargo build --features gui` ОК, `cargo ndk -t arm64-v8a build --lib` ОК (Keystore-код скомпилирован). **Runtime Keystore (KEK-генерация, wrap/unwrap, StrongBox) НЕ проверен off-device — требует устройства; первый запуск подтвердить: `dek.kek` создаётся, переживает рестарт, тот же DEK распаковывается, fingerprint-gate проходит.** API23+ (`setIsStrongBoxBacked` API28+ за feature-гейтом); minSdk24 в range. Коммит `ab532ab`.
- **M6 (пайплайн подписи) ✅** — `gen/android` РАЗИГНОРЕН (`.gitignore`: `gen/*` + `!gen/android/`, но `build/`/`.gradle/`/`*.so`/`*.apk`/`*.aab`/`*.jks`/`keystore.properties` остаются ignored — staged ровно 42 source-файла gradle/манифест/иконки, ~161KB, проверено `check-ignore` + dry-run: НИ secret'а, НИ артефакта). `gen/android/app/build.gradle.kts`: `signingConfigs.release` читает gitignored `keystore.properties`; отсутствие файла → unsigned (без hard-fail). **Подписанный release-APK собран:** `cargo tauri android build --apk --target aarch64 --features gui` (флаг `--release` этот tauri-cli не принимает — release дефолт) → `gen/android/.../apk/universal/release/app-universal-release.apk` **16.76 MB** (stripped, vs 326MB debug). `apksigner verify`: **Verified**, v2-scheme, signer `CN=ME55 Throwaway`. Одноразовый keystore (`E:\__Qwen1\me55-keys\me55-throwaway.jks`) — ВНЕ репо, секрет не коммичен. `plans/ANDROID_SIGNING.md` — keytool-команда для РЕАЛЬНОГО релизного ключа пользователя + схема `keystore.properties` + «key continuity = твоё решение». Desktop зелёный 189/189 + gui build. **Остаток M6 (за тобой/железом): реальный релизный keystore; smoke на ≥2 устройствах (одно — агрессивный killer); QR PeerId; финальный red-team. APK сейчас foreground-only (фон = M5).** Коммит pending.
