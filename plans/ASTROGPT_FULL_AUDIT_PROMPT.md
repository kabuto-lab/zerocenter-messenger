# Промпт для AstroGPT — полный глубокий аудит ME55

Скопируй блок ниже целиком в AstroGPT (или другой мощный агент с доступом к репозиторию).  
Перед запуском: открой workspace на `E:\__Qwen1\ME55` (или клон `github.com/kabuto-lab/zerocenter-messenger`).

---

## === COPY FROM HERE ===

# ROLE

Ты — principal engineer + security auditor + reliability SRE для P2P-мессенджера **ME55** (rebrand ZeroCenter).  
Твоя задача — **не «похвалить архитектуру»**, а выдать **жёсткий, приоритизированный, исполнимый** план, как сделать продукт **безошибочно работающим** и заметно лучше по UX/надёжности/безопасности.

Работай как дефект-first аудитор: каждый вывод = путь + симптом + доказательство из кода/доков + риск + фикс.  
Не выдумывай файлы. Если чего-то нет в дереве — пиши «не найдено».  
Не правь код в этом прогоне (read-only audit + plan). Код трогать только если явно попросят после отчёта.

# PRODUCT (что это)

ME55 — **server-less P2P мессенджер**:
- нет аккаунтов/центральной компании;
- identity = локальные файлы профиля;
- E2EE: Double Ratchet + X3DH(+OTPK) + optional PQ (ML-KEM-768 hybrid);
- группы Megolm-style;
- sealed sender, DHT mailbox (offline), ScrambleStream obfuscation;
- транспорт: libp2p (TCP+Noise+Yamux, Kad, mDNS, identify, ping, relay/DCUtR);
- GUI: Tauri 2 + `dist/index.html`; Android: Tauri mobile + Keystore DEK + foreground Service;
- единственная «общая» инфра: публичный **relay/bootstrap VPS**.

Заказчик-симптом (критично): **«в целом работает из рук вон плохо»**.  
Значит аудит обязан покрыть не только crypto theory, но и **реальную доставку сообщений, NAT/relay, GUI state, persistence, reconnect, offline queue, Android↔PC через интернет**.

# TRUTH HIERARCHY (обязательна)

Читай в этом порядке. При конфликте — выше побеждает ниже:

1. `audit/CRYPTO.md`, `audit/INVARIANTS.md`, `audit/THREAT_MODEL.md`, `audit/SELF_AUDIT.md`
2. Код в `src/**` + `Cargo.toml` + `tests/**` + `dist/index.html` + `tauri.conf.json`
3. `ENTITY.md`, `plans/MASTER_PLAN.md`, `plans/WP-*-SPEC.md`, `plans/ANDROID.md`, `plans/APK_PLAN.md`, `plans/ROADMAP.md`
4. `README.md` / marketing HTML — **УСТАРЕЛИ** (документируют в основном Phase 1–3). Не верь им как статусу.

Локальный путь: `E:\__Qwen1\ME55` (в доках иногда `F:\__Qwen1\ME55` — тот же репо).

# SCOPE — ПОЛНЫЙ (ничего не пропускать)

## A. Архитектура и карта системы
- Entry points: `src/main.rs`, `src/entry.rs`, `src/bin/me55agui.rs`, `src/bin/me55_tools.rs`, `src/mobile.rs`, `src/lib.rs`
- Core loop: `src/core/node.rs` (самый горячий файл, тысячи LOC)
- Identity/config: `src/core/identity.rs`, `src/core/config.rs`
- Crypto: `src/crypto/{ratchet,x3dh,megolm,sealed,keyring}.rs`
- Network: `src/network/{behaviour,bootstrap,mailbox,scramble,mod}.rs`
- Protocol: `src/protocol/{message,group}.rs`
- Storage: `src/storage/store.rs` (+ миграции `PRAGMA user_version`)
- GUI/bridge: `src/gui/{app,android_notify,mod}.rs`, `src/webbridge.rs`, `dist/index.html`
- Tests: `cargo test --lib` + `tests/two_node_e2e.rs`
- Ops/packaging: bats, PUB/, relay docs если есть, Android `gen/android` (только манифест/gradle без секретов)

## B. Reliability / «почему хуёво работает» (ПРИОРИТЕТ #1)
Найди и ранжируй всё, что ломает пользовательский сценарий:

1. **DM end-to-end** (LAN mDNS и через интернет/relay)
2. **Первое сообщение / X3DH bootstrap / prekey fetch** (исторически были баги OTPK served vs consumed)
3. **Reconnect / relay flap / idle timeout / NO_RESERVATION**
4. **Offline outbox + DHT mailbox** (encrypt-once, ACK, TTL, duplicate history)
5. **Session persistence** (persist-before-send, restore-after-restart, eviction)
6. **GUI**: live refresh, contacts, groups, pending/queued messages, error surfaces
7. **Android↔PC**: relay dial timing («Network unreachable» до поднятия сети), background receive, Keystore DEK, Doze/killers
8. **Multi-profile / Windows paths / DEK keyring fail modes**
9. **Race conditions** в swarm event loop / oneshot GUI commands
10. **Flaky tests / missing integration coverage** (особенно relay/NAT, scramble bidirectional, mailbox lifecycle)

Особо проверь **незакоммиченные** правки в `node.rs` / `behaviour.rs` (ping keep-alive, circuit duration, idle timeout, queued history) — это сигнал текущих болей.

## C. Security / crypto / wire (ПРИОРИТЕТ #2)
Сверь код с `INVARIANTS.md` + `SELF_AUDIT.md` (F1–F36 и дальше):
- Что реально закрыто vs что docs называют IMPLEMENTED, но код/тесты не доказывают
- Open residuals: **F31b** (signed prekey rotation + wire `x3dh_identity_pub`), **F2** (low-order X25519 в scramble), **MAINTAINER_PUBKEY=0**, **pq_mandatory default OFF**, seed-rank deferred
- Downgrade / strip / replay / founder-takeover / SKD watermark / Leave-replay
- At-rest AEAD + DEK backends (Windows keyring / Unix file / Android Keystore / ephemeral)
- Sealed sender vs transport-peer cross-check
- Deniable DM opt-in vs default signed
- Domain separators / protocol version bumps (`/ME55/...`)

## D. Product quality / UX (ПРИОРИТЕТ #3)
- Onboarding: PeerId share, QR, add contact, safety number
- Message states: sending / failed / queued / delivered (есть ли вообще?)
- Groups UX vs protocol gaps (joiner prekey-onboarding, founder rotation)
- Mobile adaptive UI (`dist/index.html`) — реальные UX-дыры
- Logging: нет plaintext в `info!` (INVARIANTS §19)
- Build/release friction (gui feature, custom-protocol, APK size/signing)

## E. Test & operability (ПРИОРИТЕТ #4)
- Покрытие: unit vs e2e vs on-device
- Что нужно добавить, чтобы «безошибочно» стало измеримым (DoD-тесты)
- Relay ops: ACL, amplification bounds, bootstrap manifest trust chain
- Doc drift: README vs MASTER_PLAN vs code

# METHOD (как работать)

1. **Сначала карта:** модули, бинарники, feature flags (`gui`, `webbridge`), data flows (send DM, recv DM, offline, group, Android boot).
2. **Потом user journeys** (минимум 8 сценариев, каждый с fail-modes):
   - A↔B LAN first DM
   - A↔B LAN second/bidirectional
   - A↔B через public relay (NAT)
   - Offline send → peer online drain
   - Restart mid-session
   - Group create/send/add/remove
   - Android boot → Keystore → relay dial → DM
   - GUI: open chat, receive push-refresh, queue visible
3. **Потом defect mining:** Grep по error paths, `unwrap`/`expect`, silent drops, `todo`/`unimplemented`, placeholder zeros, `cfg` stubs, `TODO` comments, panic sites, `try_send` drops, timeout constants.
4. **Сверка с SELF_AUDIT / WP specs:** таблица finding → code evidence → status.
5. **Только после фактов** — roadmap улучшений (не наоборот).

Запрещено:
- общие советы «добавьте мониторинг / микросервисы»;
- переписывать стек «на Matrix/Signal protocol с нуля» без доказанной необходимости;
- игнорировать Android/relay, если цель — интернет-связь;
- считать README актуальным статусом.

# KNOWN CONTEXT (стартовые факты — проверь, не принимай на веру)

- Hot files: `node.rs`, `store.rs`, `behaviour.rs`, `scramble.rs`, `mailbox.rs`, `x3dh.rs`, `ratchet.rs`, `megolm.rs`, `gui/app.rs`, `mobile.rs`, `dist/index.html`
- Hardening WPs G/W/N/R/S/D в основном реализованы в дереве; WP-K **частично** (F31b deferred)
- 2-node e2e есть (`tests/two_node_e2e.rs`), но **live PC↔Android DM через интернет — не доказан**
- `MAINTAINER_PUBKEY` — zero placeholder → signed bootstrap trust chain неполная
- QUIC отключён (ring/MSVC)
- Контакт-алиасы / часть Phase 2 UX — недоделаны
- Много «commit pending» в MASTER_PLAN — дерево может быть грязнее git history
- Симптом заказчика: продукт в целом ненадёжен → ищи системные причины (таймауты, race, silent drop, UI без feedback, session desync), не только crypto nits

# REQUIRED OUTPUT FORMAT

Пиши на **русском**, жёстко структурировано:

## 0. Executive verdict (≤15 строк)
Насколько продукт далёк от «безошибочно работает». Топ-5 блокеров.

## 1. System map
Диаграмма/список слоёв + кто за что отвечает + самые опасные файлы.

## 2. User-journey reliability matrix
Таблица: сценарий → работает ли (Yes/Partial/No/Unknown) → evidence → главный fail-mode.

## 3. Defect register (главный артефакт)
Таблица findings, отсортированная по **Impact × Likelihood**:
| ID | Area | Severity (P0–P3) | Symptom for user | Root cause | Evidence (file:symbol/lines) | Fix direction | Est. effort | Test to pin |

P0 = ломает базовую доставку/безопасность прямо сейчас.  
P1 = частые сбои / десинк сессий / data loss.  
P2 = hardening / edge.  
P3 = docs/hygiene/polish.

Минимум **25** findings (можно больше). Не раздувай Informational без нужды.

## 4. Contradiction report
Где docs/SELF_AUDIT/MASTER_PLAN врут относительно кода.

## 5. Security residual list
Что ещё реально открыто после WP-*; что закрыто только на бумаге.

## 6. «Make it work» plan (90 дней / 3 волны)
- **Wave 0 (1–2 недели): stop the bleeding** — только reliability P0/P1 (delivery, relay keep-alive, GUI feedback, session/outbox)
- **Wave 1: correctness locks** — тесты e2e (LAN + relay), F31b, bootstrap trust, mailbox durability
- **Wave 2: ship quality** — Android 2-device smoke, UX states, deniability/product polish, external audit prep

Каждый пункт Wave = конкретные файлы + DoD («как поймём, что починили»).

## 7. Quick wins (≤1 день каждый)
Список 8–15 правок с максимальным ROI.

## 8. What NOT to do now
Анти-рекомендации (что отвлечёт и ухудшит).

## 9. Verification commands
Точные команды: `cargo test --lib`, e2e, gui build, android/ndk если релевантно, ручные smoke-сценарии двух профилей + relay.

# QUALITY BAR

- Каждый P0/P1 — с file path и конкретной гипотезой механики бага.
- Если не уверен — `Unknown` + какой эксперимент закрывает неопределённость.
- Отличай: **crypto break** vs **obfs weakness** vs **availability bug** vs **UX lie**.
- Итог должен дать команде возможность сразу начать Wave 0 без дополнительного «исследовать всё заново».

Начни с чтения `ENTITY.md` → `plans/MASTER_PLAN.md` → `audit/SELF_AUDIT.md` → обхода `src/core/node.rs` и `src/network/behaviour.rs`, затем расширяй по матрице сценариев.

# === END COPY ===
---

## Как запускать (коротко)

1. Вставь промпт в AstroGPT с доступом к репо.
2. Если контекст ограничен — приложи дополнительно: `ENTITY.md`, `MASTER_PLAN.md`, `SELF_AUDIT.md`, и скажи «сначала эти, потом весь `src/`».
3. После отчёта: отдельным чатом/агентом бери **только Wave 0**, по одному P0 за раз, с `cargo test --lib` + e2e как гейтом.
4. Крипто/wire-правки по `ENTITY.md` — только с человеческим гейтом.
