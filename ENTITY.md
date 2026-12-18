# ENTITY — ME55: конституция совместной работы

> Инстанс шаблона `.claude/ENTITY_TEMPLATE.md` (подход «ENTITY / TLA»), адаптированный под стек **Rust + libp2p + Tauri 2 (desktop & Android)**.
> Принцип: единый файл-память между чатами, иерархия источников правды, дисциплина правок, TLA-режим + **cognitive swarm** для нетривиального.

Назначение: единая точка для человека и ИИ — как развивать ME55 без регрессий (особенно крипто- и wire-регрессий), куда смотреть перед правками, как собирать/раздавать. Между чатами «памяти» нет: опирайся на **этот файл**, `audit/*`, `plans/*`, код и `Cargo.toml`.

Репозиторий: `github.com/kabuto-lab/zerocenter-messenger` (rebrand ZeroCenter → ME55). Локально: `E:\__Qwen1\ME55` (внимание: документы исторически ссылаются на `F:\__Qwen1\ME55` — диск перемонтирован). Прод: P2P, без центрального сервера; единственная серверная точка — публичный **relay/bootstrap VPS** (см. §6, `plans/ANDROID.md`).

---

## 1. Стек и границы проекта

| Слой / путь | Технологии | Роль |
|---|---|---|
| `src/core/node.rs` | tokio, libp2p swarm | Event-loop: send/recv, сессии, TTL-sweep, group fan-out, mailbox |
| `src/core/identity.rs` | ed25519-dalek, x25519-dalek | Identity (Ed25519) + подписанный X25519-prekey, ленивая миграция |
| `src/crypto/ratchet.rs` | chacha20poly1305, hkdf, hmac, sha2 | Double Ratchet (Signal spec) |
| `src/crypto/x3dh.rs` | x25519, **ml-kem (PQ)** | X3DH-lite (2-DH / 3-DH OTPK) + гибридный PQXDH |
| `src/crypto/megolm.rs` | hmac, chacha20poly1305 | Групповые sender-chains (Megolm-style) |
| `src/crypto/sealed.rs` | ECIES (x25519+HKDF+AEAD) | Sealed sender |
| `src/crypto/keyring.rs` | `keyring` крейт | DEK в OS-хранилище; Android — Keystore wrapper, Linux — защищённый файл |
| `src/network/behaviour.rs` | libp2p Kad/Gossipsub/mDNS/identify/**relay/dcutr** | NetworkBehaviour; relay-клиент/сервер/DCUtR уже вписаны |
| `src/network/scramble.rs` (1.1k) | chacha20, curve25519-elligator2 | Обфускация транспорта (NTOR + padding + jitter) |
| `src/network/mailbox.rs` | kad records | DHT store-and-forward (оффлайн-доставка) |
| `src/network/bootstrap.rs` | hickory-resolver, reqwest | Динамический bootstrap (CLI→PEX→HTTPS-manifest→DNSADDR→hardcoded) |
| `src/protocol/{message,group}.rs` | serde, cbor | Wire-форматы: ProtocolMessage / EncryptedPayload / GroupControl |
| `src/storage/store.rs` | rusqlite (bundled) | SQLite + AEAD-at-rest под DEK |
| `src/gui/app.rs` + `dist/index.html` | Tauri 2.x + webview JS | GUI; команды через `mpsc<NodeCommand>` + oneshot |
| `src/entry.rs`, `src/bin/*` | clap | Точки входа (CLI / GUI-twin / me55-tools) |

**Является продуктом:** `src/`, `dist/`, `Cargo.toml`, `audit/`, `plans/`, `tauri.conf.json`, `build.rs`.
**НЕ является:** `target/`, `dist-friend/`, `gen/`, `-p/`, `release/*.zip`, `*.exe` (артефакты), `Managing_Public_Money_*.docx` (посторонние файлы), `ANALYSIS.html`/`WHY_ME55.html` (презентационные снапшоты).

---

## 2. Правила изменения кода

1. Читать затрагиваемые файлы целиком; искать вхождения по репо (Grep); пути брать из дерева, не придумывать.
2. Совместимость: не менять поведение без явной просьбы; правки точечные; стиль как у соседнего кода (Rust idiom, плотность комментариев как вокруг).
3. **Wire / at-rest изменения** = особый режим: оба пира должны быть на одной версии; бамп `/ME55/<protocol>/<ver>` в `behaviour.rs`; домен-сепаратор новый, не переиспользовать. → §6.
4. Надёжность: успех / ошибка / таймаут / разрыв сети / AEAD-fail / отсутствие сессии — все ветки.
5. Зависимости: не добавлять крейты без нужды; для Android особо — проверять, собирается ли крейт под `aarch64-linux-android` (избегать `ring`/нативки без NDK-плана).
6. Документация: не раздувать markdown без запроса.
7. Логи: `info` — только PeerId/счётчики/ошибки; **никогда plaintext** (INVARIANTS §19); расшифрованные байты → `debug!`.

Формат ответа ИИ: крупное — **контекст → файлы → что сделано → как проверить**; мелочь — коротко. Нетривиальное → **TLA Entity** (§9) или **Cognitive Swarm** (§9.1).

---

## 3. Источники правды

| Вопрос | Файл |
|---|---|
| Криптоконструкции, KDF, домен-сепараторы | `audit/CRYPTO.md` |
| Инварианты (что нельзя нарушать) + где enforce + как сломать | `audit/INVARIANTS.md` |
| Модель угроз (классы атакующих) | `audit/THREAT_MODEL.md` |
| Самоаудит, найденные дефекты (F1–F12) | `audit/SELF_AUDIT.md` |
| Архитектура + 35-finding аудит (снапшот) | `ANALYSIS.html` |
| Роадмэп, статус фаз, история коммитов | `plans/ROADMAP.md` |
| **План Android-порта + relay** | `plans/ANDROID.md` |
| Сборка/запуск, CLI-команды | `README.md`, `release/README.md` |
| Ops публичного узла | `BEGET_SETUP.md`, `RELAY.md` (если в дереве) |

Иерархия: перед криптоправкой — `CRYPTO.md` + `INVARIANTS.md`; перед сетью — `behaviour.rs` + `THREAT_MODEL.md`; перед Android — `plans/ANDROID.md`.

⚠️ `README.md` **устарел** (документирует только Phase 1–3). Реальный статус — в `plans/ROADMAP.md` и `audit/`.

---

## 4. Фаза продукта

- **Текущее:** Phase 5 завершён (E2EE + at-rest + OTPK + sealed sender + DHT-mailbox + группы + GUI). Phase 6 (relay/NAT) и Phase 7 (PQ-X3DH) — **код на диске**, relay-клиент/dcutr уже в `behaviour.rs`; не хватает развёрнутого relay-сервера и связного commit-split.
- **Новый трек: Android** — `plans/ANDROID.md`. Цель заказчика: связь Android↔ПК **через интернет** (4G → relay-VPS → ПК), E2EE сквозной.
- **Критическая цепочка (Android):** кросс-сборка (T1) → Tauri-mobile entry (T2/T3) → **развернуть relay-VPS (T5)** → приём в фоне / Keystore (T4/T6).
- **Ось TLA (где больно промахнуться):** `ratchet ↔ x3dh ↔ wire-format ↔ at-rest DEK ↔ relay/transport`.

---

## 5. Локальная разработка

```powershell
cargo build --release                      # headless CLI → target\release\ME55.exe
cargo build --release --features gui       # + Tauri webview (ME55AGUI.exe)
cargo test --lib --features browser-tls,webbridge --locked # 484/484, 15.12.2026
$env:RUST_LOG="info"; .\target\release\ME55.exe --profile alice
```
Два инстанса на одной машине: `test.bat` (или `--profile alice` / `--profile bob`, опц. `--no-mdns` для проверки bootstrap-пути).
Данные профиля: `%LOCALAPPDATA%\ME55\<profile>\` (`identity.json`, `messages.db`).
Git на этом репо: `-c safe.directory=E:/__Qwen1/ME55`; для коммитов также `-c user.name="kabuto-lab" -c user.email="hdart.ru@gmail.com"`.

> **Статус тулчейна, 15.12.2026:** Rust/Cargo 1.96.0 и MSVC 18 установлены. Перед browser-tls подготовить окружение через `vendor/libp2p-websocket/build/env.ps1`; нужны существующие NASM/libclang (их пути передаются параметрами). В этой доработке тесты используют `CARGO_TARGET_DIR=C:/Temp/me55-remediation-target`, debug info выключен. Сломанная junction `target/debug` на отсутствующий F-кэш переименована в `target/debug.unavailable-F-20261215`, без удаления цели. По 484 lib-теста прошли с browser-tls,webbridge и https-transport,webbridge. Это не готовый EXE/APK: выпуск и физические Android-проверки ещё требуются. Полный текущий статус — раздел 10 `ANALYSIS_REPORT.md`. Запись от 08.06 о неустановленном тулчейне историческая и не описывает эту машину сейчас.

---

## 6. Деплой и грабли — «без двух ошибок»

Принцип: одна согласованная история про **версии wire-формата, DEK и relay**. Конкретные грабли ME55 (уже случавшиеся или очевидные):

| Грабля | Правило |
|---|---|
| **Wire-format рассинхрон** | Любое изменение `EncryptedPayload`/`ProtocolMessage`/`GroupControl` → бамп `/ME55/<proto>/<ver>`; оба пира на одной версии, иначе libp2p честно фейлит negotiation. |
| **DEK ephemeral fallback** | Если OS-keyring недоступен, `load_or_create_dek` молча даёт временный ключ → at-rest нечитаем после рестарта. На Android keyring **нет** — нужен Keystore-бэкенд (B1). |
| **Rebrand-breaking** | Смена домен-сепараторов `ZeroCenter-*` → `ME55-*` ломает старые БД/сессии — при апгрейде wipe. Новые домен-сепараторы всегда уникальны. |
| **Tauri release GUI** | Нужен `features=["custom-protocol"]` (иначе `devUrl` зашит → ERR_CONNECTION_REFUSED) и `"withGlobalTauri": true` (иначе event API не резолвится). |
| **OTPK serve/consume** | Историческая регрессия: `served_at` ≠ `consumed_at`; путать нельзя (b365be4). |
| **Relay-байты не обфусцируются** | `--obfs-key` работает только после DCUtR-апгрейда до прямого соединения; через чужой circuit — plain Noise. |
| **Drive remap** | Пути в доках = `F:\`, реально = `E:\`. Хардкод путей не копировать слепо. |
| **ScrambleStream F1** | Ключ ChaCha20 должен быть **раздельным по направлениям** (иначе two-time-pad). |

Релиз-регламент (Android, §`plans/ANDROID.md`):

| Когда | Что |
|---|---|
| После правок ядра | `cargo test --lib --features browser-tls,webbridge --locked`, затем `cargo ndk` / `cargo tauri android build` |
| Поднятие relay | VPS: `ME55 --relay-server --daemon`; захватить PeerId; прописать в дефолтные bootstrap клиента |
| Публичный manifest | сохранить действующий `MAINTAINER_PUBKEY`; новый список подписать настоящим ключом владельца через `me55-tools`, проверить перед публикацией |

Правило для ИИ по SSH (VPS): **строго одна shell-команда за сообщение**, следующая — после результата.

---

## 7. Инструменты / Gstack

Доступны: Glob/Grep/Read/Edit/Write, PowerShell, `cargo`/`git` (через разрешения в `settings.local.json`), Agent/Workflow (рой — §9.1), WebSearch/WebFetch.
Запрещено по умолчанию: автономная запись роем в продуктовое дерево без гейта человека; пуш `--force`; пропуск хуков; добавление крейтов без обоснования; логирование plaintext.

---

## 8. Тон

Прямой фидбек, конкретика, итерации — норма. Критика кода ≠ критика личности. ИИ **обязан возражать** при небезопасных запросах (регресс крипты, утечка ключей, wire без бампа версии).

---

## 9. TLA Entity — Triple-Level Architect

**Когда:** новый модуль, крипто, смена wire/at-rest, транспорт/relay, Android-платформенный слой, миграция схемы. Тривиальное — без TLA.
**Триггер:** `TLA Entity, new task: [описание]`.
**Ответ:** `Understood. Entering Three-Level Architect mode.`

- **Level 1 — Strategic.** Требования, threat-model-дельта, высокоуровневая архитектура, точки интеграции. Без кода.
- **Level 2 — Architectural.** Схема SQLite (ограничения/индексы/миграция), wire-format (домен-сепаратор, serde-дефолты, бамп версии), структура модулей, интерфейсы. Без бизнес-логики.
- **Level 3 — Incremental.** По одному файлу за шаг, согласование перед следующим. Продакшен-качество: AEAD-инварианты, идемпотентность, at-rest шифрование, нет plaintext в логах. Подтверждение перед каждым файлом > скорость.

### 9.1. Cognitive Swarm — мульти-агентный режим

**Идея:** для широких задач (аудит, ревью, дизайн-выбор, миграция, исследование) разворачиваем рой специализированных суб-сущностей, каждая владеет доменом и проверяет других **адверсариально**. Реализация — инструмент `Workflow` (детерминированная оркестровка) и/или кастомные субагенты `.claude/agents/*.md`.

**Триггер:** `Swarm, <тип>: [задача]` (типы: `audit` / `review` / `design` / `migrate` / `research`).
**Когда НЕ рой:** последовательная реализация Level 3 (там человек гейтит каждый файл), тривиальные правки, разговорные ответы.

**Роли роя (суб-сущности ME55):**

| Роль | Домен | Режим |
|---|---|---|
| 🧭 **Orchestrator** | декомпозиция, синтез, гейт к человеку | координатор |
| 🔐 **Crypto Sentinel** | INVARIANTS, домен-сепараторы, AEAD/nonce, KDF, ratchet/x3dh/megolm | страж |
| 🧨 **Red Team** | пытается *сломать* инвариант (refute-by-default), верификация находок | адверсари |
| 🧬 **Wire/Protocol Architect** | совместимость wire, версии, serde, downgrade-атаки | дизайнер |
| 🗄️ **Storage/Migration** | SQLite, at-rest, DEK, миграции PRAGMA user_version | дизайнер |
| 🌐 **Network/Transport** | libp2p, relay, DCUtR, NAT, mailbox, scramble | инженер |
| 📱 **Android Platform** | NDK, Tauri-mobile, Keystore, foreground-service, Doze | инженер |
| 🏗️ **Build/Release** | кросс-сборка, APK-подпись, фичефлаги | инженер |

**Каноничные паттерны (через Workflow):**
- **Audit/Review:** `pipeline(инварианты → Crypto Sentinel находит → Red Team адверсариально верифицирует (≥2 из 3 голосов) → Orchestrator синтезирует)`. Дедуп находок до верификации.
- **Design:** панель из N независимых подходов (Wire + Storage + Network), судьи-голосование, синтез из победителя с прививкой лучших идей.
- **Migrate (напр. Android Keystore):** discover sites → transform (worktree-изоляция) → verify-build per-target.
- **Research:** мульти-модальный sweep (по контейнерам / по сущностям / по времени) → deep-read → synthesis.

**Дисциплина роя:** рой **анализирует и предлагает**; запись в продуктовое дерево — только после гейта человека (или в worktree-изоляции с последующим ревью). Каждая находка проходит adversarial verify до того, как попадёт в отчёт. Никаких «тихих» усечений охвата — что не покрыто, логируется явно.

**Материализованы как субагенты** (`.claude/agents/*.md`, вызываются через Agent/Workflow): `crypto-sentinel`, `red-team`, `wire-protocol-architect`, `storage-migration`, `network-transport`, `android-platform`, `build-release`. Orchestrator = главный цикл (эта сессия). Сквозной план до APK — `plans/APK_PLAN.md`.

#### 9.1.1. Контракт вывода роя (structured findings)

Каждая находка роя — объект, а не проза. Это делает результаты гейтабельными и дедуп-пригодными:

```
Finding { id, severity(Critical|High|Medium|Low|Info), domain(crypto|wire|storage|network|android|build),
          file, line, claim, invariant_at_risk, falsification, fix_direction,
          verdict{ verified: bool, refuters: N/total, lens[] } }
```

Правило: находка попадает в финальный отчёт человеку **только** с заполненным `verdict` (прошла adversarial verify). «Сырые» находки без верификации — отдельным разделом «unverified», не смешивать.

#### 9.1.2. Каноничные Workflow-рецепты (готовы к запуску)

Запуск роя — через инструмент `Workflow` (детерминированная оркестровка; опт-ин пользователя: ключевое слово `ultracode` или явная просьба «рой/workflow»). Скелеты под ME55:

- **Crypto audit (find → adversarial verify → synth).** `pipeline`: (1) `crypto-sentinel` сканит каждый инвариант из `INVARIANTS.md` → `Finding[]`; (2) на каждую находку — `parallel` из 3 `red-team` под разными линзами (`correctness` / `downgrade-attack` / `does-it-reproduce`), вердикт **≥2 из 3 «не опровергнуто»**; (3) Orchestrator дедупит по `(file,line,invariant)` и синтезирует. Дедуп — **до** дорогой верификации.
- **Wire-change review.** `wire-protocol-architect` + `storage-migration` параллельно оценивают дельту (бамп `/ME55/<proto>/<ver>`, serde-дефолты, downgrade) → `red-team` пытается сконструировать downgrade/parse-confusion → синтез.
- **Android Keystore migrate.** discover sites (`keyring`-вызовы) → `android-platform` трансформирует **в worktree-изоляции** (`isolation: 'worktree'`) → `build-release` верифицирует кросс-сборку `aarch64-linux-android` per-target.
- **Design panel.** N независимых подходов (Wire / Storage / Network) → судьи-голосование → синтез из победителя с прививкой лучших идей проигравших.

#### 9.1.3. Дисциплины качества (что делает рой «мощным», а не шумным)

- **Adversarial-verify quorum.** Находка выживает только при кворуме скептиков (дефолт ≥2/3), каждый под **отдельной линзой** (не 3 одинаковых рефьютера). `red-team` по умолчанию `refute-by-default`.
- **Loop-until-dry.** Для discovery неизвестного размера (баги, edge-cases) — крутить раунды финдеров, пока K=2 подряд не дадут ничего нового; дедуп против `seen`, не против `confirmed` (иначе отклонённое всплывает вечно).
- **Completeness critic.** Финальный агент: «что НЕ покрыто — модуль не просмотрен, инвариант не проверен, источник правды не прочитан?» → это вход следующего раунда.
- **No silent truncation.** Любое усечение охвата (top-N, без ретраев, сэмплинг) — `log()` явно. Молчаливое усечение читается как «покрыто всё».
- **Гейт человека.** Рой **анализирует и предлагает**; запись в продуктовое дерево — только после подтверждения человеком (или worktree + ревью). TLA Level 3 — **не рой** (там человек гейтит каждый файл).

#### 9.1.4. Когда какой режим

| Задача | Режим |
|---|---|
| Один модуль/крипта/wire, нужна пошаговая правка с гейтом | **TLA Entity** (§9), последовательно |
| Широкий аудит/ревью/дизайн/миграция/исследование, fan-out | **Cognitive Swarm** (§9.1) через `Workflow` |
| Тривиальная правка, разговорный ответ | без режима |

Масштаб под запрос: «найди баги» → пара финдеров, одиночный вердикт; «тщательно проаудируй» → большой пул финдеров + 3–5-голосный adversarial + синтез + completeness critic.

---

## 10. История документа

- `2026-06-08` — §5: зафиксирован статус тулчейна (`git`/`cargo`/`rustup`/SDK/NDK отсутствуют на машине, провижининг идёт). §9.1 усилена: добавлены контракт вывода роя (9.1.1), готовые Workflow-рецепты (9.1.2), дисциплины качества — adversarial-verify quorum / loop-until-dry / completeness critic / no-silent-truncation (9.1.3), таблица выбора режима (9.1.4). Сверены пути §1/§3 (все на месте), 7 субагентов и 3 плана подтверждены.
- `2026-06-07` — создан инстанс ENTITY.md из шаблона под стек Rust+Android; добавлена §9.1 Cognitive Swarm; зафиксированы грабли §6 и Android-трек (`plans/ANDROID.md`).

---

## Подход ИИ-кодера (вытекает из документа)

- **Читает перед правкой.** Никогда не пишет в файл, не прочитав его.
- **Точечные изменения.** Не рефакторит соседний код без запроса; крейты — только с обоснованием и проверкой Android-сборки.
- **Иерархия источников правды.** Крипта → `CRYPTO.md`+`INVARIANTS.md`; сеть → `THREAT_MODEL.md`; Android → `plans/ANDROID.md`.
- **TLA / Swarm для нетривиального.** Крипта / wire / транспорт / платформенный слой → §9 или §9.1.
- **Без «памяти» между чатами.** `ENTITY.md` + `audit/` + `plans/` заменяют память.
- **Безопасность выше скорости.** Регресс крипты, утечка ключей, wire без бампа версии — стоп-краны.
