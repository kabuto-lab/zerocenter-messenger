# ME55 — проверка «Через веб» (HTTPS-камуфляж)

Дата сборки: **2026-11-02**. Живой край: **46.21.250.147** (Zomro). Узел 45 вне зоны.

## Артефакты

| Файл | SHA256 |
|---|---|
| `PC/ME55AGUI.exe` | `8306f139472220372f71726ed87d98273747b666b53b5deb814253b21de65b95` |
| `ANDROID/ME55-0.1.0-hc15-20261102-arm64-x86_64.apk` | `6b918c2fea8765d2eab94be6ccbe76a90b3578e6fe6f33e992d43c13050b2a96` |

Сборки с `gui` → внутри уже есть `https-transport`. Переключатель в UI доступен.

## Два режима

| В интерфейсе | Что делает | Wire / enum (не менять) |
|---|---|---|
| **Прямое** | Обычный путь: сырой TCP + Noise (как раньше) | `TransportPolicy::Legacy` / `legacy` |
| **Через веб** | Только HTTPS/WSS поверх TLS1.3; сырой TCP не используется | `TransportPolicy::HttpsOnly` / `https_only` |

Выбор пишется в `transport-settings.json` профиля и **сохраняется после перезапуска**. Автоматического отката с «Через веб» на «Прямое» нет.

## Discovery (на 02.11.2026 уже опубликовано)

В live-манифесте `https_endpoints` = **1** (подпись проверена, SHA256 `88c2b55d7faddbb9207e14300dd4ec8347e74a3f0616471bb346dbf11f51ffd6`).  
Обычный путь: выбрать **Через веб**, поля адресов **оставить пустыми** → «Сохранить и переподключить».

Если discovery недоступен (DNS-hijack, офлайн) — вставьте вручную typed multiaddr:

```text
/dns4/xn--h1aaqp8c.xn--p1ai/tcp/443/x-parity-wss/%2Fme55%2Ftransport%2Fv1/p2p/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1
```

PeerId: `12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1`  
Путь на краю: `/me55/transport/v1` (smoke: GET → **426**, Upgrade → **101**).

## Windows: DNS (важно)

Если `xn--h1aaqp8c.xn--p1ai` (этоии.рф) резолвится в **198.18.9.67** (локальный DNS-hijack / proxy), приложение не дойдёт до 46. Временно в `C:\Windows\System32\drivers\etc\hosts` (от администратора):

```text
46.21.250.147    xn--h1aaqp8c.xn--p1ai
```

После теста строку лучше убрать. На Android используйте сеть без такого hijack или свой DNS → 46.21.250.147.

## Шаги в GUI (EXE / APK)

1. Установить/запустить `ME55AGUI.exe` или APK.
2. Профиль → **Способ соединения** (или кнопка из экрана ошибки подключения).
3. Выбрать **Через веб**.
4. Поля **Адреса серверов** оставить пустыми (discovery). Только если не подключается — вставить multiaddr из раздела выше в bootstrap и relay.
5. **Сохранить и переподключить**.
6. Ожидание:
   - «Через веб: соединение доступно» и есть активные peer/relay — успех;
   - «Через веб: соединение недоступно» — проверьте hosts/DNS (198.18.9.67) и при необходимости явный multiaddr; сырой TCP при этом **не** включается сам.
7. Перезапустить приложение: режим должен остаться **Через веб**.

Вернуться: выбрать **Прямое** → сохранить. Снова обычный путь.

## CLI (для отладки, не обязательно)

Wire-значения те же:

```text
ME55AGUI.exe --profile TEST_WEB --transport https-only
```

Явные адреса — через GUI или сохранённый `transport-settings.json` / флаги bootstrap/relay у headless `ME55.exe`.

## Что ещё PENDING / не заявлено

- Второй независимый HTTPS-origin (45) — вне scope, dual **не** заявлен.
- Browser fingerprint equality — не тестировалось.
- Откат манифеста при необходимости: backup на VPS `/var/backups/me55/manifest-p12-20261102T121232Z.*` (см. journal publish).
