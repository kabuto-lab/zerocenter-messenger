# Выпуск ME55

| Файл | Для чего |
|---|---|
| `SIGNING.md` | Ключи и весь порядок выпуска, для владельца |
| `CHANGELOG.md` | Что нового |
| `version.cjs` | Показать, проверить или сменить версию во всех файлах сразу |
| `toolchain.json` | Версии инструментов, с которыми собирается выпуск |
| `compare.cjs` | Сравнить две сборки, подписи не учитываются |
| `sign-apk.ps1`, `test-sign-apk.ps1` | Подпись готового APK и её проверка на временных ключах |
| `windows/` | Установщик для Windows и его проверка |
| `site/` | Страница загрузки |

Сборка: `ops/https/build-product.ps1 -Release`. В GitHub то же делает `.github/workflows/release.yml`. Ни там, ни там ничего не подписывается и не публикуется.

## Проверить, что файл собран из этого кода

1. Возьмите коммит из описания выпуска (`source_id` в `release.json`).
2. Соберите его: `ops/https/build-product.ps1 -Release -Android -Out ПАПКА`.
3. `node release/compare.cjs ПАПКА/ME55-unsigned.apk СКАЧАННЫЙ.apk`. Подпись при сравнении отбрасывается.

Установщик Windows сравнивается по программе внутри: `node release/compare.cjs ПАПКА/ME55AGUI.exe "%LOCALAPPDATA%\Programs\ME55\ME55AGUI.exe"`. Нужен компилятор Microsoft той же версии, что в `toolchain.json`.
Что уже совпадает, а что нет, записано в `plans/RELEASE_100/reports/R6.md`.

## Старые сборки

`ME55-windows.zip` и `Lumen-Orbit-2026-10-27` лежат здесь как история. **Не запускайте и не раздавайте их:** старые версии могли доверять взломанному серверу 45.9.40.37.
