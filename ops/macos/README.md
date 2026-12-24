# ME55 для macOS

Состояние: сборка подготовлена на Windows. Пока `.github/workflows/macos.yml` не прошёл
на GitHub, а человек не проверил программу на Mac, считать macOS-версию рабочей нельзя.

| Файл | Зачем |
|---|---|
| `build.sh [universal\|arm64\|x86_64]` | собрать `.app` и неподписанный `.dmg` в `target/macos/` |
| `check-app.sh`, `make-dmg.sh` | проверка пакета и образ диска, их вызывает `build.sh` |
| `smoke.sh файл.dmg` | дважды запустить программу на временном профиле |
| `webkit-probe.swift` | что умеет записывать WebKit этой macOS |
| `sign-notarize.sh` | подпись Developer ID и нотаризация, только для владельца |
| `Info.plist`, `entitlements.plist` | тексты запросов доступа, доступ к микрофону |

Минимальная macOS задана один раз, в `tauri.macos.conf.json`: 13.3 (WebKit из Safari 16.4,
интерфейсу нужен CSS `color-mix`). Запись голоса требует macOS 15.4.

## Собрать на Mac

Нужны Xcode (или Command Line Tools), CMake и rustup.

```
rustup toolchain install 1.96.0 --target aarch64-apple-darwin,x86_64-apple-darwin
rustup default 1.96.0
ops/macos/build.sh
ops/macos/smoke.sh target/macos/universal/*.dmg
```

## Подпись и нотаризация (владелец)

1. Вступить в Apple Developer Program (платно, раз в год). Имя из аккаунта увидит каждый, кто
   посмотрит подпись программы: для частного лица это настоящее имя. Решите это до оплаты.
2. Создать сертификат "Developer ID Application" и экспортировать его с ключом в `.p12` с паролем.
3. В App Store Connect создать API-ключ для нотаризации: файл `.p8`, Key ID, Issuer ID.
4. Подписать одним из двух способов.

На своём Mac (сертификат лежит в Связке ключей):

```
xcrun notarytool store-credentials me55 --key AuthKey.p8 --key-id KEYID --issuer ISSUER
SIGN_IDENTITY="Developer ID Application: Имя (TEAMID)" NOTARY_PROFILE=me55 \
  ops/macos/sign-notarize.sh ME55-unsigned.dmg ME55.dmg
```

В GitHub: Settings, Environments, создать `macos-signing`, включить Required reviewers (себя) и
разрешить только нужную ветку. Секреты окружения: `MACOS_CERTIFICATE_P12_BASE64`,
`MACOS_CERTIFICATE_PASSWORD`, `MACOS_SIGN_IDENTITY`, `MACOS_NOTARY_KEY_P8`, `MACOS_NOTARY_KEY_ID`,
`MACOS_NOTARY_ISSUER`. Затем Actions, macOS, Run workflow, отметить sign. Без отметки подписи нет.

Сертификат и ключи не класть в репозиторий.

## Без подписи

Программа запускается, но каждый пользователь проходит шаги из `FIRST-LAUNCH.txt` (лежит в `.dmg`).
Есть и вторая плата: доступ к ключу в Связке macOS привязывает к подписи программы. У неподписанной
сборки она меняется с каждой версией, поэтому после обновления система может спросить пароль.
