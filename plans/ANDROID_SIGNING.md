# ME55 Android: подпись APK

Действующая инструкция: `release/SIGNING.md` (создание ключа, смена ключа, подпись выпуска).

Коротко, что изменилось на этапе R6:

- Сборка всегда даёт APK без подписи: `gen/android/app/build/outputs/apk/universal/release/app-universal-release-unsigned.apk`. Раньше он подписывался сам, если рядом лежал `gen/android/keystore.properties`.
- Подписывает владелец готовым файлом: `release/sign-apk.ps1`.
- Подпись прямо из Gradle осталась, но только по явной просьбе: `ME55_SIGN_APK=1` и `keystore.properties` (`storeFile`, `storePassword`, `keyAlias`, `keyPassword`). Если ключа нет, сборка останавливается с ошибкой.
- `keystore.properties`, `*.jks`, `*.keystore` и `*.p12` не попадают в git.
