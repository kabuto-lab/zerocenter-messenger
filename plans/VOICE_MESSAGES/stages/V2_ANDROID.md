# V2 — Android: микрофон и запись (волна 1)

Прочитай `../00_PLAN.md`, `../01_RULES.md`, `plans/ANDROID.md`, `plans/P15_P16_ANDROID_RUNTIME_DESIGN.md`, `gen/android/app/src/main/AndroidManifest.xml`, `MainActivity.kt`, `ME55Service.kt`, `NodeRuntime.kt`, `capabilities/`.

Задача:
- `RECORD_AUDIO` в манифесте; запрос разрешения во время выполнения из WebView (`WebChromeClient.onPermissionRequest` для `RESOURCE_AUDIO_CAPTURE`, только для собственного origin приложения), отказ — честная ошибка в UI.
- Запись прерывается корректно при уходе в фон, звонке, смене аудиофокуса, повороте; Activity recreation не теряет уже записанный файл.
- Проверить, что WebView на minSdk 24 поддерживает `MediaRecorder` с Opus; если нет — предложи нативный путь (MediaRecorder → OGG/Opus с API 29, иначе AAC) и опиши в отчёте, не реализуя без нужды.
- Не меняй бюджет фона 10 минут и foreground-тип сервиса.
- Тесты: JUnit для логики разрешений/состояний (по образцу ForegroundBudgetTest), сборка `cargo tauri android build --apk --ci --target aarch64 x86_64 --features gui` через `vendor/libp2p-websocket/build/env.ps1`; затем `ops/https/check-android-runtime.ps1` на APK. Эмулятор — только если уже есть AVD; физический телефон не требуется.
