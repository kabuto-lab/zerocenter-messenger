# R7 — macOS (волна 1; только если есть Mac или облачный macOS runner)

Файлы: `src/crypto/keyring.rs` (apple-native ветка), `tauri.conf.json` (macOS bundle), `capabilities/`, `Info.plist`-настройки, `.github/workflows/macos.yml`, `dist/voice.js` (только ветка Safari/WKWebView).

- Сборка universal (Intel + Apple Silicon), профиль в `~/Library/Application Support/ME55`, ключ в Keychain, BoringSSL под macOS.
- Микрофон: `NSMicrophoneUsageDescription`, разрешение WKWebView; запись в WKWebView — проверить Opus/WebM, при отсутствии — AAC/MP4 с конвертацией или отправкой с типом, который понимают остальные клиенты (согласуй с контрактом V0).
- `.dmg`, подпись и нотаризация — процедура для владельца (Apple Developer). Без них — честная инструкция запуска неподписанного.
- Если Mac недоступен: подготовь CI-конфиг и всё, что проверяется без Mac, статус NEEDS_OWNER.
