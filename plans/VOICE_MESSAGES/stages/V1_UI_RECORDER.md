# V1 — запись, кодек и проигрыватель в интерфейсе (волна 1)

Прочитай `../00_PLAN.md`, `../01_RULES.md`, `PRODUCT.md`, `DESIGN.md`, `dist/index.html`, `dist/app.js`, `dist/messenger.css`, `tests/ui_delivery.cjs`.

Задача: самостоятельный модуль `dist/voice.js` (+ `dist/voice.css`), подключаемый из app.js одной строкой, работающий на мок-API.

- Запись: `getUserMedia` + `MediaRecorder` с `audio/webm;codecs=opus` (WebView2) и проверкой `isTypeSupported`, запасной `audio/ogg;codecs=opus`; битрейт 16–24 kbit/s; лимит 5 мин с таймером; отмена свайпом/кнопкой; отказ в микрофоне — понятный текст и путь к настройкам.
- Кнопка микрофона в поле ввода вместо «Отправить», когда текст пуст (как в Telegram). Темы Lumen/Orbit, существующие токены DESIGN.md.
- Пузырь голосового: play/pause, прогресс, длительность, статус доставки из того же DeliverySnapshot, что у текста. Проигрывание из `blob:` URL; не держать в памяти больше одного декодированного файла.
- Доступность: aria-labels, клавиатура (пробел — запись/стоп), reduced motion.
- API, которое ждёт модуль (зафиксируй в отчёте для V5): `send_voice_message({chat, bytes_b64|bytes, mime, duration_ms})`, `get_voice_blob({voice_id})`, события прогресса отправки.
- Тест `tests/ui_voice.cjs` в Node VM с фейковыми MediaRecorder/Audio: лимит, отказ микрофона, отмена, отправка, сохранение черновика текста.

Не трогай `dist/app.js` кроме одной строки подключения; CSP не меняй (это V5) — перечисли в отчёте, что нужно (`media-src 'self' blob:`).
