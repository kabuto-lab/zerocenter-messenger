# P15–P16: один Android node и ограниченный фон

Дата: 27.10.2026. Конкретный дизайн для ENTITY.md §9 и общего контракта COMPLETION_PROMPTS.md §4. Этот пакет ещё не применён.

## Результат

Сейчас mobile_entry_point создаёт runtime и каналы, а Service показывает notification, не создавая настоящий node при холодном перезапуске. Keystore и уведомления зависят от Activity context. Требуется один coordinator на процесс, доступный Activity и Service, с сохранением прежнего профиля, PeerId, DEK и истории.

## Ownership и JNI

- Один Runtime и состояния Stopped/Starting/Running/Stopping/Failed. Конкурентные start объединяются. Stop ждёт JoinHandle и освобождения ProfileLock; generation защищает от устаревшего завершения. ProfileLock приобретается до чтения identity/DEK.
- Стабильный ограниченный command proxy для UI. При отсутствующем node команда отклоняется, reply закрывается. Передача и ожидание ответа имеют timeout. События идут через ограниченный process broadcast; новая Activity запрашивает актуальный snapshot, переполнение вызывает resync.
- JNI удерживает JavaVM и GlobalRef от getApplicationContext(), никогда Activity GlobalRef. Service может загрузить существующую native library и запустить coordinator без webview. Context.getFilesDir() определяет прежний app-private profile/default.
- Notification «Запуск…» до готовности node. Running означает живой node; сетевое соединение проверяется отдельно через QueryStatus. Ошибка старта/timeout не оставляет ложное «подключён».
- Уведомления обрабатываются одним process consumer, независимо от количества UI listeners. Activity recreation не создаёт второй node или обработчик уведомлений.

## Keystore и совместимость

AES-256-GCM KEK, alias ME55-dek-kek-{profile}, framing wrapped DEK iv||ct||tag длиной 60 байт и AEAD-at-rest version 1 сохраняются. Меняется доступ к application context и атомарность записи blob: приватный temp, write_all, sync_all, atomic rename. Существующий fingerprint gate сохраняется. При существующем blob и отсутствии alias — ошибка до создания KEK; при существующей защищённой БД и отсутствующем blob — ошибка с сохранением файлов. Повреждённая identity не заменяется, silent ephemeral fallback запрещён. Windows keyring failure получает понятный видимый результат.

Wire direct-message/8.0.0, mailbox/1.0.0, repair/3.0.0, prekey/2.0.0 и schema v10 сохраняются. Ratchet/X3DH/Megolm/KDF/domain separators и подготовленные ciphertext не меняются. Production deployment этим пакетом не затрагивается.

## Background contract

dataSync используется для ограниченной синхронизации, начатой из действия пользователя. Пока Activity видима, node работает. После ухода в фон локальный бюджет Service — до 10 минут для outbox/catch-up; повторный intent в фоне бюджет не продлевает. Затем Service освобождает фонового владельца; без видимых Activity coordinator останавливает node. Оба onTimeout(int) и onTimeout(int,int) снимают фонового владельца немедленно. Service recreation восстанавливает node только при разрешённом ОС запуске. Force-stop требует явного открытия; после открытия pending/cursors продолжаются из БД.

Нет бессрочного обещания приёма, постоянного wake lock или смены FGS type ради обхода лимита. Отказ ОС/notifications permission не аварийно завершает Activity. На lockscreen — общий текст без переписки. Immutable PendingIntent открывает нужную переписку, валидирует адресата, сохраняет черновик перед переключением.

Официальные источники, проверены 27.10.2026 без открытия браузера:

- https://developer.android.com/develop/background-work/services/fgs/timeout — dataSync: 6 часов/24 часа, onTimeout(int,int).
- https://developer.android.com/develop/background-work/services/fgs/service-types — dataSync для transfer/fetch; remoteMessaging описывает continuity между устройствами.

## Объём и порядок

P15: coordinator/state machine и тесты; Android JNI/context module; src/mobile.rs, src/crypto/keyring.rs, src/gui/app.rs, src/gui/android_notify.rs, wiring; Kotlin NodeRuntime, ME55Service/MainActivity. P16: Service lifetime/timeout, notification/deep link, AndroidManifest permissions/backup exclusion, связанные dist/app.js состояния и черновики. Алгоритмы шифрования и данные профиля не мигрируют.

Проверки: конкурентный start/stop и stale generation; сбой инициализации/канала; ProfileLock/identity/fingerprint; Keystore wrap/reopen и fail-closed на отдельном тестовом профиле; настоящий APK с cfg(mobile), arm64/ELF16K/manifest/signature; emulator Activity/Service/process recreation, double start, timeout и отказ permissions; Windows GUI/webbridge и Node VM regression. Compilation не считается runtime pass. Физические телефоны, Doze/OEM, reboot и реальные сети остаются P24 до выполнения.
