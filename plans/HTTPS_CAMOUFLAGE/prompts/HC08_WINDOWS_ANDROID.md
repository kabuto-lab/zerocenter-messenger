# HC08 — Довести настройку транспорта до Windows GUI и Android runtime

Корень `E:\__Qwen1\ME55`. Прочитай общий HC contract, design и текущий STATUS.
Разрешение на пакет действует; браузеры/headless запрещены. HC07 → этот шаг → HC09.

## Цель и входы

Пользовательский EXE и APK реально используют ту же policy, что CLI fixtures.
Читай entry.rs/bin/me55agui.rs, mobile.rs/android_ctx.rs/runtime_owner.rs/tests,
gui/app.rs,dist/app.js, Android NodeRuntime/MainActivity/Service/Manifest/Gradle,
keyring context boundaries и P15_P16 design. Не восстанавливай старый черновик P15.

## Реализация

1. Единый config source для persisted transport settings/selected origins, доступный
   UI Activity и Service cold start. Не делать only-CLI feature, которая оставит
   Android Config::default на raw. Mode+endpoint validation до старта node.
2. Same identity/profile/DEK/runtime owner. Не менять `main` на `default` или наоборот
   ради workaround; обследовать текущий mapping, сохранить выбранный профиль,
   отдельно зарегистрировать existing migration discrepancy если она подтверждается.
3. Применение policy происходит один раз в процессе. Repeated Activity acquire,
   rotation, Activity death/Service-only start не создают второй swarm или socket pool.
   Subscribe/listener lifecycle не удерживает старый AppHandle бесконечно.
4. Platform DNS: никакой попытки читать отсутствующий Android resolv.conf. Новый
   carrier получает проверенный resolver, honours selected VPN/network policy,
   bounded timeout/cancel. Android network changes перепроверяют route/DNS/SNI.
5. FGS≤10min после ухода UI, обе onTimeout перегрузки, Service release остаются.
   WS ping/reconnect не продлевают budget и не требуют новых wakelock/remoteMessaging
   обходов. After resume обычный durable catch-up, не потеря queue из-за socket timeout.
6. Минимальная понятная настройка/индикация: «HTTPS», «Обычное соединение» и явный
   fallback status только если HttpsPreferred реализован. Node running, TLS connected,
   relay available, contact connected и message delivered различаются.
7. UX ошибки: cert invalid/endpoint unavailable/policy denied — понятная причина и
   повтор без удаления профиля. Не показывать диалог «отключить проверку сертификата».
   Сохрани Lumen/Orbit layout, draft/history/scroll/revision state. При frontend правке
   используй действующие design instructions/skills, без redesign посторонних экранов.
8. Feature wiring проходит через Tauri, Rust Android library и Linux binary.
   Build scripts не подставляют local test CA/default localhost endpoint в release.

## Проверки

Windows GUI compile и native smoke с temporary explicit profile и настоящим ingress;
статус показывает effective policy/route, не только выбранную UI настройку.
Android **actual APK build** с mobile code; cargo ndk check без cfg(mobile) недостаточно.
Проверить ABI/library, установленный dependency set и encryption config.

Host runtime_owner tests + Node VM tests для settings/status/resume/error/race.
При доступном устройстве/эмуляторе — native adb lifecycle, service-only start,
Activity recreation, background expiry, persisted policy restart. Отметить, какое
устройство использовалось; emulator не физический телефон. Установку делать только
при known signing continuity, не uninstall/reinstall реальный профиль для обхода.

## Не входит

Полное завершение P17/P18, смена themes/icons, новый JNI криптоинтерфейс, второй
Android Service, новая FGS гарантия, новый APK signing identity.

## Deliverables / acceptance

Config/IPC/mobile/build integration, минимальные status changes, native/host evidence,
O01/O02 и available O03/O04. Если устройств нет, эти physical строки EXTERNAL_PENDING,
а builds/host tests закончены и следующий шаг не блокируется. Обнови STATUS, HC09.
