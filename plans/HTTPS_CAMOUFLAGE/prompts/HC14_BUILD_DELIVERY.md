# HC14 — Собрать и передать EXE/APK/Linux с рабочим HTTPS

Корень `E:\__Qwen1\ME55`; общий HC contract и текущий STATUS обязательны.
Авторизация уже есть; browser запрещён. HC12 обязателен; HC13 нужен для final
production endpoint defaults. После сборок — HC15, не останавливаться на ссылке к exe.

## Цель и входы

Устанавливаемые test/release candidates одного source snapshot с доказанным transport
и понятным signing status. Читай Cargo/tauri/build configs, gen/android Gradle/Manifest,
existing signing docs и launcher scripts. Не выводить contents keystore.properties.

## Реализация и сборка

1. Разрешить feature matrix: default legacy,https-transport,gui+https,webbridge+https,
   Linux headless relay+https,actual Android ARM64 gui+https. Не иметь carrier только
   в dev/example feature. Version info связывает app protocol/transport capability.
2. Новый validated public endpoint default включать после HC13. Если HC13 pending,
   собрать явный test candidate с documented endpoint configuration; fresh install
   readiness оставить pending, не зашивать условныеexample.com URL или test CA.
3. Freeze final source manifest включает src/tests,Cargo.lock,dist assets,tauri/build,
   Android Kotlin/Manifest/Gradle,ops/launchers. Содержимое .gitignored signing keys/
   личных profiles не включать. Check external concurrent edits before build.
4. Run matched regression once: lib/network/profile/keeper/webbridge,HC suites,
   relevant fmt/clippy. Новые warnings исправить; старый зафиксированный P21 долг
   не выдавать за зелёный strict lint. Обновить CI relevant jobs с --locked и feature
   matrix; не отключать checks/continue-on-error ради успеха.
5. Windows: настоящий ME55AGUI release с embedded current dist и https feature.
   Linux: compatible target для двух VPS, actual headless binary. Android: настоящий
   cargo tauri android build с APK, ARM64,gui+https feature; проверять текущий CLI
   help, не выдумывать unsupported --release flag. CARGO_INCREMENTAL=0 разумно сохранять.
6. Verify APK contents/ABI,JNICALL symbols where needed,versionCode/package,apksigner
   certificate fingerprint и upgrade compatibility. Existing test key можно использовать
   только как test candidate; не генерировать permanent key самостоятельно и не
   заменить существующий сертификат. Unsigned artifact не signed release.
7. Verify Windows Authenticode status и SHA256 честно. Signing unavailable не мешает
   передать unsigned test exe с точным статусом, но не claim stable signed build.
8. Canonical launcher запускает именно новый artifact/правильный explicit profile,
   не старый root EXE/PUB copy. Не правит Windows routes/VPN по умолчанию. Диагностика
   показывает source/build/protocol/policy/origin/error без секретов.
9. Output folder `release/https-<date>-<source-short>/` не перезаписывает старые releases.
   Добавить checksum manifest, build metadata, instructions на русском и test status.

## Проверки

Smoke фактических artifacts: native Windows GUI, Linux relay, Android device/emulator
если доступны. Local route/feature diagnostics и actual DM через ingress. Verify
hash of installed/launched file, не только cargo output. Signed bootstrap fetch/
pin и strict policy из этих binaries; no devUrl/localtestroot/unsafe TLS bypass.

## Не входит

Публикация в stores/GitHub stable, новый signing identity, reinstall с удалением
истории, завершение unrelated P17 UI, обход OS ограничений или profile lock.

## Deliverables / acceptance

EXE/APK/Linux paths, checksums/source hash, build logs/feature matrix, signing facts,
native smoke evidence и runbook. B01–B03/B06 и actual mobile build PASS; недостающая
физическая приёмка отдельно. STATUS → HC15. Не заканчивать работу словами «можно
собрать потом»: всё доступное должно быть собрано на этом шаге.
