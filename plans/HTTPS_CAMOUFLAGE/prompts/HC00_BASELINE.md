# HC00 — Сверить живой проект и зафиксировать исходную точку

Ты работаешь в `E:\__Qwen1\ME55`. Выполняй HC-пакет самостоятельно; общее разрешение
и ограничения находятся в `plans/HTTPS_CAMOUFLAGE/01_EXECUTION_CONTRACT.md`.
Браузеры запрещены. Изменения текущей разработки сохранять. Этот шаг предшествует HC01.

## Цель

Получить воспроизводимый baseline текущего дерева и отделить факты от устаревшего
handoff. Не начать HTTPS поверх ложного предположения, что P15 — неприменённый черновик.

## Входы и чтение

Полностью прочитай contract/brief/decisions/matrix/source map и STATUS нового пакета.
Затем ENTITY.md, Cargo.toml, соответствующие секции Cargo.lock, последние разделы
plans/COMPLETION_STATUS.md и HANDOFF_CONTINUE_TO_RELEASE.md, актуальные core/config,
node/start/event loop, transport/discovery/relay/keeper, mobile/runtime_owner,
Android NodeRuntime/Service и entry/gui configuration. Криптограницы — audit docs.

## Работа

1. Запиши `git status --short`, HEAD и список относящихся к продукту untracked.
   Ничего не reset/clean/stash. Вычисли manifest путей/SHA256, включающий src/tests,
   Cargo.lock, build configs, dist, gen/android source и ops, исключающий secrets,
   реальные profiles, target/build artifacts. Не считай HEAD полным source identity.
2. Сверь current files с SOURCE_SNAPSHOT анализа. Для расхождений опиши архитектурное
   влияние. Не откатывай более свежую работу. Выясни, работает ли другой build process,
   чтобы не переписывать его outputs; не останавливай чужие процессы.
3. Сверь P15/P16 runtime implementation и P17 partial UI с новым code; явно запиши
   расхождение Android main/default profile и версий документации. Transport не
   разрешает пересоздать личный профиль. Утверждения о существующих binaries сверять
   хешами/датой, а не названием файла.
4. Сними версии Rust/Cargo,targets,Node,NDK,JDK,Tauri; наличие adb devices — только
   inventory. Не переустанавливай установленный toolchain. Проверь bounded available
   disk/RAM для сборок. Никакой APK installation или launch браузера на этом шаге.
5. Запусти базу: lib с webbridge, two_node_e2e/relay_recovery/profile_ownership,
   Windows gui+webbridge check и существующие Node VM security/resync checks.
   Mailbox regression можно один раз целиком с logfile; ignored live test не PASS.
   Android actual build baseline допустимо использовать свежую проверенную сборку
   той же snapshot или сделать отдельно; cargo check не маркировать APK runtime.
6. Запиши preexisting fmt/clippy/UI/profile failures отдельно. Не чинить весь P21
   перед HC01; нужны воспроизводимые ошибки, чтобы не приписать их transport.
7. Read-only проверь локальные ops metadata, разрешённые SSH profile names и пути
   публичного signer provenance. Не читай/не печатай приватные keys. Для live
   инфраструктуры пока достаточно UNKNOWN с точным inventory checklist HC13.

## Не входит

Новая реализация transport, обновление серверов, изменение крипто/schemas, полный
редизайн UI, завершение всех старых Pxx, «исправление» удалением профиля.

## Deliverables

`target/https-camouflage-validation/HC00/<run-id>/source-manifest.json`, baseline
results/logs, `plans/HTTPS_CAMOUFLAGE/evidence/HC00_BASELINE_REPORT.md` с code/doc
discrepancies и `EXTERNAL_BLOCKERS.md` с UNKNOWN, не с выдуманными невозможностями.

## Acceptance

- Fresh snapshot включает важные untracked Android/source файлы и не включает keys.
- Каждая команда имеет exit code и полный log; старые382/374 не названы новым прогоном.
- Точное состояние compile/test/core/runtime и границы Pxx записаны.
- Нет изменений продукта, серверов или личных данных, кроме требуемых evidence/docs.

Обнови STATUS: HC00 VERIFIED либо конкретный технический blocker. При работоспособной
базе переходи HC01 без вопроса пользователю; недоступные live DNS/телефоны не мешают.
