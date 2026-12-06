# HC15 — Завершить приёмку и передать проверяемый результат

Корень `E:\__Qwen1\ME55`. Общий HC contract обязателен, повторный approval не нужен.
Никаких браузеров. HC13/HC14 final candidates → этот шаг. Objective — закончить
доступную программу и точно назвать границы, а не написать оптимистичный процент.

## Цель и входы

Пройти `04_ACCEPTANCE_MATRIX.md` на финальных artifacts, сопоставить claims/evidence,
выдать человеку готовые файлы и понятный запуск. Читать deployment receipt,build
manifest,review findings,STATUS,EXTERNAL_BLOCKERS и связь с original P17–P25.

## Работа

1. Сверить installed/launched artifacts с HC14 hashes и deployed origins с HC13.
   Подмена binary или изменившийся source/config требует affected revalidation,
   а не подставленного старого лога. Нельзя mixed versions считать one final snapshot.
2. Реальные Windows и Android на разных сетях/NAT: fresh contact, двусторонние DM,
   cold group, offline catch-up, foreground/background budget/resume, reboot/restart,
   Wi-Fi/mobile switch и VPN смена без route bypass. Отдельно forced WSS circuit
   с raw P2P denied, primary fail→standby, cert/manifest error user state.
3. Не выполнять destructive uninstall/clear-data ради теста upgrade; сохранять
   identity/DEK/history. Test profiles/устройства определить явно. При недостатке
   устройств сохранить точные adb/setup/test instructions и NOT_RUN physical rows.
4. Повторить главное100-message и sender-off20+20/group scenario с actual release
   path. Durable Applied ACK, same wire/TTL, no duplicates, actual strict egress.
5. Матрица requirement-by-requirement: PASS/FAIL/NOT_RUN/N-A-with-design-reason,
   evidence path+source hash+environment. No generic «всё протестировано».
6. Открытые bugs исправить в scope и перепроверить затронутое; вернуться HC12/HC14
   если меняется reviewed/built source. Не оставлять confirmed strict bypass в final.
7. Проверить ops runbook startup/renewal/failover/rollback и known fingerprint limits.
   Добавить manual next renewal deadlines из реальных текущих signed/cert данных,
   не создавать автоматизацию. Check secrets отсутствуют в release evidence.
8. Сверить общий план: HC не закрывает автоматически P17/P18/P20/P22/P24/P25.
   Реальные48h sender-off и независимый внешний аудит нельзя заменить controlled
   clock или этим self-review. Отразить remaining general-messenger tasks отдельно,
   не блокируя честную передачу готового HTTPS candidate.

## Не входит

Подмена недоступной физической проверки эмулятором, объявление всего мессенджера
завершённым по transport-тестам, публикация stable в сторонний сервис, смена ключей
или уничтожение профиля ради чистой установки.

## Deliverables

`evidence/HC15_FINAL_REPORT.md`, финальная acceptance matrix, final checksum/source
manifest, `release/.../README-RU.md`, точные Windows/APK paths, known limitations,
`EXTERNAL_BLOCKERS.md` с конкретными недостающими facts/resources и готовыми шагами.
Ссылка в main COMPLETION_STATUS на выполненный HC track без переписывания старых PASS.

## Критерий остановки

Если все mandatory HC rows действительно закрыты — HC_COMPLETE. Если source/local/
build/live доступная работа завершена, но физический ресурс/DNS/signing permission
объективно недоступен — IMPLEMENTATION_COMPLETE/EXTERNAL_ACCEPTANCE_PENDING с точным
остатком. Это единственная допустимая честная передача при внешнем блокере; нельзя
пометить его PASS. При обычном исправимом баге продолжать до исправления.

## Финальный ответ пользователю

На русском: что реально заработало; пути к EXE/APK и hashes; как запустить/установить;
какой режим включён и какие гарантии имеет; кратко что проверено на реальных
устройствах/серверах; реальные оставшиеся внешние условия одним списком. Пути Windows
с буквы диска, без начального слеша. Не спрашивать «продолжить?» и не обещать invisibility.
