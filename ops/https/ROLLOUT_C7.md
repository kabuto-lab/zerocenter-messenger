# Живой запуск: пошаговая инструкция для C7

Один шаг — одна команда. Перед шагом с пометкой **меняет** покажи команду владельцу и дождись «да».
Шаг не прошёл проверку — выполни его откат и остановись.
Команды выполняются в PowerShell 7 из корня репозитория. Сервер 45.9.40.37 не трогаем.

Порядок частей важен:

1. **А** — nginx на 46. Старый путь остаётся, клиенты ничего не замечают.
2. **В** — новый манифест без 45, пока с одним входом. Это возвращает поиск серверов всем, у кого он просрочен.
3. **Б** — второй вход на новом сервере. Старых клиентов не касается.
4. **В** ещё раз — манифест уже с двумя входами.
5. **Г** — новая программа на 46, только если она нужна.

Что нельзя делать, пока живы выпущенные клиенты: убирать `/me55/transport/v1` и
`/me55/bootstrap/manifest.json` на этоии.рф, менять PeerId сервера 46, закрывать его порт 4001.

---

## А. nginx на 46: скрытый путь перестаёт себя выдавать

Программа ME55 не перезапускается. Уже открытые соединения nginx дорабатывает сам.

**А1. Состояние (только чтение).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'nginx -v; nginx -t; systemctl is-active me55-relay@standby; ss -ltnp | grep -E ":(443|4001|19443) "; grep -rn "me55" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/; ls -l /etc/nginx/conf.d/me55-https-limits.conf /etc/nginx/snippets/me55-*.conf'
```
Проверка: nginx не старее **1.17.6**; `nginx -t` чистый; служба active; 19443 слушает только 127.0.0.1;
`snippets/me55-transport.conf` подключён внутри блока `server` с `listen 443`. Порт не 19443 — подставь свой в А5.
nginx старее — остановись: нужны переменные `$limit_req_status`, старый файл оставь как есть.

**А2. Копия (меняет: создаёт папку с копиями).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'install -d -m 0700 /var/backups/me55/edge-c7 && cp -an /etc/nginx/conf.d/me55-https-limits.conf /etc/nginx/snippets/me55-transport.conf /etc/nginx/snippets/me55-bootstrap.conf /var/backups/me55/edge-c7/ && sha256sum /var/backups/me55/edge-c7/*'
```
Проверка: три файла в списке. Откат: не нужен.

**А3. Передать файлы (меняет: только /root/me55-c7).**
```powershell
scp -i ~/.ssh/<KEY_46> -r ops root@46.21.250.147:/root/me55-c7
```
Проверка: `ssh … 'ls /root/me55-c7/https'`. Откат: `ssh … 'rm -r /root/me55-c7'`.
Папка уже есть от прошлой попытки — сначала удали её, иначе `scp` вложит одну в другую.

**А4. Лимиты и распознавание рукопожатия (меняет файл, не действует до А6).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'install -m 0644 /root/me55-c7/https/nginx-http-limits.conf /etc/nginx/conf.d/me55-https-limits.conf && nginx -t'
```
Проверка: `syntax is ok`, `test is successful`. Откат: команда «Откат А».

**А5. Вход в туннель (меняет файл, не действует до А6).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'sed "s/ME55_WS_PORT/19443/" /root/me55-c7/https/nginx-transport.conf > /etc/nginx/snippets/me55-transport.conf && nginx -t'
```
Проверка: как в А4. Откат: «Откат А».

**А6. Включить (меняет работу сайта).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'nginx -t && systemctl reload nginx && sleep 2 && systemctl is-active nginx me55-relay@standby'
```
Проверка: два раза `active`, затем А7 и А8. Откат: «Откат А».

**А7. Снаружи путь выглядит как несуществующая страница (только чтение).**
```powershell
foreach ($m in 'GET','POST','OPTIONS') { foreach ($p in 'v1','v2') { "$m $p"; curl.exe -s -i -X $m --resolve 'xn--h1aaqp8c.xn--p1ai:443:46.21.250.147' "https://xn--h1aaqp8c.xn--p1ai/me55/transport/$p" | Select-String -NotMatch '^date:' | Select-Object -First 12 } }
```
Проверка: для каждого метода ответы `v1` и `v2` одинаковы (возможны отличия только в самом адресе и в
одноразовых значениях приложения: cookie, токен). Кодов 426, 405 только у `v1` и 502 быть не должно.
`--resolve` нужен потому, что DNS на этом ПК подменяет адрес (198.18.x.x).

**А8. Туннель живой (только чтение).**
```powershell
curl.exe -s -i --http1.1 --max-time 5 --resolve 'xn--h1aaqp8c.xn--p1ai:443:46.21.250.147' -H 'Upgrade: websocket' -H 'Connection: Upgrade' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' https://xn--h1aaqp8c.xn--p1ai/me55/transport/v1
```
Проверка: `101 Switching Protocols`; curl потом сам завершится по времени, это нормально.
Затем обычный **уже выпущенный** клиент «Через веб»: отправить сообщение и получить отметку о доставке.
Проверить и сам сайт этоии.рф: вход и главная страница как раньше. Не так — «Откат А».

**Откат А.**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'cp -a /var/backups/me55/edge-c7/me55-https-limits.conf /etc/nginx/conf.d/ && cp -a /var/backups/me55/edge-c7/me55-transport.conf /etc/nginx/snippets/ && nginx -t && systemctl reload nginx'
```

**А9. Нейтральный адрес манифеста (меняет; нужен, только если C1 включил зеркала).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'install -m 0644 /root/me55-c7/bootstrap/nginx-manifest.conf /etc/nginx/snippets/me55-bootstrap.conf && nginx -t && systemctl reload nginx'
```
Проверка: `/me55/bootstrap/manifest.json` и `/assets/site-data.json` отдают одинаковые байты, то же для `.sig`.
Откат:
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'cp -a /var/backups/me55/edge-c7/me55-bootstrap.conf /etc/nginx/snippets/ && nginx -t && systemctl reload nginx'
```

> **Нейтральный путь туннеля на 46 пока не использовать.** nginx его уже пропускает, но сервер объявляет
> клиентам только `/me55/transport/v1`, и клиент, пришедший по другому пути, не закрепится на сервере.
> В манифесте для 46 оставляй старый путь. Условие для перехода — часть Г, последний абзац.

---

## Б. Второй вход на новом сервере

Нужны от владельца: VPS у **другого** провайдера (Debian 12+ или Ubuntu 24.04+), **другой** домен с записью A
на этот VPS, root по SSH. Ниже `NEW_IP`, `NEW_HOST` (в виде `xn--…` для кириллицы), `MAIL`.
Ключи и базы с 45 и 46 сюда не копируются: сервер создаёт свои.

**Б1. Домен указывает на сервер (только чтение).**
```powershell
Resolve-DnsName NEW_HOST -Type A -Server 1.1.1.1
```
Проверка: ровно `NEW_IP`. Иначе сертификат не выпустят.

**Б2. Программа.** Нужна Linux-сборка из записанного коммита C6 (`cargo build --release --locked --features https-transport --bin ME55`)
на системе не новее, чем на VPS (иначе не подойдёт glibc). Запиши её отпечаток:
```powershell
(Get-FileHash ME55 -Algorithm SHA256).Hash.ToLower()
```

**Б3. Своя страница-обложка.** Открой `ops/https/cover-site` и поменяй тексты под новый домен. Одинаковая обложка на
разных серверах сама становится приметой. Файлы `index.html` и `404.html` обязательны.

**Б4. Передать (меняет: /root/me55-c7).**
```powershell
scp -r ops ME55 root@NEW_IP:/root/me55-c7/
```
Перед этим один раз `ssh root@NEW_IP 'mkdir -p /root/me55-c7'`. Откат: удалить папку.

**Б5. Показать план (ничего не меняет).**
```powershell
ssh root@NEW_IP 'bash /root/me55-c7/ops/https/provision-ingress.sh --host NEW_HOST --acme-email MAIL --binary /root/me55-c7/ME55 --binary-sha256 SHA'
```
Проверка: в конце «Nothing was changed», нет строки `STOP`. Путь по умолчанию `/live/updates`; другой задаётся `--path`.
Покажи план владельцу. В части firewall должен быть назван ваш порт SSH.

**Б6. Выполнить (меняет).** Та же команда с `--apply`. Вторую SSH-сессию держи открытой до проверки.
Проверка: `READY` и блок для `nodes.json`; **новое** SSH-подключение открывается. Сохрани блок.
Повторный запуск безопасен: готовое помечается `ok`. При ошибке nginx скрипт сам возвращает прежние файлы.
Откат целиком (ключи нового узла остаются на месте):
```powershell
ssh root@NEW_IP 'systemctl disable --now me55-edge; rm -f /etc/nginx/sites-enabled/me55-edge.conf; nginx -t && systemctl reload nginx'
```

**Б7. Снаружи (только чтение).** Повтори А7 и А8 для `NEW_HOST` и его пути. Проверь, что открыто лишь нужное:
```powershell
foreach ($p in 80,443,4001,19443) { "$p $((Test-NetConnection NEW_IP -Port $p -WarningAction SilentlyContinue).TcpTestSucceeded)" }
```
Проверка: 80 и 443 `True`, 4001 и 19443 `False`.

**Б8. Клиент через новый вход.** До публикации в манифесте проверь явным адресом (PeerId из блока Б6):
```powershell
me55-tools https-address --host NEW_HOST --peer NEW_PEER --path /live/updates
```
Полученный адрес укажи двум клиентам как `--transport https-only --no-default-bootstrap --relay АДРЕС --mailbox-peer АДРЕС`.
Проверка: сообщение в обе стороны; затем получатель выключен — сообщение приходит после включения.
Не прошло — в манифест не добавлять.

**Б9. Продление сертификата.** `ssh root@NEW_IP 'certbot renew --dry-run && systemctl is-enabled certbot.timer'`.
Проверка: `success`, `enabled`.

---

## В. Новый манифест

Ключ подписи остаётся у владельца. Агент его не просит и не ищет.

**В1. Список узлов.** Скопируй `ops/https/nodes.example.json` в `nodes.json` вне git. Первый раз — только 46 как в примере.
Второй раз — добавь блок из Б6. 45.9.40.37 команда не примет.

**В2. Собрать (создаёт файл на ПК).**
```powershell
me55-tools build-manifest --nodes nodes.json --out manifest.json --days 80
```
Проверка: `UNSIGNED manifest written`. Команда уже применила те же правила, что и клиент. Больше 90 дней нельзя.

**В3. Подпись — делает владелец.**
```powershell
me55-tools sign --key ПУТЬ_К_КЛЮЧУ --in manifest.json
```
**В4. Проверить.**
```powershell
me55-tools validate-manifest --in manifest.json
```
Проверка: `VALID`, верное число входов, в списке нет 45.9.40.37. После подписи файл не редактировать.

**В5. Отпечатки и то, что опубликовано сейчас (только чтение).**
```powershell
Get-FileHash manifest.json, manifest.json.sig -Algorithm SHA256 | ForEach-Object { $_.Hash.ToLower() }; ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'sha256sum /srv/me55-bootstrap/current/manifest.json; readlink -f /srv/me55-bootstrap/current'
```
Запиши: `НОВЫЙ`, `ПОДПИСЬ`, `СЕЙЧАС` и прежнюю папку.

**В6. Передать (меняет: временная папка).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'install -d -m 0700 /tmp/me55-p12.c7'; scp -i ~/.ssh/<KEY_46> manifest.json manifest.json.sig root@46.21.250.147:/tmp/me55-p12.c7/
```
**В7. Опубликовать (меняет).**
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'bash /root/me55-c7/bootstrap/update-manifest.sh /tmp/me55-p12.c7 НОВЫЙ ПОДПИСЬ СЕЙЧАС'
```
Проверка: `Updated manifest=`. Скрипт сам сверяет подпись и отказывается, если на сервере уже не то, что ожидалось.
Откат:
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'ln -sfn ПРЕЖНЯЯ_ПАПКА /srv/me55-bootstrap/.next && mv -Tf /srv/me55-bootstrap/.next /srv/me55-bootstrap/current'
```
Самый первый раз откат вернёт просроченный манифест, то есть состояние до публикации: клиенты пойдут по встроенному списку.

**В8. На новом сервере (второй раз; меняет).** Те же В6 и В7 для `root@NEW_IP` (путь к скрипту `/root/me55-c7/ops/bootstrap/`).
При первой публикации там вместо `СЕЙЧАС` пишется слово `none`.
Проверка: `https://NEW_HOST/assets/site-data.json` отдаёт те же байты. Откат первой публикации: `rm /srv/me55-bootstrap/current`.

**В9. Снаружи (только чтение).**
```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-expiry.ps1 -Tools .\me55-tools.exe
```
Проверка: всё `OK`, манифест и сертификат больше 21 дня. Второй раз добавь `-Manifest адрес1,адрес2`.
Подменённый DNS даст ошибку сертификата или связи: тогда проверь из другой сети.
Затем чистая установка «Через веб» без адресов: сообщение проходит.

---

## Г. Новая программа на 46 (только если C6 пишет, что серверу она нужна)

Профиль и база остаются на месте. Клиенты переподключатся сами, перерыв — секунды.

**Г1.** Узнать отпечаток работающей программы (только чтение):
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'sha256sum /proc/$(systemctl show me55-relay@standby -p MainPID --value)/exe; readlink -f /opt/me55/current; cat /etc/systemd/system/me55-relay@standby.service.d/*.conf'
```
**Г2.** Передать (меняет: временная папка):
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'install -d -m 0700 /tmp/me55-p12.bin'; scp -i ~/.ssh/<KEY_46> ME55 'ops/bootstrap/me55-relay@.service' root@46.21.250.147:/tmp/me55-p12.bin/
```
**Г3.** Установить (меняет, с автоматическим откатом). `VERSION` — SHA256 исходников или самой программы, 64 знака:
```powershell
ssh -i ~/.ssh/<KEY_46> root@46.21.250.147 'cd /tmp/me55-p12.bin && bash /root/me55-c7/bootstrap/install-keeper.sh /tmp/me55-p12.bin standby VERSION $(sha256sum ME55 | cut -d" " -f1) $(sha256sum me55-relay@.service | cut -d" " -f1) РАБОТАЮЩИЙ'
```
Проверка: `Installed role=standby`, прежний PeerId `12D3KooWAqzm…`; прямое соединение через 4001; А8; сообщение через веб.
Дополнение `me55-relay@standby.service.d/https-transport.conf` скрипт не трогает, адрес входа остаётся.
Откат: вернуть `/opt/me55/current` на папку из Г1 и `systemctl restart me55-relay@standby`. Базу не откатывать.

**Нейтральный путь для 46.** Только если в программу вошла правка C1 «сервер объявляет несколько путей»:
добавить в `https-transport.conf` второй `--https-external` с `%%2Flive%%2Fupdates`, `systemctl daemon-reload`,
перезапуск, проверка старого и нового клиента между собой, и лишь потом менять путь 46 в `nodes.json`.
Старый `--https-external` и старый путь не убирать.
