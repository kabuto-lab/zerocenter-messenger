# Серверы ME55: пошаговая инструкция для владельца

Составлено 24.12.2026 (R2). Ни одна команда отсюда на настоящих серверах не выполнялась: скрипты
проверены в одноразовых контейнерах и на локальном nginx, результаты в `plans/RELEASE_100/reports/R2.md`.

Как пользоваться:

- Одна команда за раз, в одном и том же окне **PowerShell 7** (`pwsh`), из корня репозитория.
- У каждого шага три строки: команда, **Должно быть**, **Откат**. Не сошлось: откат этого шага и стоп.
- **[чтение]** ничего не меняет. **[меняет]** меняет сервер. **[руками]** делаешь сам в панели хостинга.
- Второй сервер здесь называется `<INGRESS2_HOST>`. Его домен, адрес и путь к ключу в git не записывай: репозиторий публичный.

## Порядок

| № | Что | Когда |
|---|---|---|
| 0 | Подготовка окна | каждый раз |
| 1 | Удалить старый сервер 45 | сразу |
| 2 | Проверить 46 на взлом | сразу, до любых изменений на 46 |
| 3 | Переустановить 46 с нуля | по итогу части 2 |
| 7 | Скрыть путь туннеля на 46 | только если 46 НЕ переустанавливали |
| 4 | Новый список серверов без 45 | после 3 или 7 |
| 5 | Второй вход | после переноса CRM |
| 4 | Список с двумя серверами | после 5 |
| 6 | Зеркала, сроки, напоминание | после второго списка |
| 8 | Новая программа на 46 | только если 46 НЕ переустанавливали |

Нельзя, пока у людей стоят уже выпущенные программы: убирать на этоии.рф адреса `/me55/transport/v1` и
`/me55/bootstrap/manifest.json`, закрывать порт 4001 на 46.

### Моя рекомендация по 46

Переустановить с **новым** ключом узла (часть 3, вариант Б), даже если проверка ничего не найдёт.
Причина взлома 45 не установлена, 46 настраивался так же и тем же путём, а проверка изнутри не может доказать
чистоту. Сейчас это дёшево: программ у людей мало, и адреса в новом выпуске всё равно меняются.
После публичного выпуска смена ключа затронет всех. Решение за тобой.

---

## 0. Подготовка окна

**0.1 [чтение]** Подставь свои пути к ключам. В файл их не записывай.
```powershell
$K46='ПУТЬ_К_КЛЮЧУ_ОТ_46'; $S46='root@46.21.250.147'; $R46=''; $H46='xn--h1aaqp8c.xn--p1ai'; $IP46='46.21.250.147'
```
Должно быть: ничего не напечатано. Откат: не нужен.
После переустановки 46 вместо этого: `$S46='deploy@46.21.250.147'; $R46='sudo '` и новый ключ.

**0.2 [чтение]** Собери свежий `me55-tools`. Файл `me55-tools.exe` из корня репозитория **не** бери, он старый.
```powershell
cargo build --release --locked --bin me55-tools; $T="$(if ($env:CARGO_TARGET_DIR) {$env:CARGO_TARGET_DIR} else {'target'})\release\me55-tools.exe"; & $T build-manifest --help
```
Должно быть: справка, в ней есть `--nodes` и `--days`. Откат: не нужен.

**0.3 [чтение]** Упакуй папку `ops`. Именно так: обычное копирование с Windows портит переводы строк, и скрипты на Linux не запускаются.
```powershell
git archive --format=tar.gz -o "$env:TEMP\me55-ops.tgz" HEAD ops; Get-Item "$env:TEMP\me55-ops.tgz"
```
Должно быть: файл размером в десятки килобайт. Откат: удалить файл.

**0.4** Программа для серверов: Linux-сборка `ME55` из коммита выпуска, на системе не новее Debian 12:
`cargo build --release --locked --features https-transport --bin ME55`. Положи её как `$env:TEMP\ME55-linux` и запомни отпечаток:
```powershell
$SHA=(Get-FileHash "$env:TEMP\ME55-linux" -Algorithm SHA256).Hash.ToLower(); $SHA
```
Должно быть: 64 знака, те же, что в опубликованных SHA256SUMS выпуска. Откат: не нужен.

---

## 1. Удалить сервер 45

В программе он уже отозван: новые версии не соединяются с ним ни при каких условиях. Но старые программы ему
ещё доверяют, и он открыт. Пока сервер жив, взломщик владеет рабочим узлом с ключом ME55.

**1.1 [руками]** Beget, раздел с VPS, сервер 45.9.40.37. Нужно расследование, почему его взломали: сначала сделай снимок диска
и не запускай его нигде. Не нужно: пропусти. Причина взлома тогда останется неизвестной.
Должно быть: снимок в списке. Откат: удалить снимок.

**1.2 [руками]** Там же: выключить сервер.
Должно быть: статус "выключен". Откат: включить (не советую).

**1.3 [чтение]** Проверить:
```powershell
foreach ($p in 22,443,4001) { "$p $((Test-NetConnection 45.9.40.37 -Port $p -WarningAction SilentlyContinue).TcpTestSucceeded)" }
```
Должно быть: три раза `False`. Включённый VPN может отвечать за любой адрес: тогда проверь без него.

**1.4 [руками]** Удалить VPS и его резервные копии. **Отката нет**: ключ узла 45 потерян навсегда, это и нужно.

**1.5 [руками]** Всё, что лежало на 45 (пароли, токены, ключи API, пароли от баз), считай украденным и смени.
Записи DNS, которые указывают на 45.9.40.37, удали: следующий арендатор получит этот адрес.

---

## 2. Проверить 46 на взлом [чтение]

Скрипт ничего не записывает на сервер и не печатает ключей, паролей и адресов пользователей.
Число в команде: отпечаток программы, поставленной на 46 02.11.2026 (HC13).

**2.1**
```powershell
Get-Content -Raw ops/host/host-audit.sh | ssh -i $K46 $S46 "tr -d '\r' | ${R46}bash -s -- --me55-sha256 43d0e289ca8f8b6b2fc406a710b59afd78ace497a87a9b863fc2171c1d5b4791" | Tee-Object "$env:TEMP\audit-46.txt"
```
Должно быть: в конце строка `ALARM 0, CHECK ...`. Откат: не нужен.
Чтобы свой ключ не попадал в CHECK, добавь `--ssh-key` и отпечаток из `ssh-keygen -lf ФАЙЛ.pub`.

| Итог | Что делать |
|---|---|
| есть `ALARM` | Взлом вероятен. Ничего не чистить. Часть 3, вариант Б (новый ключ узла). Всё, что лежало на 46, сменить |
| только `CHECK` | Каждую строку должен объяснить тот, кто настраивал сервер. Не смог: считай как `ALARM` |
| пусто | Следов нет, но это не доказательство. Рекомендация выше остаётся |

Отчёт хранить у себя, в git не класть.

---

## 3. Переустановить 46 с нуля

На 46 живёт и сайт этоии.рф. Его данные скрипты ME55 **не** сохраняют: без своей копии сайта дальше не иди.
Перерыв: примерно час. Пока 46 выключен, входа нет ни у кого; сообщения ждут у отправителей и уйдут после.

| | Вариант А: прежний ключ | Вариант Б: новый ключ (рекомендую) |
|---|---|---|
| Когда можно | только если в части 2 нет `ALARM` | всегда |
| Уже выпущенные программы | работают сразу | работают после того, как скачают новый список (часть 4) |
| Ждущие офлайн-сообщения | сохраняются | копия на сервере пропадает, отправитель шлёт снова, пока не получит подтверждение |
| Если ключ всё-таки украли | взломщик может выдавать себя за 46 | старый ключ бесполезен |

**3.1 [меняет]** Только вариант А. Остановить узел и снять копию профиля:
```powershell
ssh -i $K46 $S46 'systemctl stop me55-relay@standby && cd /var/lib/me55-standby/ME55/relay-standby && umask 077 && tar -czf /root/me55-profile.tgz identity.json dek.key messages.db* keeper.db* && sha256sum /root/me55-profile.tgz'
```
Должно быть: отпечаток файла. Откат: `ssh -i $K46 $S46 'rm -f /root/me55-profile.tgz; systemctl start me55-relay@standby'`.

**3.2 [чтение]** Только вариант А. Забрать копию. В ней приватный ключ узла: храни как пароль.
```powershell
scp -i $K46 "${S46}:/root/me55-profile.tgz" "$env:USERPROFILE\me55-46-profile.tgz"; (Get-FileHash "$env:USERPROFILE\me55-46-profile.tgz" -Algorithm SHA256).Hash.ToLower()
```
Должно быть: тот же отпечаток, что в 3.1. Откат: удалить файл.

**3.3 [руками]** Копия сайта этоии.рф и его базы: своим способом. Проверь, что она открывается.

**3.4 [руками]** Панель Zomro: снимок сервера (если есть), затем переустановка ОС: Debian 12 или Ubuntu 24.04, вход по **новому** ключу SSH.
Должно быть: чистая система. Откат: вернуть снимок из 3.4 (только если в части 2 не было `ALARM`).

**3.5 [чтение]** Забыть старый ключ сервера и подключиться:
```powershell
ssh-keygen -R 46.21.250.147; $K46='ПУТЬ_К_НОВОМУ_КЛЮЧУ'; ssh -i $K46 $S46 'cat /etc/os-release | head -2; ls /var/lib | grep -c me55'
```
Должно быть: название системы и `0`. Сверь отпечаток сервера с тем, что показывает панель.

**3.6 [меняет]** Отдельный вход для работ: выполни часть 9 целиком. Дальше `$S46='deploy@46.21.250.147'; $R46='sudo '`.

**3.7 [меняет]** Передать файлы в домашнюю папку:
```powershell
ssh -i $K46 $S46 'mkdir -p me55'; scp -i $K46 "$env:TEMP\me55-ops.tgz" "$env:TEMP\ME55-linux" "${S46}:me55/"; ssh -i $K46 $S46 'cd me55 && tar -xzf me55-ops.tgz && ls ops/https/provision-ingress.sh'
```
Должно быть: `ops/https/provision-ingress.sh`. Откат: `ssh -i $K46 $S46 'rm -rf me55'`.

**3.8 [меняет]** Только вариант А. Вернуть профиль на сервер:
```powershell
scp -i $K46 "$env:USERPROFILE\me55-46-profile.tgz" "${S46}:me55/"; ssh -i $K46 $S46 'cd me55 && install -d -m 0700 profile && tar -xzf me55-46-profile.tgz -C profile && ls profile'
```
Должно быть: `dek.key identity.json keeper.db messages.db`. Откат: `ssh -i $K46 $S46 'rm -rf me55/profile me55/me55-46-profile.tgz'`.

**3.9 [чтение]** Показать план. Вариант А: `$V='--restore me55/profile'`. Вариант Б: `$V=''`. `MAIL`: почта для Let's Encrypt.
```powershell
ssh -i $K46 $S46 "${R46}bash me55/ops/https/provision-ingress.sh --primary $V --host $H46 --acme-email MAIL --binary me55/ME55-linux --binary-sha256 $SHA"
```
Должно быть: в конце `Nothing was changed`, строки `STOP` нет, в разделе firewall назван твой порт SSH.

**3.10 [меняет]** Та же команда с `--apply`. Второе окно SSH держи открытым.
```powershell
ssh -i $K46 $S46 "${R46}bash me55/ops/https/provision-ingress.sh --primary $V --host $H46 --acme-email MAIL --binary me55/ME55-linux --binary-sha256 $SHA --apply"
```
Должно быть: `READY` и блок для списка узлов. Вариант А: прежний PeerId `12D3KooWAqzm...`. Вариант Б: новый, сохрани его.
Повторять безопасно, готовое пропускается. Ошибку в nginx скрипт откатывает сам.
Откат: `ssh -i $K46 $S46 "${R46}systemctl disable --now me55-edge"`. Вернуть старую систему: снимок из 3.4.

**3.11 [меняет]** Только вариант А. Убрать копию ключа с сервера:
```powershell
ssh -i $K46 $S46 'shred -u me55/profile/identity.json me55/profile/dek.key; rm -rf me55/profile me55/me55-46-profile.tgz; ls me55'
```
Должно быть: `ME55-linux me55-ops.tgz ops`. Отката нет, твоя копия из 3.2 остаётся.

**3.12 [чтение]** Проверка снаружи: часть 7, шаги 7.6 и 7.7, для обоих адресов: `/me55/transport/v1` и `/live/updates`.

**3.13** Дальше часть 4. В варианте Б без неё уже выпущенные программы новый узел не найдут.

**3.14** Только вариант Б, для разработчика: в выпуск вносится новый PeerId (`DEFAULT_BOOTSTRAPS`, `DEFAULT_HTTPS_ENDPOINTS`),
а старый `12D3KooWAqzm...` добавляется в `REVOKED_PEERS`. Раньше публикации нового списка так делать нельзя.

Сайт этоии.рф возвращай, когда ME55 работает. Лучше на другой сервер: чужое приложение рядом с узлом и есть самый
вероятный путь взлома. Если всё же сюда: в его блок `server` с `listen 443` добавь две строки
`include /etc/nginx/snippets/me55-transport.conf;` и `include /etc/nginx/snippets/me55-bootstrap.conf;`, а наш файл
`/etc/nginx/sites-enabled/me55-edge.conf` убери. Потом снова 7.6 и 7.7.

---

## 4. Новый список серверов (manifest)

Список на этоии.рф просрочен с 26.11.2026 и называет 45. Подписываешь только ты: ключ никому не давать, на серверы не копировать.
Делай список в день подписи. `ops/bootstrap/manifest-https-20261224.UNSIGNED.json` лишь показывает, как он выглядит.

**4.1** Список узлов, файл вне git:
```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\me55-manifest" | Out-Null; $M="$env:USERPROFILE\me55-manifest"; Copy-Item ops\https\nodes.example.json "$M\nodes.json"; notepad "$M\nodes.json"
```
Должно быть: один узел, 46. После варианта Б замени `peer_id` на новый. Два сервера: возьми `ops\https\nodes-two-ingress.example.json`
и замени всё в `<...>` на данные из 5.8. Для 46 путь остаётся `/me55/transport/v1`: другого старые программы не знают.
Откат: удалить файл.

**4.2** Собрать. Имя с датой, чтобы старые версии не затирались:
```powershell
$D="$M\$(Get-Date -Format yyyyMMdd-HHmm)"; New-Item -ItemType Directory $D | Out-Null; & $T build-manifest --nodes "$M\nodes.json" --out "$D\manifest.json" --days 80
```
Должно быть: `UNSIGNED manifest written`. Адрес или ключ 45 команда не примет. Откат: удалить папку `$D`.

**4.3** Подписать, делаешь ты:
```powershell
& $T sign --key 'ПУТЬ_К_КЛЮЧУ_ПОДПИСИ' --in "$D\manifest.json"
```
Должно быть: `Signed manifest.json ... (64 bytes)`. Откат: удалить `manifest.json.sig`. После подписи файл не открывать и не править.

**4.4 [чтение]** Проверить теми же правилами, что у программы:
```powershell
& $T validate-manifest --in "$D\manifest.json"; Select-String '45\.9\.40\.37|12D3KooWQ643' "$D\manifest.json"; $A=(Get-FileHash "$D\manifest.json").Hash.ToLower(); $B=(Get-FileHash "$D\manifest.json.sig").Hash.ToLower()
```
Должно быть: `VALID`, верное число `HTTPS endpoints`, ниже пусто (45 не найден).

**4.5 [меняет]** Передать на 46. Папка `me55` есть после 3.7 или 7.2.
```powershell
scp -i $K46 "$D\manifest.json" "$D\manifest.json.sig" "${S46}:me55/"
```
Должно быть: два файла переданы. Откат: `ssh -i $K46 $S46 'rm -f me55/manifest.json*'`.

**4.6 [чтение]** Что опубликовано сейчас:
```powershell
ssh -i $K46 $S46 "bash me55/ops/bootstrap/publish-pair.sh"
```
Должно быть: `NOW` и `BACK`. **Запиши обе строки.** На чистом сервере `NOW none`.
```powershell
$NOW='ЗНАЧЕНИЕ_NOW'
```

**4.7 [меняет]** Опубликовать:
```powershell
ssh -i $K46 $S46 "${R46}bash me55/ops/bootstrap/publish-pair.sh me55 $A $B $NOW"
```
Должно быть: `Signature Verified Successfully`, `Updated manifest=`. Скрипт сам откажется, если на сервере уже не то, что в `NOW`.
Откат: `ssh -i $K46 $S46 "${R46}bash me55/ops/bootstrap/publish-pair.sh --back ЗНАЧЕНИЕ_BACK"`.
Если `NOW` был `none`: `ssh -i $K46 $S46 "${R46}rm /srv/me55-bootstrap/current"`.

**4.8 [чтение]** Снаружи:
```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-expiry.ps1 -Tools $T
```
Должно быть: всё `OK`, около 80 дней. Если здесь ошибка сертификата, а 4.7 прошёл, DNS на этом ПК подменяет адрес (VPN): проверь из другой сети.
Затем чистая установка, "Через веб", адреса пустые: сообщение доходит.

Второй сервер, шаги 4.5-4.8: те же команды с `$K2`, `$S2`, `$R2` вместо `$K46`, `$S46`, `$R46`.

---

## 5. Второй вход

Другой провайдер, другой домен, свой ключ узла. Ничего с 45 и 46 на него не переносится.

**5.1 [руками]** Подтверди письменно, себе или в чате: CRM и её данные перенесены, открываются на новом месте, есть резервная копия.
**До этого на сервере ничего не ставить и не менять.**

**5.2 [руками]** Панель хостинга: переустановить ОС с нуля: Debian 12 или Ubuntu 24.04. Не ставить поверх CRM.
Должно быть: чистая система. **Отката нет**, поэтому 5.1.

**5.3 [руками]** Отдельный домен, не похожий на ME55 и не на этоии.рф. Запись A на адрес сервера, записи AAAA нет.

**5.4 [чтение]** Подставь свои значения (в git не записывать) и проверь домен:
```powershell
$H2='<INGRESS2_HOST>'; $IP2='<INGRESS2_IP>'; $K2='ПУТЬ_К_КЛЮЧУ'; $S2="root@$IP2"; $R2=''; $P2='/live/updates'; Resolve-DnsName $H2 -Type A -Server 1.1.1.1
```
Должно быть: ровно один адрес, равный `$IP2`. Путь `$P2` лучше придумать свой, вида `/слово/слово` латиницей: одинаковые пути на разных серверах - примета.

**5.5 [меняет]** Отдельный вход для работ: часть 9 целиком, с `$K2`, `$S2`. Дальше `$S2="deploy@$IP2"; $R2='sudo '`.

**5.6** Поменяй тексты и цвета в `ops/https/cover-site` под свой домен (`index.html` и `404.html` обязательны), сохрани в git, повтори 0.3.
Две одинаковые обложки сами становятся приметой.

**5.7 [меняет]** Передать файлы:
```powershell
ssh -i $K2 $S2 'mkdir -p me55'; scp -i $K2 "$env:TEMP\me55-ops.tgz" "$env:TEMP\ME55-linux" "${S2}:me55/"; ssh -i $K2 $S2 'cd me55 && tar -xzf me55-ops.tgz && ls ops/https/provision-ingress.sh'
```
Должно быть: путь к скрипту. Откат: `ssh -i $K2 $S2 'rm -rf me55'`.

**5.8 [чтение], потом [меняет]** Сначала план:
```powershell
ssh -i $K2 $S2 "${R2}bash me55/ops/https/provision-ingress.sh --host $H2 --path $P2 --acme-email MAIL --binary me55/ME55-linux --binary-sha256 $SHA"
```
Должно быть: `Nothing was changed`, нет `STOP`. Затем та же команда с `--apply` в конце. Второе окно SSH держи открытым.
Должно быть: `READY` и блок с новым PeerId для списка узлов. Сохрани его.
Откат: `ssh -i $K2 $S2 "${R2}systemctl disable --now me55-edge nginx"`.

**5.9 [чтение]** Снаружи. Порты 4001 и 19443 должны быть закрыты, путь не должен себя выдавать:
```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-camouflage.ps1 -HostName $H2 -Path $P2 -ConnectTo $IP2 -Closed 4001,19443
```
Должно быть: `ИТОГ: адрес неотличим от несуществующей страницы`. Не так: в список не добавлять.

**5.10 [чтение]** Две программы только через новый вход, до публикации. Адрес: `& $T https-address --host $H2 --peer НОВЫЙ_PEER --path $P2`.
Обеим указать `--transport https-only --no-default-bootstrap --relay АДРЕС --mailbox-peer АДРЕС`, профили временные.
Должно быть: сообщения в обе стороны; получатель выключен, сообщение приходит после включения.

**5.11** Повтори часть 4 со списком из двух узлов и опубликуй **одни и те же файлы** на обоих серверах.

**5.12** Проверка отказа, главное ради чего всё это. Две обычные программы переписываются, один вход выключаем:
```powershell
ssh -i $K2 $S2 "${R2}systemctl stop nginx"
```
Должно быть: переписка продолжается, пауза до минуты. Откат сразу после проверки: `ssh -i $K2 $S2 "${R2}systemctl start nginx"`.
Затем так же на 46.

**5.13** Для разработчика, в выпуск (`src/network/bootstrap.rs`), только после 5.11:
```rust
// DEFAULT_HTTPS_ENDPOINTS, вторая запись
BuiltInEndpoint {
    host: "<INGRESS2_HOST>",
    path: "<INGRESS2_PATH>",
    peer_id: "<INGRESS2_PEER_ID>",
    roles: &["bootstrap", "relay", "mailbox"],
},
// DEFAULT_MANIFEST_URLS
&[DEFAULT_MANIFEST_URL, "https://<INGRESS2_HOST>/assets/site-data.json"]
```

---

## 6. Зеркала, сроки, напоминание

**6.1** Зеркала. Список скачивается по адресам из `DEFAULT_MANIFEST_URLS` по очереди. Доверия зеркалу не нужно: подпись и срок
проверяет сама программа, старый список вместо нового она не возьмёт.

| Адрес | Когда появится |
|---|---|
| `https://xn--h1aaqp8c.xn--p1ai/me55/bootstrap/manifest.json` | есть |
| `https://<INGRESS2_HOST>/assets/site-data.json` | после 5.11 |
| третье: статический хостинг у третьей компании (GitHub Pages, Cloudflare Pages) | твоё решение |

Третье зеркало работает, даже когда оба сервера недоступны. Цена: эта компания видит адреса тех, кто скачивает список.
Туда кладутся те же два файла под именами `X.json` и `X.json.sig`. Проверка, подходит ли хостинг (нужны TLS 1.3, HTTP/1.1, без переадресации):
```powershell
& 'C:\Program Files\Git\mingw64\bin\curl.exe' --tlsv1.3 --http1.1 -sS -o NUL -w '%{http_code} %{num_redirects} %{size_download}\n' https://АДРЕС/X.json https://АДРЕС/X.json.sig
```
Должно быть: `200 0 ...` дважды, во второй строке размер `64`.

**6.2 [чтение]** Проверить всё сразу: подпись, сроки, одинаковы ли зеркала:
```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-expiry.ps1 -Tools $T -Manifest "https://$H46/me55/bootstrap/manifest.json,https://$H2/assets/site-data.json"
```
Должно быть: всё `OK`. `Зеркало ... отдаёт другой список`: опубликуй там те же файлы (4.5-4.7).

**6.3 [меняет только этот ПК]** Ежедневная проверка в 10:00, окно с текстом появляется только при проблеме. Сначала скопируй проверку и `me55-tools`
в постоянное место, чтобы смена веток git её не ломала:
```powershell
$W="$env:LOCALAPPDATA\me55-watch"; New-Item -ItemType Directory -Force $W | Out-Null; Copy-Item ops\https\check-expiry.ps1, $T $W; Get-ChildItem $W
```
Должно быть: два файла. Откат: удалить папку.
```powershell
$urls="https://$H46/me55/bootstrap/manifest.json"; $cmd="& '$W\check-expiry.ps1' -Tools '$W\me55-tools.exe' -Manifest '$urls' -Log '$W\expiry.log'; if (`$LASTEXITCODE) { Add-Type -AssemblyName System.Windows.Forms; [Windows.Forms.MessageBox]::Show('Скоро истекает список серверов или сертификат ME55. Подробности: $W\expiry.log','ME55') }"; Register-ScheduledTask -TaskName 'ME55 expiry check' -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand $([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd)))") -Trigger (New-ScheduledTaskTrigger -Daily -At 10:00) -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable)
```
После 5.11 удали задачу и создай снова, с двумя адресами: `$urls="https://$H46/me55/bootstrap/manifest.json,https://$H2/assets/site-data.json"`.
Должно быть: задача в состоянии `Ready`. Проверить: `Start-ScheduledTask 'ME55 expiry check'`, через минуту появится `expiry.log`.
Откат: `Unregister-ScheduledTask -TaskName 'ME55 expiry check' -Confirm:$false`.

**6.4** Плановое продление списка: часть 4 целиком **раз в 60 дней** (срок 80, предупреждение за 21, предел программы 90).
Менять IP сервера можно только после публикации списка с новым IP.

**6.5** Сертификаты продлевает certbot сам. Проверка на каждом сервере [чтение]:
```powershell
ssh -i $K46 $S46 "${R46}certbot renew --dry-run && systemctl is-enabled certbot.timer"
```
Должно быть: `success`, `enabled`. Предупреждение о сертификате из 6.3 значит, что автопродление сломалось: эта же команда покажет причину.

---

## 7. Скрыть путь туннеля на 46 (без переустановки)

Сейчас `/me55/transport/v1` отвечает 426, а другие адреса 404: проверяющий сразу видит, что там что-то есть.
Программа ME55 не перезапускается, открытые соединения не рвутся. Здесь `$S46` это root, `$R46` пусто.

**7.1 [чтение]**
```powershell
ssh -i $K46 $S46 'nginx -v; nginx -t; systemctl is-active me55-relay@standby; ss -ltn | grep -E ":(443|4001|19443) "; grep -rln "me55" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/'
```
Должно быть: nginx не старее 1.17.6, `test is successful`, `active`, 19443 слушает только 127.0.0.1.

**7.2 [меняет: только домашняя папка]**
```powershell
ssh -i $K46 $S46 'mkdir -p me55'; scp -i $K46 "$env:TEMP\me55-ops.tgz" "${S46}:me55/"; ssh -i $K46 $S46 'cd me55 && tar -xzf me55-ops.tgz && ls ops/https/nginx-transport.conf'
```
Должно быть: путь к файлу. Откат: `ssh -i $K46 $S46 'rm -rf me55'`.

**7.3 [меняет: создаёт копию]**
```powershell
ssh -i $K46 $S46 'install -d -m 0700 /var/backups/me55/edge && cp -an /etc/nginx/conf.d/me55-https-limits.conf /etc/nginx/snippets/me55-transport.conf /etc/nginx/snippets/me55-bootstrap.conf /var/backups/me55/edge/ && ls /var/backups/me55/edge'
```
Должно быть: три файла. Откат: не нужен.

**7.4 [меняет: файлы, пока не действуют]**
```powershell
ssh -i $K46 $S46 'install -m 0644 me55/ops/https/nginx-http-limits.conf /etc/nginx/conf.d/me55-https-limits.conf && sed "s/ME55_WS_PORT/19443/" me55/ops/https/nginx-transport.conf > /etc/nginx/snippets/me55-transport.conf && install -m 0644 me55/ops/bootstrap/nginx-manifest.conf /etc/nginx/snippets/me55-bootstrap.conf && nginx -t'
```
Должно быть: `test is successful`. Откат: **откат 7**.

**7.5 [меняет]** Включить:
```powershell
ssh -i $K46 $S46 'nginx -t && systemctl reload nginx && sleep 2 && systemctl is-active nginx me55-relay@standby'
```
Должно быть: `active` дважды. Откат: **откат 7**.

**7.6 [чтение]** Снаружи:
```powershell
powershell -ExecutionPolicy Bypass -File ops\https\check-camouflage.ps1 -HostName $H46 -Path /me55/transport/v1 -ConnectTo $IP46 -Closed 19443
```
Должно быть: `ИТОГ: адрес неотличим от несуществующей страницы`. Откат: **откат 7**.

**7.7** Уже выпущенная программа "Через веб": сообщение и отметка о доставке. Сайт этоии.рф: вход и главная как раньше. Не так: **откат 7**.

**Откат 7:**
```powershell
ssh -i $K46 $S46 'cd /var/backups/me55/edge && cp -a me55-https-limits.conf /etc/nginx/conf.d/ && cp -a me55-transport.conf me55-bootstrap.conf /etc/nginx/snippets/ && nginx -t && systemctl reload nginx'
```

---

## 8. Новая программа на 46 (без переустановки)

Перерыв: секунды. Новая программа повышает версию базы с 10 до 11, и старая такую базу не откроет. Поэтому откат только
скриптом из 8.3, а не возвратом ссылки. Профиль, ключ узла и ждущие сообщения сохраняются в обе стороны.

**8.1 [чтение]** Отпечаток работающей программы:
```powershell
$OLD=(ssh -i $K46 $S46 'sha256sum /proc/$(systemctl show me55-relay@standby -p MainPID --value)/exe').Split(' ')[0]; $OLD
```
Должно быть: `43d0e289...`. Другое: стоп, вернись к части 2.

**8.2 [меняет: временная папка]** Сначала 7.2, затем:
```powershell
scp -i $K46 "$env:TEMP\ME55-linux" "${S46}:me55/"; ssh -i $K46 $S46 'rm -rf /tmp/me55-p12.bin; install -d -m 0700 /tmp/me55-p12.bin && cp me55/ME55-linux /tmp/me55-p12.bin/ME55 && cp me55/ops/bootstrap/me55-relay@.service /tmp/me55-p12.bin/ && sha256sum /tmp/me55-p12.bin/*'
```
Должно быть: у `ME55` отпечаток `$SHA`. Второй отпечаток запиши: `$UNIT='...'`. Откат: `ssh -i $K46 $S46 'rm -rf /tmp/me55-p12.bin'`.

**8.3 [меняет]**
```powershell
ssh -i $K46 $S46 "bash me55/ops/bootstrap/install-keeper.sh /tmp/me55-p12.bin standby $SHA $SHA $UNIT $OLD"
```
Должно быть: `Installed role=standby`, прежний PeerId `12D3KooWAqzm...`, в конце `backup=/var/backups/me55/p12-...`. **Запиши эту папку.**
При ошибке в ходе установки скрипт сам возвращает прежнюю программу. Если он написал `Schema advanced`, узел остановлен: выполни откат.
Откат, сначала план, потом с `--apply`:
```powershell
ssh -i $K46 $S46 "bash me55/ops/bootstrap/rollback-keeper.sh ПАПКА_BACKUP"
```
Должно быть: `Nothing was changed`, затем с `--apply`: `DONE`.

**8.4** Повтори 7.6 и 7.7.

---

## 9. Отдельный вход для работ на чистом сервере

Команды для второго сервера. Для 46 замени `$K2`, `$S2`, `$IP2` на `$K46`, `$S46`, `$IP46`. Пользователь `deploy` имеет полный sudo:
это разделяет ключи и журналы, а не права.

**9.1 [меняет этот ПК]** Новый ключ, только для этого сервера, с паролем:
```powershell
$KD="$env:USERPROFILE\.ssh\me55_deploy_НАЗВАНИЕ"; ssh-keygen -t ed25519 -f $KD -C me55-deploy
```
Должно быть: два файла. Откат: удалить их.

**9.2 [меняет]** Создать пользователя. Вход root пока остаётся:
```powershell
scp -i $K2 ops/host/deploy-user.sh "$KD.pub" "${S2}:/root/"; ssh -i $K2 $S2 "sed -i 's/\r$//' /root/deploy-user.sh; install -m 0755 /root/deploy-user.sh /usr/local/sbin/ && deploy-user.sh --pubkey /root/$(Split-Path "$KD.pub" -Leaf) --apply"
```
Должно быть: `DONE. Root login still works`. Откат: `ssh -i $K2 $S2 'userdel -r deploy; rm -f /etc/sudoers.d/me55-deploy'`.

**9.3 [меняет]** Закрыть вход root и вход по паролю. Команда идёт уже от `deploy`: если он не работает, ничего не закроется.
```powershell
ssh -i $KD "deploy@$IP2" 'sudo deploy-user.sh --close-root --apply'
```
Должно быть: `DONE. Within 10 minutes...`. Откат: ничего не делать, через 10 минут вернётся само.

**9.4 [меняет]** Подтвердить, новым подключением, в течение 10 минут:
```powershell
ssh -i $KD "deploy@$IP2" 'sudo deploy-user.sh --confirm'
```
Должно быть: `Root login over SSH stays off`. Откат: `ssh -i $KD "deploy@$IP2" 'sudo rm /etc/ssh/sshd_config.d/00-me55.conf && sudo systemctl reload ssh'`.
Дальше `$K2=$KD; $S2="deploy@$IP2"; $R2='sudo '`.

---

## Если что-то случилось

| Случай | Что делать |
|---|---|
| Проверка нашла `ALARM` на любом сервере | Выключить в панели, не чистить. Другой вход держит связь. Новый список без этого узла (часть 4), переустановка с новым ключом |
| Украден ключ подписи списка | Заменить его можно только новым выпуском программы (`MAINTAINER_PUBKEY`). Пока выпуска нет, взломщик может назначать серверы, но не читать переписку |
| Оба входа недоступны | Сообщения ждут у отправителей. Поднять любой новый сервер по части 5 и опубликовать список на зеркале |
| Список просрочен | Программа переходит на встроенный адрес 46. Часть 4 |
