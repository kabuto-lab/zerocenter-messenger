'use strict';
// "Профиль": the list of settings and the chosen section. Shares the scope of
// app.js. Everything shown is real state; what does not exist yet says so.
const settingsPanes={
  profile:{icon:'profile',title:'Профиль и контактный код',note:()=>'Имя, QR, ID',fixed:profileFixed,live:profileLive},
  connection:{icon:'signal',title:'Подключение',note:connectionSummary,dot:()=>connectionReady()?'':'warn',live:connectionLive},
  backup:{icon:'copy',title:'Резервная копия',note:()=>'Пока недоступна',dot:()=>'warn',live:backupLive},
  privacy:{icon:'lock',title:'Приватность и безопасность',note:verificationSummary,dot:()=>state.contacts.some(c=>c.verification==='changed')?'error':null,live:privacyLive},
  notifications:{icon:'unread',title:'Уведомления',note:notificationSummary,live:notificationsLive},
  appearance:{icon:'moon',title:'Оформление',note:themeSummary,fixed:appearanceFixed},
  about:{icon:'info',title:'О программе',note:()=>state.appInfo?`ME55 ${state.appInfo.version}`:'Версия и помощь',live:aboutLive},
};
const row=(name,value)=>`<div class="detail-row"><span>${esc(name)}</span><strong>${esc(value)}</strong></div>`;
const dot=tone=>`<i class="status-dot ${tone}"></i>`;
function initials(name){return String(name||'').trim().split(/\s+/).filter(Boolean).slice(0,2).map(word=>Array.from(word)[0].toLocaleUpperCase()).join('')||'?';}
function platformName(){return{windows:'Windows',android:'Android',linux:'Linux',macos:'macOS'}[state.status?.platform||state.appInfo?.platform]||'';}
function connectionSummary(){
  if(transportLocked())return'Переключаем способ соединения';
  if(state.booting)return'Подключаемся';
  if(state.error||!state.status)return'Не работает';
  return`${policyName(state.status.transport_policy)} · ${connectionReady()?'подключено':state.status.transport_degraded?'нет связи':'ищем связь'}`;
}
function verificationSummary(){
  const count=mark=>state.contacts.filter(c=>verificationOf(c)===mark).length;
  if(count('changed'))return'Ключ собеседника изменился';
  return state.contacts.length?`Проверено ключей: ${count('verified')} из ${state.contacts.length}`:'Ключи собеседников, статусы';
}
const notifyOn=()=>preferences.get('notify','on')==='on',notifyNames=()=>preferences.get('notifyName','off')==='on';
function notificationSummary(){return state.appInfo?.notifications?notifyOn()?notifyNames()?'Включены, с именем':'Включены, без имени':'Выключены':platformName()==='Android'?'Настройки Android':'Недоступны здесь';}
function themeSummary(){return state.themeMode==='custom'?`Своя тема: ${state.customPack?.name||'без имени'}`:state.world==='lumen'?'Lumen · светлая':'Orbit · тёмная';}

function settingsListHtml(){
  const items=Object.entries(settingsPanes).map(([id,pane])=>{
    const tone=pane.dot?.();
    return`<button type="button" class="settings-item ${state.settingsPane===id?'active':''}" data-pane="${id}" ${state.settingsPane===id?'aria-current="true"':''}><span class="settings-icon">${icon(pane.icon)}</span><span class="settings-text"><strong>${esc(pane.title)}</strong><small>${tone==null?'':dot(tone)}${esc(pane.note())}</small></span></button>`;
  }).join('');
  return`<div class="settings-me"><div class="avatar own" aria-hidden="true"><span>${esc(initials(state.displayName))}</span></div><div><strong>${esc(state.displayName||'Имя не задано')}</strong><small>${dot(connectionReady()?'':'warn')}${esc(connectionSummary())}</small></div></div><nav class="settings-list-nav" aria-label="Разделы настроек">${items}</nav>`;
}
function renderSettingsList(){
  $('#inbox').innerHTML='<header class="inbox-heading"><h1>Настройки</h1></header><div class="settings-column" id="settings-column"></div>';
  setLive($('#settings-column'),settingsListHtml());
}
// What the fixed half depends on; it holds the name field and the QR, so it is
// not redrawn while nothing of that changed.
const fixedKey=()=>[state.settingsPane,state.peer,state.displayName===null].join('|');
function renderProfile(){
  const pane=settingsPanes[state.settingsPane],panel=$('#conversation');
  panel.innerHTML=`<header class="chat-header settings-header">${button('back','back','Назад к настройкам','back')}<h2 id="settings-title" tabindex="-1">${esc(pane.title)}</h2><small id="settings-device">${platformName()?`Это устройство · ${esc(platformName())}`:''}</small></header><div class="profile-content settings-pane"><div id="settings-fixed">${pane.fixed?pane.fixed():''}</div><div id="settings-live"></div></div>`;
  panel.shownFixed=fixedKey();
  drawQr($('#pane-qr'));
  setLive($('#settings-live'),pane.live?pane.live():'');
  setLive($('#settings-column'),settingsListHtml());
}
function refreshSettings(){
  if(state.section!=='profile')return;
  // Never take away the field while a name is being typed.
  if($('#conversation').shownFixed!==fixedKey()&&document.activeElement?.id!=='display-name'){renderProfile();return;}
  const pane=settingsPanes[state.settingsPane];
  setLive($('#settings-column'),settingsListHtml());
  setLive($('#settings-live'),pane.live?pane.live():'');
}
function openSettings(id){
  if(!Object.hasOwn(settingsPanes,id))return;
  const small=app.clientWidth<=760,entering=small&&!state.detail;
  if(state.section!=='profile')setSection('profile');
  state.settingsPane=id;state.detail=true;app.classList.add('detail');
  if(entering)window.history.pushState({me55Detail:true},'',location.href);
  const fromPane=$('#conversation').contains?.(document.activeElement);
  renderProfile();settingsOpened();
  if(small||fromPane)$('#settings-title')?.focus();
}
function settingsOpened(){if(state.settingsPane==='connection')void loadTransport();}

/* Профиль и контактный код */
function profileFixed(){
  const ready=state.displayName!==null;
  const name=`<section class="card profile-hero"><div class="avatar own" id="own-avatar" aria-hidden="true"><span>${esc(initials(state.displayName))}</span></div><form id="profile-form"><label for="display-name">Как вас зовут?</label><input id="display-name" name="name" maxlength="40" autocomplete="off" placeholder="Например, Анна" aria-describedby="name-hint" value="${esc(state.displayName||'')}" ${ready?'':'disabled'}><p class="hint" id="name-hint">${ready?'Имя сохраняется само и видно только на этом устройстве. Собеседники видят то имя, которое сами вам дали. Номер телефона и почта не нужны.':'Имя можно будет задать, когда узел запустится.'}</p><p class="form-error" id="name-error" role="alert"></p></form></section>`;
  if(!state.peer)return`${name}<section class="card"><h3>Ваш контактный код</h3><p class="hint">Код появится, когда узел запустится.</p></section>`;
  const prefix=state.peer.startsWith('12D3KooW')?8:0;
  return`${name}<section class="card"><h3>Ваш контактный код</h3><div class="contact-code"><div class="qr-plate"><canvas id="pane-qr" width="240" height="240" role="img" aria-label="QR вашего контактного кода"></canvas></div><div class="contact-code-text"><div class="id-code"><b>${esc(state.peer.slice(0,prefix))}</b>${esc(state.peer.slice(prefix))}</div><div class="button-row"><button type="button" class="primary" data-copy="${esc(state.peer)}">${icon('copy')}Скопировать</button>${shareCode()?`<button type="button" class="secondary" data-action="share-code">${icon('send')}Поделиться</button>`:''}<button type="button" class="secondary" data-action="my-qr">${icon('qr')}Крупно</button></div><p class="hint">Передайте код человеку любым способом или покажите QR. Он добавит вас через плюс в разделе "Чаты".</p></div></div></section>`;
}
function profileLive(){
  const ready=connectionReady(),problem=state.error?shortError(state.error):state.status?.transport_degraded?transportProblem(state.status.transport_error):'';
  const server=serverName();
  return`<div class="card-grid"><section class="card ${ready?'':'warn'}"><span class="pill">${dot(ready?'':'warn')}${ready?'Подключено':'Нет связи'}</span><h3>${esc(state.status?policyName(state.status.transport_policy):'Подключение')}</h3><p>${esc(problem||(ready?server?`Сервер: ${server}`:'Узел на связи с сетью.':connectionText()))}</p><button type="button" class="secondary" data-pane="connection">Подробнее</button></section><section class="card warn"><span class="pill">${dot('warn')}Важно</span><h3>Нет резервной копии</h3><p>Потеряете устройство, потеряете контакты и переписку. Делать копии ME55 пока не умеет.</p><button type="button" class="secondary" data-pane="backup">Подробнее</button></section></div>`;
}
let nameWork=Promise.resolve();
function saveDisplayName(value){
  const name=String(value||'').trim().replace(/\s+/g,' ');
  nameWork=nameWork.then(async()=>{
    if(state.displayName===null||name===state.displayName)return;
    const show=text=>{const error=$('#name-error');if(error)error.textContent=text;};
    try{state.displayName=await invoke('set_display_name',{name})||'';show('');toast(state.displayName?'Имя сохранено':'Имя убрано');}
    catch(error){show(`Имя не сохранено. ${humanError(error)}`);}
    refreshSettings();
  });
  return nameWork;
}
// Android: window.ME55Share.shareText(title, text), once the application has it.
function shareCode(){
  if(typeof window.ME55Share?.shareText==='function')return text=>window.ME55Share.shareText('Мой контактный код ME55',text);
  if(typeof navigator.share==='function'&&(!navigator.canShare||navigator.canShare({text:'ME55'})))return text=>navigator.share({title:'Мой контактный код ME55',text});
  return null;
}

/* Подключение */
// Relay address of the current route: /dns4/<host>/tcp/443/…/p2p-circuit.
function serverName(){
  const route=(state.status?.listen_addresses||[]).map(String).find(address=>address.includes('/p2p-circuit'));
  const host=/^\/(?:dns[46]?|ip[46])\/([^/]+)/.exec(route||'')?.[1]||'';
  return host.split('.').map(label=>label.startsWith('xn--')?decodeLabel(label.slice(4))||label:label).join('.');
}
// Punycode (RFC 3492) for showing "этоии.рф" instead of "xn--...". Only purely
// Russian results are shown, a look-alike mix of alphabets stays encoded.
function decodeLabel(text){
  const cut=text.lastIndexOf('-'),out=[...text.slice(0,Math.max(0,cut))];
  let n=128,i=0,bias=72,at=cut+1;
  while(at<text.length){
    const start=i;
    for(let weight=1,k=36;;k+=36){
      const digit='abcdefghijklmnopqrstuvwxyz0123456789'.indexOf(text[at++]||'?');
      if(digit<0)return'';
      i+=digit*weight;
      const limit=k<=bias?1:k>=bias+26?26:k-bias;
      if(digit<limit)break;
      weight*=36-limit;
    }
    const size=out.length+1;let delta=Math.floor((i-start)/(start?2:700));delta+=Math.floor(delta/size);
    let steps=0;while(delta>455){delta=Math.floor(delta/35);steps+=36;}
    bias=steps+Math.floor(36*delta/(delta+38));
    n+=Math.floor(i/size);i%=size;
    if(n>0x10ffff)return'';
    out.splice(i++,0,String.fromCodePoint(n));
  }
  const word=out.join('');
  return/^[а-яё0-9-]+$/.test(word)&&/[а-яё]/.test(word)?word:'';
}
async function loadTransport(){
  const request=++state.transportRequest;
  try{
    const view=await invoke('get_transport_settings');
    if(request!==state.transportRequest)return;
    state.transport=view;state.runtime=view.runtime;state.transportError='';
  }catch(error){if(request!==state.transportRequest)return;state.transportError=humanError(error);}
  refreshSettings();
}
function connectionLive(){
  const view=state.transport,damaged=!!view?.load_error,chosen=damaged?null:view?.settings?.policy||state.status?.transport_policy;
  const locked=transportLocked()||!view?.can_change;
  const option=(policy,title,text,off='')=>`<button type="button" class="choice" data-policy="${policy}" aria-pressed="${chosen===policy}" ${locked||off?'disabled':''}><span class="choice-title"><strong>${title}</strong><i class="choice-check" aria-hidden="true">${chosen===policy?icon('check'):''}</i></span><small>${off||text}</small></button>`;
  const why=state.transportError||(damaged?humanError(view.load_error)+' Выберите способ заново, это заменит повреждённый файл.':view&&!view.can_change?view.locked_reason||'Способ соединения задан при запуске приложения.':'');
  const status=state.status,pending=status?.pending_outgoing;
  return`<section class="card"><h3>Способ соединения</h3><div class="choice-grid" role="group" aria-label="Способ соединения">${option('https_only','Через веб','Идёт как обращение к обычному сайту: HTTPS, порт 443. Труднее заблокировать, сообщения всегда проходят через сервер ME55.',view&&!view.https_supported?'В этой сборке недоступно.':'')}${option('legacy','Прямое','Напрямую с собеседником, когда получается. Бывает быстрее, но такое соединение легче распознать и заблокировать.')}</div>${why?`<p class="hint" role="status">${esc(why)}</p>`:''}<p class="hint">Содержание сообщений шифруется одинаково в обоих случаях.</p></section><section class="card"><h3>Сейчас</h3>${row('Состояние',connectionReady()?'Подключено':connectionText())}${row('Сервер',serverName()||(connectionReady()?'Без сервера':'Нет связи'))}${row('Узел на устройстве',runtimeText())}${row('Ждут отправки или подтверждения',pending??'Нет данных')}<div aria-live="polite">${transportNotice()}</div><p class="hint">Связь с сетью не значит, что собеседник сейчас на месте или уже получил сообщение.${status?.platform==='android'?' Android может останавливать ME55 в фоне. Откройте приложение, чтобы проверить новые сообщения.':''}</p><div class="button-row"><button type="button" class="secondary" data-action="retry-transport" ${transportLocked()?'disabled':''}>${icon('retry')}Переподключить</button><button type="button" class="secondary" data-action="transport-settings">Адреса серверов</button></div></section>`;
}
async function choosePolicy(policy){
  const view=state.transport;
  if(transportLocked()||!view?.can_change||!['https_only','legacy'].includes(policy))return;
  if(view.load_error){renderTransportSheet();return;}
  if(policy===view.settings.policy||policy==='https_only'&&!view.https_supported)return;
  if(policy==='legacy'){showSheet('Перейти на прямое соединение?','<p>Прямое соединение легче распознать и заблокировать. Если сейчас всё работает, менять ничего не нужно.</p><div class="form-footer"><button type="button" class="secondary" data-action="close-sheet">Отмена</button><button type="button" class="primary" data-action="confirm-direct">Перейти</button></div>');return;}
  await applyTransport({...view.settings,policy});
}

/* Резервная копия: the action itself comes with the backup work, not here. */
function backupLive(){
  return`<section class="card warn"><span class="pill">${dot('warn')}Скоро</span><h3>Резервной копии пока нет</h3><p>Эта версия ME55 ещё не умеет сохранять и восстанавливать профиль. Мы готовим копию под паролем, который знаете только вы.</p></section><section class="card"><h3>Что делать сейчас</h3><ul><li>Не удаляйте приложение и папку его данных: вместе с ними пропадут контакты и переписка.</li><li>Запишите контактные ID важных людей отдельно, чтобы найти их снова.</li><li>На новом устройстве у вас будет новый контактный код. Предупредите об этом собеседников.</li></ul></section>`;
}

/* Приватность и безопасность */
function privacyLive(){
  const contacts=[...state.contacts].sort((a,b)=>a.name.localeCompare(b.name,'ru'));
  const list=contacts.map(c=>{const mark=verificationOf(c);return`<button type="button" class="contact-check" data-safety="${esc(c.id)}">${avatar(c)}<span><strong>${esc(c.name)}</strong><small class="mark-${mark}">${verificationLabels[mark]}</small></span>${icon('arrow')}</button>`;}).join('');
  return`<section class="card"><h3>Проверка ключей собеседников</h3><p class="hint">Сверьте ключ при встрече или по другому каналу, и вы будете уверены, что пишете именно этому человеку. С новым ключом человек появится как новый, непроверенный контакт, и ME55 об этом предупредит.</p>${list||'<p class="hint">Контактов пока нет.</p>'}</section><section class="card"><h3>Что защищено</h3>${row('Текст и голосовые','Шифруются на устройстве, читает только собеседник')}${row('Серверы видят','Ваш адрес в сети, время и размер. Могут видеть, кому идёт сообщение. Содержание не видят')}${row('Переписка на диске','Тексты, голосовые и ваше имя зашифрованы')}${row('Не зашифрованы на диске','Имена и ID контактов, названия групп, файл с вашим ключом')}<p class="hint">Их защищает вход в вашу учётную запись и блокировка устройства. Не передавайте никому папку профиля.</p></section><section class="card"><h3>Что значат статусы</h3>${row('Сохранено на устройстве','Пока только у вас')}${row('В хранилище','Голосовое ждёт собеседника на сервере, зашифрованное')}${row('Получено устройством, Доставлено','Сохранено у собеседника. Это не значит, что он прочитал')}<div class="button-row"><button type="button" class="secondary" data-action="delivery-info">Подробнее о статусах</button></div></section>`;
}
const safetyTitle='Сверка ключа';
const safetyOpen=id=>$('#sheet').open&&$('#sheet-title')?.textContent===safetyTitle&&state.safety?.id===id;
async function openSafety(id){
  state.safety={id,number:''};
  showSheet(safetyTitle,'<p role="status">Считаем код…</p>');
  try{const data=await invoke('get_safety',{peerId:id});if(safetyOpen(id))renderSafety(id,data);}
  catch(error){if(safetyOpen(id))showSheet(safetyTitle,`<p class="form-error" role="alert">${esc(humanError(error))}</p><button type="button" class="secondary wide" data-safety="${esc(id)}">Повторить</button>`);}
}
function renderSafety(id,data){
  const mark=verificationOf(data),name=personName(id);
  state.safety={id,number:data.safety_number};
  const intro={verified:'Вы уже сверяли этот ключ. Если код у собеседника стал другим, снимите отметку и не пишите ничего важного.',changed:'Вы проверяли другой ключ. Старая отметка больше не действует, сверьте код заново.',unverified:'Пока ключ не проверен, ME55 не может обещать, что под этим именем именно тот человек.'}[mark];
  showSheet(safetyTitle,`<p><strong class="mark-${mark}">${verificationLabels[mark]}</strong><br>${intro}</p><div class="safety-code" aria-label="Код безопасности">${String(data.safety_number).split(' ').map(part=>`<span>${esc(part)}</span>`).join('')}</div><p>Попросите "${esc(name)}" открыть у себя ваш контакт и нажать "Сверить ключ". Коды на двух устройствах должны совпасть полностью. Сравните их при встрече или по телефону, где вы узнаёте голос. Переписка в ME55 для этого не подходит.</p><label class="field">Код собеседника, если удобнее вставить<input id="safety-compare" autocomplete="off" spellcheck="false" maxlength="80"></label><p class="hint" id="safety-result" role="status"></p><button type="button" class="secondary wide" data-copy="${esc(data.safety_number)}">${icon('copy')}Скопировать мой код</button>${mark==='verified'?'<button type="button" class="secondary wide destructive" data-action="unmark-verified">Снять отметку</button>':'<button type="button" class="primary wide" data-action="mark-verified">Коды совпали, ключ верный</button>'}`);
}
function compareSafety(value){
  const digits=text=>String(text||'').toLowerCase().replace(/[^0-9a-f]/g,''),mine=digits(state.safety?.number),theirs=digits(value),result=$('#safety-result');
  if(!result||!mine)return;
  result.textContent=!value.trim()?'':theirs.length!==mine.length?'Код введён не полностью: нужно 40 знаков.':theirs===mine?'Коды совпадают.':'Коды разные. Не отмечайте ключ как верный и спросите человека по другому каналу.';
  result.classList.toggle('mark-changed',theirs.length===mine.length&&theirs!==mine);
}
async function setVerified(on){
  const {id,number}=state.safety||{};if(!id||!number)return;
  await invoke('set_verified',{peerId:id,safetyNumber:on?number:null});
  await sync();
  if(safetyOpen(id))closeSheet();
  if(state.section==='profile')refreshSettings();else if(currentChat())renderMessages();
  toast(on?'Ключ отмечен как проверенный':'Отметка снята');
}

/* Уведомления */
const toggle=(action,on,title,note)=>`<button type="button" class="setting setting-toggle" data-action="${action}" aria-pressed="${on}"><span><strong>${title}</strong><small>${note}</small></span><span class="toggle" aria-hidden="true"></span></button>`;
function notificationsLive(){
  if(!state.appInfo?.notifications)return`<section class="card"><h3>Уведомления</h3><p>${platformName()==='Android'?'Включаются и выключаются в настройках Android: Приложения, ME55, Уведомления. В них нет ни имени, ни текста сообщения.':'В этой сборке ME55 не показывает системные уведомления. Новые сообщения видны в списке чатов.'}</p></section>`;
  const on=notifyOn();
  return`<section class="card"><h3>Уведомления Windows</h3>${toggle('toggle-notify',on,'Сообщать о новых сообщениях','Когда окно ME55 не на переднем плане')}${on?toggle('toggle-notify-name',notifyNames(),'Показывать имя',notifyNames()?'Имя контакта или группы видно и на экране блокировки':'Сейчас видно только, что пришло сообщение'):''}<p class="hint">Текст сообщения в уведомление не попадает никогда. Когда ME55 закрыт, уведомления не приходят.</p>${on?'<div class="button-row"><button type="button" class="secondary" data-action="test-notify">Показать пример</button></div>':''}</section>`;
}

/* Оформление */
function appearanceFixed(){
  const custom=state.themeMode==='custom';
  const theme=(id,name,note)=>{const on=!custom&&state.world===id;return`<button type="button" class="choice theme-card" data-theme="${id}" aria-pressed="${on}"><span class="theme-preview ${id}" aria-hidden="true"><i></i><i></i><i></i></span><span class="choice-title"><strong>${name}</strong><i class="choice-check" aria-hidden="true">${on?icon('check'):''}</i></span><small>${note}</small></button>`;};
  return`<section class="card"><h3>Тема</h3><div class="choice-grid" role="group" aria-label="Тема интерфейса">${theme('lumen','Lumen','Светлая')}${theme('orbit','Orbit','Тёмная')}</div>${custom?`<p class="hint" role="status">Сейчас включена своя тема "${esc(state.customPack?.name||'без имени')}". Lumen и Orbit вернут встроенный вид.</p>`:''}${toggle('motion',state.reduced,'Меньше движения',state.reduced?'Включено на этом устройстве':'Как в системе')}<details class="theme-file"><summary>Дополнительно: своя тема из файла</summary><p class="hint">Выгрузите файл темы, измените в нём цвета и загрузите обратно.</p><div class="theme-file-row" role="group" aria-label="Файл темы">${themeFileButton('export-theme','Выгрузить')}${themeImportControl()}</div></details></section>`;
}

/* О программе */
function aboutLive(){
  const info=state.appInfo;
  return`<section class="card"><h3>ME55 Messenger</h3>${row('Версия',info?.version||'Нет данных')}${row('Дата сборки',info?.build_date||'Не указана')}${row('Исходный код сборки',info?.source_id||'Не указан, сборка разработчика')}${platformName()?row('Система',platformName()):''}</section><section class="card"><h3>Помощь</h3><p class="hint">Что такое контактный код, как добавить человека и почему не нужен номер телефона.</p><div class="button-row"><button type="button" class="secondary" data-action="welcome">Как это работает</button></div></section>`;
}
function welcomeSheet(){
  const mode=state.status?.transport_policy,why=mode==='https_only'?'Сейчас выбрано "Через веб": соединение идёт как обращение к обычному сайту, его труднее заблокировать.':mode==='legacy'?'Сейчас выбрано "Прямое": оно бывает быстрее, но его легче заблокировать. Если ME55 не подключается, попробуйте "Через веб".':'Способ соединения можно посмотреть и сменить в разделе "Подключение".';
  const steps=[
    ['Код вместо номера','ME55 не спрашивает ни номер, ни почту. Ваше устройство само создало длинный контактный код. По нему вас добавляют, и он ничего не говорит о том, кто вы.'],
    ['Как добавить человека','Обменяйтесь кодами: пришлите свой и попросите его код. Затем нажмите плюс в разделе "Чаты", вставьте код и напишите, как зовут человека.'],
    ['Как убедиться, что это он','Откройте контакт и нажмите "Сверить ключ". Если коды на двух устройствах совпали, между вами никто не встал.'],
    ['Как ME55 соединяется',why],
    ['Резервная копия','Её пока нет. Профиль живёт только на этом устройстве: удалите приложение, и переписка пропадёт.'],
  ];
  showSheet('Как это работает',`<ol class="steps">${steps.map(([title,text])=>`<li><strong>${title}</strong><span>${text}</span></li>`).join('')}</ol><button type="button" class="primary wide" data-action="add-contact">${icon('plus')}Добавить контакт</button><button type="button" class="secondary wide" data-action="my-qr">${icon('qr')}Показать мой код</button>`);
}

const togglePreference=(key,value)=>{preferences.set(key,value);refreshSettings();};
const settingsActions={
  welcome:welcomeSheet,
  'share-code':async()=>{const share=shareCode();if(!share)return;try{await share(state.peer);}catch(error){if(error?.name!=='AbortError')toast('Не удалось открыть окно "Поделиться". Скопируйте код.');}},
  'confirm-direct':async()=>{closeSheet();if(state.transport&&!transportLocked())await applyTransport({...state.transport.settings,policy:'legacy'});},
  'mark-verified':()=>setVerified(true),
  'unmark-verified':()=>setVerified(false),
  'toggle-notify':()=>togglePreference('notify',notifyOn()?'off':'on'),
  'toggle-notify-name':()=>togglePreference('notifyName',notifyNames()?'off':'on'),
  'test-notify':()=>invoke('notify_message',{sender:null,group:false}),
};
document.addEventListener('change',event=>{if(event.target?.id==='display-name')void saveDisplayName(event.target.value);});
document.addEventListener('input',event=>{
  if(event.target?.id==='safety-compare')compareSafety(event.target.value);
  if(event.target?.id==='display-name'){const mark=$('#own-avatar');if(mark)mark.innerHTML=`<span>${esc(initials(event.target.value))}</span>`;}
});
