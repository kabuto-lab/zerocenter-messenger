'use strict';
// Data comes from the running node; preview pages never invent conversations.
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon = name => ME55_ICONS[name] || ME55_ICONS.info;
const sections = {chats:'Чаты',groups:'Группы',contacts:'Контакты',profile:'Профиль'};
const preferences = {
  get(key, fallback) { try { return localStorage.getItem('me55.' + key) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem('me55.' + key, String(value)); } catch { /* Private-storage restrictions must not block messaging. */ } },
  remove(key) { try { localStorage.removeItem('me55.' + key); } catch { /* As above. */ } },
};
const savedTheme=preferences.get('theme',matchMedia('(prefers-color-scheme: dark)').matches?'orbit':'lumen');
const state = {
  section:'chats',selected:null,detail:false,query:'',filter:'all',searchOpen:false,
  peer:'',contacts:[],groups:[],status:null,booting:true,error:'',historyError:'',
  world:savedTheme==='lumen'?'lumen':'orbit',themeMode:'builtin',customPack:null,pendingTheme:null,
  reduced:preferences.get('motion','system')==='reduced',drafts:new Map(),histories:new Map(),textRequests:new Map(),ownUpTo:new Map(),
  pending:new Set(),sendErrors:new Map(),reads:{},searchConversation:'',viewGeneration:0,loadSequence:new Map(),
  uiRevision:0,
  settingsPane:'profile',displayName:null,appInfo:null,transportError:'',safety:null,notified:new Map(), // displayName null: not read yet, '': not set
  runtime:null,transport:null,transportBusy:false,transportWaiting:false,transportEpoch:0,transportRequest:0,transportMinGeneration:0,
};
const app=$('#app');
let toastTimer,returnFocus,syncing=null,syncAgain=false;
const unlisteners=[];
function invoke(command,params={},options) {
  const api=window.__TAURI__?.core;
  return api?.invoke ? api.invoke(command,params,options) : Promise.reject(new Error('Для переписки запустите приложение ME55. В браузере узел не подключён.'));
}
function keyFor(group,id){return(group?'g:':'d:')+id;}
function allChats(){return[...state.contacts,...state.groups];}
function chatByKey(key){return allChats().find(c=>c.key===key);}
function currentChat(){return chatByKey(state.selected);}
function initial(name){
  const t=String(name||'').replace(/^…/,'').trim();
  if(!t||t==='Без имени'||t==='Мой профиль')return '?';
  return Array.from(t)[0]?.toLocaleUpperCase()||'?';
}
// Every ID starts with the same 12D3KooW, only its end tells contacts apart.
function shortId(id){return id.length>14?'…'+id.slice(-5):id;}
function personName(id){return state.contacts.find(c=>c.id===id)?.name||shortId(id);}
function timeText(timestamp){
  if(!timestamp)return'';
  const d=new Date(timestamp*1000);
  return d.toDateString()===new Date().toDateString()?d.toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}):d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'});
}
function avatar(c){return`<div class="avatar ${c.group?'group':c.color||'a'}" aria-hidden="true"><span>${c.group?icon('groups'):esc(initial(c.name))}</span></div>`;}
function button(name,action,label,extra=''){return`<button type="button" class="icon-button ${extra}" data-action="${action}" aria-label="${esc(label)}" title="${esc(label)}">${icon(name)}</button>`;}
function toast(text){clearTimeout(toastTimer);$('#toast').textContent=text;$('#toast').classList.add('visible');toastTimer=setTimeout(()=>$('#toast').classList.remove('visible'),4500);}
const transportProblems={policy_denied:'Адрес не разрешён выбранным режимом.',endpoint_missing:'Нет доступного HTTPS-адреса.',dns_failed:'Не удалось найти HTTPS-сервер.',tcp_failed:'Не удалось связаться с HTTPS-сервером.',tls_certificate_invalid:'Сертификат HTTPS-сервера не прошёл проверку.',tls_policy_mismatch:'HTTPS-сервер не поддерживает требуемую защиту соединения.',ws_upgrade_rejected:'HTTPS-сервер отклонил соединение.',noise_failed:'Не удалось подтвердить защищённое соединение с узлом.',peer_mismatch:'Сервер предъявил другой контактный ID.',ingress_unavailable:'HTTPS-сервер сейчас недоступен.',cancelled:'Подключение прервано.'};
function policyName(policy){return policy==='https_only'?'Через веб':policy==='legacy'?'Прямое':'нет данных';}
function transportProblem(code){return transportProblems[code]||'Соединение пока недоступно. Повторите попытку.';}
const runtimeProblems={node_failed:'Не удалось запустить узел. Проверьте способ соединения в профиле и повторите попытку.',node_panicked:'Узел неожиданно остановился. Повторите подключение.',node_stopped:'Узел остановлен. Повторите подключение.',not_started:'Узел ещё не запущен. Повторите подключение.'};
// Codes of src/core/start_failure.rs. The node never sends the error text itself.
const startReasons={profile_in_use:'Этот профиль уже открыт в другом окне ME55. Закройте его и повторите подключение.',database_newer:'Переписка уже обновлена более новой версией ME55, эта версия её не откроет. Установите последнюю версию.',old_profile:'Профиль сделан старой версией ME55. Откройте его один раз обычным запуском с окном.',identity_newer:'Профиль создан более новой версией ME55. Установите последнюю версию.',database_key_mismatch:'Ключ в хранилище системы не подходит к переписке этого профиля. Не удаляйте папку профиля.',identity_missing:'В профиле есть переписка, но нет файла личности. Восстановите профиль из резервной копии. Не удаляйте папку профиля.',identity_damaged:'Файл личности повреждён. Восстановите профиль из резервной копии. Не удаляйте папку профиля.',identity_key_missing:'Ключ личности пропал из хранилища системы. Личность можно вернуть из резервной копии. Не удаляйте папку профиля.',clock_moved_back:'Часы устройства отстают. Проверьте дату и время и повторите подключение.',settings_invalid:'Файл настроек соединения повреждён. Выберите способ соединения заново.',https_unsupported:'Эта сборка не умеет подключаться через веб. Выберите прямое соединение.',key_store_unavailable:'Системное хранилище ключей недоступно. Перезайдите в систему и повторите подключение.',launch_options:'Параметры запуска указаны неверно. Проверьте ярлык или команду.',disk_full:'На устройстве нет места. Освободите его и повторите подключение.',database_busy:'База переписки занята другой программой. Закройте её и повторите подключение.',database_damaged:'База переписки повреждена. Не удаляйте папку профиля.',database_error:'Не удалось открыть базу переписки. Повторите подключение.',profile_unreadable:'Нет доступа к папке профиля.',port_in_use:'Сетевой порт занят другой программой. Повторите подключение.'};
const recoverable=new Set(['identity_missing','identity_damaged','identity_key_missing','database_key_mismatch','database_damaged']);
function runtimeError(snap){return Object.hasOwn(startReasons,snap?.error_reason||'')?snap.error_reason:snap?.last_error||snap?.error_code||'';}
function runtimeProblem(error){
  const text=String(error||'').trim();
  if(Object.hasOwn(startReasons,text))return startReasons[text];
  if(runtimeProblems[text])return runtimeProblems[text];
  if(/^node command (?:send|reply) timed out$/.test(text))return'Узел не ответил вовремя. Повторите подключение.';
  if(/^node (?:command (?:reply closed \(node unavailable\)|channel closed)|unavailable: runtime generation changed)$/.test(text))return'Узел сейчас недоступен. Повторите подключение.';
  return text||'Узел недоступен';
}
function connectionReady(){return !state.booting&&!state.error&&!!state.status&&!state.status.transport_degraded&&(state.status.transport_policy!=='https_only'||state.status.strict_active)&&state.status.connected_peers>0;}
function transportLocked(){return state.transportBusy||state.transportWaiting;}
function connectionText(){
  if(state.transportBusy)return'Применяем способ соединения…';
  if(state.transportWaiting)return'Переключаем способ соединения…';
  if(state.booting)return'Подключение к узлу…';
  if(state.error)return shortError(state.error);
  if(state.status?.transport_policy==='https_only')return state.status.transport_degraded?'Через веб: соединение недоступно':state.status.strict_active?'Через веб: соединение доступно':'Через веб: подключение…';
  return state.status?.connected_peers>0?'Соединение доступно':'Поиск соединения';
}
// Every error the user can see goes through here: what happened and what to do.
// Unknown text stays available as a detail, without folder names.
const errorTexts=[
  [/timed out|outcome may require refresh/i,'Ответа не было слишком долго. Проверьте, выполнилось ли действие, и только потом повторите.'],
  [/reply closed|command channel closed|coordinator closed|private bridge session|request limit/i,'Узел на устройстве не отвечает. Подождите немного и повторите, а если не поможет, перезапустите ME55.'],
  [/unknown group|not a group member/i,'Вас или этой группы больше нет в списке. Обновите список групп.'],
  [/group founder/i,'Менять состав может только создатель группы. Попросите его.'],
  [/group name or member count/i,'Проверьте название группы и число участников.'],
  [/group member limit/i,'В группе уже предельное число участников. Удалите кого-нибудь или создайте вторую группу.'],
  [/message store unavailable|no message store/i,'База переписки недоступна. Перезапустите ME55.'],
  [/database or disk is full|no space left/i,'На устройстве нет места. Освободите его и повторите.'],
  [/database is locked/i,'База переписки занята. Закройте другие окна ME55 и повторите.'],
  [/readonly database|permission denied|access is denied/i,'Нет доступа к папке профиля. Проверьте права на неё и повторите.'],
  [/invalid endpoint multiaddr|endpoint must be|endpoint too long/i,'Адрес сервера записан неверно. Скопируйте его целиком, вместе с ID узла в конце.'],
  [/duplicate .*endpoint|too many .*endpoint/i,'Адреса серверов повторяются или их слишком много. Оставьте по одной строке на адрес.'],
  [/transport settings|settings directory|settings lock/i,'Не удалось прочитать или сохранить настройку соединения. Повторите, а если не поможет, перезапустите ME55.'],
  [/peer ?id|multihash|base-?58|invalid group member ID/i,'Это не похоже на контактный ID. Скопируйте его целиком, он начинается с 12D3KooW.'],
];
const backupErrors={backup_disabled:'В этой сборке резервной копии нет.',backup_password_too_short:'Пароль слишком короткий. Нужно не меньше 10 символов.',backup_file_exists:'Такой файл уже есть. Повторите, ME55 выберет другое имя.',backup_write_failed:'Не удалось записать файл копии. Проверьте место на диске и доступ к папке и повторите.',profile_not_ready:'Профиль ещё не готов. Подождите, пока узел запустится, и повторите.',backup_file_unreadable:'Файл копии не открылся. Выберите его ещё раз.',backup_not_a_backup:'Это не копия ME55. Выберите файл с окончанием me55backup.',backup_newer_format:'Копия сделана более новой версией ME55. Установите последнюю версию.',backup_wrong_password:'Пароль не подошёл. Проверьте раскладку и повторите.',backup_damaged:'Пароль верный, но файл повреждён или скачан не полностью. Возьмите другую копию.',backup_same_identity_has_data:'В этом профиле уже есть переписка с тем же контактным кодом. Старая копия не заменит её.',backup_profile_has_data:'В этом профиле уже есть своя переписка. Восстановите копию в новый профиль.',backup_profile_broken:'Профиль на этом устройстве не открывается.',backup_identity_in_other_profile:'Этот контактный код уже есть в другом профиле на этом устройстве.',backup_restore_pending:'Восстановление уже готово. Перезапустите ME55.',backup_failed:'С копией не получилось. Повторите, а если не поможет, перезапустите ME55.'};
function withoutPaths(text){return text.replace(/(?:[A-Za-z]:[\\/]|\\\\|\/(?:data|home|Users|storage|var|tmp)\/)[^\s"'<>|]*/g,'(папка)');}
function humanError(error){
  const text=String(error?.message||error||'').trim(),known=runtimeProblem(text);
  if(known!==text)return known;
  if(Object.hasOwn(backupErrors,text))return backupErrors[text];
  const found=errorTexts.find(([pattern])=>pattern.test(text));
  if(found)return found[1];
  if(/^[^A-Za-z]*[А-Яа-яЁё]/.test(text)&&!/[A-Za-z]:\\/.test(text))return text;
  return`Не получилось. Повторите, а если не поможет, перезапустите ME55. Подробности: ${withoutPaths(text).slice(0,200)||'не указаны'}`;
}
function shortError(text){const t=humanError(text);return t.length>96?t.slice(0,93)+'…':t;}
function unread(c){return c.lastIncoming>(Number(state.reads[c.key])||0);}
function saveDraft(){const el=$('#message-input');if(el&&state.selected)state.drafts.set(state.selected,el.value);}
function markRead(c){
  const page=c&&state.histories.get(c.key);
  if(!page||document.hidden||!state.detail||state.historyError)return;
  const seen=page.rows.filter(m=>!m.is_own).reduce((max,m)=>Math.max(max,m.id),0);
  state.reads[c.key]=Math.max(Number(state.reads[c.key])||0,seen);
  preferences.set('read.'+state.peer,JSON.stringify(state.reads));
}
function renderNavigation(){
  $('#navigation').innerHTML=`<div class="brand-mark" aria-hidden="true">m55</div>${Object.entries(sections).map(([id,name])=>`<button type="button" class="nav-item ${id==='profile'?'nav-profile':''} ${state.section===id?'active':''}" data-section="${id}" aria-label="${name}" ${state.section===id?'aria-current="page"':''}>${icon(id)}<span>${name}</span></button>`).join('')}`;
}
function listItems(){
  const list=state.section==='groups'?state.groups:state.section==='contacts'?state.contacts:allChats();
  return list.filter(c=>(state.filter!=='unread'||state.section!=='chats'||unread(c))&&(!state.query.trim()||`${c.name} ${c.latest?.content||''}`.toLocaleLowerCase().includes(state.query.trim().toLocaleLowerCase())))
    .sort((a,b)=>(b.latest?.timestamp||0)-(a.latest?.timestamp||0)||a.name.localeCompare(b.name,'ru'));
}
function renderRows(){
  const target=$('#chat-list');if(!target)return;
  const items=listItems();
  if(!items.length){
    const title=state.booting?'Загружаем разговоры…':state.error?'Не удалось подключиться':state.query?'Никого не нашли':state.filter==='unread'?'Вы всё прочитали':state.section==='groups'?'Пока нет групп':'Начните свой первый разговор';
    target.innerHTML=`<div class="empty-list"><strong>${title}</strong><p>${esc(state.error?humanError(state.error):(state.query?'Попробуйте другое имя.':'Добавьте человека по его контактному ID или обменяйтесь QR-кодами.'))}</p>${state.booting?'':`<button class="secondary" data-action="${state.error?'refresh':state.section==='groups'?'create-group':'add-contact'}">${state.error?'Повторить подключение':state.section==='groups'?'Создать группу':'Добавить контакт'}</button>${state.error&&state.runtime?.phase==='failed'?`<button class="secondary" data-action="transport-settings">Способ соединения</button>${state.backup?.enabled&&recoverable.has(state.error)?'<button class="secondary" data-action="restore-backup">Восстановить из копии</button>':''}`:''}${state.error||state.query?'':'<button class="secondary" data-action="welcome">Как это работает</button>'}`}</div>`;return;
  }
  const focused=document.activeElement?.closest('[data-chat]')?.dataset.chat;
  target.innerHTML=items.map(c=>`<button type="button" class="chat-row ${state.selected===c.key?'selected':''}" data-chat="${esc(c.key)}" aria-label="${esc(c.name)}${unread(c)?', новые сообщения':''}" title="${esc(c.name)}" ${state.selected===c.key?'aria-current="true"':''}><span class="row-identity"><span class="compact-name" aria-hidden="true">${esc(c.name)}</span><span class="row-avatar">${avatar(c)}${unread(c)&&state.section!=='contacts'?'<b class="unread dot" aria-hidden="true"></b>':''}</span><time class="compact-time" aria-hidden="true">${esc(timeText(c.latest?.timestamp))}</time></span><span class="row-text"><span class="row-top"><strong>${esc(c.name)}</strong><time>${esc(timeText(c.latest?.timestamp))}</time></span><span class="row-bottom"><p>${esc(state.section==='contacts'?c.id:c.latest?.content||(c.group?`${c.member_count} участников`:'Нажмите, чтобы написать'))}</p></span></span></button>`).join('');
  if(focused)[...target.querySelectorAll('[data-chat]')].find(el=>el.dataset.chat===focused)?.focus();
}
function connectionButton(){return`<button class="connection-button" data-action="connection"><i class="status-dot ${connectionReady()?'':'warn'}"></i><span>${esc(connectionText())}</span>${icon('arrow')}</button>`;}
function renderInbox(){
  const compact=state.section==='chats';$('#inbox').classList.toggle('compact-chats',compact);
  if(state.section==='profile'){renderSettingsList();return;}
  $('#inbox').innerHTML=compact?`<header class="compact-toolbar ${state.searchOpen?'search-open':''}"><div class="compact-tools" ${state.searchOpen?'inert':''}><h1>Чаты</h1><button class="compact-control all-control ${state.filter==='all'?'active':''}" data-filter="all" aria-pressed="${state.filter==='all'}">Все</button><button class="compact-control ${state.filter==='unread'?'active':''}" data-filter="unread" aria-label="Непрочитанные" aria-pressed="${state.filter==='unread'}">${icon('unread')}</button><button class="compact-control" data-action="add-contact" aria-label="Добавить контакт">${icon('plus')}</button><button class="compact-control" data-action="open-list-search" aria-label="Найти разговор" aria-expanded="${state.searchOpen}">${icon('search')}</button></div><div class="compact-search" ${state.searchOpen?'':'inert'}><button class="compact-control" data-action="close-list-search" aria-label="Закрыть поиск">${icon('back')}</button><label class="sr-only" for="compact-search-input">Найти разговор</label><input id="compact-search-input" type="search" placeholder="Найти разговор…" autocomplete="off" value="${esc(state.query)}"></div></header><header class="inbox-heading"><h1>Чаты</h1>${button("plus","add-contact","Добавить контакт")}</header><label class="search-wrap">${icon("search")}<input id="list-search" type="search" placeholder="Найти разговор" aria-label="Поиск в списке" value="${esc(state.query)}"></label><div class="filters" role="group" aria-label="Фильтр чатов"><button class="filter ${state.filter==="all"?"active":""}" data-filter="all" aria-pressed="${state.filter==="all"}">Все</button><button class="filter ${state.filter==="unread"?"active":""}" data-filter="unread" aria-pressed="${state.filter==="unread"}">Непрочитанные</button></div><div class="chat-list" id="chat-list"></div><div class="inbox-foot">${connectionButton()}</div>`
    :`<header class="inbox-heading"><h1>${sections[state.section]}</h1>${button('plus',state.section==='groups'?'create-group':'add-contact',state.section==='groups'?'Создать группу':'Добавить контакт')}</header><label class="search-wrap">${icon('search')}<input id="list-search" type="search" placeholder="Найти разговор" aria-label="Поиск в списке" value="${esc(state.query)}"></label><div class="chat-list" id="chat-list"></div><div class="inbox-foot">${connectionButton()}</div>`;
  renderRows();
}
const resendRequiredCodes=new Set(['protocol_upgrade_requires_resend','session_replaced_requires_resend','expired_prekey','unknown_prekey_generation','pq_policy_requires_resend','invalid_content']);
// One line for our own recording, direct or group. The node sums up all recipients
// in voice.delivery; there is no "read" or "listened" state.
const leftGroup=(delivery,group)=>group&&delivery.error_code==='membership_changed';
function voiceStatus(voice,group){
  const delivery=voice.delivery,count=value=>Number.isSafeInteger(value)&&value>0?value:0;
  const total=count(delivery.total_parts),sent=Math.min(total,count(delivery.sent_parts));
  const recipients=count(delivery.recipients),delivered=Math.min(recipients,count(delivery.delivered_to));
  const partly=recipients>1?`Доставлено ${delivered} из ${recipients}`:'';
  const label={
    waiting_peer:group?'Ждём участников':'Ждём собеседника',
    needs_update:group?'Нужна новая версия у участников':'Нужна новая версия у собеседника',
    sending:delivery.error_code==='mailbox_full'?'Ждём места в хранилище':total?`Передано ${sent} из ${total}`:'Отправляется',
    in_mailbox:'В хранилище',acknowledged:partly||'Доставлено',
    failed:leftGroup(delivery,group)?'Получателя или вас больше нет в группе':resendRequiredCodes.has(delivery.error_code)?'Нужна новая отправка':'Ошибка отправки',expired:'Срок отправки истёк',
  }[delivery.state]||'Сохранено на устройстве';
  return delivery.state!=='acknowledged'&&partly&&delivered?`${partly} · ${label[0].toLocaleLowerCase()}${label.slice(1)}`:label;
}
function voiceDelivery(message,group){
  const {delivery,voice_id}=message.voice,failed=delivery.state==='failed'&&message.expires_at>Date.now()/1000;
  const title=delivery.state==='acknowledged'?'Запись сохранена на устройстве получателя. Это не отметка о прослушивании.':`Состояние отправки. Отсутствие подтверждения не доказывает, что голосовое не получено.${delivery.error_code?` Код: ${delivery.error_code}`:''}`;
  const retry=!failed?'':resendRequiredCodes.has(delivery.error_code)
    ?`<button class="secondary" data-voice-action="resend" data-history-id="${esc(message.id)}">Вернуть запись для отправки</button>`
    :`<button class="secondary" data-action="retry-voice" data-voice-key="${esc(voice_id)}">${leftGroup(delivery,group)?'Повторить, если участника вернули':'Повторить отправку'}</button>`;
  return`<span class="status-label" title="${esc(title)}">${icon(delivery.state==='acknowledged'?'check':'clock')}<span data-voice-status="">${esc(voiceStatus(message.voice,group))}</span></span>${retry}`;
}
// The node still holds the recording: only its key goes back, the bytes stay the same.
async function retryVoice(voiceId){
  const chat=currentChat();if(!chat)return;
  const message=state.histories.get(chat.key)?.rows.find(m=>m.is_own&&m.voice?.voice_id===voiceId);
  if(message?.voice.delivery?.state!=='failed')return;
  const operation=`retry:voice:${voiceId}`;if(state.pending.has(operation))return;
  state.pending.add(operation);
  try{await invoke('retry_voice',{voice_id:voiceId});await loadThread(chat.key);}
  finally{state.pending.delete(operation);}
}
function messageDelivery(message,group=false){
  if(message.voice?.delivery)return voiceDelivery(message,group);
  const saved=`<span class="status-label" title="Сохранено на вашем устройстве. Получение и прочтение здесь не подтверждаются.">${icon('clock')}Сохранено на устройстве</span>`;
  if(group||message.voice||!message.delivery)return saved;
  const delivery=message.delivery;
  const labels={queued:'В очереди',awaiting_keys:'Ожидает ключей',sending:'Ожидает подтверждения',waiting_dependency:'Ожидает данных сеанса',acknowledged:'Получено устройством',failed:'Получение не подтверждено',expired:'Срок отправки истёк'};
  const label=labels[delivery.state];if(!label)return saved;
  const needsResend=delivery.state==='failed'&&resendRequiredCodes.has(delivery.error_code);
  const retry=delivery.state==='failed'&&delivery.expires_at>Date.now()/1000;
  return`<span class="status-label" title="${esc(delivery.state==='acknowledged'?'Устройство собеседника подтвердило запись сообщения. Это не отметка о прочтении.':'Состояние локальной очереди. Отсутствие подтверждения не доказывает, что сообщение не получено.')}">${icon(delivery.state==='acknowledged'?'check':'clock')}${esc(needsResend?'Нужна новая отправка':label)}</span>${retry?`<button class="secondary" data-action="${needsResend?'prepare-resend':'retry-message'}" data-history-id="${esc(message.id)}">${needsResend?'Вернуть текст в поле ввода':'Повторить отправку'}</button>`:''}`;
}
async function retryMessage(historyId,prepareResend=false){
  const chat=currentChat(),id=Number(historyId);if(!chat||chat.group||!Number.isSafeInteger(id)||id<=0)return;
  const message=state.histories.get(chat.key)?.rows.find(m=>m.id===id&&m.is_own);
  if(!message||message.delivery?.state!=='failed')return;
  if(prepareResend){
    saveDraft();
    if(state.drafts.get(chat.key)?.trim()){toast('Сначала отправьте или сохраните текущий черновик.');return;}
    state.drafts.set(chat.key,message.content);renderConversation();$('#message-input')?.focus();return;
  }
  const operation=`retry:${id}`;if(state.pending.has(operation))return;
  state.pending.add(operation);
  try{await invoke('retry_message',{historyId:id});await loadThread(chat.key);}
  finally{state.pending.delete(operation);}
}
function renderMessages(scroll=false){
  const container=$('#message-wrap'),chat=currentChat();if(!container||!chat)return;
  setLive($('#key-notice'),keyNotice(chat));setLive($('#chat-subtitle'),chatSubtitle(chat));
  const page=state.histories.get(chat.key),scroller=$('.conversation-scroll');
  const nearBottom=scroller.scrollHeight-scroller.scrollTop-scroller.clientHeight<100,oldTop=scroller.scrollTop,oldHeight=scroller.scrollHeight;
  const messages=(page?.rows||[]).filter(m=>!state.searchConversation||m.content.toLocaleLowerCase().includes(state.searchConversation.toLocaleLowerCase()));
  let day='';
  container.innerHTML=`<div class="privacy-note">${icon('lock')}Переписка защищена сквозным шифрованием</div>${page?.hasOlder?'<button class="load-older" data-action="older">Более ранние сообщения</button>':''}${state.historyError?`<div class="empty-list" role="alert"><p>${esc(state.historyError)}</p><button class="secondary" data-action="reload-history">Повторить загрузку</button></div>`:!page?'<div class="empty-list" role="status">Загружаем переписку…</div>':messages.length?messages.map(m=>{
    const date=new Date(m.timestamp*1000).toLocaleDateString('ru-RU',{day:'numeric',month:'long',year:'numeric'}),heading=date!==day?`<p class="day-label">${esc(date)}</p>`:'';day=date;
    return`${heading}<article class="message ${m.is_own?'mine':''}" data-message-id="${esc(m.id)}"><div class="message-author">${esc(m.is_own?'Вы':chat.group?personName(m.sender):chat.name)}</div><div class="bubble">${esc(m.content)}</div><div class="message-meta"><time>${esc(timeText(m.timestamp))}</time>${m.is_own?messageDelivery(m,chat.group):''}</div></article>`;
  }).join(''):`<div class="empty-list">${state.searchConversation?'В переписке нет таких слов.':'Начните с простого "привет".'}</div>`}${state.pending.has(chat.key)?'<p class="privacy-note" role="status">Сохраняем сообщение на устройстве…</p>':''}`;
  if(scroll===true||nearBottom)scroller.scrollTop=scroller.scrollHeight;else scroller.scrollTop=scroll==='older'?oldTop+Math.max(0,scroller.scrollHeight-oldHeight):oldTop;
  $('#send-error')?.remove();const error=state.sendErrors.get(chat.key);
  if(error){const el=document.createElement('p');el.id='send-error';el.className='send-error';el.setAttribute('role','alert');el.textContent=error;$('.composer-area')?.append(el);}
  markRead(chat);renderRows();
}
// Replace only what changed, and keep keyboard focus on the same control.
const focusKeys=['policy','safety','pane','action','copy'];
function setLive(target,html){
  if(!target||target.shownHtml===html)return;
  const active=document.activeElement,key=target.contains?.(active)?focusKeys.find(k=>active.dataset?.[k]):null,value=key&&active.dataset[key];
  target.shownHtml=html;target.innerHTML=html;
  if(key)$$('button',target).find(el=>el.dataset[key]===value)?.focus();
}
const verificationLabels={verified:'Ключ проверен',changed:'Ключ изменился',unverified:'Ключ не проверен'};
function verificationOf(contact){return Object.hasOwn(verificationLabels,contact.verification||'')?contact.verification:'unverified';}
function chatSubtitle(chat){return esc(chat.group?`${chat.member_count} участников`:`Личная переписка · ${verificationLabels[verificationOf(chat)].toLocaleLowerCase()}`);}
const sameName=(a,b)=>!!a&&!!b&&a.trim().toLocaleLowerCase()===b.trim().toLocaleLowerCase();
function namesake(id,alias){
  const others=state.contacts.filter(c=>c.id!==id&&sameName(c.alias,alias));
  return others.find(c=>c.verification==='verified')||others[0];
}
// A contact ID is the person's key. A changed key therefore arrives as another
// contact: with no name, or with a name you already have.
function keyNotice(chat){
  if(chat.group)return'';
  const mark=verificationOf(chat),twin=namesake(chat.id,chat.alias);
  const check=`<button type="button" class="secondary" data-safety="${esc(chat.id)}">Сверить ключ</button>`;
  if(mark==='changed')return`<div class="notice error" role="alert"><p><strong>Ключ не тот, который вы проверяли.</strong> Не пишите ничего важного, пока не сверите его заново.</p>${check}</div>`;
  if(twin&&mark!=='verified')return`<div class="notice ${twin.verification==='verified'?'error':'warn'}" role="alert"><p><strong>${twin.verification==='verified'?`Это не тот ключ, который вы проверяли у "${esc(twin.name)}".`:`У вас два контакта с именем "${esc(chat.name)}", ключи у них разные.`}</strong> Так бывает после смены телефона или переустановки. Но так же выглядит и чужой человек под этим именем. Спросите по другому каналу и сверьте ключ.</p>${check}</div>`;
  if(!chat.alias)return`<div class="notice warn"><p><strong>Контакт без имени.</strong> Если вы его не добавляли, это может быть кто угодно, даже если он называет себя знакомым.</p><button type="button" class="secondary" data-action="chat-info">Дать имя</button>${check}</div>`;
  return'';
}
// The first screen depends on whether anyone is there yet, so it follows the state.
function landing(){return`<div class="orb-mark">${icon('chats')}</div>${allChats().length||state.booting||state.error?`<h2>Хороший разговор начинается с человека.</h2><p>Выберите контакт в списке или обменяйтесь контактным кодом.</p><button class="primary" data-action="add-contact">${icon('plus')}Добавить контакт</button>`:`<h2>Добро пожаловать в ME55</h2><p>Здесь нет номера телефона и почты. Вместо них у вас контактный код: передайте его человеку, и он сможет вам написать.</p><button class="primary" data-action="my-qr">${icon('qr')}Показать мой код</button><button class="secondary" data-action="add-contact">${icon('plus')}Добавить контакт</button><button class="secondary" data-action="welcome">Как это работает</button>`}`;}
function renderConversation(){
  if(state.section==='profile'){renderProfile();return;}
  const chat=currentChat(),panel=$('#conversation');
  if(!chat){panel.innerHTML=`<div class="landing-content" id="landing"></div>`;setLive($('#landing'),landing());return;}
  panel.innerHTML=`<header class="chat-header">${button('back','back','Назад к списку','back')}<button class="header-person" data-action="chat-info" aria-label="Информация: ${esc(chat.name)}">${avatar(chat)}<span><strong>${esc(chat.name)}</strong><small id="chat-subtitle">${chatSubtitle(chat)}</small></span></button><div class="header-actions">${button('search','search-conversation','Поиск в переписке','desktop-action')}${button('info','chat-info','О разговоре')}</div></header><div id="key-notice"></div><div class="conversation-scroll"><div class="message-wrap" id="message-wrap"></div></div><div class="composer-area"><form class="composer" id="composer"><label class="sr-only" for="message-input">Сообщение</label><textarea id="message-input" rows="1" maxlength="4000" placeholder="Написать сообщение…">${esc(state.drafts.get(chat.key)||'')}</textarea><button type="submit" class="send-button" aria-label="Отправить сообщение" ${!state.drafts.get(chat.key)?.trim()||state.pending.has(chat.key)?'disabled':''}>${icon('send')}</button></form><p class="composer-caption">Enter - отправить · Shift + Enter - новая строка</p></div>`;
  renderMessages(true);
}
const THEME_COLOR_KEYS=['canvas','surface','side','ink','muted','line','accent','accentText','selected','incoming','outgoing','outgoingInk','warn','warnBg','error','errorBg','good','control'];
const THEME_COLOR_CSS={canvas:'--canvas',surface:'--surface',side:'--side',ink:'--ink',muted:'--muted',line:'--line',accent:'--accent',accentText:'--accent-text',selected:'--selected',incoming:'--incoming',outgoing:'--outgoing',outgoingInk:'--outgoing-ink',warn:'--warn',warnBg:'--warn-bg',error:'--error',errorBg:'--error-bg',good:'--good',control:'--control'};
const THEME_SURFACE_KEYS=['body','app','navigation','inbox','header','composer','dialog','control','rowSelected','nav'];
const THEME_SURFACE_CSS={body:'--theme-body',app:'--theme-app',navigation:'--theme-nav',inbox:'--theme-inbox',header:'--theme-header',composer:'--theme-composer',dialog:'--theme-dialog',control:'--theme-control',rowSelected:'--theme-row-selected',nav:'--theme-nav-item'};
const THEME_STYLE_PROPS=['--canvas','--surface','--side','--ink','--muted','--line','--accent','--accent-text','--selected','--incoming','--outgoing','--outgoing-ink','--warn','--warn-bg','--error','--error-bg','--good','--control','--radius','--depth','--surface-depth','--raised','--pressed','--orbit-lift','--orbit-press','--ease','--theme-font','--theme-font-size','--theme-letter-spacing','--theme-control-radius','--theme-bubble-radius','--theme-page-padding','--theme-profile-padding',...Object.values(THEME_SURFACE_CSS)];
const THEME_SOLID_RE=/^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const THEME_FUNC_RE=/^(?:rgb|hsl)a?\([0-9.%\s,/+-]{1,72}\)$/i;
const THEME_GRADIENT_RE=new RegExp('^(?:linear|radial|conic)-gradient\\([#a-zA-Z0-9.%\\s,()/+-]{1,640}\\)$');
const THEME_SHADOW_RE=/^[a-zA-Z0-9#.%\s,()+-]{1,500}$/;
const THEME_SHARED_TYPE={fontFamily:'"JetBrains Mono", ui-monospace, Consolas, monospace',fontSize:'16px',letterSpacing:'-0.03em',ease:'cubic-bezier(.16,1,.3,1)'};
const THEME_SHARED_SPACE={radius:'16px',controlRadius:'12px',bubbleRadius:'16px',pagePadding:'24px 36px 20px',profilePadding:'40px'};
const THEME_LUMEN={
  id:'lumen',name:'Lumen',base:'lumen',colorScheme:'light',metaThemeColor:'#eef0f5',
  colors:{canvas:'#e9ecf3',surface:'#fafbfe',side:'#f2f4f9',ink:'#192232',muted:'#596477',line:'#dfe3ed',accent:'#334de8',accentText:'#ffffff',selected:'#e5eafa',incoming:'#ffffff',outgoing:'#334de8',outgoingInk:'#ffffff',warn:'#8b500b',warnBg:'#fff1d9',error:'#ac3342',errorBg:'#fce8eb',good:'#247263',control:'#ffffff'},
  type:{...THEME_SHARED_TYPE},
  space:{...THEME_SHARED_SPACE},
  shadows:{depth:'0 12px 30px -16px #3a486b55',surface:'0 24px 60px -35px #34416b55',raised:'inset 1px 1px 1px #ffffffed, inset -1px -1px 1px #a7b6d324, 3px 4px 8px #6c7b9b28, -3px -3px 7px #ffffffb3',pressed:'inset 2px 3px 6px #8091b736, inset -2px -2px 4px #fff'},
  surfaces:{app:'linear-gradient(130deg, #ffffff, #f6f7fc 55%, #edf0f8)',navigation:'#f0f2f8c7',inbox:'#f0f2f8c7',composer:'linear-gradient(155deg, #ffffff, #f6f8fd)',dialog:'#fafbfe',control:'linear-gradient(145deg, #ffffff, #edf0f8)',rowSelected:'linear-gradient(130deg, #edf1ff, #e5eafa)',nav:'linear-gradient(145deg, #ffffff, #edf0f8)'}
};
const THEME_ORBIT={
  id:'orbit',name:'Orbit',base:'orbit',colorScheme:'dark',metaThemeColor:'#0e1621',
  colors:{canvas:'#0e1621',surface:'#17212b',side:'#17212b',ink:'#f5f5f5',muted:'#708499',line:'#0f1a24',accent:'#2aabee',accentText:'#ffffff',selected:'#2b394a',incoming:'#182533',outgoing:'#2b5278',outgoingInk:'#ffffff',warn:'#e0b252',warnBg:'#2a2618',error:'#e35d6a',errorBg:'#2c1a1e',good:'#4fae4e',control:'#242f3d'},
  type:{...THEME_SHARED_TYPE},
  space:{...THEME_SHARED_SPACE},
  shadows:{depth:'none',surface:'none',raised:'none',pressed:'inset 0 1px 2px #0006'},
  surfaces:{body:'#0e1621',app:'#17212b',navigation:'#17212b',inbox:'#17212b',header:'#17212b',composer:'#242f3d',dialog:'#17212b',control:'#242f3d',rowSelected:'#2b394a',nav:'transparent'}
};
function themeUnsafe(value){return /url\(|expression|javascript|@import|\\|["'`;{}]|\/\*|\*\//i.test(value);}
function themeSolid(value){return typeof value==='string' && value.length<=80 && (THEME_SOLID_RE.test(value)||THEME_FUNC_RE.test(value));}
function themeLength(value,min,max){const match=/^(?:0|[0-9]{1,3})(?:\.[0-9]{1,2})?px$/.exec(value||'');if(!match)return false;const n=parseFloat(value);return n>=min&&n<=max;}
function themePadding(value){if(typeof value!=='string'||value.length>48)return false;const parts=value.trim().split(/\s+/);return parts.length>=1&&parts.length<=4&&parts.every(part=>themeLength(part,0,96));}
function splitCssList(value){const parts=[];let depth=0,start=0;for(let i=0;i<value.length;i++){const ch=value[i];if(ch==='(')depth++;else if(ch===')')depth=Math.max(0,depth-1);else if(ch===','&&depth===0){parts.push(value.slice(start,i).trim());start=i+1;}}parts.push(value.slice(start).trim());return parts.filter(Boolean);}
function themePaintLayer(value){return /^(?:transparent|currentcolor)$/i.test(value)||themeSolid(value)||THEME_GRADIENT_RE.test(value);}
function themeBackground(value){if(typeof value!=='string')return false;const text=value.trim();if(!text||text.length>700||themeUnsafe(text))return false;const parts=splitCssList(text);return parts.length>0&&parts.length<=6&&parts.every(themePaintLayer);}
function themeShadow(value){if(value==='none')return true;return typeof value==='string'&&THEME_SHADOW_RE.test(value.trim())&&!themeUnsafe(value);}
function themeObject(value,label){if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('В файле нет объекта '+label+'.');const copy={};for(const [key,item] of Object.entries(value)){if(key.startsWith('_')||key==='__proto__'||key==='constructor'||key==='prototype')continue;copy[key]=item;}return copy;}
function themeFont(value){return typeof value==='string'&&value.length>=3&&value.length<=160&&/^[a-zA-Z0-9\s,"'-]+$/.test(value)&&!/url|expression|javascript/i.test(value);}
function themeEase(value){return typeof value==='string'&&/^cubic-bezier\(\s*(?:-?\d*\.?\d+\s*,\s*){3}-?\d*\.?\d+\s*\)$/.test(value);}
function builtinPack(world){return JSON.parse(JSON.stringify(world==='lumen'?THEME_LUMEN:THEME_ORBIT));}
function normalizeTheme(data){
  if(!data||typeof data!=='object'||Array.isArray(data))throw new Error('Корень файла должен быть объектом JSON.');
  if(data.format!=='me55-theme')throw new Error('Это не файл темы ME55. В корне нужно "format": "me55-theme".');
  if(data.version!==1)throw new Error('Неподдерживаемая версия темы. Нужно "version": 1.');
  if(data.base!=='lumen'&&data.base!=='orbit')throw new Error('Поле base должно быть "lumen" или "orbit".');
  if(data.colorScheme!=='light'&&data.colorScheme!=='dark')throw new Error('Поле colorScheme должно быть "light" или "dark".');
  const name=typeof data.name==='string'?data.name.trim():'';
  if(!name||name.length>80||/[\u0000-\u001f]/.test(name))throw new Error('Поле name - название темы, до 80 символов.');
  const fallback=builtinPack(data.base);
  const colors=themeObject(data.colors,'colors');
  for(const key of Object.keys(colors))if(!THEME_COLOR_KEYS.includes(key))throw new Error('Неизвестное поле colors.'+key+'.');
  for(const key of THEME_COLOR_KEYS){if(!themeSolid(colors[key]))throw new Error('Цвет colors.'+key+' не распознан. Нужен #rrggbb, #rrggbbaa или rgb()/hsl().');}
  const typeIn=data.type==null?{}:themeObject(data.type,'type');
  const type={fontFamily:typeIn.fontFamily??fallback.type.fontFamily,fontSize:typeIn.fontSize??fallback.type.fontSize,letterSpacing:typeIn.letterSpacing??fallback.type.letterSpacing,ease:typeIn.ease??fallback.type.ease};
  if(!themeFont(type.fontFamily))throw new Error('type.fontFamily содержит недопустимые символы.');
  if(!themeLength(type.fontSize,12,28))throw new Error('type.fontSize - размер от 12px до 28px.');
  if(!/^-?(?:0|[0-9]{1,2}(?:\.[0-9]{1,3})?)(?:px|em)$/.test(type.letterSpacing))throw new Error('type.letterSpacing - значение вроде -0.03em.');
  if(!themeEase(type.ease))throw new Error('type.ease - функция cubic-bezier(...).');
  const spaceIn=data.space==null?{}:themeObject(data.space,'space');
  const space={radius:spaceIn.radius??fallback.space.radius,controlRadius:spaceIn.controlRadius??fallback.space.controlRadius,bubbleRadius:spaceIn.bubbleRadius??fallback.space.bubbleRadius,pagePadding:spaceIn.pagePadding??fallback.space.pagePadding,profilePadding:spaceIn.profilePadding??fallback.space.profilePadding};
  if(!themeLength(space.radius,0,40))throw new Error('space.radius - радиус от 0px до 40px.');
  if(!themeLength(space.controlRadius,0,32))throw new Error('space.controlRadius - радиус от 0px до 32px.');
  if(!themeLength(space.bubbleRadius,0,40))throw new Error('space.bubbleRadius - радиус от 0px до 40px.');
  if(!themePadding(space.pagePadding))throw new Error('space.pagePadding - отступ CSS из 1-4 значений в px.');
  if(!themeLength(space.profilePadding,0,80))throw new Error('space.profilePadding - один отступ от 0px до 80px.');
  const shadowIn=data.shadows==null?{}:themeObject(data.shadows,'shadows');
  const shadows={depth:shadowIn.depth??fallback.shadows.depth,surface:shadowIn.surface??fallback.shadows.surface,raised:shadowIn.raised??fallback.shadows.raised,pressed:shadowIn.pressed??fallback.shadows.pressed};
  for(const key of ['depth','surface','raised','pressed'])if(!themeShadow(shadows[key]))throw new Error('Тень shadows.'+key+' содержит недопустимые символы. Без url(), кавычек и точек с запятой.');
  let surfaces={};
  if(data.surfaces!=null){
    const raw=themeObject(data.surfaces,'surfaces');
    for(const key of Object.keys(raw)){if(!THEME_SURFACE_KEYS.includes(key))throw new Error('Неизвестное поле surfaces.'+key+'.');if(!themeBackground(raw[key]))throw new Error('Фон surfaces.'+key+' не похож на цвет или градиент CSS.');surfaces[key]=raw[key].trim();}
  }
  const meta=data.metaThemeColor==null?colors.canvas:data.metaThemeColor;
  if(!themeSolid(meta))throw new Error('metaThemeColor - цвет адресной строки, например #071614.');
  return {id:'custom',name,base:data.base,colorScheme:data.colorScheme,metaThemeColor:meta,colors,type,space,shadows,surfaces};
}
function decorateTheme(pack){
  return {
    _comment:'Тема оформления ME55. Поля _comment можно удалять: программа их пропускает. Поправьте значения, сохраните файл, затем нажмите "Загрузить" и "Применить". Lumen и Orbit в профиле всегда возвращают встроенный вид.',
    format:'me55-theme',version:1,id:pack.id,name:pack.name,base:pack.base,colorScheme:pack.colorScheme,metaThemeColor:pack.metaThemeColor,
    colors:{_comment:'accent красит кнопки, аватар профиля и значок непрочитанного. ink - основной текст, muted - вторичный, incoming и outgoing - пузыри сообщений. canvas - запасной фон страницы, если нет surfaces.body. Формат: #rrggbb, #rrggbbaa или rgb()/hsl().',...pack.colors},
    type:{_comment:'Шрифт, корневой размер, трекинг заголовков и кривая анимации.',...pack.type},
    space:{_comment:'radius - общий радиус. controlRadius - кнопки. bubbleRadius - сообщения. pagePadding - переписка (до 4 значений). profilePadding - одно значение для профиля.',...pack.space},
    shadows:{_comment:'Тени CSS без url() и кавычек. none убирает тень.',...pack.shadows},
    surfaces:{_comment:'Необязательные фоны. Цвет, transparent или градиент без url() и кавычек; слои через запятую, как background в CSS. body - страница, app - большое поле, navigation и inbox - панели, header - шапка, composer - ввод, dialog - окно, control - обычные кнопки, rowSelected - выбранный чат, nav - пункты меню. Удалите ключ, чтобы взять цвет из colors.',...pack.surfaces}
  };
}
function clearThemeStyle(){
  const body=document.body;
  body.classList.remove('theme-custom');
  delete body.dataset.themeMode;
  for(const prop of THEME_STYLE_PROPS)body.style.removeProperty(prop);
  body.style.removeProperty('color-scheme');
}
function writeThemeStyle(pack){
  const body=document.body;
  for(const key of THEME_COLOR_KEYS)body.style.setProperty(THEME_COLOR_CSS[key],pack.colors[key]);
  body.style.setProperty('--radius',pack.space.radius);
  body.style.setProperty('--depth',pack.shadows.depth);
  body.style.setProperty('--surface-depth',pack.shadows.surface);
  body.style.setProperty('--raised',pack.shadows.raised);
  body.style.setProperty('--pressed',pack.shadows.pressed);
  body.style.setProperty('--orbit-lift',pack.shadows.raised);
  body.style.setProperty('--orbit-press',pack.shadows.pressed);
  body.style.setProperty('--ease',pack.type.ease);
  body.style.setProperty('--theme-font',pack.type.fontFamily);
  body.style.setProperty('--theme-font-size',pack.type.fontSize);
  body.style.setProperty('--theme-letter-spacing',pack.type.letterSpacing);
  body.style.setProperty('--theme-control-radius',pack.space.controlRadius);
  body.style.setProperty('--theme-bubble-radius',pack.space.bubbleRadius);
  body.style.setProperty('--theme-page-padding',pack.space.pagePadding);
  body.style.setProperty('--theme-profile-padding',pack.space.profilePadding);
  for(const key of THEME_SURFACE_KEYS){const css=THEME_SURFACE_CSS[key];if(pack.surfaces[key])body.style.setProperty(css,pack.surfaces[key]);else body.style.removeProperty(css);}
  body.style.colorScheme=pack.colorScheme;
}
function applyCustomTheme(pack,options={}){
  clearThemeStyle();
  state.themeMode='custom';
  state.customPack=pack;
  state.world=pack.base;
  document.body.dataset.world=pack.base;
  document.body.classList.add('theme-custom');
  document.body.dataset.themeMode='custom';
  writeThemeStyle(pack);
  const meta=document.querySelector('meta[name="theme-color"]');
  if(meta)meta.content=pack.metaThemeColor||pack.colors.canvas;
  if(options.persist!==false){preferences.set('theme','custom');preferences.set('customTheme',JSON.stringify(decorateTheme(pack)));}
  if(state.section==='profile')renderProfile();
}
function themeFileButton(action,label,path){return `<button type="button" class="theme-file-link" data-action="${action}">${label}</button>`;}
function themeImportControl(){return `<label class="theme-file-link">Загрузить<input id="theme-file" class="theme-file-input" type="file" accept=".json,application/json,text/json,text/plain,application/octet-stream,*/*" aria-label="Загрузить тему"></label>`;}
// The name lives in the encrypted profile. Earlier versions kept it in the page's
// own storage in clear text: move it once and remove the old copy.
async function loadLocalProfile(){
  try{state.appInfo??=await invoke('get_app_info');}catch{/* The screen says there is no data. */}
  if(state.displayName!==null||!state.peer)return;
  const peer=state.peer,legacy='name.'+peer,old=String(preferences.get(legacy,'')||'').trim();
  try{
    let name=await invoke('get_display_name')||'';
    if(!name&&old&&old!=='Мой профиль')name=await invoke('set_display_name',{name:Array.from(old).slice(0,40).join('').trim()})||'';
    if(peer!==state.peer)return;
    preferences.remove(legacy);state.displayName=name;
  }catch{/* Asked again on the next refresh. */}
}
function downloadThemeBlob(filename,text){
  const blob=new Blob([text],{type:'application/json'});
  const url=URL.createObjectURL(blob);
  const link=document.createElement('a');
  link.href=url;link.download=filename;
  document.body.appendChild(link);link.click();link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
}
function exportTheme(){
  const custom=state.themeMode==='custom'&&state.customPack;
  const pack=custom?{...state.customPack,id:'custom'}:builtinPack(state.world);
  const id=custom?'custom':state.world;
  const text=JSON.stringify(decorateTheme(pack),null,2);
  const filename=`me55-theme-${id}.json`;
  const done=id==='custom'?'Своя тема выгружена':`Тема ${id==='lumen'?'Lumen':'Orbit'} выгружена`;
  try{
    if(window.ME55Theme&&typeof window.ME55Theme.share==='function'){
      window.ME55Theme.share(filename,text);
      toast('Выберите, куда сохранить тему');
      return;
    }
  }catch{/* Desktop and older shells download the same JSON. */}
  const file=new File([text],filename,{type:'application/json'});
  const android=/Android/i.test(navigator.userAgent)||state.status?.platform==='android';
  if(android&&navigator.share){
    const payload={files:[file],title:filename};
    if(!navigator.canShare||navigator.canShare(payload)){
      navigator.share(payload).then(()=>toast(done)).catch(error=>{
        if(error&&error.name==='AbortError')return;
        downloadThemeBlob(filename,text);toast(done);
      });
      return;
    }
  }
  downloadThemeBlob(filename,text);
  toast(done);
}
function themeErrorSheet(message){showSheet('Не удалось загрузить тему',`<p role="alert">${esc(message)}</p><p class="explanation">Нужен JSON с "format": "me55-theme" и "version": 1. Скачайте образец кнопкой "Выгрузить" и меняйте значения, не устройство файла.</p><button type="button" class="secondary wide" data-action="close-sheet">Закрыть</button>`);}
function themePreviewSheet(pack,filename){
  const chips=['canvas','accent','ink','outgoing'].map(key=>`<i style="background:${pack.colors[key]}" title="${key}"></i>`).join('');
  showSheet('Загрузить тему',`<p>Файл проверен. Вид ещё не менялся - "Применить" включит его на этом устройстве. Lumen и Orbit останутся в переключателе.</p><p class="theme-file-name">${esc(filename)}</p><div class="theme-swatches" aria-hidden="true">${chips}</div><div class="detail-row"><span>Название</span><strong>${esc(pack.name)}</strong></div><div class="detail-row"><span>Основа</span><strong>${pack.base==='lumen'?'Lumen':'Orbit'}</strong></div><div class="detail-row"><span>Акцент</span><strong>${esc(pack.colors.accent)}</strong></div><div class="detail-row"><span>Текст</span><strong>${esc(pack.colors.ink)}</strong></div><div class="form-footer"><button type="button" class="secondary" data-action="close-sheet">Отмена</button><button type="button" class="primary" data-action="apply-theme">Применить</button></div>`);
}
function readThemeFile(file){
  if(!file)return;
  if(file.size>100000){themeErrorSheet('Файл больше 100 КБ. Тема ME55 - небольшой JSON.');return;}
  const reader=new FileReader();
  reader.onload=()=>{
    try{
      const text=String(reader.result||'').replace(/^\uFEFF/,'');
      let data;
      try{data=JSON.parse(text);}catch{throw new Error('Это не JSON. Проверьте кавычки и запятые.');}
      const pack=normalizeTheme(data);
      state.pendingTheme=pack;
      themePreviewSheet(pack,file.name||'theme.json');
    }catch(error){state.pendingTheme=null;themeErrorSheet(String(error.message||error));}
  };
  reader.onerror=()=>themeErrorSheet('Не удалось прочитать файл.');
  reader.readAsText(file,'utf-8');
}
function bootAppearance(){
  if(savedTheme==='custom'){
    try{applyCustomTheme(normalizeTheme(JSON.parse(preferences.get('customTheme','')||'')),{persist:false});return;}
    catch{/* Stored theme is unreadable; fall back to a built-in. */}
  }
  setTheme(savedTheme==='lumen'?'lumen':'orbit');
}
function renderAll(){renderNavigation();renderInbox();app.classList.toggle('detail',state.detail);renderConversation();}
function setTheme(theme){
  clearThemeStyle();
  state.themeMode='builtin';
  state.world=['lumen','orbit'].includes(theme)?theme:'orbit';document.body.dataset.world=state.world;
  document.querySelector('meta[name="theme-color"]').content=state.world==='orbit'?'#0e1621':'#eef0f5';preferences.set('theme',state.world);
  if(state.section==='profile'){
    const focused=document.activeElement?.dataset.theme;
    renderProfile();if(['lumen','orbit'].includes(focused))$(`[data-theme="${focused}"]`)?.focus();
  }
}
function setSection(section){
  if(!sections[section])return;saveDraft();state.viewGeneration++;state.section=section;state.query='';state.filter='all';state.searchOpen=false;state.searchConversation='';state.historyError='';state.detail=false;
  const selected=currentChat();if(section==='groups'&&!selected?.group||section==='contacts'&&selected?.group)state.selected=null;
  renderAll();if(section==='profile')settingsOpened();
}
async function openChat(key){
  if(!chatByKey(key))return;saveDraft();const entering=app.clientWidth<=760&&!state.detail;
  state.selected=key;state.detail=true;state.historyError='';state.searchConversation='';state.viewGeneration++;
  if(entering)window.history.pushState({me55Detail:true},'',location.href);
  renderAll();await loadThread(key);
}
async function loadThread(key,older=false){
  const chat=chatByKey(key);if(!chat)return;
  const generation=state.viewGeneration,existing=state.histories.get(key),first=older?existing?.rows[0]:null;
  const sequence=(state.loadSequence.get(key)||0)+1;state.loadSequence.set(key,sequence);
  let rows;
  try{rows=await invoke(chat.group?'get_group_message_page':'get_message_page',{...(chat.group?{groupId:chat.id}:{contact:chat.id}),beforeTimestamp:first?.timestamp??null,beforeId:first?.id??null});}
  catch(error){if(generation!==state.viewGeneration||state.selected!==key||sequence!==state.loadSequence.get(key))return;throw error;}
  if(generation!==state.viewGeneration||state.selected!==key||sequence!==state.loadSequence.get(key))return;
  const keepOlder=!older&&existing?.rows.length>60;
  const merged=older?[...rows,...(existing?.rows||[])]:keepOlder?[...existing.rows,...rows]:rows;
  settleText(key,rows);
  const live=[...new Map(merged.map(m=>[m.id,m])).values()].filter(m=>m.expires_at==null||m.expires_at>Date.now()/1000);
  state.histories.set(key,{rows:live,hasOlder:keepOlder?existing.hasOlder:rows.length===60});
  state.historyError='';renderMessages(older?'older':!existing);
}
function nodeStillStarting(error){
  const text=String(error&&error.message||error||'');
  return /unavailable|timed out|Starting|starting|reply closed/i.test(text);
}
async function runtimeSnapshot(){
  try{return await invoke('get_runtime_status');}
  catch(error){
    // The existing Ubuntu Touch bridge has no replaceable runtime owner.
    // Only its explicit unsupported-method response permits the old snapshot
    // path; native coordinator errors must still fail closed.
    if(String(error?.message||error).includes("unknown method 'get_runtime_status'"))return null;
    throw error;
  }
}
async function snapshotOnce(){
  const epoch=state.transportEpoch;
  const before=await runtimeSnapshot();
  const[peer,contacts,groups,status]=await Promise.all([invoke('get_peer_id'),invoke('get_contacts'),invoke('get_groups'),invoke('get_node_status')]);
  const runtime=await runtimeSnapshot();
  if(epoch!==state.transportEpoch)return;
  state.runtime=runtime;
  if(before?.generation!==runtime?.generation||['starting','stopping','stopped','failed'].includes(runtime?.phase)||(Number(runtime?.generation)||0)<state.transportMinGeneration)throw new Error('node unavailable: runtime generation changed');
  state.transportMinGeneration=0;
  if(state.peer!==peer){state.peer=peer;state.displayName=null;try{const value=JSON.parse(preferences.get('read.'+peer,'{}'));state.reads=value&&typeof value==='object'&&!Array.isArray(value)?value:{};}catch{state.reads={};}}
  state.contacts=contacts.map((c,i)=>({...c,key:keyFor(false,c.peer_id),id:c.peer_id,name:c.alias||shortId(c.peer_id),color:['a','b','c','d','e'][i%5],latest:c.latest_message,lastIncoming:c.last_incoming_id||0}));
  state.groups=groups.map(g=>({...g,key:keyFor(true,g.group_id),id:g.group_id,group:true,latest:g.latest_message,lastIncoming:g.last_incoming_id||0}));
  settleGroup();
  const nextRev=Number(status?.ui_revision)||0;
  // Gap >1 means pushes were dropped (bounded event queue) or we missed a
  // poll - drop cached threads so loadThread reloads from durable history.
  if(state.uiRevision&&nextRev>state.uiRevision+1)state.histories.clear();
  state.uiRevision=nextRev;state.status=status;state.error='';state.booting=false;
  if(state.selected&&!currentChat()){state.selected=null;state.detail=false;state.viewGeneration++;app.classList.remove('detail');renderConversation();}
  // Update list/status only: a snapshot must not replace the textarea/caret.
  if(!$('#chat-list')&&state.section!=='profile')renderInbox();else renderRows();
  if(state.displayName===null||!state.appInfo)await loadLocalProfile();
  refreshConnectionUi();
  if(state.selected&&state.section!=='profile'){
    const key=state.selected,generation=state.viewGeneration;
    try{await loadThread(key);}catch(e){if(key===state.selected&&generation===state.viewGeneration){state.historyError=humanError(e);renderMessages();}}
  }
}
async function ensureNodeReady(){
  try{
    const snap=await invoke('ensure_node');state.runtime=snap;
    if(snap&&String(snap.phase||'').toLowerCase()==='failed')return String(runtimeError(snap)||'node_failed');
    if(snap&&snap.last_error)return String(snap.last_error);
    return '';
  }catch(e){
    return String(e&&e.message||e||'ensure_node failed');
  }
}
async function runtimeHint(){
  try{
    const snap=await invoke('get_runtime_status');state.runtime=snap;
    return String(runtimeError(snap));
  }catch{/* diagnostics are best-effort */}
  return '';
}
function sync(){
  if(syncing){syncAgain=true;return syncing;}
  syncing=(async()=>{
  do{
    syncAgain=false;
    let attempt=0;
    for(;;){
      try{
        if(attempt===0||attempt===3){
          const ensureErr=await ensureNodeReady();
          if(ensureErr&&attempt>=3){
            state.booting=false;state.status=null;state.error=ensureErr;
            renderRows();refreshConnectionUi();
            break;
          }
        }
        await snapshotOnce();
        break;
      }catch(e){
        attempt+=1;
        // Android node may still be in Starting (Keystore); retry briefly.
        if(attempt<10&&nodeStillStarting(e)){
          state.booting=true;state.error='';
          await new Promise(r=>setTimeout(r,400*attempt));
          continue;
        }
        const hint=await runtimeHint();
        state.booting=false;state.status=null;state.error=hint||String(e.message||e);
        renderRows();refreshConnectionUi();
        break;
      }
    }
  }while(syncAgain);
  })().finally(()=>{syncing=null;});
  return syncing;
}
function showSheet(title,html){
  if(!$('#sheet').open)returnFocus=document.activeElement;
  $('#sheet-content').innerHTML=`<header class="sheet-header"><h2 id="sheet-title">${esc(title)}</h2>${button('close','close-sheet','Закрыть')}</header><div class="sheet-body">${html}</div>`;
  if(!$('#sheet').open)$('#sheet').showModal();$('[autofocus]',$('#sheet'))?.focus();
}
function closeSheet(){$('#sheet').close();}
function transportSheetVisible(){return $('#sheet').open&&$('#sheet-title')?.textContent==='Способ соединения';}
function runtimeText(){return {starting:'Запускается',running:'Работает',stopping:'Останавливается',stopped:'Остановлен',failed:'Не удалось запустить',desktop:'Работает'}[state.runtime?.phase]||'Проверяем состояние';}
function transportNotice(){
  const status=state.status,phase=state.runtime?.phase,switching=transportLocked();
  const problem=switching?`<p class="explanation" role="status">Переключаем на "${esc(policyName(state.transport?.settings?.policy))}". Обычно это занимает до ${TRANSPORT_WAIT_SECONDS} секунд, выбор пока закрыт.</p>`:phase==='failed'?`<p class="form-error" role="status">${esc(humanError(state.error||runtimeError(state.runtime)||'node_failed'))}</p>`:status?.transport_degraded?`<p class="form-error" role="status">${esc(transportProblem(status.transport_error))}</p>`:'';
  return problem+(!switching&&status?.transport_policy==='https_only'&&status.transport_degraded?'<p class="explanation">Очередь сообщений сохранена. Повторим подключение "Через веб" без автоматического перехода на "Прямое".</p>':'');
}
function transportDetails(){
  const status=state.status;
  const active=status?policyName(status.transport_policy):'Пока не подтверждён';
  const routes=(status?.listen_addresses||[]).filter(address=>String(address).includes('/p2p-circuit'));
  return`<div class="detail-row"><span>Узел на устройстве</span><strong>${esc(runtimeText())}</strong></div><div class="detail-row"><span>Текущий способ соединения</span><strong>${esc(active)}</strong></div><div class="detail-row"><span>Доступных relay</span><strong>${status?.relay_reservations??'нет данных'}</strong></div>${transportNotice()}${routes.length?`<details class="theme-file"><summary>Активные relay-маршруты</summary>${routes.map(route=>`<div class="id-code">${esc(route)}</div>`).join('')}</details>`:''}`;
}
const TRANSPORT_WAIT_SECONDS=25;
function refreshConnectionUi(){
  setLive($('#landing'),landing());
  const foot=$('.inbox-foot');if(foot)foot.innerHTML=connectionButton();
  const effective=$('#transport-effective'),details=effective&&transportDetails();
  // Rewriting equal text would close an opened list and repeat the announcement.
  if(effective&&effective.shownDetails!==details){effective.shownDetails=details;effective.innerHTML=details;}
  const locked=transportLocked()||!state.transport?.can_change;
  const fields=$('#transport-fields'),save=$('#transport-save'),retry=$('#transport-retry');
  if(state.section==='profile')refreshSettings();
  if(fields)fields.disabled=locked;
  if(save){save.disabled=locked;save.textContent=transportLocked()?'Переключаем…':'Сохранить и переподключить';}
  if(retry)retry.disabled=transportLocked();
}
// The command returns when the node restarts; the route comes up seconds later.
// Keep the switch closed until then, but never longer than the limit: a dead
// network must not take away the way back to the other mode.
async function waitForTransport(){
  const deadline=Date.now()+TRANSPORT_WAIT_SECONDS*1000;
  try{
    for(let i=0;i<TRANSPORT_WAIT_SECONDS;i++){
      await sync();
      if(state.error||connectionReady()&&state.status.relay_reservations>0||Date.now()>=deadline)break;
      await new Promise(r=>setTimeout(r,1000));
    }
  }finally{state.transportWaiting=false;refreshConnectionUi();}
}
function renderTransportSheet(){
  const view=state.transport;if(!view)return;
  const settings=view.settings,locked=!view.can_change;
  const fields=[['bootstraps','Адреса для поиска сети'],['relays','Relay для передачи сообщений'],['mailbox_keepers','Хранители временных сообщений']];
  showSheet('Способ соединения',`<div id="transport-effective" aria-live="polite">${transportDetails()}</div>${view.load_error?`<p class="form-error" role="alert">${esc(humanError(view.load_error))}</p><p class="explanation">Существующая настройка не изменена. Выберите режим и явно сохраните новую настройку, чтобы заменить повреждённый файл.</p>`:''}<form id="transport-form"><fieldset id="transport-fields" class="transport-options" ${locked||transportLocked()?'disabled':''}><legend>${view.load_error?'Новая настройка':'Сохранённый выбор'}</legend><label class="member-choice"><span>Прямое</span><input type="radio" name="policy" value="legacy" ${!view.load_error&&settings.policy==='legacy'?'checked':''}></label><label class="member-choice"><span>Через веб</span><input type="radio" name="policy" value="https_only" ${!view.load_error&&settings.policy==='https_only'?'checked':''} ${view.https_supported?'':'disabled'}></label>${view.https_supported?'':'<p class="explanation">В этой сборке режим "Через веб" недоступен.</p>'}<details class="theme-file"><summary>Адреса серверов</summary><p class="explanation">Оставьте поля пустыми для встроенного поиска сети. Если вам выдали адреса серверов, вставьте каждый в отдельную строку. Для режима "Через веб" нужен полный WSS-адрес с ID узла.</p>${fields.map(([key,label])=>`<label class="field">${label}<textarea name="${key}" rows="3" maxlength="65536" spellcheck="false" autocomplete="off">${esc((settings[key]||[]).join('\n'))}</textarea></label>`).join('')}</details></fieldset>${locked?`<p class="explanation">${esc(view.locked_reason||'Способ соединения задан при запуске приложения.')}</p>`:''}<p class="form-error" role="alert"></p><button id="transport-save" type="submit" class="primary wide" ${locked||transportLocked()?'disabled':''}>${transportLocked()?'Переключаем…':'Сохранить и переподключить'}</button></form><p class="explanation">Настройка действует на этом устройстве, в том числе после перезапуска. Профиль и очередь сообщений сохраняются.</p><button id="transport-retry" class="secondary wide" data-action="retry-transport" ${transportLocked()?'disabled':''}>Повторить подключение</button>`);
}
async function openTransportSettings(){
  const request=++state.transportRequest;
  showSheet('Способ соединения','<p role="status">Загружаем настройку соединения…</p>');
  try{
    const view=await invoke('get_transport_settings');
    if(request!==state.transportRequest||!transportSheetVisible())return;
    state.transport=view;state.runtime=view.runtime;renderTransportSheet();
  }catch(error){
    if(request===state.transportRequest&&transportSheetVisible())showSheet('Способ соединения',`<p class="form-error" role="alert">${esc(humanError(error))}</p><button class="secondary wide" data-action="transport-settings">Повторить загрузку</button>`);
  }
}
async function applyTransportSettings(form,data){
  if(transportLocked())return;
  if(!state.transport?.can_change)throw new Error(state.transport?.locked_reason||'Настройка задана при запуске приложения.');
  const settings={...state.transport.settings,policy:String(data.get('policy')||'')};
  if(!['https_only','legacy'].includes(settings.policy))throw new Error('Выберите способ соединения.');
  if(settings.policy==='https_only'&&!state.transport.https_supported)throw new Error('В этой сборке режим "Через веб" недоступен.');
  for(const key of['bootstraps','relays','mailbox_keepers'])settings[key]=String(data.get(key)||'').split(/\r?\n/).map(line=>line.trim()).filter(Boolean);
  await applyTransport(settings,$('fieldset',form));
}
async function applyTransport(settings,fields=null){
  const nextGeneration=(Number(state.runtime?.generation)||0)+1;
  saveDraft();state.transportBusy=true;state.transportEpoch++;state.transportRequest++;
  if(fields)fields.disabled=true;refreshConnectionUi();
  try{
    const view=await invoke('set_transport_settings',{settings});
    state.transport=view;state.runtime=view.runtime;state.transportRequest++;
    state.transportMinGeneration=nextGeneration;state.status=null;state.booting=true;state.error='';state.transportWaiting=true;
  }finally{
    state.transportEpoch++;state.transportBusy=false;
    if(fields?.isConnected)fields.disabled=state.transportWaiting||!state.transport?.can_change;
    refreshConnectionUi();
  }
  if(transportSheetVisible())renderTransportSheet();
  await waitForTransport();
}
async function retryTransport(){
  if(transportLocked())return;
  const nextGeneration=(Number(state.runtime?.generation)||0)+1;
  saveDraft();state.transportBusy=true;state.transportEpoch++;refreshConnectionUi();
  try{
    await invoke('retry_transport');
    state.transportMinGeneration=nextGeneration;state.status=null;state.booting=true;state.error='';state.transportWaiting=true;
  }finally{state.transportEpoch++;state.transportBusy=false;refreshConnectionUi();}
  await waitForTransport();
}
function contactSheet(){
  showSheet('Новый контакт',`<p>Попросите человека открыть в ME55 раздел "Профиль" и прислать вам его контактный код. Код начинается с 12D3KooW.</p><form id="contact-form"><label class="field">Имя<input name="alias" maxlength="60" placeholder="Как зовут человека" autofocus autocomplete="off"></label><label class="field">Контактный ID<input name="peer" maxlength="180" required spellcheck="false" autocomplete="off" placeholder="12D3KooW…"></label><p class="form-error" role="alert"></p><button class="primary wide" type="submit">Добавить контакт</button></form>`);
}
function groupSheet(){
  if(state.groupRequest?.seen)state.groupRequest=null;
  showSheet('Новая группа',`<p>Название и участники - всё, что нужно для начала.</p><form id="group-form"><label class="field">Название группы<input name="name" maxlength="80" required autofocus placeholder="Например, наши выходные"></label>${state.contacts.map(c=>`<label class="member-choice">${avatar(c)}<span>${esc(c.name)}</span><input type="checkbox" name="member" value="${esc(c.id)}" aria-label="Добавить ${esc(c.name)}"></label>`).join('')}<p class="form-error" role="alert"></p><button class="primary wide" type="submit">Создать группу</button></form>`);
}
// The same name with another key: say so before saving, let the user insist.
async function saveContact(form,peer,alias){
  const twin=namesake(peer,alias),insisted=form.dataset.twin===peer+' '+alias;
  if(twin&&!insisted){
    form.dataset.twin=peer+' '+alias;
    throw new Error(`У вас уже есть "${twin.name}" с другим ключом. Возможно, человек сменил телефон, а возможно, это кто-то другой. Уточните у него по другому каналу. Чтобы всё равно сохранить, нажмите кнопку ещё раз.`);
  }
  await invoke('add_contact',{peerId:peer,alias});await sync();
}
function chatInfo(){
  const c=currentChat();if(!c)return;
  showSheet(c.name,`<div class="id-code">${esc(c.id)}</div><button class="secondary wide" data-copy="${esc(c.id)}">${icon('copy')}Скопировать ID</button>${c.group?`<div class="detail-row"><span>Участников</span><strong>${c.member_count}</strong></div><p class="explanation">Изменять состав может создатель группы.</p>${c.is_founder?`<form id="member-form"><label class="field">ID участника<input name="peer" required spellcheck="false" placeholder="12D3KooW…"></label><p class="form-error" role="alert"></p><div class="form-footer"><button type="submit" class="secondary" name="operation" value="remove">Удалить</button><button type="submit" class="primary" name="operation" value="add">Добавить</button></div></form>`:''}<button class="secondary wide destructive" data-action="leave-group">Покинуть группу</button>`:`<form id="rename-form"><label class="field">Имя контакта<input name="alias" maxlength="60" required autocomplete="off" value="${esc(c.alias||'')}"></label><p class="form-error" role="alert"></p><button class="secondary wide" type="submit">Сохранить имя</button></form><div class="detail-row"><span>Ключ</span><strong>${verificationLabels[verificationOf(c)]}</strong></div><button type="button" class="secondary wide" data-safety="${esc(c.id)}">${icon('lock')}Сверить ключ</button>${voiceAloudToggle(c)}${c.format_withdrawn?'<p class="explanation" id="format-withdrawn">Собеседник вернулся на старую версию ME55 или старый формат. Содержание сообщений защищено как раньше, но серверам снова лучше виден их размер. Если это неожиданно, спросите его по другому каналу.</p>':''}<p class="explanation">Удаление контакта уберёт его и локальную историю этого разговора.</p><button class="secondary wide destructive" data-action="confirm-delete">Удалить контакт</button>`}`);
}
function showQr(){
  if(!state.peer){toast('Контактный ID ещё загружается.');return;}
  showSheet('Ваш контактный код',`<div class="qr-plate large"><canvas id="profile-qr" width="480" height="480" role="img" aria-label="QR вашего контактного ID"></canvas></div><div class="id-code">${esc(state.peer)}</div><button class="primary wide" data-copy="${esc(state.peer)}">${icon('copy')}Скопировать ID</button>`);
  drawQr($('#profile-qr'));
}
function drawQr(canvas){
  if(!canvas||!state.peer)return;
  const qr=qrcode(0,'M');qr.addData(state.peer);qr.make();
  const ctx=canvas.getContext('2d'),n=qr.getModuleCount(),cell=Math.floor(canvas.width/(n+8)),offset=Math.floor((canvas.width-cell*n)/2);
  ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.fillStyle='#000';
  for(let r=0;r<n;r++)for(let c=0;c<n;c++)if(qr.isDark(r,c))ctx.fillRect(offset+c*cell,offset+r*cell,cell,cell);
}
async function copyText(value){try{await navigator.clipboard.writeText(value);toast('Скопировано');}catch{showSheet('Скопировать ID',`<p>Выделите и скопируйте ID вручную.</p><div class="id-code" tabindex="0">${esc(value)}</div>`);}}
async function sendMessage(){
  const chat=currentChat(),input=$('#message-input');if(!chat||!input||state.pending.has(chat.key))return;
  const content=input.value.trim();if(!content)return;
  // The same text repeated after a lost answer keeps its number, and the node
  // stores it only once.
  const key=chat.key;let request=state.textRequests.get(key);
  if(request?.content!==content){
    request={content,id:requestNumber(),before:Math.max(state.ownUpTo.get(key)||0,state.histories.get(key)?.rows.at(-1)?.id||0)};
    state.textRequests.set(key,request);
  }
  state.drafts.set(key,input.value);state.pending.add(key);state.sendErrors.delete(key);updateSendButton();renderMessages();
  try{
    const id=await invoke(chat.group?'send_group_message':'send_message',{...(chat.group?{groupId:chat.id}:{recipient:chat.id}),content,requestId:request.id});
    if(chat.group){const rows=await invoke('get_group_messages',{groupId:chat.id});if(!settleText(key,rows)&&state.textRequests.get(key)===request)throw new Error('Локальное сохранение не подтверждено. Проверьте переписку перед повторной отправкой.');}
    if(id)state.ownUpTo.set(key,Math.max(state.ownUpTo.get(key)||0,id));
    textSent(key,request);
    await sync();
  }catch(e){if(state.textRequests.get(key)===request)state.sendErrors.set(key,'Текст сохранён в поле ввода. '+humanError(e));}
  finally{state.pending.delete(key);if(state.selected===key){updateSendButton();renderMessages(true);}}
}
function textSent(key,request){
  const {content}=request,input=$('#message-input');
  if(state.textRequests.get(key)===request)state.textRequests.delete(key);
  if(state.drafts.get(key)?.trim()===content)state.drafts.delete(key);
  if(state.selected===key&&input?.value.trim()===content){input.value='';input.style.height='';}
}
/** The history shows a text whose answer was lost: it is sent, and the same words again are a new message. */
function settleText(key,rows){
  const request=state.textRequests.get(key),row=request&&rows.find(m=>m.id>request.before&&m.is_own&&m.content===request.content);
  if(!row)return false;
  state.ownUpTo.set(key,Math.max(state.ownUpTo.get(key)||0,row.id));state.sendErrors.delete(key);
  textSent(key,request);updateSendButton();return true;
}
function groupOf(request){return state.groups.find(g=>!request.previous.has(g.id)&&g.name===request.name&&g.is_founder);}
/** Once the group was in the list, its request is over as soon as it leaves the list. */
function settleGroup(){
  const request=state.groupRequest;if(!request)return;
  if(groupOf(request))request.seen=true;else if(request.seen)state.groupRequest=null;
}
function updateSendButton(){const b=$('.send-button');if(b)b.disabled=!$('#message-input')?.value.trim()||state.pending.has(state.selected);}
function requestNumber(){return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');}
async function submitForm(form,submitter){
  const data=new FormData(form),error=$('.form-error',form),submit=submitter||$('[type=submit]',form);
  if(form.dataset.pending)return;form.dataset.pending='true';if(submit)submit.disabled=true;if(error)error.textContent='';
  try{
    if(form.id==='transport-form'){
      await applyTransportSettings(form,data);
    }else if(form.id==='contact-form'){
      const peer=String(data.get('peer')).trim();if(peer===state.peer)throw new Error('Это ваш ID. Укажите ID собеседника.');
      await saveContact(form,peer,String(data.get('alias')||'').trim());closeSheet();state.section='contacts';await openChat(keyFor(false,peer));
    }else if(form.id==='group-form'){
      const name=String(data.get('name')).trim();if(!name)throw new Error('Дайте группе название.');const members=data.getAll('member'),wanted=JSON.stringify([name,members]);
      // A request without an answer may still create the group. The same request
      // repeated keeps its number, and the node makes the group only once.
      // The node forgets the numbers when it restarts, the list of groups does not.
      if(state.groupRequest?.wanted===wanted)await sync();
      if(state.groupRequest?.wanted!==wanted)state.groupRequest={wanted,name,id:requestNumber(),previous:new Set(state.groups.map(g=>g.id))};
      const request=state.groupRequest;
      if(!groupOf(request)){await invoke('create_group',{name,members,requestId:request.id});await sync();}
      const created=groupOf(request);
      // Made and already left: a number that did its work must not block the next group.
      if(!created){state.groupRequest=null;throw new Error('Создание группы не подтверждено. Проверьте список групп.');}
      state.groupRequest=null;closeSheet();state.section='groups';await openChat(created.key);
    }else if(form.id==='member-form'){
      const c=currentChat(),operation=submitter?.value||'add',count=c.member_count;
      await invoke(operation==='add'?'add_group_member':'remove_group_member',{groupId:c.id,peerId:String(data.get('peer')).trim()});await sync();
      if(chatByKey(c.key)?.member_count===count)throw new Error('Состав не изменился. Проверьте ID и права создателя.');chatInfo();toast('Состав группы обновлён');
    }else if(form.id==='rename-form'){
      const c=currentChat(),alias=String(data.get('alias')||'').trim();if(!alias)throw new Error('Введите имя.');
      await saveContact(form,c.id,alias);closeSheet();saveDraft();renderConversation();toast('Имя сохранено');
    }else if(form.id==='profile-form'){
      await saveDisplayName(data.get('name'));
    }else if(form.id==='conversation-search-form'){
      state.searchConversation=String(data.get('query')||'').trim();closeSheet();renderMessages(true);
    }
  }catch(e){if(error?.isConnected)error.textContent=humanError(e);else toast(humanError(e));}
  finally{delete form.dataset.pending;if(submit?.isConnected)submit.disabled=false;}
}
async function action(name,element=null){
  if(name==='retry-message'||name==='prepare-resend'){await retryMessage(element?.dataset.historyId,name==='prepare-resend');return;}
  if(name==='retry-voice'){await retryVoice(element?.dataset.voiceKey);return;}
  if(name==='transport-settings'){await openTransportSettings();return;}
  if(name==='retry-transport'){await retryTransport();return;}
  if(name==='back'){saveDraft();state.viewGeneration++;state.detail=false;app.classList.remove('detail');if(state.section==='profile')$(`[data-pane="${state.settingsPane}"]`)?.focus();return;}
  if(name==='close-sheet'){closeSheet();return;}
  if(name==='add-contact'){contactSheet();return;}
  if(name==='create-group'){groupSheet();return;}
  if(name==='chat-info'){chatInfo();return;}
  if(name==='my-qr'){showQr();return;}
  if(Object.hasOwn(settingsActions,name)){await settingsActions[name](element);return;}
  if(name==='refresh'){
    const connectionOpen=$('#sheet').open&&$('#sheet-title')?.textContent==='Подключение';
    await sync();
    if(connectionOpen&&$('#sheet').open&&$('#sheet-title')?.textContent==='Подключение'){await action('connection');$('[data-action=refresh]',$('#sheet'))?.focus();}
    return;
  }
  if(name==='reload-history'){await loadThread(state.selected);return;}
  if(name==='older'){await loadThread(state.selected,true);return;}
  if(name==='open-list-search'||name==='close-list-search'){
    state.searchOpen=name==='open-list-search';if(!state.searchOpen)state.query='';renderInbox();(state.searchOpen?$('#compact-search-input'):$('[data-action=open-list-search]'))?.focus();return;
  }
  if(name==='motion'){state.reduced=!state.reduced;preferences.set('motion',state.reduced?'reduced':'system');document.body.classList.toggle('reduced-motion',state.reduced);renderProfile();$('[data-action=motion]')?.focus();return;}
  if(name==='export-theme'){exportTheme();return;}
  if(name==='import-theme'){$('#theme-file')?.click();return;}
  if(name==='apply-theme'){if(!state.pendingTheme){toast('Сначала выберите файл темы.');return;}applyCustomTheme(state.pendingTheme);closeSheet();toast('Оформление применено');$('[data-action="import-theme"]')?.focus();return;}
  if(name==='search-conversation'){showSheet('Поиск в переписке',`<form id="conversation-search-form"><label class="field">Текст сообщения<input name="query" autofocus value="${esc(state.searchConversation)}"></label><p class="explanation">Поиск среди загруженных сообщений. Очистите поле, чтобы показать всё.</p><button class="primary wide" type="submit">Найти</button></form>`);return;}
  if(name==='delivery-info'){showSheet('Статусы сообщений',`<p>"В очереди" и "Ожидает подтверждения" описывают работу отправителя. "Получено устройством" означает, что устройство собеседника подтвердило запись сообщения. Это не отметка о прочтении.</p><p>Если подтверждения нет, сообщение всё равно могло быть получено. При ошибке можно повторить попытку; когда нужна новая отправка, верните исходный текст в поле ввода и отправьте его сами.</p><p>У голосовых статус есть и в группах. "Ждём собеседника": ещё не известно, поддерживает ли его версия ME55 голосовые. "Передано 3 из 11": часть записи уже ушла. "В хранилище": запись целиком у хранителя, но устройство собеседника её ещё не подтвердило. "Доставлено": она сохранена на его устройстве. О прослушивании ME55 не сообщает.</p><p class="explanation">Для текста в группах и старых записей без данных очереди показывается только "Сохранено на устройстве".</p>`);return;}
  if(name==='connection'){showSheet('Подключение',`<div class="detail-row"><span>Состояние</span><strong>${esc(connectionText())}</strong></div>${transportDetails()}<div class="detail-row"><span>Активных соединений</span><strong>${state.status?.connected_peers??'нет данных'}</strong></div><p class="explanation">Соединение с сетью не означает, что собеседник сейчас онлайн или получил сообщение.</p>${state.status?.platform==='android'?'<p class="explanation">Android может ограничивать работу в фоне. Откройте приложение, чтобы проверить связь и новые сообщения.</p>':''}<button class="secondary wide" data-action="refresh">Обновить состояние</button><button class="secondary wide" data-action="transport-settings">Способ соединения</button>`);return;}
  if(name==='confirm-delete'){showSheet('Удалить контакт?',`<p>Контакт и локальная история этого разговора будут удалены с устройства.</p><p>Удаление не отменяет отправку: сообщения, оставшиеся в очереди или у хранителя, ещё могут быть доставлены собеседнику.</p><div class="form-footer"><button class="secondary" data-action="close-sheet">Отмена</button><button class="primary destructive" data-action="delete-contact">Удалить</button></div>`);return;}
  if(name==='delete-contact'){const c=currentChat();await invoke('delete_contact',{peerId:c.id});if(voiceAloud(c.id))window.ME55Background.setVoiceAloud(c.id,false);state.histories.delete(c.key);state.drafts.delete(c.key);state.selected=null;state.detail=false;state.viewGeneration++;closeSheet();await sync();renderAll();return;}
  if(name==='leave-group'){const c=currentChat();await invoke('leave_group',{groupId:c.id});await sync();if(chatByKey(c.key))throw new Error('Выход не подтверждён. Проверьте состояние группы.');closeSheet();renderAll();}
}
document.addEventListener('click',e=>{
  const el=e.target.closest('button');if(!el||el.disabled)return;
  if(el.dataset.chat){const key=el.dataset.chat;void openChat(key).catch(error=>{if(state.selected===key){state.historyError=humanError(error);renderMessages();}});return;}
  if(el.dataset.section){setSection(el.dataset.section);return;}
  if(el.dataset.filter){state.filter=el.dataset.filter;renderInbox();return;}
  if(el.dataset.theme){setTheme(el.dataset.theme);return;}
  if(el.dataset.pane){openSettings(el.dataset.pane);return;}
  if(el.dataset.safety){void openSafety(el.dataset.safety);return;}
  if(el.dataset.policy){void choosePolicy(el.dataset.policy).catch(error=>toast(humanError(error)));return;}
  if(el.dataset.copy){void copyText(el.dataset.copy);return;}
  if(el.dataset.action)void action(el.dataset.action,el).catch(error=>toast(humanError(error)));
});
document.addEventListener('submit',e=>{
  if(e.target.id==='composer'){e.preventDefault();void sendMessage();}
  else if(['contact-form','group-form','member-form','rename-form','profile-form','conversation-search-form','transport-form'].includes(e.target.id)){e.preventDefault();void submitForm(e.target,e.submitter);}
});
document.addEventListener('input',e=>{
  if(e.target.id==='message-input'){state.drafts.set(state.selected,e.target.value);e.target.style.height='auto';e.target.style.height=Math.min(150,e.target.scrollHeight)+'px';updateSendButton();}
  if(['list-search','compact-search-input'].includes(e.target.id)){state.query=e.target.value;renderRows();}
});
document.addEventListener('keydown',e=>{
  if(e.target.id==='message-input'&&e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();void sendMessage();}
  if(e.key==='Escape'&&state.searchOpen&&!$('#sheet').open)void action('close-list-search');
});
$('#sheet').addEventListener('close',()=>{state.pendingTheme=null;if(returnFocus?.isConnected)returnFocus.focus();});
document.addEventListener('change',event=>{const input=event.target;if(!input||input.id!=='theme-file')return;const file=input.files&&input.files[0];input.value='';if(file)readThemeFile(file);});
$('#sheet').addEventListener('click',e=>{if(e.target===$('#sheet')){const r=$('#sheet').getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)closeSheet();}});
window.addEventListener('popstate',()=>{saveDraft();state.viewGeneration++;state.detail=false;app.classList.remove('detail');});
window.addEventListener('focus',()=>void sync());
document.addEventListener('visibilitychange',()=>{if(!document.hidden)void sync();});
window.addEventListener('pagehide',()=>{unlisteners.splice(0).forEach(fn=>fn());clearInterval(poll);});
bootAppearance();document.body.classList.toggle('reduced-motion',state.reduced);renderAll();
async function init(){
  // Subscribe BEFORE snapshot; polling and focus recover missed push events.
  try{if(window.__TAURI__?.event?.listen)for(const event of['dm-received','group-msg-received'])unlisteners.push(await window.__TAURI__.event.listen(event,message=>{notifyIncoming(event,message?.payload);void sync();}));}catch{/* Snapshot remains usable without push. */}
  await sync();
}
// Only while the window is not in front, at most one per chat in a few seconds.
// The message text is never passed on, the sender's name only if allowed.
function notifyIncoming(event,payload){
  if(!state.appInfo?.notifications||preferences.get('notify','on')!=='on'||!document.hidden&&document.hasFocus?.())return;
  const group=event==='group-msg-received',id=String((group?payload?.group_id:payload)||''),key=keyFor(group,id),now=Date.now();
  if(now-(state.notified.get(key)||0)<5000)return;
  state.notified.set(key,now);
  const sender=preferences.get('notifyName','off')!=='on'?null:group?chatByKey(key)?.name||null:personName(id);
  invoke('notify_message',{sender,group}).catch(()=>{/* Windows may have notifications off; the chat list still shows the message. */});
}
const poll=setInterval(()=>{if(!document.hidden&&(!$('#sheet').open||transportSheetVisible()))void sync();},10000);
void init();
document.head?.append(Object.assign(document.createElement('script'),{src:'voice.js',onload:()=>window.ME55VoiceUI?.mount({state,invoke,currentChat,chatByKey,sync,toast,icon,preferences,voiceStatus})}));
