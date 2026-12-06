'use strict';
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
// Official VK SVGs are bundled locally; viewBoxes and outline geometry stay intact.
const icon = (name, extra='') => (ME55_ICONS[name] || ME55_ICONS.info).replace('class="vk-icon"', `class="vk-icon ${extra}"`);
const state = { world:'lumen', device:'desktop', section:'chats', selected:'mira', detail:false, filter:'all', query:'', searchOpen:false, scenario:'online', profileName:'Алекс', drafts:{}, contactMode:'id', reducedMotion:false };
const people = [
  {id:'mira',name:'Мира Волкова',short:'Мира',initials:'МВ',color:'a',preview:'Тогда встречаемся у воды. Нашла тихое место у старого причала, там почти никого нет.',time:'13:42',unread:2,pinned:true},
  {id:'danya',name:'Даня',short:'Даня',initials:'Д',color:'b',preview:'Завтра покажу, что получилось. Кажется, мы наконец нашли тот самый простой вариант.',time:'12:08',unread:0},
  {id:'leya',name:'Лея',short:'Лея',initials:'Л',color:'c',preview:'Это место теперь в моём списке. Давай выберемся туда в выходные, пока ещё тепло.',time:'Вчера',unread:0},
  {id:'sasha',name:'Саша',short:'Саша',initials:'С',color:'d',preview:'Спасибо за вечер! Давно так спокойно не разговаривали. Надо повторить на следующей неделе.',time:'Пт',unread:0},
];
const groups = [
  {id:'thursday',name:'Тихий четверг',short:'Тихий четверг',group:true,members:['mira','danya','leya'],preview:'Лея: я возьму чай',time:'13:21',unread:3,pinned:true},
  {id:'weekend',name:'За город',short:'За город',group:true,members:['danya','sasha'],preview:'Даня: выезжаем в девять?',time:'Вчера',unread:0},
];
let nextId=20;
const message = (text, mine, time, status='', author='') => ({id:++nextId,text,mine,time,status,author});
const history = {
  mira:[message('Нашла тихое место у воды. Кажется, тебе понравится.',false,'13:38'),message('Звучит как хороший план на вечер.',true,'13:39','network'),message('Без планов. Просто чай и немного воздуха.',false,'13:40'),message('Тогда встречаемся у воды',false,'13:42'),message('Буду к семи. Возьму что-нибудь вкусное.',true,'13:42','network')],
  danya:[message('Помнишь тот маленький проект?',false,'12:06'),message('Конечно. Как он?',true,'12:07','network'),message('Завтра покажу, что получилось',false,'12:08')],
  leya:[message('Был там вчера. Очень тихо, даже в выходные.',true,'18:30','network'),message('Это место теперь в моём списке',false,'18:31')],
  sasha:[message('Спасибо за вечер!',false,'22:10'),message('Повторим на следующей неделе.',true,'22:11','network')],
  thursday:[message('В четверг оставим вечер свободным?',false,'13:10','','Мира'),message('Я за. Давайте без большого плана.',true,'13:12','network'),message('Встретимся у старого причала.',false,'13:18','','Даня'),message('Я возьму чай',false,'13:21','','Лея')],
  weekend:[message('Как насчёт маленького путешествия?',false,'18:20','','Саша'),message('Выезжаем в девять?',false,'18:23','','Даня')],
};
const profileId='me55:demo:alex-3921';
const captions={lumen:'Lumen · светлая тема',orbit:'Orbit · тёмная тема, физическая глубина'};
const statuses={stored:['clock','Сохранено на устройстве'],queued:['clock','В очереди на устройстве'],sending:['clock','Передача…'],network:['send','Передано в сеть'],failed:['alert','Не отправлено']};
const connectionCopy={online:'Соединение доступно',offline:'Нет подключения',error:'Сбой отправки',background:'Фоновая работа ограничена'};
const sections={chats:'Чаты',groups:'Группы',contacts:'Контакты',profile:'Профиль'};
const app=$('#app');
let toastTimer;
let returnFocus;
let chatSearch='';
function findChat(id){return [...people,...groups].find(item=>item.id===id);}
function avatar(item){return `<div class="avatar ${item.group?'group':item.color||'d'}" aria-hidden="true"><span>${item.group?icon('groups'):esc(item.initials)}</span></div>`;}
function button(name,action,label,extra=''){return `<button class="icon-button ${extra}" data-action="${action}" aria-label="${esc(label)}" title="${esc(label)}">${icon(name)}</button>`;}
function isNarrow(){return app.clientWidth<=650;}
function toast(text){clearTimeout(toastTimer);$('#toast').textContent=text;$('#toast').classList.add('visible');toastTimer=setTimeout(()=>$('#toast').classList.remove('visible'),3600);}
function saveDraft(){const input=$('#message-input');if(input&&state.selected)state.drafts[state.selected]=input.value;}
function renderNavigation(){
  $('#navigation').innerHTML=`<div class="brand-mark" aria-hidden="true">m55</div>${Object.entries(sections).map(([id,name])=>`<button class="nav-item ${id==='profile'?'nav-profile':''} ${state.section===id?'active':''}" data-section="${id}" aria-label="${name}" ${state.section===id?'aria-current="page"':''}>${icon(id)}<span>${name}</span></button>`).join('')}`;
}
function listItems(){
  let items=state.section==='groups'?groups:state.section==='contacts'?people:[people[0],groups[0],...people.slice(1),...groups.slice(1)];
  items=items.filter(Boolean);
  if(state.filter==='unread'&&state.section==='chats')items=items.filter(item=>item.unread>0);
  if(state.query.trim()){const q=state.query.toLocaleLowerCase();items=items.filter(item=>`${item.name} ${item.preview}`.toLocaleLowerCase().includes(q));}
  return items;
}
function renderRows(){
  const target=$('#chat-list');if(!target)return;
  const items=listItems();
  if(!items.length){target.innerHTML=`<div class="empty-list"><strong>${state.query?'Никого не нашли':'Вы всё прочитали'}</strong><p>${state.query?'Попробуйте другое имя или добавьте новый контакт.':'Новые сообщения появятся здесь.'}</p><button class="secondary" data-action="${state.query?'add-contact':'all-filter'}">${state.query?'Добавить контакт':'Все чаты'}</button></div>`;return;}
  target.innerHTML=items.map((item,index)=>`${state.section==='chats'&&!state.query&&state.filter==='all'&&(index===0||index===2)?`<p class="list-section">${index===0?'Рядом':'Все разговоры'}</p>`:''}<button class="chat-row ${state.selected===item.id?'selected':''}" data-chat="${esc(item.id)}" aria-label="${esc(item.name)}${item.unread?`, ${item.unread} непрочитанных`:''}" title="${esc(item.name)}" ${state.selected===item.id?'aria-current="true"':''}><span class="row-identity"><span class="compact-name" aria-hidden="true">${esc(item.short)}</span><span class="row-avatar">${avatar(item)}${item.unread&&state.section!=='contacts'?`<b class="unread" aria-hidden="true">${item.unread}</b>`:''}</span><time class="compact-time" aria-hidden="true">${state.section==='contacts'?'':esc(item.time)}</time></span><span class="row-text"><span class="row-top"><strong>${esc(state.section==='contacts'?item.name:item.short)}</strong>${item.pinned?icon('pin','pin-mini'):''}<time>${state.section==='contacts'?'':esc(item.time)}</time></span><span class="row-bottom"><p>${esc(state.section==='contacts'?'Нажмите, чтобы написать':item.preview)}</p></span></span></button>`).join('');
}
function connectionButton(){return `<button class="connection-button" data-action="connection"><i class="status-dot ${state.scenario==='online'?'':state.scenario==='error'?'error':'warn'}"></i>${connectionCopy[state.scenario]}${icon('arrow')}</button>`;}
function renderInbox(){
  const count=state.section==='groups'?groups.length:state.section==='contacts'?people.length:people.length+groups.length;
  $('#inbox').classList.toggle('compact-chats',state.section==='chats');
  const compactHeader=state.section==='chats'?`<header class="compact-toolbar ${state.searchOpen?'search-open':''}"><div class="compact-tools" ${state.searchOpen?'inert':''}><h1>Чаты</h1><button class="compact-control all-control ${state.filter==='all'?'active':''}" data-filter="all" aria-pressed="${state.filter==='all'}">Все</button><button class="compact-control ${state.filter==='unread'?'active':''}" data-filter="unread" aria-label="Непрочитанные" title="Непрочитанные" aria-pressed="${state.filter==='unread'}">${icon('unread')}</button><button class="compact-control" data-action="add-contact" aria-label="Добавить контакт" title="Добавить контакт">${icon('plus')}</button><button class="compact-control" data-action="open-list-search" aria-label="Найти разговор" title="Найти разговор" aria-expanded="false">${icon('search')}</button></div><div class="compact-search" ${state.searchOpen?'':'inert'}><button class="compact-control" data-action="close-list-search" aria-label="Закрыть поиск">${icon('back')}</button><label class="sr-only" for="compact-search-input">Найти разговор</label><input id="compact-search-input" type="search" placeholder="Найти разговор…" autocomplete="off" value="${esc(state.query)}"></div></header>`:'';
  $('#inbox').innerHTML=`${compactHeader}<header class="inbox-heading"><h1>${sections[state.section]}</h1>${state.section!=='profile'?`<span class="count">${count}</span>${button('plus',state.section==='groups'?'create-group':'add-contact',state.section==='groups'?'Создать группу':'Добавить контакт')}`:''}</header>${state.section==='profile'?`<div class="profile-aside"><h2>Ваше пространство.</h2><p>Имя, контактный код и настройки этого устройства.</p><button class="primary wide" data-action="profile-open">Открыть профиль${icon('arrow')}</button></div>`:`<label class="search-wrap">${icon('search')}<input id="list-search" type="search" placeholder="${state.section==='contacts'?'Найти человека':'Найти разговор'}" aria-label="Поиск в списке" value="${esc(state.query)}" autocomplete="off"></label>${state.section==='chats'?`<div class="filters" role="group" aria-label="Фильтр чатов"><button class="filter ${state.filter==='all'?'active':''}" data-filter="all" aria-pressed="${state.filter==='all'}">Все</button><button class="filter ${state.filter==='unread'?'active':''}" data-filter="unread" aria-pressed="${state.filter==='unread'}">Непрочитанные</button></div>`:''}<div class="chat-list" id="chat-list"></div>`}<div class="inbox-foot">${connectionButton()}</div>`;
  renderRows();
}
function banner(){
  if(state.scenario==='online')return '';
  const copy={offline:['offline','Нет сети.','Сообщения останутся на устройстве.'],error:['alert','Не получилось отправить.','Повторите попытку, когда связь вернётся.'],background:['moon','Android приостановил фон.','Откройте приложение для восстановления связи.']}[state.scenario];
  return `<div class="network-banner ${state.scenario==='error'?'error':''}" role="status">${icon(copy[0])}<span><strong>${copy[1]}</strong> ${copy[2]}</span><button data-action="connection">Подробнее</button></div>`;
}
function renderMessages(scroll=true){
  const container=$('#message-wrap');if(!container)return;
  const chat=findChat(state.selected);if(!chat)return;
  let messages=history[chat.id]||[];
  if(chatSearch)messages=messages.filter(m=>m.text.toLocaleLowerCase().includes(chatSearch.toLocaleLowerCase()));
  container.innerHTML=`<div class="privacy-note">${icon('lock')}Личная переписка · демонстрация интерфейса</div><p class="day-label">Сегодня, 26 октября</p>${messages.length?messages.map(m=>{
    const status=statuses[m.status];
    return `<article class="message ${m.mine?'mine':''}"><div class="message-author">${esc(m.mine?'Вы':m.author||chat.short)}</div><div class="bubble">${esc(m.text)}</div><div class="message-meta"><time>${esc(m.time)}</time>${m.mine&&status?`<button data-message-status="${m.id}" class="${m.status==='failed'?'failed':''}" aria-label="${esc(status[1])}. Подробнее">${icon(status[0])}<span>${esc(status[1])}</span></button>`:''}</div>${m.status==='failed'?`<button class="retry" data-retry="${m.id}">${icon('retry')}Повторить</button>`:''}</article>`;
  }).join(''):`<div class="empty-list">${chatSearch?'В переписке нет таких слов.':'Начните с простого «привет». Этот разговор пока пуст.'}</div>`}`;
  if(scroll){const scroller=$('.conversation-scroll');scroller.scrollTop=scroller.scrollHeight;}
}
function renderConversation(animate=false){
  const panel=$('#conversation');panel.classList.toggle('thread-enter',animate);
  if(animate)setTimeout(()=>panel.classList.remove('thread-enter'),260);
  if(state.section==='profile'){renderProfile();return;}
  const chat=findChat(state.selected);
  if(!chat){renderWelcome();return;}
  panel.innerHTML=`<header class="chat-header">${button('back','back','Назад к списку','back')}<button class="header-person" data-action="chat-info" aria-label="Информация: ${esc(chat.name)}">${avatar(chat)}<span><strong>${esc(chat.name)}</strong><small>${chat.group?`${chat.members.length+1} участника · демо`:`<i class="status-dot ${state.scenario==='online'?'':'warn'}"></i>${connectionCopy[state.scenario]}`}</small></span></button><div class="header-actions">${button('search','search-conversation','Поиск в переписке','desktop-action')}${button('info','chat-info','О разговоре')}</div></header>${banner()}<div class="conversation-scroll"><div class="message-wrap" id="message-wrap"></div></div><div class="composer-area"><form class="composer" id="composer"><label class="sr-only" for="message-input">Сообщение</label><textarea id="message-input" rows="1" maxlength="4000" placeholder="Написать сообщение…">${esc(state.drafts[state.selected]||'')}</textarea><button type="submit" class="send-button" aria-label="Отправить демо-сообщение" ${state.drafts[state.selected]?.trim()?'':'disabled'}>${icon('send')}</button></form><p class="composer-caption">Enter — отправить · Shift + Enter — новая строка</p></div>`;
  renderMessages();
}
function renderWelcome(){
  $('#conversation').innerHTML=`<div class="landing-content"><div class="orb-mark">${icon(state.section==='groups'?'groups':'chats')}</div><h2>${state.section==='groups'?'Соберите своих.':'Хороший разговор начинается с человека.'}</h2><p>${state.section==='groups'?'Небольшое пространство для общих планов и тех, кто рядом. Выберите группу слева или создайте свою.':'Выберите контакт в списке или обменяйтесь контактным кодом.'}</p><button class="primary" data-action="${state.section==='groups'?'create-group':'add-contact'}">${icon('plus')}${state.section==='groups'?'Создать группу':'Добавить контакт'}</button></div>`;
}
function renderProfile(){
  $('#conversation').innerHTML=`<header class="chat-header">${button('back','back','Назад','back')}<strong>Мой профиль</strong><div class="header-actions">${button('edit','edit-profile','Изменить имя')}</div></header><div class="profile-content"><div class="profile-top"><div class="avatar"><span>${esc(state.profileName[0]||'А')}</span></div><div><h2>${esc(state.profileName)}</h2><p>Ваше устройство · демо-профиль</p></div></div><div class="settings-list"><button class="setting" data-action="my-qr">${icon('qr')}<span><strong>Мой контактный код</strong><small>Показать QR или скопировать ID</small></span>${icon('arrow')}</button><button class="setting" data-action="connection">${icon('signal')}<span><strong>Подключение</strong><small>${connectionCopy[state.scenario]}</small></span>${icon('arrow')}</button><button class="setting" data-action="delivery-info">${icon('lock')}<span><strong>Приватность и отправка</strong><small>Что означают состояния сообщения</small></span>${icon('arrow')}</button><button class="setting" data-action="motion" aria-pressed="${state.reducedMotion}">${icon('motion')}<span><strong>Меньше движения</strong><small>${state.reducedMotion?'Включено в прототипе':matchMedia('(prefers-reduced-motion: reduce)').matches?'Включено в системе':'Следовать настройкам системы'}</small></span>${icon(state.reducedMotion?'check':'arrow')}</button></div><p class="profile-note">Это демонстрационный профиль. Изменения остаются только в открытой странице и сбросятся после обновления.</p></div>`;
}
function renderAll(animate=false){renderNavigation();renderInbox();app.classList.toggle('detail',state.detail);renderConversation(animate);}
function openChat(id){
  saveDraft();const chat=findChat(id);if(!chat)return;
  const entering=isNarrow()&&!state.detail;state.selected=id;state.detail=true;chat.unread=0;chatSearch='';
  if(entering)window.history.pushState({me55Detail:true},'',location.href);
  renderAll(true);
}
function setWorld(world){if(!captions[world])return;saveDraft();state.world=world;document.body.dataset.world=world;$$('[data-world-choice]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.worldChoice===world)));$('#direction-caption').textContent=captions[world];document.querySelector('meta[name="theme-color"]').content={lumen:'#eef0f5',orbit:'#071b17'}[world];renderConversation(true);}
function setSection(section){
  if(!sections[section])return;saveDraft();state.section=section;state.query='';state.filter='all';state.searchOpen=false;chatSearch='';
  state.detail=section==='profile';
  if(section==='groups')state.selected=groups[0]?.id||null;
  if(section==='contacts')state.selected=people[0]?.id||null;
  if(section==='chats'&&!state.selected)state.selected=people[0]?.id||null;
  renderAll(true);
}
function showSheet(title,html){
  if(!$('#sheet').open)returnFocus=document.activeElement;
  $('#sheet-content').innerHTML=`<header class="sheet-header"><h2 id="sheet-title">${esc(title)}</h2>${button('close','close-sheet','Закрыть')}</header><div class="sheet-body">${html}</div>`;
  if(!$('#sheet').open)$('#sheet').showModal();
  setTimeout(()=>{const input=$('[autofocus]',$('#sheet'));if(input)input.focus();},0);
}
function closeSheet(){if($('#sheet').open)$('#sheet').close();}
$('#sheet').addEventListener('close',()=>{if(returnFocus?.isConnected)returnFocus.focus();});
$('#sheet').addEventListener('click',event=>{if(event.target===$('#sheet')){const r=$('#sheet').getBoundingClientRect();if(event.clientX<r.left||event.clientX>r.right||event.clientY<r.top||event.clientY>r.bottom)closeSheet();}});
function addContactSheet(mode='id'){
  state.contactMode=mode;
  showSheet('Новый контакт',`<div class="sheet-tabs" role="group" aria-label="Способ добавления"><button data-contact-mode="id" class="${mode==='id'?'active':''}" aria-pressed="${mode==='id'}">По ID</button><button data-contact-mode="qr" class="${mode==='qr'?'active':''}" aria-pressed="${mode==='qr'}">QR-код</button></div>${mode==='qr'?`<p class="qr-caption">Обменяйтесь кодами при встрече.<br>Здесь можно попробовать демо-сканирование.</p><div class="qr-plate"><img src="assets/demo-qr.svg" alt="QR с демонстрационным ID me55:demo:nika-3921" width="180" height="180"></div><p class="qr-caption">Демо-контакт: Ника<br>Камера не включается, реальный контакт не добавляется.</p><button class="primary wide" data-action="demo-scan">${icon('qr')}Прочитать демо-код</button>`:`<p>Вставьте контактный ID. Для пробы используйте пример — настоящая сеть здесь не подключена.</p><form id="contact-form" novalidate><label class="field">Имя<input name="alias" maxlength="60" autocomplete="off" placeholder="Как зовут человека" autofocus></label><label class="field">Контактный ID<input name="peer" maxlength="180" spellcheck="false" autocomplete="off" placeholder="me55:demo:…"><small>В прототипе принимаются только демо-ID.</small></label><p class="form-error" id="contact-error" role="alert"></p><button type="button" class="secondary wide" data-action="contact-example">Подставить пример Ники</button><div class="form-footer"><button class="primary wide" type="submit">Добавить контакт</button></div></form>`}`);
}
function contactSubmit(form){
  const data=new FormData(form),name=String(data.get('alias')||'').trim(),peer=String(data.get('peer')||'').trim();
  const error=$('#contact-error');
  if(!name){error.textContent='Введите имя, чтобы находить человека в списке.';form.elements.alias.focus();return;}
  if(!/^me55:demo:[a-z0-9-]{3,64}$/.test(peer)){error.textContent='Нужен демо-ID вида me55:demo:nika-3921. Можно подставить пример ниже.';form.elements.peer.focus();return;}
  const duplicate=people.find(p=>p.peer===peer);
  if(duplicate){error.textContent='Этот контакт уже есть. Откройте его в списке контактов.';return;}
  const person={id:`contact-${++nextId}`,name,short:name,initials:name.split(/\s+/).slice(0,2).map(x=>x[0]).join('').toUpperCase(),color:'e',preview:'Начните разговор',time:'Сейчас',unread:0,peer};
  people.push(person);history[person.id]=[];closeSheet();state.section='contacts';state.query='';openChat(person.id);toast('Контакт добавлен в демо. Можно написать первое сообщение.');
}
function createGroupSheet(){
  showSheet('Новая группа',`<p>Название и участники — всё, что нужно для начала.</p><form id="group-form" novalidate><label class="field">Название группы<input name="name" maxlength="80" placeholder="Например, наши выходные" autofocus></label><div>${people.map(p=>`<label class="member-choice">${avatar(p)}<span>${esc(p.name)}</span><input type="checkbox" name="member" value="${esc(p.id)}" aria-label="Добавить ${esc(p.name)}"></label>`).join('')}</div><p class="form-error" id="group-error" role="alert"></p><div class="form-footer"><button class="primary" type="submit">Создать демо-группу</button></div></form>`);
}
function createGroupSubmit(form){
  const data=new FormData(form),name=String(data.get('name')||'').trim(),members=data.getAll('member');
  if(!name){$('#group-error').textContent='Дайте группе название.';form.elements.name.focus();return;}
  if(!members.length){$('#group-error').textContent='Выберите хотя бы одного участника.';return;}
  const group={id:`group-${++nextId}`,name,short:name,group:true,members,preview:'Группа создана в демо',time:'Сейчас',unread:0};groups.push(group);history[group.id]=[];closeSheet();state.section='groups';state.query='';openChat(group.id);toast('Демо-группа создана. Настоящие приглашения не отправлялись.');
}
function showDeliveryInfo(messageId){
  let selected;
  if(messageId)selected=Object.values(history).flat().find(m=>m.id===Number(messageId));
  showSheet('Что с сообщением',`${selected?`<p>Состояние выбранного сообщения: <strong>${esc(statuses[selected.status]?.[1]||'Получено')}</strong>.</p>`:'<p>Каждый статус отвечает на один вопрос: что уже произошло с сообщением.</p>'}<div class="state-example">${icon('clock')}<div><strong>Сохранено / в очереди</strong><p>Сообщение есть на вашем устройстве. Это ещё не доставка.</p></div></div><div class="state-example">${icon('send')}<div><strong>Передано в сеть</strong><p>Началась передача. Получение и сохранение у собеседника пока не подтверждены.</p></div></div><div class="state-example">${icon('alert')}<div><strong>Не отправлено</strong><p>Попытка не удалась. Текст остаётся в разговоре; его можно отправить повторно.</p></div></div><p class="explanation">В ME55 пока нет подтверждения сохранения сообщения у получателя. Поэтому этот прототип не показывает статусы «доставлено» и «прочитано». Все состояния на этой странице демонстрационные.</p>`);
}
function showConnection(){
  const online=state.scenario==='online';
  showSheet('Подключение',`<p>${online?'В этом сценарии соединение доступно. Статус связи не сообщает, прочитал ли человек сообщение.':state.scenario==='background'?'В этом сценарии Android остановил фоновую работу. Открытие приложения — явное действие для восстановления связи.':'Сообщения остаются в разговоре. После восстановления связи можно повторить попытку.'}</p><div class="detail-row"><span>Состояние</span><strong>${connectionCopy[state.scenario]}</strong></div><div class="detail-row"><span>Среда</span><strong>Демонстрация в браузере</strong></div><div class="detail-row"><span>Получение сообщения</span><strong>Без подтверждения получателя</strong></div><p class="explanation">В реальном ME55 восстановление relay и приём в фоне Android имеют ограничения. Переходы здесь моделируют интерфейс и не проверяют работу сети.</p>${online?'<button class="secondary wide" data-action="simulate-offline">Попробовать без сети</button>':`<button class="primary wide" data-action="restore-connection">${icon('retry')}${state.scenario==='background'?'Открыть приложение · демо':'Восстановить связь · демо'}</button>`}`);
}
function showChatInfo(){
  const chat=findChat(state.selected);if(!chat)return;
  const members=chat.group?chat.members.map(id=>findChat(id)).filter(Boolean):[];
  showSheet(chat.name,`${chat.group?`<div class="group-members">${members.map(avatar).join('')}</div><p>${members.length+1} участника, включая вас. Состав показан для демонстрации.</p>${members.map(p=>`<div class="member-choice">${avatar(p)}<span>${esc(p.name)}</span><small>Участник</small></div>`).join('')}<div class="detail-row"><span>Вы</span><strong>Создатель · демо</strong></div>`:`<div class="profile-top">${avatar(chat)}<div><h3>${esc(chat.name)}</h3><p>Демонстрационный контакт</p></div></div><div class="id-code">${esc(chat.peer||`me55:demo:${chat.id}-3921`)}</div><button class="secondary wide" data-copy="${esc(chat.peer||`me55:demo:${chat.id}-3921`)}">${icon('copy')}Скопировать демо-ID</button>`}<button class="setting" data-action="search-conversation">${icon('search')}<span><strong>Найти в переписке</strong><small>Поиск по тексту сообщений</small></span>${icon('arrow')}</button><button class="setting" data-action="delivery-info">${icon('lock')}<span><strong>Состояния отправки</strong><small>Что означает каждый статус</small></span>${icon('arrow')}</button>`);
}
function showAbout(){
  showSheet('Один интерфейс. Два света.',`<p>Lumen и Orbit — светлая и тёмная темы одного мессенджера. Расположение действий одинаковое; меняются материал и ощущение глубины.</p><div class="concept-description"><h3>Lumen</h3><p>Светлый фарфор, кобальтовый акцент и выпуклые кнопки с мягкими тенями. В мобильном списке все действия собраны в одну строку. Имя и время обрамляют аватар, а справа помещаются три строки сообщения.</p><button class="secondary" data-choose-close="lumen">Открыть Lumen</button></div><div class="concept-description"><h3>Orbit</h3><p>Очень тёмная сине-зелёная поверхность, как августовская листва вечером. Большое рассеянное пятно света мягко освещает фон. Кнопки, значки и аватары вдавлены в материал; нажатие немного углубляет их. В обеих темах — JetBrains Mono и иконки VK.</p><button class="secondary" data-choose-close="orbit">Открыть Orbit</button></div><h3>Попробуйте</h3><ol class="instructions"><li>Переключите тему и размер Android.</li><li>Нажмите поиск: он раскроется на всю верхнюю строку.</li><li>Откройте чат и напишите сообщение.</li><li>Выберите «Нет сети» или «Ошибка отправки».</li><li>Нажмите статус сообщения, затем восстановите связь.</li><li>Создайте группу и добавьте Нику через демо-QR.</li></ol><p class="explanation">Это автономный HTML-прототип. Никакие сообщения не уходят в сеть, все изменения сбрасываются после обновления. Фон Android, QR-сканирование и связь здесь моделируются.</p>`);
}
async function copyText(value){
  try{await navigator.clipboard.writeText(value);toast('Демо-ID скопирован.');}catch{showSheet('Скопировать ID',`<p>Выделите и скопируйте этот демонстрационный ID.</p><label class="field">ID<input value="${esc(value)}" readonly autofocus></label>`);$('#sheet input').select();}
}
function findMessage(id){for(const [chatId,messages] of Object.entries(history)){const m=messages.find(m=>m.id===Number(id));if(m)return{chatId,m};}return null;}
function updateAfterSend(chatId){if(state.selected===chatId&&state.section!=='profile')renderMessages();renderRows();}
function simulateTransmission(chatId,m){
  m.status=state.scenario==='offline'||state.scenario==='background'?'queued':'sending';updateAfterSend(chatId);
  if(m.status==='queued')return;
  const attempt=(m.attempt||0)+1;m.attempt=attempt;
  setTimeout(()=>{if(m.attempt!==attempt)return;m.status=state.scenario==='offline'||state.scenario==='background'?'queued':state.scenario==='error'?'failed':'network';updateAfterSend(chatId);},650);
}
function sendMessage(){
  const input=$('#message-input'),text=input?.value.trim();if(!text||!state.selected)return;
  const chat=findChat(state.selected);if(!chat)return;
  const now=new Date().toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit',timeZone:'Europe/Moscow'});
  const m=message(text,true,now,'stored');(history[chat.id]??=[]).push(m);chat.preview=`Вы: ${text}`;chat.time=now;
  input.value='';input.style.height='44px';state.drafts[chat.id]='';$('.send-button').disabled=true;simulateTransmission(chat.id,m);input.focus();
}
function setScenario(value){
  if(!connectionCopy[value])return;saveDraft();state.scenario=value;$('#scenario').value=value;
  if(value==='error'&&state.selected){const recent=[...(history[state.selected]||[])].reverse().find(m=>m.mine);if(recent){recent.status='failed';recent.attempt=(recent.attempt||0)+1;}}
  renderAll();
  if(value==='online'){for(const [chatId,messages]of Object.entries(history)){for(const m of messages){if(m.status==='queued')simulateTransmission(chatId,m);}}}
}
document.addEventListener('click',event=>{
  const target=event.target.closest('button');if(!target)return;
  if(target.dataset.worldChoice){setWorld(target.dataset.worldChoice);return;}
  if(target.dataset.chooseClose){closeSheet();setWorld(target.dataset.chooseClose);return;}
  if(target.dataset.device){saveDraft();state.device=target.dataset.device;$('#stage').classList.toggle('phone',state.device==='phone');$$('[data-device]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.device===state.device)));state.detail=false;app.classList.remove('detail');renderConversation();return;}
  if(target.dataset.section){setSection(target.dataset.section);return;}
  if(target.dataset.chat){openChat(target.dataset.chat);return;}
  if(target.dataset.filter){state.filter=target.dataset.filter;renderInbox();return;}
  if(target.dataset.contactMode){addContactSheet(target.dataset.contactMode);return;}
  if(target.dataset.messageStatus){showDeliveryInfo(target.dataset.messageStatus);return;}
  if(target.dataset.retry){const found=findMessage(target.dataset.retry);if(found){simulateTransmission(found.chatId,found.m);if(state.scenario==='error')toast('Демо-сбой ещё активен. Восстановите связь в сценарии сверху.');}return;}
  if(target.dataset.copy){copyText(target.dataset.copy);return;}
  const action=target.dataset.action;
  if(action==='open-list-search'){state.searchOpen=true;const toolbar=$('.compact-toolbar');toolbar.classList.add('search-open');target.setAttribute('aria-expanded','true');$('.compact-tools').inert=true;$('.compact-search').inert=false;$('#compact-search-input').focus();return;}
  if(action==='close-list-search'){closeListSearch();return;}
  if(action==='back'){saveDraft();if(window.history.state?.me55Detail){window.history.back();}else{state.detail=false;app.classList.remove('detail');}return;}
  if(action==='close-sheet'){closeSheet();return;}
  if(action==='add-contact'){addContactSheet();return;}
  if(action==='create-group'){createGroupSheet();return;}
  if(action==='all-filter'){state.filter='all';renderInbox();return;}
  if(action==='about'){showAbout();return;}
  if(action==='chat-info'){showChatInfo();return;}
  if(action==='delivery-info'){showDeliveryInfo();return;}
  if(action==='connection'){showConnection();return;}
  if(action==='restore-connection'){setScenario('online');closeSheet();toast('Демо-соединение восстановлено. Сообщения с ошибкой можно повторить.');return;}
  if(action==='simulate-offline'){setScenario('offline');closeSheet();return;}
  if(action==='profile-open'){state.detail=true;app.classList.add('detail');renderProfile();return;}
  if(action==='contact-example'){const form=$('#contact-form');form.elements.alias.value='Ника';form.elements.peer.value='me55:demo:nika-3921';$('#contact-error').textContent='';return;}
  if(action==='demo-scan'){addContactSheet('id');const form=$('#contact-form');form.elements.alias.value='Ника';form.elements.peer.value='me55:demo:nika-3921';toast('Демо-код прочитан. Проверьте имя и добавьте контакт.');return;}
  if(action==='my-qr'){showSheet('Ваш контактный код',`<div class="qr-plate"><img src="assets/profile-qr.svg" alt="QR демонстрационного профиля me55:demo:alex-3921" width="180" height="180"></div><p class="qr-caption">${esc(state.profileName)} · демонстрационный профиль</p><div class="id-code">${profileId}</div><button class="primary wide" data-copy="${profileId}">${icon('copy')}Скопировать демо-ID</button><p class="explanation">Этот QR содержит только демонстрационный ID. Он не открывает настоящий профиль ME55.</p>`);return;}
  if(action==='edit-profile'){showSheet('Ваше имя',`<form id="profile-form"><label class="field">Имя в прототипе<input name="name" maxlength="60" value="${esc(state.profileName)}" required autofocus></label><p class="form-error" id="profile-error" role="alert"></p><button class="primary wide" type="submit">Сохранить имя</button></form>`);return;}
  if(action==='motion'){state.reducedMotion=!state.reducedMotion;let style=$('#motion-override');if(!style){style=document.createElement('style');style.id='motion-override';document.head.append(style);}style.textContent=state.reducedMotion?'*,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}':'';renderProfile();return;}
  if(action==='search-conversation'){showSheet('Поиск в переписке',`<form id="chat-search-form"><label class="field">Слово или фраза<input name="query" value="${esc(chatSearch)}" placeholder="Например, чай" autofocus></label><div class="form-footer"><button class="secondary" type="button" data-action="clear-chat-search">Показать всё</button><button class="primary" type="submit">Найти</button></div></form>`);return;}
  if(action==='clear-chat-search'){chatSearch='';closeSheet();renderMessages();return;}
});
document.addEventListener('submit',event=>{
  const form=event.target;
  if(form.id==='composer'){event.preventDefault();sendMessage();}
  if(form.id==='contact-form'){event.preventDefault();contactSubmit(form);}
  if(form.id==='group-form'){event.preventDefault();createGroupSubmit(form);}
  if(form.id==='profile-form'){event.preventDefault();const name=form.elements.name.value.trim();if(!name){$('#profile-error').textContent='Введите имя.';return;}state.profileName=name;closeSheet();renderProfile();toast('Имя изменено в демо-профиле.');}
  if(form.id==='chat-search-form'){event.preventDefault();chatSearch=form.elements.query.value.trim();closeSheet();renderMessages();toast(chatSearch?'Показаны совпадения. Сбросить можно через поиск.':'Показана вся переписка.');}
});
document.addEventListener('input',event=>{
  if(event.target.id==='list-search'||event.target.id==='compact-search-input'){state.query=event.target.value;renderRows();}
  if(event.target.id==='message-input'){state.drafts[state.selected]=event.target.value;$('.send-button').disabled=!event.target.value.trim();event.target.style.height='44px';event.target.style.height=`${Math.min(event.target.scrollHeight,126)}px`;}
});
document.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&state.searchOpen&&!$('#sheet').open){event.preventDefault();closeListSearch();return;}
  if(event.target.id==='message-input'&&event.key==='Enter'&&!event.shiftKey&&!event.isComposing){event.preventDefault();sendMessage();}
});
function closeListSearch(){state.searchOpen=false;state.query='';$('.compact-toolbar')?.classList.remove('search-open');if($('.compact-tools'))$('.compact-tools').inert=false;if($('.compact-search'))$('.compact-search').inert=true;if($('#compact-search-input'))$('#compact-search-input').value='';renderRows();const trigger=$('[data-action=open-list-search]');trigger?.setAttribute('aria-expanded','false');trigger?.focus();}
$('#scenario').addEventListener('change',event=>setScenario(event.target.value));
window.addEventListener('popstate',()=>{saveDraft();state.detail=false;app.classList.remove('detail');});
$$('[data-device]').forEach(b=>b.innerHTML=icon(b.dataset.device==='phone'?'phone':'desktop'));
renderAll();
const initialOptions=new URLSearchParams(location.search);
if(initialOptions.get('theme')==='orbit')setWorld('orbit');
if(initialOptions.get('device')==='phone'){state.device='phone';$('#stage').classList.add('phone');$$('[data-device]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.device==='phone')));}
