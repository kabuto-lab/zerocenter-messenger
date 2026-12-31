'use strict';
const assert=require('node:assert/strict');
const {harness}=require('./ui_transport.cjs');

(async()=>{
  const h=await harness();
  const now=Math.floor(Date.now()/1000);
  const message={id:7,is_own:true,content:'original text',timestamp:now,expires_at:now+3600,
    delivery:{state:'failed',expires_at:now+3600,error_code:'retry_exhausted'}};
  h.context.message=message;
  let html=h.run('messageDelivery(message)');
  assert.match(html,/Получение не подтверждено/);
  assert.match(html,/data-action="retry-message"/);
  assert.doesNotMatch(html,/прочитано|Доставлено/);
  message.delivery.state='acknowledged';
  html=h.run('messageDelivery(message)');
  assert.match(html,/Получено устройством/);
  assert.match(html,/не отметка о прочтении/);
  assert.doesNotMatch(html,/data-action=/);
  assert.match(h.run('messageDelivery(message,true)'),/Сохранено на устройстве/);
  message.delivery={state:'failed',expires_at:now+3600,error_code:'pq_policy_requires_resend'};
  assert.match(h.run('messageDelivery(message)'),/data-action="prepare-resend"/);
  // The text queue repeats the same bytes, and the peer refused exactly those bytes.
  message.delivery={state:'failed',expires_at:now+3600,error_code:'invalid_content'};
  assert.match(h.run('messageDelivery(message)'),/Нужна новая отправка.*data-action="prepare-resend"/);
  assert.doesNotMatch(h.run('messageDelivery(message)'),/retry-message/);
  // A group roster is no reason for a text in a direct chat: its wording stays.
  message.delivery={state:'failed',expires_at:now+3600,error_code:'membership_changed'};
  assert.match(h.run('messageDelivery(message)'),/Получение не подтверждено.*data-action="retry-message"/);
  message.delivery.expires_at=now-1;
  assert.doesNotMatch(h.run('messageDelivery(message)'),/data-action=/);
  message.delivery={state:'<img onerror=x>',expires_at:now+3600,error_code:'<img onerror=x>'};
  assert.doesNotMatch(h.run('messageDelivery(message)'),/<img/);

  // Voice: the status comes from voice.delivery, never from the text queue.
  const voice=delivery=>{h.context.voiceMessage={id:8,is_own:true,expires_at:now+3600,delivery:{state:'acknowledged'},voice:{voice_id:'42',delivery:delivery&&{sent_parts:3,total_parts:11,delivered_to:0,recipients:1,error_code:null,...delivery}}};return group=>h.run(`messageDelivery(voiceMessage,${group})`);};
  for(const [value,text] of [['waiting_peer','Ждём собеседника'],['needs_update','Нужна новая версия у собеседника'],['sending','Передано 3 из 11'],['in_mailbox','В хранилище'],['acknowledged','Доставлено'],['failed','Ошибка отправки'],['expired','Срок отправки истёк'],['unknown','Сохранено на устройстве']]){
    html=voice({state:value})(false);
    assert.equal(/data-voice-status="">([^<]*)</.exec(html)[1],text);
    assert.equal(/data-action="retry-voice" data-voice-key="42"/.test(html),value==='failed');
    assert.doesNotMatch(html,/прочитано|retry-message|prepare-resend/i);
  }
  assert.match(voice({state:'acknowledged',recipients:3,delivered_to:3})(true),/Доставлено 3 из 3/);
  assert.match(voice({state:'failed',error_code:'pq_policy_requires_resend'})(true),/Нужна новая отправка.*data-voice-action="resend"/);
  html=voice({state:'failed',error_code:'invalid_content'})(false);
  assert.match(html,/Нужна новая отправка.*data-voice-action="resend"/);assert.doesNotMatch(html,/retry-voice/);
  html=voice({state:'failed',error_code:'membership_changed',recipients:3,delivered_to:2})(true);
  assert.equal(/data-voice-status="">([^<]*)</.exec(html)[1],'Доставлено 2 из 3 · получателя или вас больше нет в группе');
  assert.match(html,/data-action="retry-voice" data-voice-key="42">Повторить, если участника вернули</);
  assert.doesNotMatch(html,/data-voice-action="resend"/);
  // Refused by one member while others are still being served: the state decides.
  html=voice({state:'sending',error_code:'membership_changed',recipients:3})(true);
  assert.match(html,/Передано 3 из 11/);assert.doesNotMatch(html,/<button/);
  // The share of voice in the mailbox is used up: the recording waits by itself.
  html=voice({state:'sending',error_code:'mailbox_full'})(false);
  assert.equal(/data-voice-status="">([^<]*)</.exec(html)[1],'Ждём места в хранилище');assert.doesNotMatch(html,/<button/);
  assert.match(voice(null)(false),/Сохранено на устройстве/);
  h.context.voiceMessage.expires_at=now-1;h.context.voiceMessage.voice.delivery={state:'failed'};
  assert.doesNotMatch(h.run('messageDelivery(voiceMessage)'),/<button/);

  // Contacts without a name differ only by the end of the ID.
  const unnamed=await harness(),ids=['12D3KooW'+'a'.repeat(39)+'Xy7Qz','12D3KooW'+'a'.repeat(39)+'pR4tK'];
  unnamed.handlers.get_contacts=()=>[...ids.map(peer_id=>({peer_id,last_incoming_id:0})),{peer_id:ids[0].replace('Xy7Qz','named'),alias:'Анна',last_incoming_id:0}];
  await unnamed.run('sync()');
  assert.equal(unnamed.state().contacts.map(c=>c.name).join(),'…Xy7Qz,…pR4tK,Анна');
  assert.equal(unnamed.state().contacts.map(c=>unnamed.run(`initial('${c.name}')`)).join(),'X,P,А');
  assert.equal(unnamed.run("personName('12D3KooWstranger12345')"),'…12345');
  assert.equal(unnamed.run("shortId('friend')"),'friend');

  const state=h.state();
  state.contacts=[{key:'d:friend',id:'friend',name:'Friend',group:false}];
  state.selected='d:friend';
  message.delivery={state:'failed',expires_at:now+3600,error_code:'retry_exhausted'};
  state.histories.set('d:friend',{rows:[message],hasOlder:false});
  let complete;
  h.handlers.retry_message=()=>new Promise(resolve=>{complete=resolve;});
  h.handlers.get_message_page=()=>[];
  const first=h.run('retryMessage(7)');
  await Promise.resolve();
  await h.run('retryMessage(7)');
  assert.equal(h.calls.filter(c=>c.command==='retry_message').length,1);
  complete();await first;
  state.histories.set('d:friend',{rows:[message],hasOlder:false});
  state.drafts.set('d:friend','keep my unsent draft');
  await h.run('retryMessage(7,true)');
  assert.equal(state.drafts.get('d:friend'),'keep my unsent draft');
  await h.run("action('confirm-delete')");
  assert.match(h.html(),/Удаление не отменяет отправку/);
  const groups=await harness();
  groups.state().groups=[{key:'g:team',id:'team',name:'Team',group:true}];
  groups.state().selected='g:team';
  groups.run('renderMessages=()=>{}'); // Isolate the real async page controller.
  const records=Array.from({length:70},(_,i)=>({id:i+1,timestamp:now,content:String(i+1),is_own:false,expires_at:now+3600}));
  groups.handlers.get_group_message_page=params=>params.beforeId?records.filter(m=>m.id<params.beforeId).slice(-60):records.slice(-60);
  await groups.run("loadThread('g:team')");
  assert.equal(groups.state().histories.get('g:team').rows.length,60);
  assert.equal(groups.state().histories.get('g:team').hasOlder,true);
  await groups.run("loadThread('g:team',true)");
  assert.equal(groups.state().histories.get('g:team').rows.length,70);
  assert.equal(groups.state().histories.get('g:team').hasOlder,false);
  const older=groups.calls.filter(c=>c.command==='get_group_message_page').at(-1);
  assert.equal(older.params.beforeTimestamp,now);assert.equal(older.params.beforeId,11);
  await groups.run("loadThread('g:team')");
  assert.equal(groups.state().histories.get('g:team').rows.length,70);
  // A repeated "create group" after a lost answer is the same request.
  const maker=await harness(),made=[];
  maker.run('openChat=async key=>{opened=key;}');maker.context.opened=null;
  maker.handlers.get_groups=()=>made.map(g=>({...g}));
  let answer='lost';
  maker.handlers.create_group=params=>{
    if(!made.some(g=>g.request===params.requestId))made.push({request:params.requestId,group_id:'g'+made.length,name:params.name,is_founder:true,member_count:1,epoch:0,last_incoming_id:0});
    if(answer==='lost')throw new Error('node command reply timed out');
    return null;
  };
  const submit=async(name,member=[])=>{const {form,error}=maker.form({name,member});form.id='group-form';maker.context.form=form;await maker.run('submitForm(form)');return error.textContent;};
  assert.ok(await submit('Team'));
  const numbers=()=>maker.calls.filter(c=>c.command==='create_group').map(c=>c.params.requestId);
  answer='ok';
  assert.equal(await submit('Team'),'');
  assert.equal(made.length,1);assert.equal(maker.context.opened,'g:g0');
  assert.equal(numbers().length,1,'the list already shows the group: nothing to ask for');
  assert.match(numbers()[0],/^[0-9a-f]{32}$/);
  // The group is not there yet: the same number goes to the node again.
  maker.handlers.get_groups=()=>[];answer='lost';await submit('Late');await submit('Late');
  assert.equal(numbers()[1],numbers()[2]);assert.notEqual(numbers()[1],numbers()[0]);assert.equal(made.length,2);
  maker.handlers.get_groups=()=>made.map(g=>({...g}));answer='ok';assert.equal(await submit('Late'),'');
  assert.equal(made.length,2);await maker.run('sync()');
  assert.equal(await submit('Team'),'','a second group of the same name is allowed once the first one is confirmed');
  assert.equal(made.length,3);assert.notEqual(numbers()[3],numbers()[0]);
  answer='lost';await submit('Team');await submit('Other');
  assert.notEqual(numbers()[5],numbers()[4],'another name is another request');

  // L1: the answer was lost, the group was made, seen in the list and left.
  const quitter=await harness();let groupsNow=[],calls=0,lose=true;const used=new Map();
  quitter.run('openChat=async()=>{}');
  quitter.handlers.get_groups=()=>groupsNow.map(g=>({...g}));
  quitter.handlers.create_group=params=>{
    calls++;
    if(!used.has(params.requestId)){used.set(params.requestId,true);groupsNow.push({group_id:'q'+used.size,name:params.name,is_founder:true,member_count:1,epoch:0,last_incoming_id:0});}
    if(lose)throw new Error('node command reply timed out');
    return null;
  };
  const make=async()=>{const {form,error}=quitter.form({name:'Team',member:[]});form.id='group-form';quitter.context.form=form;await quitter.run('submitForm(form)');return error.textContent;};
  assert.ok(await make());lose=false;
  await quitter.run('sync()');groupsNow=[];await quitter.run('sync()');
  assert.equal(await make(),'','a left group must not block a new one of the same name');
  assert.equal(calls,2);assert.equal(groupsNow.length,1);
  // Left before any list showed it: one refusal at most, then a new number.
  lose=true;groupsNow=[];await quitter.run('sync()');assert.ok(await make());lose=false;groupsNow=[];
  assert.ok(await make());assert.equal(await make(),'');assert.equal(groupsNow.length,1);

  // M1: a text repeated after a lost answer keeps its number.
  for(const group of [false,true]){
    const chat=await harness(),key=group?'g:team':'d:friend',stored=[],numbers=new Set();let mode='late';
    const command=group?'send_group_message':'send_message';
    chat.handlers.get_contacts=()=>[{peer_id:'friend',alias:'Friend',last_incoming_id:0}];
    chat.handlers.get_groups=()=>[{group_id:'team',name:'Team',is_founder:true,member_count:1,epoch:0,last_incoming_id:0}];
    const page=()=>stored.map(m=>({...m}));
    chat.handlers.get_message_page=chat.handlers.get_group_message_page=chat.handlers.get_group_messages=page;
    chat.handlers[command]=params=>{
      if(mode==='refused')throw new Error('node command reply timed out');
      if(!numbers.has(params.requestId)){numbers.add(params.requestId);stored.push({id:stored.length+1,is_own:true,content:params.content,timestamp:now,expires_at:now+3600});}
      if(mode==='late')throw new Error('node command reply timed out');
      return group?null:stored.length;
    };
    chat.run('renderMessages=()=>{}');await chat.run('sync()');
    chat.state().selected=key;chat.run('renderConversation()');await chat.run(`loadThread('${key}')`);
    const input=chat.run("$('#message-input')");
    const send=async text=>{input.value=text;await chat.run('sendMessage()');return chat.state().sendErrors.get(key)||'';};
    const sent=()=>chat.calls.filter(c=>c.command===command).map(c=>c.params.requestId);
    assert.match(await send('hi'),/Текст сохранён/);mode='ok';assert.equal(await send('hi'),'');
    assert.match(sent()[0],/^[0-9a-f]{32}$/);assert.equal(sent()[1],sent()[0]);assert.equal(stored.length,1);
    assert.equal(await send('hi'),'','the same words later are a new message');assert.equal(stored.length,2);
    // The history shows the text before the button is pressed again.
    mode='late';assert.ok(await send('late'));assert.equal(input.value,'late');
    await chat.run('sync()');assert.equal(input.value,'');assert.equal(chat.state().sendErrors.has(key),false);
    mode='ok';assert.equal(await send('late'),'');assert.equal(stored.length,4);
    // Never carried out: nothing is taken for sent.
    mode='refused';assert.ok(await send('late'));await chat.run('sync()');assert.equal(input.value,'late');
    mode='ok';assert.equal(await send('late'),'');assert.equal(stored.length,5);
  }
  console.log('ui_delivery.cjs: PASS actual application statuses, retry deduplication, draft retention and deletion warning; no browser');
})().catch(error=>{console.error(error);process.exitCode=1;});
