'use strict';
// Real application source in Node VM with a small DOM/IPC double. No browser,
// headless engine, application profile, network access or external dependency.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../dist/app.js'), 'utf8');
const settingsSource = fs.readFileSync(path.join(__dirname, '../dist/settings.js'), 'utf8');
const deferred = () => { let resolve, reject; const promise = new Promise((a,b) => { resolve=a; reject=b; }); return {promise,resolve,reject}; };
const clone = value => JSON.parse(JSON.stringify(value));
const view = (policy='legacy', extra={}) => ({settings:{version:1,policy,bootstraps:[],relays:[],mailbox_keepers:[]},can_change:true,locked_reason:null,https_supported:true,runtime:{phase:'running',generation:1,error_code:null},...extra});
const status = (extra={}) => ({transport_policy:'legacy',strict_active:false,transport_degraded:false,transport_error:null,connected_peers:1,relay_reservations:0,relayed_peers:[],listen_addresses:[],ui_revision:1,platform:'windows',...extra});

async function harness() {
  const elements = new Map(), listeners = {document:{},window:{},tauri:{}}, calls=[], storage=new Map();
  let unlistened=0, cleared=0;
  class Element {
    constructor(id='') { this.id=id;this.dataset={};this.isConnected=true;this.disabled=false;this.value='';this.open=false;this.textContent='';this.children=[];this.events={};this._html='';this.clientWidth=390;this.style={setProperty(){},removeProperty(){}};const classes=new Set();this.classList={add:c=>classes.add(c),remove:c=>classes.delete(c),contains:c=>classes.has(c),toggle(c,force){const on=force??!classes.has(c);on?classes.add(c):classes.delete(c);return on;}}; }
    set innerHTML(html) {
      this._html=String(html);
      for(const child of this.children){child.isConnected=false;if(elements.get('#'+child.id)===child)elements.delete('#'+child.id);}
      this.children=[];
      for(const match of this._html.matchAll(/\bid="([^"]+)"/g)){const child=new Element(match[1]);this.children.push(child);elements.set('#'+child.id,child);}
      const title=/<h2 id="sheet-title">([^<]*)<\/h2>/.exec(this._html);
      if(title)elements.get('#sheet-title').textContent=title[1];
      if(this._html.includes('class="inbox-foot"'))elements.set('.inbox-foot',new Element());
    }
    get innerHTML(){return this._html;}
    querySelector(selector){if(this.scoped?.[selector])return this.scoped[selector];return elements.get(selector)||null;}
    querySelectorAll(){return [];}
    addEventListener(name,callback){(this.events[name]??=[]).push(callback);}
    setAttribute(name,value){this[name]=String(value);}
    focus(){document.activeElement=this;}
    closest(){return null;}
    append(){}
    remove(){this.isConnected=false;}
    showModal(){this.open=true;}
    close(){this.open=false;for(const callback of this.events.close||[])callback();}
  }
  for(const id of['app','navigation','inbox','conversation','sheet','sheet-content','toast'])elements.set('#'+id,new Element(id));
  elements.set('meta[name="theme-color"]',new Element());
  const document={body:new Element(),documentElement:new Element(),activeElement:null,hidden:false,
    querySelector:s=>elements.get(s)||null,querySelectorAll:()=>[],createElement:()=>new Element(),
    addEventListener:(name,callback)=>(listeners.document[name]??=[]).push(callback)};
  const runtime={phase:'running',generation:1,error_code:null};
  let currentStatus=status(),currentView=view();
  const handlers={};
  const api=async(command,params)=>{
    calls.push({command,params:clone(params)});
    if(handlers[command])return handlers[command](params);
    const defaults={get_runtime_status:runtime,ensure_node:runtime,get_peer_id:'self',get_contacts:[],get_groups:[],get_node_status:currentStatus,get_transport_settings:currentView,get_message_page:[],get_display_name:null,get_app_info:{version:'0.0.0',source_id:null,build_date:null,platform:'windows',notifications:false}};
    if(command in defaults)return clone(defaults[command]);
    throw new Error('unexpected IPC: '+command);
  };
  const window={__TAURI__:{core:{invoke:api},event:{listen:async(name,callback)=>{listeners.tauri[name]=callback;return()=>{unlistened++;};}}},addEventListener:(name,callback)=>(listeners.window[name]??=[]).push(callback),history:{pushState(){}}};
  const sandbox={window,document,console,Map,Set,Date,Math,Number,String,Boolean,Object,Array,JSON,Promise,
    crypto:require('node:crypto').webcrypto,Uint8Array,ME55_ICONS:new Proxy({},{get:()=>'<svg aria-hidden="true"></svg>'}),matchMedia:()=>({matches:false}),
    localStorage:{getItem:key=>storage.get(key)??null,setItem:(key,value)=>storage.set(key,value),removeItem:key=>storage.delete(key)},
    setTimeout:(callback)=>setTimeout(callback,0),clearTimeout,setInterval:()=>1,clearInterval:()=>{cleared++;},
    location:{href:'tauri://localhost'},navigator:{clipboard:{writeText:async()=>{}}},
    FormData:class {constructor(form){this.values=form.values||{};}get(key){return this.values[key]??null;}getAll(key){return this.values[key]||[];}}};
  const context=vm.createContext(sandbox);
  vm.runInContext(source,context,{filename:'dist/app.js'});
  vm.runInContext(settingsSource,context,{filename:'dist/settings.js'});
  const run=code=>vm.runInContext(code,context);
  await run('sync()');
  await Promise.resolve();
  function form(values={}){
    const form=new Element('transport-form'),error=new Element(),submit=new Element(),fields=new Element();
    form.values={policy:'https_only',bootstraps:'',relays:'',mailbox_keepers:'',...values};
    form.scoped={'.form-error':error,'[type=submit]':submit,fieldset:fields};
    return {form,error,submit,fields};
  }
  return {run,context,document,calls,handlers,elements,listeners,storage,runtime,form,
    state:()=>run('state'),html:()=>elements.get('#sheet-content').innerHTML,
    setStatus:value=>{currentStatus=value;},setView:value=>{currentView=value;},
    cleanup:()=>({unlistened,cleared})};
}

module.exports={harness,status,view};
if(require.main===module)(async()=>{
  let count=0;
  async function test(name,fn){await fn();count++;console.log('PASS '+name);}
  await test('saved HTTPS is distinct from effective Legacy; routes and errors are escaped',async()=>{
    const h=await harness();h.setView(view('https_only'));
    await h.run('openTransportSettings()');
    assert.match(h.html(),/value="https_only" checked/);
    assert.match(h.html(),/Текущий способ соединения<\/span><strong>Прямое/);
    h.state().status=status({transport_policy:'https_only',strict_active:true,transport_degraded:true,transport_error:'tls_certificate_invalid',listen_addresses:['<img onerror=x>/p2p-circuit']});
    h.run('renderTransportSheet()');
    assert.match(h.html(),/Сертификат HTTPS-сервера не прошёл проверку/);
    assert.match(h.html(),/без автоматического перехода/);
    assert.match(h.html(),/&lt;img onerror=x&gt;/);assert.doesNotMatch(h.html(),/<img onerror/);
    assert.equal(h.run('connectionReady()'),false);assert.match(h.run('connectionText()'),/недоступно/);
  });
  await test('all typed transport failures have an actionable local message',async()=>{
    const h=await harness();
    for(const code of['policy_denied','endpoint_missing','dns_failed','tcp_failed','tls_certificate_invalid','tls_policy_mismatch','ws_upgrade_rejected','noise_failed','peer_mismatch','ingress_unavailable','cancelled']){
      assert.notEqual(h.run(`transportProblem(${JSON.stringify(code)})`),code);
      assert.ok(h.run(`transportProblem(${JSON.stringify(code)})`).length>15);
    }
  });
  await test('native Failed runtime renders an actionable error and explicit settings recovery',async()=>{
    const h=await harness();Object.assign(h.runtime,{phase:'failed',error_code:'node_failed'});
    h.handlers.get_node_status=()=>Promise.reject(new Error('node command reply closed (node unavailable)'));
    await h.run('sync()');
    assert.equal(h.state().error,'node_failed'); // Keep the diagnostic, translate only presentation.
    const rows=h.elements.get('#chat-list').innerHTML;
    assert.match(rows,/Не удалось запустить узел/);assert.match(rows,/Проверьте способ соединения/);
    assert.match(rows,/data-action="refresh"/);assert.match(rows,/data-action="transport-settings"/);assert.doesNotMatch(rows,/node_failed/);
    assert.match(h.run('connectionText()'),/Не удалось запустить узел/);assert.doesNotMatch(h.run('connectionText()'),/node_failed/);
    h.setView(view('legacy',{load_error:'Повреждён transport-settings.json',runtime:clone(h.runtime)}));
    await h.run('openTransportSettings()');assert.match(h.html(),/Повреждён transport-settings.json/);assert.doesNotMatch(h.html(),/node_failed|value="(?:legacy|https_only)" checked/);
    assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);assert.equal(h.state().status,null);
  });
  await test('a failed start names its cause and never shows the raw error',async()=>{
    const h=await harness();Object.assign(h.runtime,{phase:'failed',error_code:'node_failed',error_reason:'database_newer',last_error:'C:\\Users\\someone'});
    h.handlers.get_node_status=()=>Promise.reject(new Error('node command reply closed (node unavailable)'));
    await h.run('sync()');
    const rows=h.elements.get('#chat-list').innerHTML;
    assert.match(rows,/более новой версией ME55/);assert.doesNotMatch(rows,/database_newer|someone|способ соединения в профиле/);
    h.setView(view('legacy',{runtime:clone(h.runtime)}));await h.run('openTransportSettings()');
    assert.match(h.html(),/более новой версией ME55/);assert.doesNotMatch(h.html(),/someone/);
    Object.assign(h.runtime,{error_reason:'unknown',last_error:undefined});await h.run('sync()');
    assert.equal(h.state().error,'node_failed');
  });
  await test('known runtime codes are localized without hiding detailed platform errors',async()=>{
    const h=await harness();
    for(const code of['node_failed','node_panicked','node_stopped','not_started','node command send timed out','node command reply closed (node unavailable)','node command channel closed']){
      h.context.problem=code;assert.notEqual(h.run('runtimeProblem(problem)'),code);assert.match(h.run('runtimeProblem(problem)'),/Повторите|повторите/);
    }
    h.state().error='Keystore unavailable <img onerror=x>';h.run('renderRows()');
    assert.match(h.elements.get('#chat-list').innerHTML,/Keystore unavailable &lt;img onerror=x&gt;/);assert.doesNotMatch(h.elements.get('#chat-list').innerHTML,/<img onerror/);
  });
  await test('CLI lock blocks IPC mutation and explains the reason',async()=>{
    const h=await harness();h.setView(view('https_only',{can_change:false,locked_reason:'Задано параметром --transport.'}));
    await h.run('openTransportSettings()');assert.match(h.html(),/class="transport-options" disabled/);assert.match(h.html(),/--transport/);
    const {form,error}=h.form();h.context.form=form;await h.run('submitForm(form)');
    assert.match(error.textContent,/--transport/);assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);
  });
  await test('feature-off HTTPS cannot be submitted',async()=>{
    const h=await harness();h.setView(view('legacy',{https_supported:false}));await h.run('openTransportSettings()');
    assert.match(h.html(),/В этой сборке режим "Через веб" недоступен/);
    const {form,error}=h.form();h.context.form=form;await h.run('submitForm(form)');
    assert.match(error.textContent,/режим "Через веб" недоступен/);assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);
  });
  await test('corrupt settings require an explicit new choice and preserve the failed profile',async()=>{
    const h=await harness();h.state().status=null;h.state().runtime={phase:'failed',generation:1};h.state().drafts.set('d:friend','keep me');
    h.setView(view('legacy',{load_error:'Повреждён transport-settings.json',runtime:{phase:'failed',generation:1,error_code:'node_failed'}}));
    await h.run('openTransportSettings()');
    assert.match(h.html(),/Новая настройка/);assert.match(h.html(),/Существующая настройка не изменена/);assert.doesNotMatch(h.html(),/value="(?:legacy|https_only)" checked/);
    assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);
    const {form,error}=h.form({policy:''});h.context.form=form;await h.run('submitForm(form)');assert.match(error.textContent,/Выберите способ/);
    h.handlers.set_transport_settings=({settings})=>{h.runtime.generation=2;h.setStatus(status({transport_policy:settings.policy,strict_active:true}));return view(settings.policy,{runtime:clone(h.runtime)});};
    form.values.policy='https_only';await h.run('submitForm(form)');
    assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,1);assert.equal(h.state().status.transport_policy,'https_only');assert.equal(h.state().drafts.get('d:friend'),'keep me');
  });
  await test('corrupt-file recovery still respects the actual CLI lock',async()=>{
    const h=await harness();h.setView(view('legacy',{load_error:'invalid JSON',can_change:false,locked_reason:'Задано при запуске.'}));await h.run('openTransportSettings()');
    const {form,error}=h.form();h.context.form=form;await h.run('submitForm(form)');assert.match(error.textContent,/Задано при запуске/);assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);
  });
  await test('validated save sends three distinct role lists once and preserves drafts',async()=>{
    const h=await harness();await h.run('openTransportSettings()');h.state().drafts.set('d:friend','unsent draft');
    const gate=deferred();h.handlers.set_transport_settings=()=>gate.promise;
    const {form}=h.form({bootstraps:' /dns4/bootstrap/tcp/443/wss/p2p/a \n',relays:'relay-a\nrelay-b',mailbox_keepers:'keeper-a'});h.context.form=form;
    const saving=h.run('submitForm(form)');await h.run('submitForm(form)');
    assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,1);
    const sent=h.calls.find(c=>c.command==='set_transport_settings').params.settings;
    assert.deepEqual(sent.bootstraps,['/dns4/bootstrap/tcp/443/wss/p2p/a']);assert.deepEqual(sent.relays,['relay-a','relay-b']);assert.deepEqual(sent.mailbox_keepers,['keeper-a']);
    h.runtime.generation=2;h.setStatus(status({transport_policy:'https_only',strict_active:true}));
    gate.resolve(view('https_only',{runtime:clone(h.runtime)}));await saving;
    assert.equal(h.state().status.transport_policy,'https_only');assert.equal(h.state().drafts.get('d:friend'),'unsent draft');
    assert.equal([...h.storage.keys()].some(key=>key.includes('transport')),false);
  });
  await test('switch stays closed until the new route is up; repeated clicks send one command',async()=>{
    const h=await harness();await h.run('openTransportSettings()');
    const route=deferred();let polls=0;
    h.handlers.set_transport_settings=({settings})=>{h.runtime.generation=2;const next=view(settings.policy,{runtime:clone(h.runtime)});h.setView(next);return next;};
    h.handlers.get_node_status=()=>{
      if(++polls===1)return status({transport_policy:'https_only',strict_active:true,transport_degraded:true,transport_error:'ingress_unavailable'});
      if(polls===2)return status({transport_policy:'https_only',strict_active:true}); // connected, no relay channel yet
      return route.promise;
    };
    const {form}=h.form();h.context.form=form;const saving=h.run('submitForm(form)');
    while(polls<3)await new Promise(r=>setTimeout(r,1));
    const sent=()=>h.calls.filter(c=>['set_transport_settings','retry_transport'].includes(c.command)).length;
    assert.equal(h.run('transportLocked()'),true);assert.equal(h.run('connectionText()'),'Переключаем способ соединения…');
    for(const id of['fields','save','retry'])assert.equal(h.elements.get('#transport-'+id).disabled,true,id);
    const shown=h.elements.get('#transport-effective').innerHTML;
    assert.match(shown,/Переключаем на "Через веб"/);assert.doesNotMatch(shown,/недоступен/);
    for(let i=0;i<10;i++){const again=h.form({policy:'legacy'});h.context.again=again.form;await h.run('submitForm(again)');await h.run('retryTransport()');}
    assert.equal(sent(),1);
    await h.run('openTransportSettings()');assert.match(h.html(),/id="transport-fields" class="transport-options" disabled/); // closing and reopening is no way around
    assert.match(h.html(),/id="transport-save"[^>]*disabled>Переключаем…/);
    route.resolve(status({transport_policy:'https_only',strict_active:true,relay_reservations:1}));await saving;
    assert.equal(h.run('transportLocked()'),false);
    for(const id of['fields','save','retry'])assert.equal(h.elements.get('#transport-'+id).disabled,false,id);
    assert.equal(h.elements.get('#transport-save').textContent,'Сохранить и переподключить');
  });
  await test('a route that never comes up, or a failed node, opens the switch again and shows the reason',async()=>{
    for(const broken of[false,true]){
      const h=await harness();await h.run('openTransportSettings()');
      h.handlers.set_transport_settings=({settings})=>{h.runtime.generation=2;if(broken)Object.assign(h.runtime,{phase:'failed',error_code:'node_failed'});return view(settings.policy,{runtime:clone(h.runtime)});};
      let polls=0;h.handlers.get_node_status=()=>{polls++;if(broken)throw new Error('node command reply closed (node unavailable)');return status({transport_policy:'https_only',strict_active:true,transport_degraded:true,transport_error:'ingress_unavailable'});};
      const {form}=h.form();h.context.form=form;await h.run('submitForm(form)');
      assert.equal(h.run('transportLocked()'),false);assert.equal(h.elements.get('#transport-fields').disabled,false);
      assert.match(h.elements.get('#transport-effective').innerHTML,broken?/Не удалось запустить узел/:/недоступен/);
      if(!broken)assert.equal(polls,25);
    }
  });
  await test('an open connection sheet follows the real state',async()=>{
    const h=await harness();h.setStatus(status({transport_policy:'https_only',strict_active:true,transport_degraded:true,transport_error:'ingress_unavailable'}));
    await h.run('sync()');await h.run('openTransportSettings()');assert.match(h.html(),/недоступен/);
    h.setStatus(status({transport_policy:'https_only',strict_active:true,relay_reservations:1}));await h.run('sync()');
    assert.doesNotMatch(h.elements.get('#transport-effective').innerHTML,/недоступен/);
  });
  await test('validation failure retains edits, effective policy and draft',async()=>{
    const h=await harness();await h.run('openTransportSettings()');h.state().drafts.set('d:friend','draft');
    h.handlers.set_transport_settings=()=>Promise.reject(new Error('Адрес relay недопустим.'));
    const {form,error,fields}=h.form({relays:'invalid endpoint'});h.context.form=form;await h.run('submitForm(form)');
    assert.equal(error.textContent,'Адрес relay недопустим.');assert.equal(form.values.relays,'invalid endpoint');assert.equal(fields.disabled,false);
    assert.equal(h.state().status.transport_policy,'legacy');assert.equal(h.state().drafts.get('d:friend'),'draft');
  });
  await test('late settings load cannot reopen another sheet',async()=>{
    const h=await harness(),gate=deferred();h.handlers.get_transport_settings=()=>gate.promise;
    const loading=h.run('openTransportSettings()');h.run("showSheet('Другой экран','<p>Содержимое</p>')");gate.resolve(view());await loading;
    assert.match(h.html(),/Другой экран/);assert.doesNotMatch(h.html(),/transport-form/);
  });
  await test('out-of-order settings reads keep the newest view',async()=>{
    const h=await harness(),first=deferred(),second=deferred();let n=0;h.handlers.get_transport_settings=()=>++n===1?first.promise:second.promise;
    const a=h.run('openTransportSettings()'),b=h.run('openTransportSettings()');second.resolve(view('legacy'));await b;first.resolve(view('https_only'));await a;
    assert.equal(h.state().transport.settings.policy,'legacy');
  });
  await test('late snapshot from prior policy cannot replace actual state or cached drafts',async()=>{
    const h=await harness(),gate=deferred();h.handlers.get_node_status=()=>gate.promise;
    h.state().drafts.set('d:friend','draft');const pending=h.run('snapshotOnce()');await Promise.resolve();
    h.state().transportEpoch++;h.state().status=null;gate.resolve(status());await pending;
    assert.equal(h.state().status,null);assert.equal(h.state().drafts.get('d:friend'),'draft');
  });
  await test('a mixed runtime generation snapshot is rejected',async()=>{
    const h=await harness();let n=0;h.handlers.get_runtime_status=()=>({...h.runtime,generation:++n===1?1:2});
    await assert.rejects(h.run('snapshotOnce()'),/generation changed/);
  });
  await test('existing bridge unsupported-runtime response preserves snapshots, other errors do not',async()=>{
    const h=await harness();h.handlers.get_runtime_status=()=>Promise.reject(new Error("unknown method 'get_runtime_status'"));
    await h.run('snapshotOnce()');assert.equal(h.state().status.transport_policy,'legacy');
    h.handlers.get_runtime_status=()=>Promise.reject(new Error('runtime state unreadable'));
    await assert.rejects(h.run('snapshotOnce()'),/runtime state unreadable/);
  });
  await test('retry is available from Failed without node-command settings or new lease',async()=>{
    const h=await harness();h.state().runtime={phase:'failed',generation:1};h.state().status=null;h.state().error='node_failed';
    h.handlers.retry_transport=()=>{h.runtime.phase='running';h.runtime.generation=2;h.setStatus(status({transport_policy:'https_only',strict_active:true}));};
    await h.run('retryTransport()');assert.equal(h.state().status.transport_policy,'https_only');
    assert.equal(h.calls.filter(c=>c.command==='retry_transport').length,1);assert.equal(h.calls.filter(c=>c.command==='set_transport_settings').length,0);
  });
  await test('focus resume refreshes actual degraded state and revision gap retains drafts',async()=>{
    const h=await harness();h.state().drafts.set('d:friend','draft');h.state().histories.set('d:friend',{rows:[{id:1}]});
    h.setStatus(status({transport_policy:'https_only',strict_active:true,transport_degraded:true,transport_error:'ingress_unavailable',ui_revision:4}));
    h.listeners.window.focus[0]();await h.run('sync()');
    assert.match(h.run('connectionText()'),/недоступно/);assert.equal(h.state().histories.size,0);assert.equal(h.state().drafts.get('d:friend'),'draft');
    h.setStatus(status({transport_policy:'https_only',strict_active:true,ui_revision:5}));h.listeners.document.visibilitychange[0]();await h.run('sync()');assert.match(h.run('connectionText()'),/доступно/);
  });
  await test('pagehide releases both event subscriptions and polling',async()=>{
    const h=await harness();h.listeners.window.pagehide[0]();assert.deepEqual(h.cleanup(),{unlistened:2,cleared:1});
  });
  console.log(`ui_transport.cjs: ${count} passed; actual dist/app.js evaluated; no browser`);
})().catch(error=>{console.error(error);process.exitCode=1;});
