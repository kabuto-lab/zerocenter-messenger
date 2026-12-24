// Headless-only: no visible browser, real profile, camera or keyring.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { chromium } = require('playwright');
const dist = path.resolve(__dirname, '../dist');
const csp = JSON.parse(fs.readFileSync(path.join(dist, '../tauri.conf.json'))).app.security.csp;
const screenshotDir = process.env.ME55_UI_SCREENSHOTS;

async function fixture(page) {
  await page.addInitScript(() => {
    const now = Math.floor(Date.now()/1000);
    window.calls = []; window.listeners = {}; window.pendingHistory = []; window.delayHistory = false;
    window.failSend = false; window.pauseSend = false;
    const row = (id,content,is_own=false) => ({id,content,is_own,timestamp:now-120+id,sender:is_own?'me':'alice'});
    window.db = {
      contacts:[
        {peer_id:'alice',alias:"');globalThis.auditXss=1;//",latest_message:row(120,'Встречаемся у воды. Возьму чай и что-нибудь к нему.'),last_incoming_id:120},
        {peer_id:'bob',alias:'<img src=x onerror="globalThis.auditXss=2"> & "кавычки"',latest_message:row(2,'Завтра покажу, что получилось.'),last_incoming_id:2},
      ],
      groups:[{group_id:'00',name:'<svg onload="globalThis.auditXss=3">Тихий четверг',founder:'me',is_founder:true,member_count:3,epoch:0,latest_message:row(3,'Я возьму чай'),last_incoming_id:3}],
      messages:{alice:Array.from({length:120},(_,i)=>row(i+1,i===119?'Свежий хвост переписки':'Сообщение '+(i+1),i%3===0)),bob:[row(2,'Переписка с Бобом')],'00':[row(3,'Групповая переписка')]},
    };
    window.__TAURI__ = {
      core:{invoke:async(command,p={})=>{
        window.calls.push({command,params:p});
        if(command==='get_peer_id') return '12D3KooWUITestProfile';
        if(command==='get_display_name') return db.name||null;
        if(command==='set_display_name') { db.name=p.name;return db.name||null; }
        if(command==='get_app_info') return {version:'0.0.0',source_id:null,build_date:null,platform:'windows',notifications:true};
        if(command==='get_contacts') return structuredClone(db.contacts);
        if(command==='get_groups') return structuredClone(db.groups);
        if(command==='get_node_status') {
          if(window.holdStatus){window.holdStatus=false;await new Promise(resolve=>window.resolveStatus=resolve);}
          return {connected_peers:window.nodePeers??2,platform:'windows',listen_addresses:[]};
        }
        if(command==='get_message_page'||command==='get_group_messages') {
          if(window.delayHistory) return new Promise((resolve,reject)=>{resolve.reject=reject;window.pendingHistory.push(resolve);});
          const key=p.contact||p.groupId;
          return structuredClone((db.messages[key]||[]).filter(m=>p.beforeId==null||m.timestamp<p.beforeTimestamp||(m.timestamp===p.beforeTimestamp&&m.id<p.beforeId)).slice(-60));
        }
        if(command==='send_message'||command==='send_group_message') {
          if(window.failSend) throw new Error('SQLite write refused');
          if(window.pauseSend) await new Promise(resolve=>window.resolveSend=resolve);
          const key=p.recipient||p.groupId,rows=db.messages[key]||[];
          const m=row((rows.at(-1)?.id||0)+1,p.content,true);rows.push(m);db.messages[key]=rows;
          const c=db.contacts.find(c=>c.peer_id===key)||db.groups.find(g=>g.group_id===key);if(c)c.latest_message=m;
          return m.id;
        }
        if(command==='add_contact') { if(p.peerId==='invalid') throw new Error('invalid peer id'); db.contacts.push({peer_id:p.peerId,alias:p.alias,last_incoming_id:0});return null; }
        if(command==='delete_contact') { db.contacts=db.contacts.filter(c=>c.peer_id!==p.peerId);delete db.messages[p.peerId];return null; }
        if(command==='create_group') { const id='new-group';db.groups.push({group_id:id,name:p.name,is_founder:true,member_count:p.members.length+1,epoch:0,last_incoming_id:0});db.messages[id]=[];return null; }
        if(command==='add_group_member'||command==='remove_group_member') { const g=db.groups.find(g=>g.group_id===p.groupId);g.member_count+=command==='add_group_member'?1:-1;return null; }
        if(command==='leave_group') { db.groups=db.groups.filter(g=>g.group_id!==p.groupId);return null; }
        throw new Error('Unexpected IPC: '+command);
      }},
      event:{listen:async(name,callback)=>{ window.listeners[name]=callback;return()=>delete window.listeners[name]; }},
    };
  });
}
async function waitReady(page){await page.waitForFunction(()=>document.querySelectorAll('#chat-list [data-chat]').length===3);await page.evaluate(()=>document.fonts.ready);}
async function back(page){if(page.viewportSize().width<=760&&await page.locator('#app').evaluate(el=>el.classList.contains('detail')))await page.locator('#conversation [data-action=back]').click();}
async function openPane(page,pane){await back(page);await page.locator('[data-section=profile]').click();await page.locator(`.settings-item[data-pane=${pane}]`).click();}
async function chooseTheme(page,theme){
  await back(page);await openPane(page,'appearance');await page.locator(`[data-theme=${theme}]`).click();
  assert.equal(await page.locator('body').getAttribute('data-world'),theme);
  assert.equal(await page.evaluate(()=>document.activeElement?.dataset.theme),theme);
  await back(page);await page.locator('[data-section=chats]').click();
}
async function capture(page,name){if(screenshotDir){fs.mkdirSync(screenshotDir,{recursive:true});await page.screenshot({path:path.join(screenshotDir,name),fullPage:true,animations:'disabled'});}}
async function main(){
  assert.ok(csp.includes("script-src-attr 'none'"));
  const server=http.createServer((req,res)=>{
    const url=new URL(req.url,'http://localhost'),file=path.resolve(dist,'.'+(url.pathname==='/'?'/index.html':url.pathname));
    if(!file.startsWith(dist+path.sep)||!fs.existsSync(file)){res.writeHead(404).end();return;}
    if(url.searchParams.get('csp')==='on')res.setHeader('Content-Security-Policy',csp);
    res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.woff2':'font/woff2'})[path.extname(file)]||'application/octet-stream');
    res.end(fs.readFileSync(file));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const browser=await chromium.launch({headless:true,...(process.env.PLAYWRIGHT_EXECUTABLE?{executablePath:process.env.PLAYWRIGHT_EXECUTABLE}:{})});
  try{
    for(const policy of ['off','on'])for(const width of [390,1280]){
      const page=await browser.newPage({viewport:{width,height:844}}),errors=[];
      page.on('pageerror',e=>errors.push(e.message));await fixture(page);
      await page.goto(`http://127.0.0.1:${server.address().port}/?csp=${policy}`);await waitReady(page);
      for(const theme of ['lumen','orbit']){
        await chooseTheme(page,theme);
        assert.equal(await page.locator('[onclick],[oninput],[onkeypress]').count(),0);
        assert.equal(await page.locator('#chat-list img,#chat-list svg[onload]').count(),0);
        assert.equal(await page.evaluate(()=>window.auditXss),undefined);
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
        if(policy==='on')await capture(page,`${theme}-${width}-list.png`);
        const row=page.locator('[data-chat="d:alice"]');await row.focus();await row.press('Enter');
        await page.waitForFunction(()=>document.querySelector('#message-wrap').textContent.includes('Свежий хвост'));
        assert.ok(await page.locator('.conversation-scroll').evaluate(el=>el.scrollHeight-el.clientHeight-el.scrollTop<3),'Open chat must show latest messages immediately');
        assert.equal(await page.locator('.header-person strong').textContent(),"');globalThis.auditXss=1;//");
        assert.ok((await page.locator('.message-meta').allTextContents()).some(t=>t.includes('Сохранено на устройстве')));
        if(policy==='on')await capture(page,`${theme}-${width}-conversation.png`);
        await page.locator('[data-action=older]').click();
        await page.waitForFunction(()=>document.querySelectorAll('[data-message-id]').length===120);
        assert.equal(await page.locator('[data-message-id]').first().getAttribute('data-message-id'),'1');
        await back(page);
      }
      // QR uses the live ID; no synthetic QR asset ships.
      await openPane(page,'profile');await page.locator('#conversation [data-action=my-qr]').click();
      assert.equal(await page.locator('#sheet .id-code').textContent(),'12D3KooWUITestProfile');
      assert.ok(await page.locator('#profile-qr').evaluate(canvas=>canvas.getContext('2d').getImageData(0,0,canvas.width,canvas.height).data.some((v,i)=>i%4!==3&&v===0)));
      await page.locator('[data-action=close-sheet]').click();
      await openPane(page,'appearance');await page.locator('[data-action=motion]').focus();await page.locator('[data-action=motion]').press('Space');
      assert.equal(await page.evaluate(()=>document.activeElement?.dataset.action),'motion');
      await back(page);await page.locator('[data-section=chats]').click();await page.locator('#inbox [data-action=connection]').click();await page.evaluate(()=>window.nodePeers=0);
      await page.locator('#sheet [data-action=refresh]').click();
      await page.waitForFunction(()=>[...document.querySelectorAll('#sheet .detail-row')].some(el=>el.textContent.includes('Активных соединений')&&el.querySelector('strong').textContent==='0'));
      assert.equal(await page.evaluate(()=>document.activeElement?.dataset.action),'refresh');
      // Refresh must await an already-running snapshot rather than repaint it.
      await page.evaluate(()=>{window.holdStatus=true;window.nodePeers=3;void sync();});
      await page.waitForFunction(()=>typeof window.resolveStatus==='function');
      await page.locator('#sheet [data-action=refresh]').click();
      await page.evaluate(()=>{window.nodePeers=1;window.resolveStatus();});
      await page.waitForFunction(()=>[...document.querySelectorAll('#sheet .detail-row')].some(el=>el.textContent.includes('Активных соединений')&&el.querySelector('strong').textContent==='1'));
      assert.equal(await page.evaluate(()=>document.activeElement?.dataset.action),'refresh');
      await page.locator('[data-action=close-sheet]').click();await back(page);await page.locator('[data-section=chats]').click();
      // Input errors retain text and the send guard prevents double submission.
      await page.locator('[data-chat="d:alice"]').click();await page.locator('#message-input').fill('сохрани меня');
      await page.evaluate(()=>window.failSend=true);await page.locator('.send-button').click();
      await page.waitForFunction(()=>document.querySelector('#send-error')?.textContent.includes('SQLite'));
      assert.equal(await page.locator('#message-input').inputValue(),'сохрани меня');
      await page.evaluate(()=>{window.failSend=false;window.pauseSend=true;});
      const before=await page.evaluate(()=>window.calls.filter(c=>c.command==='send_message').length);
      await page.locator('.send-button').click();await page.locator('#message-input').press('Enter');
      assert.equal(await page.evaluate(()=>window.calls.filter(c=>c.command==='send_message').length),before+1);
      await page.locator('#message-input').fill('новый черновик');
      await page.evaluate(()=>{window.pauseSend=false;window.resolveSend();});
      await page.waitForFunction(()=>!document.querySelector('.send-button').disabled);
      assert.equal(await page.locator('#message-input').inputValue(),'новый черновик');
      // Late A, then B, and two responses in reverse order for the same chat.
      await page.evaluate(()=>{window.delayHistory=true;openChat('d:alice');openChat('g:00');});
      await page.waitForFunction(()=>window.pendingHistory.length===2);
      await page.evaluate(()=>{const m=text=>[{id:500,content:text,timestamp:1,is_own:false,sender:'alice'}];pendingHistory[1](m('current group'));pendingHistory[0](m('stale DM'));});
      await page.waitForFunction(()=>document.querySelector('#message-wrap').textContent.includes('current group'));
      assert.ok(!(await page.locator('#message-wrap').textContent()).includes('stale DM'));
      await page.evaluate(()=>{loadThread('g:00');loadThread('g:00');});
      await page.waitForFunction(()=>pendingHistory.length===4);
      await page.evaluate(()=>{const m=text=>[{id:501,content:text,timestamp:1,is_own:false,sender:'alice'}];pendingHistory[3](m('newest'));pendingHistory[2](m('older'));});
      await page.waitForFunction(()=>document.querySelector('#message-wrap').textContent.includes('newest'));
      assert.ok(!(await page.locator('#message-wrap').textContent()).includes('older'));
      await page.evaluate(()=>{openChat('d:alice');openChat('d:bob');openChat('d:alice');});
      await page.waitForFunction(()=>pendingHistory.length===7);
      await page.evaluate(()=>{
        pendingHistory[6]([{id:600,content:'new successful A',timestamp:1,is_own:false,sender:'alice'}]);
        pendingHistory[4].reject(new Error('stale failure A'));
        pendingHistory[5]([]);
      });
      await page.waitForFunction(()=>document.querySelector('#message-wrap').textContent.includes('new successful A'));
      assert.ok(!(await page.locator('#message-wrap').textContent()).includes('stale failure A'));
      await page.evaluate(()=>{window.delayHistory=false;});
      await back(page);await page.locator('[data-section=contacts]').click();
      await page.locator('#inbox [data-action=add-contact]').click();
      await page.locator('input[name=alias]').fill('<b>Новый контакт</b>');await page.locator('input[name=peer]').fill('new-peer');
      await page.locator('#contact-form [type=submit]').click();await page.waitForFunction(()=>document.querySelector('.header-person strong')?.textContent==='<b>Новый контакт</b>');
      assert.equal(await page.locator('#conversation b').count(),0);
      await back(page);await page.locator('[data-section=groups]').click();await page.locator('#inbox [data-action=create-group]').click();
      await page.locator('input[name=name]').fill('Новая группа');await page.locator('#group-form [type=submit]').click();
      await page.waitForFunction(()=>document.querySelector('.header-person strong')?.textContent==='Новая группа');
      assert.equal(await page.evaluate(()=>window.auditXss),undefined);
      assert.deepEqual(errors,[]);
      if(policy==='on')for(const size of [320,760,1100,1920]){await back(page);await page.setViewportSize({width:size,height:844});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
        // Every settings section: nothing wider than its pane, readable in both themes by the screenshots.
        for(const pane of ['profile','connection','backup','privacy','notifications','appearance','about']){
          await openPane(page,pane);
          assert.deepEqual(await page.evaluate(()=>['#conversation','.settings-pane','#settings-column'].filter(s=>{const el=document.querySelector(s);return el&&el.scrollWidth>el.clientWidth;})),[],`${pane} at ${size}`);
          await capture(page,`settings-${pane}-${size}.png`);
        }}
      await page.close();
    }
    console.log('PASS: both themes × mobile/desktop × CSP on/off; IPC, QR, XSS, paging, drafts, send errors, races, groups and 320/760 widths.');
  }finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
