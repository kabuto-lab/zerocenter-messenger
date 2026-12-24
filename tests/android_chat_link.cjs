'use strict';
// The script ChatLink.kt runs in the page after a tap on a notification.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const kotlin = fs.readFileSync(path.join(root, 'gen/android/app/src/main/java/network/me55/app/ChatLink.kt'), 'utf8');
const page = fs.readFileSync(path.join(root, 'dist/app.js'), 'utf8');
const key = 'd:12D3KooWAbCdEfGhJkLmNpQrStUvWxYz123456789AbCdEfGhJkL';
const template = kotlin.match(/return """([\s\S]*?)"""/)[1];
const script = template.replace('$safe', key);

function world(extra = '') {
  const timers = [];
  const context = vm.createContext({ setTimeout: fn => timers.push(fn), log: [] });
  vm.runInContext('var window=globalThis;' + extra, context);
  return { context, tick(n = 1) { while (n-- && timers.length) timers.shift()(); }, timers };
}
const app = `const state={selected:null,section:'chats'};let known=[];
  function chatByKey(k){return known.includes(k)?{key:k}:undefined;}
  function setSection(s){state.section=s;log.push('section '+s);}
  async function openChat(k){state.selected=k;log.push('open '+k);}`;
const run = w => vm.runInContext(script, w.context);
const log = w => vm.runInContext('[...log]', w.context).join('|');

{ // Waits until the node has started and the list is there, then opens once.
  const w = world(app); run(w); w.tick(5);
  assert.equal(log(w), '');
  vm.runInContext(`known=['${key}']`, w.context); w.tick(5);
  assert.equal(log(w), `open ${key}`); assert.equal(w.timers.length, 0);
}
{ // From the profile page the chat would stay invisible.
  const w = world(app); vm.runInContext(`state.section='profile';known=['${key}']`, w.context); run(w);
  assert.equal(log(w), `section chats|open ${key}`);
}
{ // The user has opened another chat meanwhile: do not pull them out of it.
  const w = world(app); run(w);
  vm.runInContext(`state.selected='d:other';known=['${key}']`, w.context); w.tick(5);
  assert.equal(log(w), ''); assert.equal(w.timers.length, 0);
}
{ // An unknown chat, for example from a foreign Intent, ends in nothing.
  const w = world(app); run(w); w.tick(1000);
  assert.equal(log(w), ''); assert.equal(w.timers.length, 0);
}
{ // The page may offer its own entry point.
  const w = world(app + ';window.ME55OpenChat=k=>log.push("own "+k);'); run(w);
  assert.equal(log(w), `own ${key}`);
}
// The names the script relies on still exist in the real page.
if (!/ME55OpenChat\s*=/.test(page)) {
  for (const name of ['openChat', 'chatByKey', 'setSection']) {
    assert.match(page, new RegExp(`^(?:async )?function ${name}\\(`, 'm'), `dist/app.js lacks ${name}()`);
  }
  assert.match(page, /^const state = \{/m);
}
console.log('android_chat_link: 5 cases passed');
