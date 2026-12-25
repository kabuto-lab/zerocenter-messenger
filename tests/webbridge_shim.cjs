'use strict';
// Protocol/client checks in Node VM; no browser, WebView or user profile.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../packaging/ubuntu-touch/www/me55-bridge.js'), 'utf8');

function shell(authenticatedBootstrap = true) {
  const sockets = [];
  const timers = new Map();
  let timerId = 0;
  class Socket {
    constructor(url) { this.url = url; this.sent = []; sockets.push(this); }
    send(frame) { this.sent.push(JSON.parse(frame)); }
    close() { if (this.onclose) this.onclose(); }
    receive(value) { this.onmessage({data: JSON.stringify(value)}); }
  }
  const window = authenticatedBootstrap ? {__ME55_BRIDGE_TOKEN__: '29'.repeat(32)} : {};
  vm.runInNewContext(source, {
    window, WebSocket: Socket, Map, Promise, Error,
    setTimeout(callback, ms) { const id = ++timerId; timers.set(id, {callback, ms}); return id; },
    clearTimeout(id) { timers.delete(id); }
  });
  return {window, sockets, timers, invoke: window.__TAURI__.core.invoke};
}

(async () => {
  const missing = shell(false);
  assert.equal(missing.sockets.length, 0);
  await assert.rejects(missing.invoke('get_peer_id'), /private bridge session/);

  const app = shell();
  assert.equal(app.window.__ME55_BRIDGE_TOKEN__, undefined);
  const socket = app.sockets[0];
  assert.equal(socket.url, 'ws://127.0.0.1:8787/');
  assert.ok(!socket.url.includes('29'.repeat(32)));
  const result = app.invoke('get_peer_id');
  socket.onopen();
  assert.equal(socket.sent.length, 1, 'command preceded authentication');
  assert.equal(socket.sent[0].type, 'authenticate');
  socket.receive({authenticated: true});
  assert.equal(socket.sent.length, 2);
  assert.equal(socket.sent[1].method, 'get_peer_id');
  socket.receive({id: socket.sent[1].id, ok: true, result: 'test-peer'});
  assert.equal(await result, 'test-peer');

  // Voice: options meant for Tauri are ignored and the largest part fits one request.
  const part = app.invoke('voice_upload_part', {client_id: 'f'.repeat(32), index: 23, bytes_b64: 'A'.repeat(60000)}, {headers: {'me55-voice': 'x'}});
  assert.deepEqual(Object.keys(socket.sent[2]).sort(), ['id', 'method', 'params']);
  assert.ok(JSON.stringify(socket.sent[2]).length <= 64 * 1024);
  socket.receive({id: socket.sent[2].id, ok: false, error: 'synthetic'});
  await assert.rejects(part, /synthetic/);

  const reconnect = shell();
  const first = reconnect.sockets[0];
  first.onopen();
  const rejected = reconnect.invoke('send_message', {content: 'never replay this rejected request'}).catch(error => error);
  first.onclose();
  assert.match((await rejected).message, /disconnected/);
  const retry = [...reconnect.timers.values()].find(timer => timer.ms === 1000);
  assert.ok(retry);
  retry.callback();
  const second = reconnect.sockets[1];
  second.onopen();
  second.receive({authenticated: true});
  assert.deepEqual(second.sent.map(frame => frame.type || frame.method), ['authenticate']);

  const timed = shell();
  const timeoutResult = timed.invoke('send_message').catch(error => error);
  [...timed.timers.values()].find(timer => timer.ms === 35000).callback();
  assert.match((await timeoutResult).message, /timed out/);
  timed.sockets[0].onopen();
  timed.sockets[0].receive({authenticated: true});
  assert.equal(timed.sockets[0].sent.length, 1, 'expired unsent command was replayed');

  const bounded = shell();
  const pending = Array.from({length: 64}, () => bounded.invoke('get_peer_id').catch(error => error));
  await assert.rejects(bounded.invoke('get_peer_id'), /request limit/);
  bounded.sockets[0].onclose();
  await Promise.all(pending);
  process.stdout.write('Webbridge shim: private bootstrap, auth ordering, reply, reconnect, timeout and queue bounds passed.\n');
})().catch(error => { console.error(error); process.exitCode = 1; });
