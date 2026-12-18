'use strict';
// Real index.html + app.js + voice.js in Node VM over a small DOM double, with
// fake microphone, MediaRecorder, Audio and clock. No browser, no real audio:
// this checks logic and markup, not sound, codecs or appearance.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '../dist', name), 'utf8');
const files = {'app.js': read('app.js'), 'voice.js': read('voice.js'), 'index.html': read('index.html')};

// ---------------------------------------------------------------- DOM double
const decode = text => text.replace(/&(amp|lt|gt|quot|#39);/g, (_, n) => ({amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'"}[n]));
const camel = name => name.replace(/-(\w)/g, (_, c) => c.toUpperCase());
const kebab = name => name.replace(/[A-Z]/g, c => '-' + c.toLowerCase());
const VOID = new Set(['input', 'img', 'link', 'br', 'meta', 'hr']);

function createDom(onScript) {
  const observers = [];
  let observerRuns = 0;
  // As in a browser, a record is queued even when the new value equals the old one.
  function mutated(target, type, attribute) {
    for (const o of observers) {
      if (!o.root || !o.root.contains(target)) continue;
      if (type === 'attributes' ? !(o.options.attributes && o.options.attributeFilter.includes(attribute)) : !o.options.childList) continue;
      if (o.queued) continue;
      o.queued = true;
      queueMicrotask(() => { o.queued = false; if (o.root) { observerRuns++; o.callback([]); } });
    }
  }
  class MutationObserver {
    constructor(callback) { this.o = {callback}; observers.push(this.o); }
    observe(root, options) { assert.ok(options.subtree); Object.assign(this.o, {root, options}); }
    disconnect() { this.o.root = null; }
  }
  class Target {
    addEventListener(name, run) { ((this.handlers ??= {})[name] ??= []).push(run); }
    fire(name, event) { for (const run of [...(this.handlers?.[name] || [])]) run(event); }
  }
  class Text { constructor(data) { this.data = data; this.parentNode = null; } get textContent() { return this.data; } }
  class Element extends Target {
    constructor(tag) {
      super();
      Object.assign(this, {tagName: tag.toLowerCase(), childNodes: [], parentNode: null, attributes: new Map(), open: false, clientWidth: 1200, scrollHeight: 0, scrollTop: 0, clientHeight: 0});
      this.style = {setProperty: (k, v) => { this.style[k] = v; }, removeProperty: k => { delete this.style[k]; }};
      this.dataset = new Proxy({}, {
        get: (_, k) => this.getAttribute('data-' + kebab(String(k))) ?? undefined,
        set: (_, k, v) => { this.setAttribute('data-' + kebab(k), v); return true; },
        deleteProperty: (_, k) => { this.attributes.delete('data-' + kebab(k)); return true; },
      });
      const classes = () => (this.getAttribute('class') || '').split(/\s+/).filter(Boolean);
      const write = list => this.setAttribute('class', list.join(' '));
      this.classList = {
        contains: c => classes().includes(c), add: c => write([...new Set([...classes(), c])]), remove: c => write(classes().filter(x => x !== c)),
        toggle: (c, force) => { const has = classes().includes(c), on = force ?? !has; if (on !== has) write(on ? [...classes(), c] : classes().filter(x => x !== c)); return on; },
      };
    }
    getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
    setAttribute(name, value) { this.attributes.set(name, String(value)); mutated(this, 'attributes', name); }
    get children() { return this.childNodes.filter(n => n instanceof Element); }
    get isConnected() { return document.documentElement.contains(this); }
    contains(node) { for (let n = node; n; n = n.parentNode) if (n === this) return true; return false; }
    get textContent() { return this.childNodes.map(n => n.textContent).join(''); }
    set textContent(text) { this.swap(String(text) ? [new Text(String(text))] : []); }
    set innerHTML(html) { this.swap(parse(String(html))); }
    get innerHTML() { return this.childNodes.map(n => n instanceof Text ? n.data : `<${n.tagName}>${n.innerHTML}</${n.tagName}>`).join(''); }
    adopt(nodes) { return nodes.map(n => { const node = typeof n === 'string' ? new Text(n) : n; node.parentNode?.drop(node); node.parentNode = this; return node; }); }
    drop(node) { this.childNodes = this.childNodes.filter(n => n !== node); node.parentNode = null; if (node.contains?.(document.activeElement)) document.activeElement = document.body; mutated(this, 'childList'); }
    swap(nodes) { for (const n of [...this.childNodes]) this.drop(n); this.childNodes = this.adopt(nodes); mutated(this, 'childList'); }
    replaceChildren(...nodes) { this.swap(nodes); }
    append(...nodes) { for (const n of this.adopt(nodes)) { this.childNodes.push(n); if (n.tagName === 'script') onScript(n); } mutated(this, 'childList'); }
    prepend(...nodes) { this.childNodes.unshift(...this.adopt(nodes)); mutated(this, 'childList'); }
    remove() { this.parentNode?.drop(this); }
    all() { return this.children.flatMap(n => [n, ...n.all()]); }
    matches(selector) { return selector.split(',').some(one => matchesChain(this, one.trim().split(/\s+/))); }
    querySelectorAll(selector) { return this.all().filter(n => n.matches(selector)); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    closest(selector) { for (let n = this; n instanceof Element; n = n.parentNode) if (n.matches(selector)) return n; return null; }
    focus() { if (this.isConnected && !this.disabled) { document.activeElement = this; this.emit('focusin'); } }
    emit(name, extra = {}) { const event = {target: this, preventDefault() {}, ...extra}; for (let n = this; n; n = n.parentNode) n.fire(name, event); document.fire(name, event); }
    showModal() { this.open = true; }
    close() { this.open = false; this.fire('close', {}); }
    getContext() { return null; }
  }
  for (const [property, attribute] of [['id', 'id'], ['className', 'class'], ['type', 'type'], ['content', 'content']])
    Object.defineProperty(Element.prototype, property, {get() { return this.getAttribute(attribute) ?? ''; }, set(v) { this.setAttribute(attribute, v); }});
  for (const property of ['disabled', 'hidden'])
    Object.defineProperty(Element.prototype, property, {get() { return this.attributes.has(property); }, set(v) { if (v) this.setAttribute(property, ''); else this.attributes.delete(property); }});
  Object.defineProperty(Element.prototype, 'value', {get() { return this._value ?? (this.tagName === 'textarea' ? this.textContent : this.getAttribute('value') ?? ''); }, set(v) { this._value = String(v); }});

  function matchesChain(node, chain) {
    if (!matchesOne(node, chain.at(-1))) return false;
    if (chain.length === 1) return true;
    for (let n = node.parentNode; n instanceof Element; n = n.parentNode) if (matchesChain(n, chain.slice(0, -1))) return true;
    return false;
  }
  function matchesOne(node, compound) {
    const parts = compound.match(/^[\w-]+|#[\w-]+|\.[\w-]+|\[[^\]]+\]/g);
    assert.equal(parts?.join(''), compound, 'selector outside the DOM double: ' + compound);
    return parts.every(part => {
      if (part[0] === '#') return node.id === part.slice(1);
      if (part[0] === '.') return node.classList.contains(part.slice(1));
      if (part[0] === '[') { const [, name, , value] = /^\[([\w-]+)(=["']?([^"'\]]*)["']?)?\]$/.exec(part); return node.attributes.has(name) && (value === undefined || node.getAttribute(name) === value); }
      return node.tagName === part;
    });
  }
  function parse(html) {
    const root = {childNodes: []}, stack = [root];
    const push = node => { const top = stack.at(-1); top.childNodes.push(node); node.parentNode = top === root ? null : top; };
    for (const [token, close, tag, attributes, self] of html.matchAll(/<!--[^]*?-->|<!doctype[^>]*>|<(\/?)([a-z][\w-]*)((?:\s+[\w:-]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*)\s*(\/?)>|[^<]+/gi)) {
      if (!tag) { if (token[0] !== '<') push(new Text(decode(token))); continue; }
      if (close) { const i = stack.findLastIndex(n => n.tagName === tag.toLowerCase()); if (i > 0) stack.length = i; continue; }
      const node = new Element(tag);
      for (const [, name, , a, b, c] of attributes.matchAll(/([\w:-]+)(\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g)) node.attributes.set(name, decode(a ?? b ?? c ?? ''));
      push(node);
      if (!self && !VOID.has(node.tagName)) stack.push(node);
    }
    return root.childNodes;
  }
  const document = new Target();
  document.hidden = false;
  document.createElement = tag => new Element(tag);
  document.documentElement = new Element('html');
  const html = parse(files['index.html']).find(n => n.tagName === 'html');
  document.documentElement.childNodes = html.childNodes;
  for (const n of html.childNodes) n.parentNode = document.documentElement;
  document.head = document.documentElement.querySelector('head');
  document.body = document.documentElement.querySelector('body');
  document.activeElement = document.body;
  document.querySelector = s => document.documentElement.querySelector(s);
  document.querySelectorAll = s => document.documentElement.querySelectorAll(s);
  return {document, MutationObserver, Target, observerRuns: () => observerRuns};
}

// ---------------------------------------------------------------- application
const flush = async () => { for (let i = 0; i < 6; i++) await new Promise(resolve => setImmediate(resolve)); };
async function until(check, what) { for (let i = 0; i < 500; i++) { if (check()) return; await new Promise(resolve => setImmediate(resolve)); } assert.fail('timed out: ' + what); }
const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return {promise, resolve, reject}; };
const named = (name, message = name) => Object.assign(new Error(message), {name});
const now = Math.floor(Date.now() / 1000);

async function boot(options = {}) {
  let time = 0, timerId = 0;
  const timers = new Map(), calls = [], streams = [], recorders = [], audios = [], urls = new Set(), events = {}, handlers = {}, messages = {};
  let urlCount = 0, urlPeak = 0, unlistened = 0;
  const contacts = options.contacts || [{peer_id: 'anna', alias: 'Анна'}, {peer_id: 'boris', alias: '<img src=x onerror=1>Борис'}];
  const groups = [{group_id: 'team', name: 'Команда', member_count: 3}];
  const context = vm.createContext({});
  const dom = createDom(script => queueMicrotask(() => {
    const name = script.src;
    if (options.missingVoice && name === 'voice.js') return;
    vm.runInContext(files[name], context, {filename: 'dist/' + name});
    script.onload?.();
  }));
  const {document, Target} = dom;

  class Track extends Target { constructor() { super(); this.stopped = false; } stop() { this.stopped = true; } end() { this.fire('ended', {}); } }
  class MediaRecorder {
    static isTypeSupported(type) { return (options.types || ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus']).includes(type); }
    constructor(stream, settings) { if (options.recorderFails) throw named('NotSupportedError', 'recorder refused'); Object.assign(this, {stream, settings, state: 'inactive'}); recorders.push(this); }
    start(slice) { this.state = 'recording'; this.slice = slice; }
    chunk(size = 100, fill = 7) { this.ondataavailable?.({data: new Blob([new Uint8Array(size).fill(fill)])}); }
    stop() { this.state = 'inactive'; if (options.silentStop) return; queueMicrotask(() => { if (!options.emptyStop) this.chunk(3, 9); this.onstop?.(); }); }
  }
  class FakeAudio extends Target {
    constructor() { super(); this.currentTime = 0; this.ended = false; this.paused = true; audios.push(this); }
    canPlayType(type) { return options.cannotPlay ? '' : type ? 'probably' : ''; }
    async play() { if (options.playFails) throw named('NotSupportedError', 'decode failed'); this.paused = false; }
    pause() { if (!this.paused) { this.paused = true; this.fire('pause', {}); } }
    removeAttribute(name) { if (name === 'src') this.src = ''; }
    load() {}
  }
  const api = async (command, params) => {
    calls.push({command, params});
    if (handlers[command]) return handlers[command](params);
    const defaults = {
      get_runtime_status: {phase: 'running', generation: 1}, ensure_node: {phase: 'running'}, get_peer_id: 'self', get_contacts: contacts, get_groups: groups,
      get_node_status: {connected_peers: 1, transport_policy: 'legacy', listen_addresses: [], ui_revision: 1, platform: options.platform || 'windows'},
      get_message_page: () => messages[params.contact] || [], get_group_message_page: () => messages[params.groupId] || [],
      send_voice_message: {voice_id: 'stored'},
    };
    assert.ok(command in defaults, 'unexpected IPC: ' + command);
    return structuredClone(typeof defaults[command] === 'function' ? defaults[command]() : defaults[command]);
  };
  const later = (run, ms, repeat) => { timers.set(++timerId, {run, at: time + (ms || 0), repeat}); return timerId; };
  const windowTarget = new Target(), storage = new Map();
  const window = {
    __TAURI__: {core: {invoke: api}, event: {listen: async (name, run) => { events[name] = run; return () => { unlistened++; }; }}},
    history: {pushState() {}}, addEventListener: (n, f) => windowTarget.addEventListener(n, f),
  };
  Object.assign(context, {
    window, document, console, MutationObserver: dom.MutationObserver, Audio: FakeAudio, Blob, btoa, atob, crypto: globalThis.crypto,
    performance: {now: () => time}, matchMedia: () => ({matches: false}), location: {href: 'tauri://localhost'}, queueMicrotask,
    localStorage: {getItem: k => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v)},
    navigator: options.noDevices ? {} : {mediaDevices: {getUserMedia: async constraints => {
      calls.push({command: 'getUserMedia', params: constraints});
      if (options.microphone) await options.microphone();
      const tracks = [new Track()], stream = {tracks, getTracks: () => tracks, getAudioTracks: () => tracks};
      streams.push(stream);
      return stream;
    }}},
    URL: {createObjectURL: blob => { const url = 'blob:' + ++urlCount; urls.add(url); context.lastBlob = blob; urlPeak = Math.max(urlPeak, urls.size); return url; }, revokeObjectURL: url => assert.ok(urls.delete(url), 'revoked twice: ' + url)},
    setTimeout: (f, ms) => later(f, ms), setInterval: (f, ms) => later(f, ms, ms), clearTimeout: id => timers.delete(id), clearInterval: id => timers.delete(id),
    ME55_ICONS: new Proxy({}, {get: () => '<svg aria-hidden="true"></svg>'}),
  });
  if (!options.noRecorder) context.MediaRecorder = MediaRecorder;

  vm.runInContext(files['app.js'], context, {filename: 'dist/app.js'});
  await flush();
  const $ = s => document.querySelector(s);
  const ui = {
    $, document, calls, streams, recorders, audios, urls, events, handlers, messages, contacts, options, context, window: windowTarget, dom,
    run: code => vm.runInContext(code, context), urlPeak: () => urlPeak, unlistened: () => unlistened, timers,
    sent: () => calls.filter(c => c.command === 'send_voice_message').map(c => c.params),
    async advance(ms) {
      const end = time + ms;
      for (;;) {
        const next = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        const [id, timer] = next;
        time = Math.max(time, timer.at);
        if (timer.repeat) timer.at += timer.repeat; else timers.delete(id);
        timer.run();
      }
      time = end;
      await flush();
    },
    async open(key) { await vm.runInContext(`openChat(${JSON.stringify(key)})`, context); await flush(); },
    async click(target) { const el = typeof target === 'string' ? $(target) : target; assert.ok(el, 'missing ' + target); assert.ok(!el.disabled, 'disabled ' + target); el.emit('click'); await flush(); },
    async act(name) { await ui.click(`[data-voice-action=${name}]`); },
    async type(text) { $('#message-input').value = text; $('#message-input').emit('input'); await flush(); },
    async record(ms = 2000) { await ui.act('start'); recorders.at(-1).chunk(); await ui.advance(ms); },
    async hide(hidden) { document.hidden = hidden; document.fire('visibilitychange', {}); await flush(); },
    note: () => $('.voice-note')?.textContent || '', tray: () => $('.voice-item')?.textContent || '', toast: () => $('#toast').textContent,
    idle: () => !$('.voice-panel') && $('.voice-strip').hidden && streams.every(s => s.tracks.every(t => t.stopped)),
  };
  await ui.open('d:anna');
  return ui;
}
const voiceRow = (id, extra = {}, voice = {}) => ({id, is_own: false, sender: 'anna', content: 'Голосовое сообщение', timestamp: now, expires_at: now + 3600, voice: {voice_id: 'v' + id, duration_ms: 42000, mime: 'audio/webm;codecs=opus', ...voice}, ...extra});

// ---------------------------------------------------------------- tests
const tests = {
  async 'one line in app.js loads the module; microphone replaces send only while the text is empty'() {
    const ui = await boot(), form = ui.$('#composer');
    assert.equal(files['app.js'].match(/voice\.js/g).length, 1);
    assert.ok(ui.document.head.querySelectorAll('link').some(link => link.href === 'voice.css'));
    assert.ok(form.classList.contains('voice-empty'));
    const mic = ui.$('.voice-mic');
    assert.equal(mic.tagName, 'button'); assert.equal(mic.type, 'button'); assert.equal(mic.getAttribute('aria-label'), 'Записать голосовое');
    await ui.type('привет'); assert.ok(!form.classList.contains('voice-empty'));
    await ui.type('   '); assert.ok(form.classList.contains('voice-empty'));
    assert.equal(ui.calls.filter(c => c.command === 'getUserMedia').length, 0, 'microphone must not open by itself');
  },
  async 'text messaging is intact when voice.js does not load'() {
    const ui = await boot({missingVoice: true});
    assert.equal(ui.$('.voice-mic'), null);
    ui.handlers.send_message = () => null;
    await ui.type('текст'); await ui.run('sendMessage()');
    assert.equal(ui.calls.find(c => c.command === 'send_message').params.content, 'текст');
  },
  async 'recording is sent with the exact contract and releases the microphone'() {
    const ui = await boot();
    await ui.act('start');
    assert.equal(ui.streams[0].tracks[0].stopped, false);
    assert.equal(ui.recorders[0].settings.mimeType, 'audio/webm;codecs=opus');
    assert.ok(ui.recorders[0].settings.audioBitsPerSecond >= 16000 && ui.recorders[0].settings.audioBitsPerSecond <= 24000);
    assert.ok(ui.$('#composer').classList.contains('voice-active'));
    ui.recorders[0].chunk(4, 1); await ui.advance(7300);
    assert.equal(ui.$('.voice-timer').textContent, '0:07 / 5:00');
    await ui.act('finish'); await until(() => ui.sent().length === 1 && !ui.$('.voice-item'), 'send');
    const params = ui.sent()[0];
    assert.deepEqual(Object.keys(params).sort(), ['bytes_b64', 'chat', 'client_id', 'duration_ms', 'mime']);
    assert.equal(JSON.stringify(params.chat), '{"kind":"direct","id":"anna"}');
    assert.deepEqual([...Buffer.from(params.bytes_b64, 'base64')], [1, 1, 1, 1, 9, 9, 9]);
    assert.equal(params.mime, 'audio/webm;codecs=opus'); assert.equal(params.duration_ms, 7300); assert.match(params.client_id, /^[0-9a-f]{32}$/);
    assert.ok(ui.idle());
    await ui.open('g:team'); await ui.record(); await ui.act('finish'); await until(() => ui.sent().length === 2, 'group send');
    assert.equal(JSON.stringify(ui.sent()[1].chat), '{"kind":"group","id":"team"}');
    assert.notEqual(ui.sent()[1].client_id, params.client_id);
  },
  async 'ogg is the fallback format'() {
    const ui = await boot({types: ['audio/ogg;codecs=opus']});
    await ui.record(); await ui.act('finish'); await until(() => ui.sent().length === 1, 'send');
    assert.equal(ui.sent()[0].mime, 'audio/ogg;codecs=opus');
  },
  async 'keyboard: space starts, space stops, then the send button has focus'() {
    const ui = await boot(), space = async () => { assert.equal(ui.document.activeElement.tagName, 'button'); await ui.click(ui.document.activeElement); };
    ui.$('.voice-mic').focus(); await space();
    assert.equal(ui.document.activeElement.dataset.voiceAction, 'stop');
    ui.recorders[0].chunk(); await ui.advance(1000); await space();
    assert.equal(ui.sent().length, 0, 'stop must not send');
    assert.equal(ui.document.activeElement.dataset.voiceAction, 'send-held');
    await space(); await until(() => ui.sent().length === 1, 'send');
    for (const button of ui.document.querySelectorAll('[data-voice-action]')) assert.ok(button.getAttribute('aria-label'));
  },
  async 'five-minute limit warns, stops the microphone and keeps the recording unsent'() {
    const ui = await boot();
    await ui.act('start'); ui.recorders[0].chunk();
    await ui.advance(292000); assert.match(ui.$('.voice-hint').textContent, /Осталось 0:08/);
    await ui.advance(8000);
    assert.ok(ui.idle()); assert.equal(ui.sent().length, 0); assert.match(ui.tray(), /предел длительности/);
    await ui.act('send-held'); await until(() => ui.sent().length === 1, 'send');
    assert.equal(ui.sent()[0].duration_ms, 300000);
  },
  async 'size limit stops early and the result stays inside it'() {
    const ui = await boot();
    await ui.act('start'); await ui.advance(1000); ui.recorders[0].chunk(1024 * 1024 - 64 * 1024); await flush();
    assert.ok(ui.idle()); assert.match(ui.tray(), /предел размера/);
  },
  async 'microphone refusal explains the way to settings and allows another try'() {
    let refuse = true;
    for (const [platform, place] of [['windows', /Параметры Windows/], ['android', /Настройки Android/], ['linux', /настройки системы/]]) {
      refuse = true;
      const ui = await boot({platform, microphone: async () => { if (refuse) throw named('NotAllowedError'); }});
      await ui.act('start');
      assert.match(ui.note(), /Нет доступа к микрофону/); assert.match(ui.note(), place);
      assert.equal(ui.$('.voice-note p').getAttribute('role'), 'alert'); assert.ok(ui.idle());
      refuse = false; await ui.record();
      assert.equal(ui.note(), ''); assert.ok(ui.$('.voice-panel'));
    }
    for (const [name, text] of [['NotFoundError', /не найден/], ['NotReadableError', /занят/], ['AbortError', /Не удалось включить/]]) {
      const ui = await boot({microphone: async () => { throw named(name); }});
      await ui.act('start'); assert.match(ui.note(), text); await ui.act('dismiss'); assert.equal(ui.note(), '');
    }
  },
  async 'missing devices, recorder or codec are explained without opening the microphone'() {
    for (const options of [{noDevices: true}, {noRecorder: true}, {types: []}]) {
      const ui = await boot(options); await ui.act('start');
      assert.match(ui.note(), /Запись голоса недоступна/); assert.equal(ui.streams.length, 0); assert.equal(ui.$('.voice-panel'), null);
    }
    const ui = await boot({recorderFails: true}); await ui.act('start');
    assert.match(ui.note(), /Не удалось начать запись/); assert.ok(ui.idle());
  },
  async 'cancel by button and by swipe drops the recording; a short swipe does not'() {
    const ui = await boot();
    await ui.record(); await ui.act('cancel');
    assert.ok(ui.idle()); assert.equal(ui.tray(), '');
    await ui.record();
    const panel = ui.$('.voice-panel'), swipe = async to => { panel.emit('pointerdown', {clientX: 300, isPrimary: true}); panel.emit('pointermove', {clientX: to}); panel.emit('pointerup'); await flush(); };
    await swipe(250); assert.ok(ui.$('.voice-panel'), 'short swipe'); assert.equal(panel.style['--voice-swipe'], '0px');
    panel.emit('pointerdown', {clientX: 300}); panel.emit('pointermove', {clientX: 100}); panel.emit('pointercancel'); await flush(); assert.ok(ui.$('.voice-panel'), 'interrupted swipe');
    await swipe(200); assert.ok(ui.idle()); assert.equal(ui.sent().length, 0); assert.equal(ui.tray(), '');
  },
  async 'cancel while the system is asking stops a late microphone stream'() {
    const gate = deferred(), ui = await boot({microphone: () => gate.promise});
    await ui.act('start'); assert.match(ui.$('.voice-timer').textContent, /Ждём микрофон/); assert.ok(ui.$('[data-voice-action=finish]').disabled);
    await ui.act('cancel'); gate.resolve(); await flush();
    assert.equal(ui.streams.length, 1); assert.ok(ui.idle()); assert.equal(ui.recorders.length, 0);
  },
  async 'empty, too short and silent-stop recordings end in a clear state'() {
    let ui = await boot({emptyStop: true});
    await ui.act('start'); await ui.advance(2000); await ui.act('finish');
    assert.match(ui.note(), /нет звука/); assert.ok(ui.idle()); assert.equal(ui.sent().length, 0);
    ui = await boot(); await ui.record(200); await ui.act('finish');
    assert.match(ui.note(), /слишком короткая/); assert.ok(ui.idle()); assert.equal(ui.sent().length, 0);
    ui = await boot({silentStop: true}); await ui.record(); await ui.act('stop');
    assert.match(ui.$('.voice-timer').textContent, /Завершаем/); await ui.advance(3000);
    assert.ok(ui.idle()); assert.match(ui.tray(), /готово к отправке/);
  },
  async 'lost microphone track keeps what was recorded'() {
    const ui = await boot(); await ui.record(); ui.streams[0].tracks[0].end(); await flush();
    assert.ok(ui.idle()); assert.match(ui.tray(), /Микрофон отключился/); assert.equal(ui.sent().length, 0);
    const other = await boot(); await other.record(); other.recorders[0].stop(); await flush(); // Recorder stopped first.
    assert.ok(other.idle()); assert.match(other.tray(), /Микрофон отключился/);
  },
  async 'going to background stops the microphone and keeps the recording'() {
    const ui = await boot(); await ui.record(); await ui.hide(true);
    assert.ok(ui.idle()); await ui.hide(false); assert.match(ui.tray(), /ушло в фон/); assert.equal(ui.sent().length, 0);
    await ui.act('send-held'); await until(() => ui.sent().length === 1, 'send');
  },
  async 'chat switch: recording goes to its own chat and no draft is lost'() {
    const ui = await boot();
    await ui.open('d:boris'); await ui.type('черновик Борису'); await ui.open('d:anna');
    await ui.record(); await ui.open('d:boris');
    assert.equal(ui.$('#message-input').value, 'черновик Борису'); assert.equal(ui.$('.voice-strip').hidden, false);
    assert.equal(ui.$('.voice-strip .voice-target').textContent, 'Для «Анна»'); assert.ok(!ui.$('#composer').classList.contains('voice-active'));
    await ui.type(''); await ui.click('.voice-mic'); assert.match(ui.toast(), /Уже идёт запись для «Анна»/); assert.equal(ui.streams.length, 1);
    await ui.type('черновик Борису');
    await ui.act('finish'); await until(() => ui.sent().length === 1, 'send'); await flush();
    assert.equal(ui.sent()[0].chat.id, 'anna'); assert.equal(ui.$('#message-input').value, 'черновик Борису'); assert.ok(ui.idle());
    // Back to the composer of the original chat, and to the list on a narrow screen.
    await ui.open('d:anna'); await ui.record(); await ui.open('d:boris'); await ui.open('d:anna'); assert.ok(ui.$('#composer .voice-panel'));
    ui.$('#app').clientWidth = 390; await ui.run("action('back')"); await flush(); assert.equal(ui.$('.voice-strip').hidden, false);
  },
  async 'failed send keeps bytes, id and text draft; errors and names are never markup'() {
    const ui = await boot(); let fail = true;
    ui.handlers.send_voice_message = () => { if (fail) throw new Error('<img src=x onerror=1> диск'); return null; };
    await ui.open('d:boris'); await ui.record(); await ui.act('finish'); await until(() => /не отправлено/.test(ui.tray()), 'failure');
    assert.match(ui.tray(), /<img src=x onerror=1> диск/); assert.equal(ui.document.querySelectorAll('img').length, 0);
    await ui.type('пишу дальше');
    await ui.run('sync()'); await flush(); assert.equal(ui.$('#message-input').value, 'пишу дальше'); assert.match(ui.tray(), /не отправлено/);
    fail = false; await ui.act('send-held'); await until(() => ui.sent().length === 2 && !ui.$('.voice-item'), 'retry');
    assert.deepEqual(ui.sent()[0], ui.sent()[1]); assert.equal(ui.$('#message-input').value, 'пишу дальше');
  },
  async 'a double click sends once; delete removes an unsent recording'() {
    const ui = await boot(), gate = deferred(); ui.handlers.send_voice_message = () => gate.promise;
    await ui.record(); await ui.act('stop'); const button = ui.$('[data-voice-action=send-held]');
    button.emit('click'); button.emit('click'); await until(() => ui.sent().length === 1, 'send'); await flush();
    assert.equal(ui.sent().length, 1); assert.match(ui.tray(), /Отправляем/);
    ui.events['voice-send-progress']({payload: {client_id: ui.sent()[0].client_id, sent_parts: 2, total_parts: 5}}); await flush(); assert.match(ui.tray(), /Часть 2 из 5/);
    gate.resolve(null); await until(() => !ui.$('.voice-item'), 'done');
    await ui.record(); await ui.act('stop'); await ui.act('discard'); assert.equal(ui.tray(), ''); assert.equal(ui.sent().length, 1);
  },
  async 'bubble keeps the DeliverySnapshot status of text and never says read'() {
    const ui = await boot(), delivery = {state: 'acknowledged', expires_at: now + 3600};
    ui.messages.anna = [voiceRow(1, {is_own: true, delivery}), voiceRow(2, {is_own: true, voice: undefined, content: 'текст', delivery}), voiceRow(3, {}, {ready: false}), voiceRow(4, {content: 'старая запись'}, {voice_id: null})];
    await ui.open('d:anna');
    const article = id => ui.$(`[data-message-id="${id}"]`);
    assert.match(article(1).querySelector('.status-label').textContent, /Получено устройством/);
    assert.equal(article(1).querySelector('.status-label').textContent, article(2).querySelector('.status-label').textContent);
    assert.equal(article(1).querySelector('.voice-time').textContent, '0:42'); assert.equal(article(2).querySelector('.bubble').textContent, 'текст');
    assert.match(article(1).querySelector('.voice-play').getAttribute('aria-label'), /0 мин 42 с/);
    assert.ok(article(3).querySelector('.voice-play').disabled); assert.match(article(3).textContent, /ещё загружается/);
    assert.equal(article(4).querySelector('.bubble').textContent, 'старая запись');
    assert.doesNotMatch(ui.$('#message-wrap').textContent, /прочитано/i);
    ui.messages.anna[0].delivery.state = 'sending'; await ui.run('sync()'); await flush();
    ui.events['voice-send-progress']({payload: {voice_id: 'v1', sent_parts: 3, total_parts: 8}}); await flush(); assert.match(article(1).textContent, /Передано частей: 3 из 8/);
    ui.events['voice-send-progress']({payload: {voice_id: 'v1', sent_parts: 9, total_parts: 8}}); await flush(); assert.match(article(1).textContent, /3 из 8/);
    ui.messages.anna[0].delivery.state = 'acknowledged'; await ui.run('sync()'); await flush(); assert.doesNotMatch(article(1).textContent, /Передано/);
  },
  async 'playback: play, pause, progress, re-render, end; one file at a time, every URL released'() {
    const ui = await boot(); ui.messages.anna = [voiceRow(1), voiceRow(2)]; await ui.open('d:anna');
    ui.handlers.get_voice_blob = ({voice_id}) => voice_id === 'v1' ? {mime: 'audio/webm;codecs=opus', bytes_b64: btoa('abc')} : new Uint8Array([1, 2]).buffer;
    const button = id => ui.$(`[data-message-id="${id}"] .voice-play`), time = id => ui.$(`[data-message-id="${id}"] .voice-time`).textContent;
    button(1).focus(); await ui.click(button(1));
    assert.equal(ui.context.lastBlob.size, 3); assert.equal(ui.context.lastBlob.type, 'audio/webm;codecs=opus'); assert.equal(ui.audios.at(-1).src, 'blob:1');
    ui.audios.at(-1).currentTime = 21; ui.audios.at(-1).fire('timeupdate', {}); await flush();
    assert.equal(time(1), '0:21 / 0:42'); assert.equal(ui.$('[data-message-id="1"] .voice-track').getAttribute('aria-valuenow'), '50');
    await ui.run('sync()'); await flush(); // app.js rebuilds all bubbles.
    assert.equal(time(1), '0:21 / 0:42'); assert.equal(ui.urls.size, 1); assert.equal(ui.document.activeElement, button(1)); assert.match(button(1).getAttribute('aria-label'), /Приостановить/);
    await ui.click(button(1)); assert.ok(ui.audios.at(-1).paused); await ui.click(button(1)); assert.ok(!ui.audios.at(-1).paused);
    assert.equal(ui.calls.filter(c => c.command === 'get_voice_blob').length, 1, 'resume must not reload');
    await ui.click(button(2)); assert.deepEqual([...ui.urls], ['blob:2']); assert.equal(time(1), '0:42');
    ui.audios.at(-1).fire('ended', {}); await flush(); assert.equal(ui.urls.size, 0);
    await ui.click(button(2)); await ui.open('d:boris'); assert.equal(ui.urls.size, 0); assert.ok(ui.audios.at(-1).paused);
    assert.equal(ui.urlPeak(), 1);
  },
  async 'playback failures, stale loads and recording during playback leave nothing behind'() {
    const ui = await boot(); ui.messages.anna = [voiceRow(1), voiceRow(2), voiceRow(3, {}, {mime: 'text/html'})]; await ui.open('d:anna');
    const button = id => ui.$(`[data-message-id="${id}"] .voice-play`), slow = deferred(), file = {bytes: [1, 2, 3]};
    ui.handlers.get_voice_blob = ({voice_id}) => voice_id === 'v1' ? slow.promise : file;
    await ui.click(button(1)); await ui.click(button(2)); slow.resolve(file); await flush(); assert.equal(ui.urls.size, 1); assert.match(button(2).getAttribute('aria-label'), /Приостановить/);
    await ui.record(); assert.equal(ui.urls.size, 0, 'recording stops playback');
    await ui.click(button(2)); assert.match(ui.toast(), /завершите запись/); await ui.act('cancel');
    await ui.click(button(3)); assert.match(ui.toast(), /не поддерживает этот формат/);
    for (const bad of [() => { throw new Error('нет файла'); }, () => ({bytes_b64: ''}), () => ({bytes: new Uint8Array(1024 * 1024 + 1)}), () => ({mime: 'text/html', bytes: [1]})]) {
      ui.handlers.get_voice_blob = bad; await ui.click(button(2)); assert.match(ui.toast(), /Не удалось воспроизвести/); assert.match(button(2).getAttribute('aria-label'), /Повторить/); assert.equal(ui.urls.size, 0);
    }
    ui.handlers.get_voice_blob = () => file; ui.options.playFails = true; await ui.click(button(2)); assert.match(ui.toast(), /decode failed/); assert.equal(ui.urls.size, 0);
    ui.options.playFails = false; await ui.click(button(2)); ui.audios.at(-1).fire('error', {}); await flush(); assert.equal(ui.urls.size, 0); assert.match(ui.toast(), /повреждён/);
  },
  async 'an unsent recording can be heard before sending without a backend call'() {
    const ui = await boot(); await ui.record(); await ui.act('stop'); await ui.click('.voice-item .voice-play');
    assert.equal(ui.urls.size, 1); assert.equal(ui.calls.filter(c => c.command === 'get_voice_blob').length, 0);
    await ui.act('discard'); assert.equal(ui.urls.size, 0);
  },
  async 'a message that needs a new send returns the recording, not its placeholder text'() {
    const ui = await boot(); ui.messages.anna = [voiceRow(5, {is_own: true, delivery: {state: 'failed', expires_at: now + 3600, error_code: 'expired_prekey'}})]; await ui.open('d:anna');
    ui.handlers.get_voice_blob = () => ({bytes: [4, 5]}); await ui.type('мой текст'); await ui.act('resend');
    assert.equal(ui.$('#message-input').value, 'мой текст'); assert.equal(ui.sent().length, 0); assert.match(ui.tray(), /Нужна новая отправка/);
    await ui.act('send-held'); await until(() => ui.sent().length === 1, 'send'); assert.equal(ui.sent()[0].bytes_b64, btoa('\x04\x05')); assert.equal(ui.sent()[0].duration_ms, 42000);
  },
  async 'deleting the contact during recording turns the microphone off'() {
    const ui = await boot(); await ui.record(); ui.contacts.shift(); await ui.run('sync()'); await flush();
    assert.ok(ui.idle()); assert.match(ui.toast(), /больше нет/); assert.equal(ui.sent().length, 0);
  },
  async 'closing the page releases microphone, audio and listeners; the observer settles'() {
    const ui = await boot(); ui.messages.anna = [voiceRow(1)]; await ui.open('d:anna');
    const before = ui.dom.observerRuns(); await flush(); await flush(); assert.equal(ui.dom.observerRuns(), before, 'refresh must not feed itself');
    ui.handlers.get_voice_blob = () => ({bytes: [1]}); await ui.click('.voice-play'); assert.equal(ui.urls.size, 1);
    ui.window.fire('pagehide', {}); await flush(); assert.equal(ui.urls.size, 0); assert.equal(ui.unlistened(), 3);
    const other = await boot(); await other.record(); other.window.fire('pagehide', {}); await flush();
    assert.ok(other.streams[0].tracks[0].stopped); assert.equal(other.sent().length, 0);
  },
};

(async () => {
  let failed = 0;
  for (const [name, run] of Object.entries(tests)) {
    try { await run(); console.log('PASS ' + name); } catch (error) { failed++; console.error('FAIL ' + name); console.error(error); }
  }
  const total = Object.keys(tests).length;
  console.log(`ui_voice.cjs: ${total - failed} passed, ${failed} failed; actual dist/index.html, app.js and voice.js evaluated; no browser`);
  if (failed) process.exitCode = 1;
})();
