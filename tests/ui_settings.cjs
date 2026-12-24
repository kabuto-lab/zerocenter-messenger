'use strict';
// Settings, key checks, first steps, notifications and error texts: the real
// index.html + app.js + settings.js in the DOM double of ui_voice.cjs. No browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {boot, flush} = require('./ui_voice.cjs');
const read = name => fs.readFileSync(path.join(__dirname, '../dist', name), 'utf8');

const PEER = '12D3KooWSelf' + 'x'.repeat(40);
const CODE = 'aaaaa bbbbb ccccc ddddd eeeee 11111 22222 33333';
const info = extra => ({version: '1.2.3', source_id: null, build_date: null, platform: 'windows', notifications: true, ...extra});
const settingsView = (policy = 'https_only', extra = {}) => ({settings: {version: 1, policy, bootstraps: [], relays: ['/dns4/r/x'], mailbox_keepers: []}, can_change: true, locked_reason: null, https_supported: true, runtime: {phase: 'running', generation: 1, error_code: null}, ...extra});
// A small stateful node: what the page writes is what it reads back.
async function start(options = {}) {
  const node = {name: options.name ?? null, view: options.view || settingsView(), status: {connected_peers: 1, transport_policy: 'https_only', transport_degraded: false, strict_active: true, relay_reservations: 1, relayed_peers: [], listen_addresses: ['/dns4/xn--e1afmkfd.xn--p1ai/tcp/443/tls/ws/p2p/12D3/p2p-circuit/p2p/me'], pending_outgoing: 0, ui_revision: 1, platform: 'windows', ...options.status}};
  const contacts = options.contacts || [{peer_id: 'anna', alias: 'Анна', verification: 'unverified'}, {peer_id: 'boris', alias: '<img src=x onerror=1>', verification: 'unverified'}];
  const ui = await boot({closed: true, ...options, contacts, handlers: {
    get_peer_id: () => PEER, get_node_status: () => structuredClone(node.status), get_app_info: () => info(options.info),
    get_display_name: () => node.name, set_display_name: ({name}) => { node.name = name || null; return node.name; },
    get_transport_settings: () => structuredClone(node.view),
    set_transport_settings: ({settings}) => { node.view.settings = settings; node.status.transport_policy = settings.policy; node.view.runtime.generation++; return structuredClone(node.view); },
    get_runtime_status: () => structuredClone(node.view.runtime),
    get_safety: ({peerId}) => ({safety_number: CODE, verification: contacts.find(c => c.peer_id === peerId).verification}),
    set_verified: ({peerId, safetyNumber}) => { contacts.find(c => c.peer_id === peerId).verification = safetyNumber ? 'verified' : 'unverified'; node.status.ui_revision++; return null; },
    add_contact: ({peerId, alias}) => { const old = contacts.find(c => c.peer_id === peerId); if (old) old.alias = alias; else contacts.push({peer_id: peerId, alias, verification: 'unverified'}); node.status.ui_revision++; return null; },
    notify_message: () => null, ...options.handlers,
  }});
  return Object.assign(ui, {node, contacts,
    asked: name => ui.calls.filter(c => c.command === name).map(c => structuredClone(c.params)),
    settings: async pane => { await ui.click('[data-section=profile]'); if (pane) await ui.click(`[data-pane=${pane}]`); },
    pane: () => ui.$('#conversation').textContent, list: () => ui.$('#inbox').textContent, sheet: () => ui.$('#sheet-content').textContent,
    async submit(form, values) { for (const [name, value] of Object.entries(values)) ui.$(`${form} [name=${name}]`).value = value; ui.$(form).emit('submit'); await flush(); },
  });
}
const names = ['profile', 'connection', 'backup', 'privacy', 'notifications', 'appearance', 'about'];

const tests = {
  async 'every section opens, one is current, and every button does something'() {
    const ui = await start();
    await ui.settings();
    assert.deepEqual(ui.document.querySelectorAll('.settings-item').map(b => b.dataset.pane), names);
    // Actions the click handler knows, by its own source.
    const code = read('app.js') + read('settings.js'), known = name => code.includes(`name==='${name}'`) || new RegExp(`(^|[\\s,{])'?${name}'?:`, 'm').test(code.slice(code.indexOf('const settingsActions=')));
    for (const name of names) {
      await ui.click(`.settings-item[data-pane=${name}]`);
      assert.deepEqual(ui.document.querySelectorAll('[aria-current=true]').map(b => b.dataset.pane), [name]);
      const title = ui.$('#settings-title').textContent;
      assert.equal(title, ui.$(`.settings-item[data-pane=${name}] strong`).textContent);
      for (const button of ui.$('#conversation').querySelectorAll('button')) {
        const {action, pane, copy, theme, policy, safety} = button.dataset;
        assert.ok(action ? known(action) : pane || copy || theme || policy || safety, `${name}: dead button ${button.textContent}`);
        assert.ok(button.textContent.trim() || button.getAttribute('aria-label'), name + ': nameless button');
      }
    }
    assert.doesNotMatch(ui.list(), /Открыть профиль|Мой профиль/);
  },
  async 'name: initials while typing, saved to the node, kept through refreshes, removable'() {
    const ui = await start();
    await ui.settings('profile');
    const input = ui.$('#display-name'); input.focus(); input.value = 'анна  каренина'; input.emit('input');
    assert.equal(ui.$('#own-avatar').textContent, 'АК');
    ui.node.status.pending_outgoing = 3; await ui.run('sync()'); await flush();
    assert.equal(ui.$('#display-name'), input, 'a refresh must not replace the field'); assert.equal(input.value, 'анна  каренина');
    input.emit('change'); await flush();
    assert.deepEqual(ui.asked('set_display_name'), [{name: 'анна каренина'}]); assert.match(ui.list(), /анна каренина/);
    assert.equal(ui.$('.settings-me .avatar').textContent, 'АК');
    ui.$('#profile-form').emit('submit'); input.emit('change'); await flush(); assert.equal(ui.asked('set_display_name').length, 1, 'unchanged name is not written again');
    ui.$('#display-name').value = '👩‍🚀 <b>'; ui.$('#display-name').emit('change'); await flush();
    assert.equal(ui.$('.settings-me b'), null, 'a name is text'); assert.match(ui.list(), /<b>/);
    ui.$('#display-name').value = ''; ui.$('#display-name').emit('change'); await flush(); assert.match(ui.list(), /Имя не задано/); assert.equal(ui.node.name, null);
  },
  async 'a refused name stays in the field with the reason'() {
    const ui = await start({handlers: {set_display_name: () => { throw new Error('Имя слишком длинное.'); }}});
    await ui.settings('profile'); ui.$('#display-name').value = 'Анна'; ui.$('#display-name').emit('change'); await flush();
    assert.match(ui.$('#name-error').textContent, /Имя не сохранено.*слишком длинное/); assert.equal(ui.$('#display-name').value, 'Анна'); assert.match(ui.list(), /Имя не задано/);
  },
  async 'the old clear-text name moves into the profile once, and only once it is stored'() {
    const storage = new Map([['me55.name.' + PEER, 'Анна']]);
    let ui = await start({storage, handlers: {set_display_name: () => { throw new Error('disk'); }}});
    assert.equal(storage.get('me55.name.' + PEER), 'Анна', 'not lost when saving fails');
    ui = await start({storage}); assert.equal(ui.node.name, 'Анна'); assert.ok(!storage.has('me55.name.' + PEER));
    storage.set('me55.name.' + PEER, 'Старое'); ui = await start({storage, name: 'Новое'}); assert.equal(ui.node.name, 'Новое'); assert.ok(!storage.has('me55.name.' + PEER));
  },
  async 'contact code: painted QR, whole ID, share only where it works'() {
    let ui = await start(); await ui.settings('profile');
    assert.ok(ui.$('#pane-qr').painted > 100); assert.equal(ui.$('.contact-code .id-code').textContent, PEER); assert.equal(ui.$('.contact-code b').textContent, '12D3KooW');
    assert.equal(ui.$(`[data-copy=${PEER}]`).textContent, 'Скопировать'); assert.equal(ui.$('[data-action=share-code]'), null);
    await ui.click('.contact-code [data-action=my-qr]'); assert.ok(ui.$('#profile-qr').painted > 100);
    const shared = []; ui = await start({navigator: {share: async data => { shared.push(data.text); }}}); await ui.settings('profile'); await ui.click('[data-action=share-code]'); assert.deepEqual(shared, [PEER]);
    ui = await start(); ui.context.window.ME55Share = {shareText: (title, text) => shared.push(text)}; await ui.settings('profile'); await ui.click('[data-action=share-code]'); assert.equal(shared.length, 2);
  },
  async 'connection: real state, one check, direct only after confirmation'() {
    const ui = await start({status: {pending_outgoing: 4}}); await ui.settings('connection');
    assert.match(ui.pane(), /Серверпример\.рф/); assert.match(ui.pane(), /подтверждения4/); assert.match(ui.pane(), /СостояниеПодключено/);
    const pressed = () => ui.document.querySelectorAll('[data-policy]').filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.dataset.policy);
    assert.deepEqual(pressed(), ['https_only']);
    await ui.click('[data-policy=https_only]'); assert.equal(ui.asked('set_transport_settings').length, 0);
    await ui.click('[data-policy=legacy]'); assert.match(ui.sheet(), /Перейти на прямое/); assert.equal(ui.asked('set_transport_settings').length, 0);
    await ui.click('[data-action=confirm-direct]');
    assert.deepEqual(ui.asked('set_transport_settings')[0].settings, {version: 1, policy: 'legacy', bootstraps: [], relays: ['/dns4/r/x'], mailbox_keepers: []}, 'addresses survive the switch');
    assert.deepEqual(pressed(), ['legacy']);
  },
  async 'connection: locked, unsupported, unreadable and lost states say why'() {
    let ui = await start({view: settingsView('legacy', {can_change: false, locked_reason: 'Задано параметром запуска.'})}); await ui.settings('connection');
    assert.match(ui.pane(), /Задано параметром запуска/); assert.ok(ui.document.querySelectorAll('[data-policy]').every(b => b.disabled));
    ui = await start({view: settingsView('legacy', {https_supported: false})}); await ui.settings('connection'); assert.ok(ui.$('[data-policy=https_only]').disabled); assert.match(ui.pane(), /В этой сборке недоступно/);
    ui = await start({handlers: {get_transport_settings: () => { throw new Error('settings lock poisoned'); }}}); await ui.settings('connection'); assert.match(ui.pane(), /Не удалось прочитать или сохранить настройку/); assert.doesNotMatch(ui.pane(), /poisoned/);
    ui = await start({status: {pending_outgoing: null, connected_peers: 0, relay_reservations: 0, transport_degraded: true, transport_error: 'tcp_failed', listen_addresses: []}}); await ui.settings('connection');
    assert.match(ui.pane(), /подтвержденияНет данных/); assert.match(ui.pane(), /СерверНет связи/); assert.match(ui.pane(), /Не удалось связаться с HTTPS-сервером/);
    ui = await start({status: {listen_addresses: ['/dns4/xn--80ak6aa92e.com/tcp/443/p2p-circuit']}}); await ui.settings('connection'); assert.match(ui.pane(), /xn--80ak6aa92e\.com|аррӏе\.com/); assert.doesNotMatch(ui.pane(), /аррӏе/, 'look-alikes stay encoded');
  },
  async 'backup and about promise nothing'() {
    const ui = await start(); await ui.settings('backup');
    assert.match(ui.pane(), /пока нет/); assert.deepEqual(ui.$('.settings-pane').querySelectorAll('button').length, 0);
    await ui.click('.settings-item[data-pane=about]'); assert.match(ui.pane(), /1\.2\.3/); assert.match(ui.pane(), /сборка разработчика/); assert.doesNotMatch(ui.pane(), /обновлени/i);
    const release = await start({info: {source_id: 'abc123', build_date: '2026-12-24'}}); await release.settings('about'); assert.match(release.pane(), /2026-12-24/); assert.match(release.pane(), /abc123/);
  },
  async 'appearance: previews, one check, focus stays, motion toggles'() {
    const ui = await start(); await ui.settings('appearance');
    const chosen = () => ui.document.querySelectorAll('[data-theme]').filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.dataset.theme);
    for (const theme of ['lumen', 'orbit']) {
      ui.$(`[data-theme=${theme}]`).focus(); await ui.click(`[data-theme=${theme}]`);
      assert.deepEqual(chosen(), [theme]); assert.equal(ui.document.body.dataset.world, theme); assert.equal(ui.document.activeElement.dataset.theme, theme); assert.match(ui.list(), theme === 'lumen' ? /светлая/ : /тёмная/);
    }
    await ui.click('[data-action=motion]'); assert.equal(ui.$('[data-action=motion]').getAttribute('aria-pressed'), 'true'); assert.ok(ui.document.body.classList.contains('reduced-motion'));
    assert.ok(ui.$('details [data-action=export-theme]')); assert.ok(ui.$('details #theme-file'));
  },
  async 'key check: compare, mark, unmark; contact names are text'() {
    const ui = await start(); await ui.settings('privacy');
    assert.equal(ui.$('.settings-pane img'), null); assert.match(ui.pane(), /<img src=x/);
    await ui.click('.settings-pane [data-safety=anna]');
    assert.deepEqual(ui.document.querySelectorAll('.safety-code span').map(s => s.textContent), CODE.split(' '));
    const compare = async text => { ui.$('#safety-compare').value = text; ui.$('#safety-compare').emit('input'); await flush(); return ui.$('#safety-result').textContent; };
    assert.match(await compare('aaaaa'), /не полностью/); assert.match(await compare(CODE.replace('33333', '33334')), /разные/); assert.match(await compare(CODE.replaceAll(' ', '').toUpperCase()), /совпадают/); assert.equal(await compare(''), '');
    await ui.click('[data-action=mark-verified]'); assert.deepEqual(ui.asked('set_verified')[0], {peerId: 'anna', safetyNumber: CODE});
    assert.ok(!ui.$('#sheet').open); assert.match(ui.list(), /Проверено ключей: 1 из 2/); assert.match(ui.pane(), /АннаКлюч проверен/);
    await ui.click('.settings-pane [data-safety=anna]'); await ui.click('[data-action=unmark-verified]'); assert.equal(ui.asked('set_verified')[1].safetyNumber, null); assert.match(ui.list(), /Проверено ключей: 0 из 2/);
  },
  async 'a refused mark is not shown as done'() {
    const ui = await start({handlers: {set_verified: () => { throw new Error('Код безопасности изменился. Сверьте его ещё раз.'); }}});
    await ui.settings('privacy'); await ui.click('.settings-pane [data-safety=anna]'); await ui.click('[data-action=mark-verified]');
    assert.match(ui.toast(), /Сверьте его ещё раз/); assert.ok(ui.$('#sheet').open); assert.match(ui.list(), /0 из 2/);
  },
  async 'a changed key reaches an open chat on the next refresh'() {
    const ui = await start({contacts: [{peer_id: 'anna', alias: 'Анна', verification: 'verified'}]}); await ui.open('d:anna');
    assert.equal(ui.$('#key-notice').textContent, ''); assert.match(ui.$('#chat-subtitle').textContent, /ключ проверен/);
    ui.$('#message-input').value = 'черновик';
    ui.contacts[0].verification = 'changed'; ui.node.status.ui_revision++; await ui.run('sync()'); await flush();
    assert.match(ui.$('#key-notice').textContent, /Ключ не тот, который вы проверяли/); assert.match(ui.$('#chat-subtitle').textContent, /ключ изменился/); assert.equal(ui.$('#message-input').value, 'черновик');
    await ui.click('#key-notice [data-safety=anna]'); assert.match(ui.sheet(), /проверяли другой ключ/);
  },
  async 'the same person with a new key arrives as a stranger and is announced as one'() {
    const ui = await start({contacts: [{peer_id: 'anna', alias: 'Анна', verification: 'verified'}]});
    ui.contacts.push({peer_id: 'other', alias: null, verification: 'unverified'}); ui.node.status.ui_revision++; await ui.run('sync()'); await ui.open('d:other');
    assert.match(ui.$('#key-notice').textContent, /Контакт без имени/);
    await ui.click('#key-notice [data-action=chat-info]'); await ui.submit('#rename-form', {alias: ' анна '});
    assert.equal(ui.asked('add_contact').length, 0); assert.match(ui.$('#rename-form .form-error').textContent, /уже есть "Анна" с другим ключом/);
    await ui.submit('#rename-form', {alias: 'анна'}); assert.deepEqual(ui.asked('add_contact'), [{peerId: 'other', alias: 'анна'}]);
    assert.match(ui.$('#key-notice').textContent, /не тот ключ, который вы проверяли у "Анна"/); assert.ok(ui.$('#key-notice .error'));
    await ui.open('d:anna'); assert.equal(ui.$('#key-notice').textContent, '', 'the checked one stays trusted');
  },
  async 'an unknown verification value counts as not checked'() {
    const ui = await start({contacts: [{peer_id: 'anna', alias: 'Анна', verification: 'constructor'}, {peer_id: 'boris', alias: 'Борис'}]});
    for (const id of ['anna', 'boris']) { await ui.open('d:' + id); assert.match(ui.$('#chat-subtitle').textContent, /ключ не проверен/); }
  },
  async 'notifications: only in the background, never with text, name only if allowed'() {
    const ui = await start(); ui.document.hasFocus = () => true;
    const arrive = async (event, payload) => { ui.events[event]({payload}); await flush(); };
    await arrive('dm-received', 'anna'); assert.equal(ui.asked('notify_message').length, 0, 'window in front');
    ui.document.hasFocus = () => false; await arrive('dm-received', 'anna'); assert.deepEqual(ui.asked('notify_message'), [{sender: null, group: false}]);
    await arrive('dm-received', 'anna'); assert.equal(ui.asked('notify_message').length, 1, 'a burst is one notification');
    await ui.settings('notifications'); await ui.click('[data-action=toggle-notify-name]'); await arrive('group-msg-received', {group_id: 'team', sender: 'anna', content: 'секрет'});
    assert.deepEqual(ui.asked('notify_message')[1], {sender: 'Команда', group: true}); assert.doesNotMatch(JSON.stringify(ui.asked('notify_message')), /секрет/);
    await ui.click('[data-action=toggle-notify]'); assert.match(ui.list(), /Выключены/); await arrive('dm-received', 'boris'); assert.equal(ui.asked('notify_message').length, 2);
    const other = await start({info: {notifications: false, platform: 'android'}, status: {platform: 'android'}}); other.document.hasFocus = () => false; other.events['dm-received']({payload: 'anna'}); await flush(); assert.equal(other.asked('notify_message').length, 0);
    await other.settings('notifications'); assert.match(other.pane(), /настройках Android/); assert.equal(other.$('[data-action=toggle-notify]'), null);
  },
  async 'an example that Windows refuses says why'() {
    const ui = await start({handlers: {notify_message: () => { throw 'Уведомления выключены в Windows. Включите их.'; }}});
    await ui.settings('notifications'); await ui.click('[data-action=test-notify]'); assert.match(ui.toast(), /выключены в Windows/);
  },
  async 'a newcomer sees the code first and an explanation on request'() {
    const ui = await start({contacts: [], handlers: {get_groups: () => []}});
    assert.match(ui.pane(), /нет номера телефона/); assert.ok(ui.$('#conversation [data-action=my-qr]')); assert.ok(!ui.$('#sheet').open);
    await ui.click('#conversation [data-action=welcome]');
    for (const text of [/Код вместо номера/, /Как добавить человека/, /Как убедиться/, /Через веб/, /Резервная копия/]) assert.match(ui.sheet(), text);
  },
  async 'errors are Russian, say what to do, and hide folders'() {
    const ui = await start();
    const say = text => { ui.context.raw = text; return ui.run('humanError(new Error(raw))'); };
    for (const raw of ['node command reply closed', 'invalid peer id: multihash', 'message store unavailable', 'Only the group founder can change membership', 'database is locked', 'legacy endpoint must be direct WSS with an expected PeerId', 'something odd at C:\\Users\\ivan\\ME55\\x.db', '']) {
      const shown = say(raw); assert.match(shown, /^[А-Я]/, raw); assert.match(shown, /овтор|опируй|ерезапус|опросите|кройте/, raw); assert.doesNotMatch(shown, /ivan|reply closed|undefined/, raw);
    }
    assert.match(say('something odd at C:\\Users\\ivan\\ME55\\x.db'), /something odd at \(папка\)/); assert.equal(say('Введите имя.'), 'Введите имя.');
    assert.doesNotMatch(say('Файл C:\\Users\\ivan\\a не найден'), /ivan/);
  },
  async 'small screen: list first, a section on top, back returns to it'() {
    const ui = await start(); ui.$('#app').clientWidth = 360;
    await ui.settings(); const app = ui.$('#app'); assert.ok(!app.classList.contains('detail'));
    await ui.click('.settings-item[data-pane=privacy]'); assert.ok(app.classList.contains('detail')); assert.equal(ui.document.activeElement.id, 'settings-title');
    await ui.click('.settings-header [data-action=back]'); assert.ok(!app.classList.contains('detail')); assert.equal(ui.document.activeElement.dataset.pane, 'privacy');
  },
  async 'interface texts have plain quotes and hyphens'() {
    for (const name of ['app.js', 'settings.js', 'voice.js', 'index.html']) assert.doesNotMatch(read(name), /[«»“”„—–]/, name);
  },
  async 'the page loads settings after the application, and packages include it'() {
    const html = read('index.html'); assert.ok(html.indexOf('src="app.js"') < html.indexOf('src="settings.js"')); assert.match(html, /href="settings\.css"/);
    assert.match(fs.readFileSync(path.join(__dirname, '../packaging/ubuntu-touch/README.md'), 'utf8'), /dist\/settings\.js dist\/settings\.css/);
  },
};

(async () => {
  let failed = 0;
  for (const [name, run] of Object.entries(tests)) {
    try { await run(); console.log('PASS ' + name); } catch (error) { failed++; console.error('FAIL ' + name); console.error(error); }
  }
  const total = Object.keys(tests).length;
  console.log(`ui_settings.cjs: ${total - failed} passed, ${failed} failed; actual dist/index.html, app.js and settings.js evaluated; no browser`);
  if (failed) process.exitCode = 1;
})();
