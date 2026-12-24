'use strict';
// Release scripts: version, comparison of builds, download page, CI rules.
// Synthetic files and a key made here; no network, no browser.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const root = path.join(__dirname, '..');
const version = require('../release/version.cjs');
const {compareFiles, compare, inspect} = require('../release/compare.cjs');
const site = require('../release/site/build.cjs');

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'me55-release-test-'));
let passed = 0;
const test = (name, run) => { run(); passed++; console.log(`ok ${name}`); };

function zip(entries, gap = Buffer.alloc(0)) {
  const locals = [], central = [];
  let offset = 0;
  for (const [name, text, {stored = false, time = 0} = {}] of entries) {
    const body = Buffer.from(text), data = stored ? body : zlib.deflateRawSync(body), label = Buffer.from(name);
    const local = Buffer.alloc(30), record = Buffer.alloc(46);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(label.length, 26);
    record.writeUInt32LE(0x02014b50, 0); record.writeUInt16LE(stored ? 0 : 8, 10); record.writeUInt32LE(time, 12);
    record.writeUInt32LE(data.length, 20); record.writeUInt16LE(label.length, 28); record.writeUInt32LE(offset, 42);
    locals.push(local, label, data); central.push(record, label);
    offset += 30 + label.length + data.length;
  }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(offset + gap.length, 16);
  return Buffer.concat([...locals, gap, directory, end]);
}

function pe(text, signature) {
  const data = Buffer.alloc(1024);
  data.write('MZ'); data.writeUInt32LE(0x80, 0x3c); data.write('PE\0\0', 0x80, 'latin1');
  data.writeUInt16LE(1, 0x86); data.writeUInt16LE(240, 0x94); data.writeUInt16LE(0x20b, 0x98);
  const section = 0x98 + 240;
  data.write('.rdata', section); data.writeUInt32LE(512, section + 16); data.writeUInt32LE(512, section + 20);
  data.write(text, 512); data[1023] = 1;
  if (!signature) return data;
  data.writeUInt32LE(0x1234, 0x98 + 64);
  data.writeUInt32LE(1024, 0x98 + 112 + 32); data.writeUInt32LE(signature.length, 0x98 + 112 + 36);
  return Buffer.concat([data, Buffer.from(signature)]);
}

try {
  test('versions agree in the tree and the code grows', () => {
    const now = version.check(root);
    assert.equal(now.versionCode, version.versionCode(now.version));
    // The same numbers are asserted for the Rust copy in src/update/tests.rs.
    assert.deepEqual(['1.0.0-rc.1', '1.0.0'].map(version.versionCode), [1000001, 1000099]);
    for (const bad of ['1.0', '1.0.0-beta', '1.0.0-rc.0', '1.0.0-rc.99', '1.100.0', '01.0.0', '1.0.0\n', '']) assert.throws(() => version.versionCode(bad));
  });

  test('a new version reaches every file and keeps line ends', () => {
    const copy = path.join(work, 'tree');
    fs.mkdirSync(copy);
    for (const name of ['Cargo.toml', 'Cargo.lock', 'tauri.conf.json']) {
      fs.writeFileSync(path.join(copy, name), fs.readFileSync(path.join(root, name), 'utf8').replace(/\r?\n/g, '\r\n'));
    }
    assert.deepEqual(version.set(copy, '1.0.0'), {version: '1.0.0', versionCode: 1000099});
    const cargo = fs.readFileSync(path.join(copy, 'Cargo.toml'), 'utf8');
    assert.equal(cargo.match(/^version = /mg).length, 1);
    assert.ok(!/[^\r]\n/.test(cargo));
    assert.equal(JSON.parse(fs.readFileSync(path.join(copy, 'tauri.conf.json'))).bundle.android.versionCode, 1000099);
    fs.writeFileSync(path.join(copy, 'tauri.conf.json'), fs.readFileSync(path.join(copy, 'tauri.conf.json'), 'utf8').replace('1000099', '1000098'));
    assert.throws(() => version.check(copy), /tauri\.conf\.json/);
  });

  test('signatures are ignored, contents are not', () => {
    assert.deepEqual(compareFiles(pe('code'), pe('code', 'certificate')), []);
    assert.match(compareFiles(pe('code'), pe('cope', 'certificate'))[0], /\.rdata: 1 bytes/);
    const trailing = Buffer.concat([pe('code', 'certificate'), Buffer.from('extra')]);
    assert.throws(() => compareFiles(pe('code'), trailing), /after the signature/);
    const a = [['a', 'one'], ['lib/x.so', 'two']];
    assert.deepEqual(compareFiles(zip(a), zip(a, Buffer.from('APK signing block'))), []);
    assert.match(compareFiles(zip(a), zip([a[0], ['lib/x.so', 'twO']]))[0], /lib\/x\.so/);
    assert.match(compareFiles(zip(a), zip([a[0]]))[0], /only in A/);
    assert.match(compareFiles(zip(a), zip([a[0], ['lib/x.so', 'two', {time: 5}]]))[0], /time stamps/);
    assert.match(compareFiles(zip(a), zip([a[0], ['lib/x.so', 'two', {stored: true}]]))[0], /compressed/);
    assert.match(compareFiles(zip(a), zip([a[1], a[0]]))[0], /order/);
    assert.throws(() => compareFiles(zip(a), zip([a[0], a[0]])), /twice/);
  });

  test('directories, source marker and local paths', () => {
    const [a, b] = ['a', 'b'].map(name => path.join(work, name));
    for (const directory of [a, b]) fs.mkdirSync(directory);
    fs.writeFileSync(path.join(a, 'x.exe'), pe('me55-source:1 C:/Users/Someone/x'));
    fs.writeFileSync(path.join(a, 'x.apk'), zip([['lib/arm64-v8a/libME55_messenger.so', 'me55-source:1']]));
    fs.copyFileSync(path.join(a, 'x.exe'), path.join(b, 'x.exe'));
    assert.deepEqual(compare(a, b).differences, ['x.apk: only in A']);
    assert.deepEqual(inspect(a, 'me55-source:1', []).problems, []);
    assert.equal(inspect(a, 'me55-source:2', []).problems.length, 2);
    assert.match(inspect(a, 'me55-source:1', ['c:\\users\\someone']).problems[0], /x\.exe: local path/);
  });

  test('the page shows only a correctly signed release and escapes its text', () => {
    const files = path.join(work, 'files'), {publicKey, privateKey} = crypto.generateKeyPairSync('ed25519');
    fs.mkdirSync(files);
    const file = (name, text) => { fs.writeFileSync(path.join(files, name), text); return {name, size: Buffer.byteLength(text), sha256: crypto.createHash('sha256').update(text).digest('hex')}; };
    const manifest = {format: 'me55-release/1', issued_at: 1800000000, expires_at: 1800003600, version: '1.0.0-rc.1', source_id: 'c'.repeat(40),
      notes: 'Первая строка\n<script>alert(1)</script>', files: [{platform: 'windows-x86_64', ...file('ME55-Setup.exe', 'MZ')},
        {platform: 'android', ...file('ME55.apk', 'PK'), android_signers: ['ab'.repeat(32)]}]};
    const release = path.join(files, 'release.json'), key = path.join(files, 'key.pem');
    const write = value => { const body = Buffer.from(JSON.stringify(value)); fs.writeFileSync(release, body); fs.writeFileSync(`${release}.sig`, crypto.sign(null, body, privateKey)); };
    fs.writeFileSync(key, publicKey.export({type: 'spki', format: 'pem'}));
    write(manifest);
    const run = (out, extra) => site.build({release, key, files, out: path.join(work, out), ...extra}, 1800000001);
    run('site');
    const page = fs.readFileSync(path.join(work, 'site/index.html'), 'utf8');
    assert.ok(!page.includes('{{') && !page.includes('<script') && page.includes('&#60;script&#62;'));
    assert.ok(!/(?:src|href)="(?:https?:)?\/\//.test(page), 'no other sites');
    for (const text of ['Независимого аудита безопасности не было', 'пробная версия', manifest.files[0].sha256, manifest.files[1].sha256, 'ab'.repeat(32), site.rawKey(fs.readFileSync(key)).hex]) assert.ok(page.includes(text), text);
    for (const [, link] of page.matchAll(/href="([^"#]+)"/g)) assert.ok(fs.existsSync(path.join(work, 'site', link)), link);
    assert.ok(!/[—–«»“”„]/.test(page));
    assert.throws(() => run('site'), /EEXIST/);
    fs.writeFileSync(path.join(files, 'ME55.apk'), 'Pk');
    assert.throws(() => run('changed'), /differs/);
    fs.writeFileSync(path.join(files, 'ME55.apk'), 'PK');
    fs.writeFileSync(`${release}.sig`, Buffer.alloc(64));
    assert.throws(() => run('forged'), /signature/);
    write({...manifest, expires_at: 1800000000});
    assert.throws(() => run('expired'), /expired/);
    assert.ok(!['changed', 'forged', 'expired'].some(name => fs.existsSync(path.join(work, name))));
  });

  test('CI pins foreign code and holds no secrets', () => {
    const directory = path.join(root, '.github/workflows'), pins = JSON.parse(fs.readFileSync(path.join(root, 'release/toolchain.json'))).exact;
    for (const name of ['ci.yml', 'release.yml']) {
      const text = fs.readFileSync(path.join(directory, name), 'utf8');
      const uses = [...text.matchAll(/uses:\s*(\S+)/g)].map(match => match[1]);
      assert.ok(uses.length > 0);
      for (const use of uses) assert.match(use, /^[\w.-]+\/[\w.-]+@[0-9a-f]{40}$/, `${name}: ${use}`);
      assert.ok(!/secrets\s*[.[]|pull_request_target|contents:\s*write|id-token/.test(text), name);
      assert.equal(uses.filter(use => use.startsWith('actions/checkout@')).length, text.match(/persist-credentials: false/g).length, name);
      assert.ok(text.includes(`RUST_VERSION: "${pins.rust}"`) && text.includes(`TAURI_CLI_VERSION: "${pins.tauriCli}"`) && text.includes(`NDK_VERSION: "${pins.ndk}"`), name);
    }
    assert.ok(!/pull_request|branches/.test(fs.readFileSync(path.join(directory, 'release.yml'), 'utf8').split('\njobs:')[0].replace(/^#.*$/mg, '')));
    const wrapper = fs.readFileSync(path.join(root, 'gen/android/gradle/wrapper/gradle-wrapper.properties'), 'utf8');
    assert.ok(wrapper.includes(`gradle-${pins.gradle}-bin.zip`) && /distributionSha256Sum=[0-9a-f]{64}/.test(wrapper));
  });
  console.log(`release tools: ${passed} passed`);
} finally {
  fs.rmSync(work, {recursive: true, force: true});
}
