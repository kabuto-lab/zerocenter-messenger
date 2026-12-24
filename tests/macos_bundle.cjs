'use strict';
// The macOS package without a Mac: files that must agree with each other, and
// what the workflow must never do. Nothing here builds or starts anything.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8').replace(/\r\n/g, '\n');

const plist = read('ops/macos/Info.plist'), workflow = read('.github/workflows/macos.yml'), build = read('ops/macos/build.sh');
const common = JSON.parse(read('tauri.conf.json')), mac = JSON.parse(read('tauri.macos.conf.json'));
const value = key => new RegExp(`<key>${key}</key>\\s*<string>([^<]*)</string>`).exec(plist)?.[1];

const tests = {
  'Info.plist explains the microphone and the local network, and names the real binary'() {
    assert.match(value('NSMicrophoneUsageDescription'), /голосов/);
    assert.match(value('NSLocalNetworkUsageDescription'), /локальной сети/);
    // Without --profile only a binary with this name opens "main", see src/entry.rs.
    assert.equal(value('CFBundleExecutable'), 'ME55AGUI');
    assert.match(read('Cargo.toml'), /\[\[bin\]\]\nname = "ME55AGUI"/);
    assert.equal(value('CFBundleDisplayName'), common.productName);
  },
  'versions come from the Tauri configuration, not from the template'() {
    for (const key of ['CFBundleIdentifier', 'CFBundleShortVersionString', 'CFBundleVersion', 'LSMinimumSystemVersion']) {
      assert.equal(value(key), 'FILLED-BY-BUILD'); assert.ok(build.includes(`plutil -replace ${key} `), key);
    }
    assert.match(mac.bundle.macOS.minimumSystemVersion, /^\d+\.\d+$/);
    assert.ok(read('ops/macos/FIRST-LAUNCH.txt').includes(`macOS ${mac.bundle.macOS.minimumSystemVersion}`));
    assert.deepEqual(Object.keys(mac).sort(), ['$schema', 'bundle'], 'the macOS file must not override the window or the CSP');
  },
  'the hardened runtime keeps the microphone and gets nothing else'() {
    assert.deepEqual(read('ops/macos/entitlements.plist').match(/<key>[^<]*<\/key>/g), ['<key>com.apple.security.device.audio-input</key>']);
  },
  'actions are pinned by commit, the token is read-only and signing is off by default'() {
    const uses = workflow.match(/uses: .*/g);
    assert.ok(uses.length > 5);
    for (const line of uses) assert.match(line, /^uses: [\w./-]+@[0-9a-f]{40} # v\d+$/);
    assert.match(workflow, /\npermissions:\n  contents: read\n/); assert.equal(workflow.match(/permissions:/g).length, 1);
    assert.match(workflow, /sign:\n        description: .*\n        type: boolean\n        default: false\n/);
    const [open, signing] = workflow.split('\n  sign:\n');
    assert.ok(!open.includes('secrets.'), 'secrets outside the signing job');
    assert.match(signing, /if: \$\{\{ github\.event_name == 'workflow_dispatch' && inputs\.sign \}\}/);
    assert.match(signing, /environment: macos-signing/);
  },
  'the smoke test contacts no server and touches only its own profile'() {
    const smoke = read('ops/macos/smoke.sh');
    assert.match(smoke, /--no-default-bootstrap --no-mdns/); assert.match(smoke, /^profile=claude-r7-smoke-\$\$$/m);
  },
};

let failed = 0;
for (const [name, run] of Object.entries(tests)) {
  try { run(); console.log('PASS ' + name); } catch (error) { failed++; console.error('FAIL ' + name); console.error(error); }
}
console.log(`macos_bundle.cjs: ${Object.keys(tests).length - failed} passed, ${failed} failed`);
if (failed) process.exitCode = 1;
