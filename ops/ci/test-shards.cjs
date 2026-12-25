'use strict';
// Splits `cargo test --lib --tests` into parts that run on separate machines.
//   node ops/ci/test-shards.cjs <shard>    run one part
//   node ops/ci/test-shards.cjs --verify   build everything, list the tests of
//                                          every part and compare with the whole
// No test can fall out: the library is cut by a filter and the same filter
// negated, and the last part takes every target that is not named here, so a new
// file in tests/ runs without touching this list. The program with the window is
// built with other features and is a whole of its own: one part, no filter.
const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../..');
const FEATURES = 'browser-tls,webbridge';
const GUI_FEATURES = 'gui,webbridge';
const LIBRARY_CUT = 'core::';
const NAMED = {
  'e2e-chat': ['two_node_e2e', 'voice_e2e'],
  'e2e-keeper': ['mailbox_keeper_e2e', 'security_redteam'],
};

function integrationTests() {
  const names = fs.readdirSync(path.join(root, 'tests')).filter(name => name.endsWith('.rs')).map(name => name.slice(0, -3));
  // Cargo also accepts tests/<name>/main.rs.
  for (const entry of fs.readdirSync(path.join(root, 'tests'), {withFileTypes: true})) {
    if (entry.isDirectory() && fs.existsSync(path.join(root, 'tests', entry.name, 'main.rs'))) names.push(entry.name);
  }
  return names.sort();
}

/** Part name -> {targets: arguments of cargo, filter: arguments of the test programs, features: other than usual}. */
function shards(tests = integrationTests()) {
  const named = Object.values(NAMED).flat();
  for (const name of named) if (!tests.includes(name)) throw new Error(`tests/${name}.rs does not exist`);
  if (new Set(named).size !== named.length) throw new Error('a test file is named twice');
  const files = names => names.flatMap(name => ['--test', name]);
  return {
    'lib-core': {targets: ['--lib'], filter: [LIBRARY_CUT]},
    'lib-rest': {targets: ['--lib'], filter: ['--skip', LIBRARY_CUT]},
    ...Object.fromEntries(Object.entries(NAMED).map(([shard, names]) => [shard, {targets: files(names), filter: []}])),
    rest: {targets: ['--bins', ...files(tests.filter(name => !named.includes(name)))], filter: []},
    gui: {targets: ['--lib', '--bins'], filter: [], features: GUI_FEATURES},
  };
}

function cargo(targets, filter, features, capture) {
  const args = ['test', '--locked', '--no-fail-fast', ...targets, '--features', features, '--', ...filter];
  console.log(`cargo ${args.join(' ')}`);
  const run = spawnSync('cargo', args, {cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit']});
  if (run.error) throw run.error;
  if (capture && run.status !== 0) throw new Error(run.stderr);
  return run;
}

/** Every test as "program | name", sorted; the same name may live in two programs. */
function list(targets, filter, features = FEATURES) {
  const {stdout, stderr} = cargo(targets, [...filter, '--list'], features, true);
  const programs = [...stderr.matchAll(/^\s+Running (?:unittests )?(\S+)/gm)].map(match => match[1].replaceAll('\\', '/'));
  const lists = stdout.split(/^\d+ tests?, \d+ benchmarks?\r?$/m).slice(0, -1);
  if (programs.length !== lists.length) throw new Error(`${programs.length} programs, ${lists.length} lists`);
  return lists.flatMap((text, index) => [...text.matchAll(/^(.+): test\r?$/gm)].map(match => `${programs[index]} | ${match[1]}`)).sort();
}

/** Names of the tests written in src/gui: without the feature `gui` nothing of it is even compiled. */
function windowTests() {
  const folder = path.join(root, 'src/gui');
  return fs.readdirSync(folder).filter(name => name.endsWith('.rs')).flatMap(name =>
    [...fs.readFileSync(path.join(folder, name), 'utf8').matchAll(/#\[(?:tokio::)?test(?:\([^\]]*\))?\]\s*(?:#\[[^\]]*\]\s*)*(?:async )?fn (\w+)/g)]
      .map(match => match[1]));
}

function verify() {
  const whole = list(['--lib', '--tests'], []);
  const {gui, ...usual} = shards();
  const parts = Object.entries(usual).map(([name, {targets, filter}]) => [name, list(targets, filter)]);
  for (const [name, tests] of parts) console.log(`${name}: ${tests.length}`);
  const joined = parts.flatMap(([, tests]) => tests).sort();
  const once = new Set(joined);
  const missing = whole.filter(test => !once.has(test)), extra = joined.filter((test, index) => test === joined[index - 1] || !whole.includes(test));
  for (const test of missing) console.error(`MISSING ${test}`);
  for (const test of extra) console.error(`EXTRA ${test}`);
  console.log(`whole: ${whole.length}, all parts: ${joined.length}, missing ${missing.length}, extra ${extra.length}`);
  const withWindow = list(gui.targets, gui.filter, gui.features);
  const lost = windowTests().filter(test => !withWindow.some(name => name.endsWith(`::${test}`)));
  for (const test of lost) console.error(`MISSING in gui: ${test}`);
  console.log(`gui: ${withWindow.length}, of them only there ${withWindow.filter(name => !whole.includes(name)).length}, written in src/gui ${windowTests().length}, missing ${lost.length}`);
  return missing.length || extra.length || lost.length ? 1 : 0;
}

module.exports = {shards, integrationTests, windowTests, LIBRARY_CUT};
if (require.main === module) {
  const name = process.argv[2];
  if (name === '--verify') process.exit(verify());
  const shard = Object.hasOwn(shards(), name || '') ? shards()[name] : null;
  if (!shard) { console.error(`unknown part, expected one of: ${Object.keys(shards()).join(', ')}`); process.exit(2); }
  process.exit(cargo(shard.targets, shard.filter, shard.features || FEATURES, false).status ?? 1);
}
