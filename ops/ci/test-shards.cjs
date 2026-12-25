'use strict';
// Splits `cargo test --lib --tests` into parts that run on separate machines.
//   node ops/ci/test-shards.cjs <shard>    run one part
//   node ops/ci/test-shards.cjs --verify   build everything, list the tests of
//                                          every part and compare with the whole
// No test can fall out: the library is cut by a filter and the same filter
// negated, and the last part takes every target that is not named here, so a new
// file in tests/ runs without touching this list.
const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../..');
const FEATURES = 'browser-tls,webbridge';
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

/** Part name -> {targets: arguments of cargo, filter: arguments of the test programs}. */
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
  };
}

function cargo(targets, filter, capture) {
  const args = ['test', '--locked', '--no-fail-fast', ...targets, '--features', FEATURES, '--', ...filter];
  console.log(`cargo ${args.join(' ')}`);
  const run = spawnSync('cargo', args, {cwd: root, encoding: 'utf8', maxBuffer: 1 << 28, stdio: ['ignore', capture ? 'pipe' : 'inherit', capture ? 'pipe' : 'inherit']});
  if (run.error) throw run.error;
  if (capture && run.status !== 0) throw new Error(run.stderr);
  return run;
}

/** Every test as "program | name", sorted; the same name may live in two programs. */
function list(targets, filter) {
  const {stdout, stderr} = cargo(targets, [...filter, '--list'], true);
  const programs = [...stderr.matchAll(/^\s+Running (?:unittests )?(\S+)/gm)].map(match => match[1].replaceAll('\\', '/'));
  const lists = stdout.split(/^\d+ tests?, \d+ benchmarks?\r?$/m).slice(0, -1);
  if (programs.length !== lists.length) throw new Error(`${programs.length} programs, ${lists.length} lists`);
  return lists.flatMap((text, index) => [...text.matchAll(/^(.+): test\r?$/gm)].map(match => `${programs[index]} | ${match[1]}`)).sort();
}

function verify() {
  const whole = list(['--lib', '--tests'], []);
  const parts = Object.entries(shards()).map(([name, {targets, filter}]) => [name, list(targets, filter)]);
  for (const [name, tests] of parts) console.log(`${name}: ${tests.length}`);
  const joined = parts.flatMap(([, tests]) => tests).sort();
  const once = new Set(joined);
  const missing = whole.filter(test => !once.has(test)), extra = joined.filter((test, index) => test === joined[index - 1] || !whole.includes(test));
  for (const test of missing) console.error(`MISSING ${test}`);
  for (const test of extra) console.error(`EXTRA ${test}`);
  console.log(`whole: ${whole.length}, all parts: ${joined.length}, missing ${missing.length}, extra ${extra.length}`);
  return missing.length || extra.length ? 1 : 0;
}

module.exports = {shards, integrationTests, LIBRARY_CUT};
if (require.main === module) {
  const name = process.argv[2];
  if (name === '--verify') process.exit(verify());
  const shard = Object.hasOwn(shards(), name || '') ? shards()[name] : null;
  if (!shard) { console.error(`unknown part, expected one of: ${Object.keys(shards()).join(', ')}`); process.exit(2); }
  process.exit(cargo(shard.targets, shard.filter, false).status ?? 1);
}
