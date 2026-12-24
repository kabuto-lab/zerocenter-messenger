'use strict';
// Clippy without new warnings: compares the current run with a committed baseline.
//   node ops/ci/clippy-baseline.cjs [features]            check
//   node ops/ci/clippy-baseline.cjs [features] --update   rewrite after fixing warnings
// A warning is identified by file, lint and message, not by line, so moving code
// is not a "new" warning. Only this package is checked, not the vendored crates.
const {spawnSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '../..'), file = path.join(__dirname, 'clippy-baseline.json');
const args = process.argv.slice(2), update = args.includes('--update');
const features = args.find(arg => !arg.startsWith('--')) || 'browser-tls,webbridge';

// Cargo replays cached warnings, but a stale cache of a failed run would not.
const run = spawnSync('cargo', ['clippy', '--locked', '--all-targets', '--features', features, '--message-format', 'json'],
  {cwd: root, encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'inherit']});
if (run.error) throw run.error;

const found = new Map(), example = new Map(), seen = new Set();
for (const line of run.stdout.split(/\r?\n/)) {
  if (!line.startsWith('{')) continue;
  const {reason, message, manifest_path: manifest} = JSON.parse(line);
  if (reason !== 'compiler-message' || path.dirname(manifest) !== path.resolve(root)) continue;
  const span = message.spans.find(item => item.is_primary);
  if (!span) { if (message.level === 'error') console.error(message.rendered); continue; }
  const name = span.file_name.replaceAll('\\', '/');
  if (message.level === 'error') console.error(message.rendered);
  // The library is compiled twice (normal and test); count one place once.
  const place = [name, span.line_start, span.column_start, message.code?.code, message.message].join('|');
  if (seen.has(place)) continue;
  seen.add(place);
  const key = [name, message.code?.code || message.level, message.message].join(' | ');
  found.set(key, (found.get(key) || 0) + 1);
  example.set(key, message.rendered);
}
if (run.status !== 0) { console.error(`cargo clippy failed with code ${run.status}`); process.exit(1); }

const all = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
const total = [...found.values()].reduce((sum, count) => sum + count, 0);
if (update) {
  all[features] = Object.fromEntries([...found].sort(([a], [b]) => a < b ? -1 : 1));
  fs.writeFileSync(file, JSON.stringify(all, null, 1) + '\n');
  console.log(`baseline for "${features}": ${total} warnings`);
  process.exit(0);
}
const known = all[features];
if (!known) { console.error(`no baseline for features "${features}"`); process.exit(1); }
let added = 0, fixed = 0;
for (const [key, count] of found) {
  if (count <= (known[key] || 0)) continue;
  added += count - (known[key] || 0);
  console.error(`NEW (${known[key] || 0} -> ${count}): ${key}\n${example.get(key)}`);
}
for (const [key, count] of Object.entries(known)) fixed += Math.max(0, count - (found.get(key) || 0));
console.log(`clippy "${features}": ${total} warnings, ${added} new, ${fixed} fixed since the baseline`);
if (fixed) console.log('Run with --update to lower the baseline.');
process.exit(added ? 1 : 0);
