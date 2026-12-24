'use strict';
// One place to change the version. It is written in Cargo.toml, Cargo.lock and
// tauri.conf.json, plus the Android versionCode computed from it.
//   node release/version.cjs                  show and check that all agree
//   node release/version.cjs set 1.0.0-rc.2   change all of them
const fs = require('node:fs');
const path = require('node:path');

/// Same formula as `version_code` in src/update/mod.rs.
function versionCode(version) {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-rc\.([1-9]\d*))?$/.exec(version);
  if (!match) throw new Error(`version must look like 1.2.3 or 1.2.3-rc.4, not ${version}`);
  const [major, minor, patch] = match.slice(1, 4).map(Number), candidate = match[4] ? Number(match[4]) : 99;
  if (major > 2000 || minor > 99 || patch > 99 || (match[4] && candidate > 98)) throw new Error(`version out of range: ${version}`);
  return major * 1_000_000 + minor * 10_000 + patch * 100 + candidate;
}

// The first capture is what stands before the value; the file keeps its line ends.
const places = [
  ['Cargo.toml', /(\[package\]\r?\nname = "ME55-messenger"\r?\nversion = ")([^"]+)/],
  ['Cargo.lock', /(name = "ME55-messenger"\r?\nversion = ")([^"]+)/],
  ['tauri.conf.json', /("version": ")([^"]+)/],
  ['tauri.conf.json', /("versionCode": )(\d+)/, versionCode],
];

function read(root) {
  return places.map(([name, pattern, convert]) => {
    const match = pattern.exec(fs.readFileSync(path.join(root, name), 'utf8'));
    if (!match) throw new Error(`${name}: version not found`);
    return {name, value: match[2], convert};
  });
}

function check(root) {
  const found = read(root), version = found[0].value;
  for (const {name, value, convert} of found) {
    const expected = String(convert ? convert(version) : version);
    if (value !== expected) throw new Error(`${name} has ${value}, expected ${expected}: run node release/version.cjs set ${version}`);
  }
  return {version, versionCode: versionCode(version)};
}

function set(root, version) {
  versionCode(version);
  read(root); // refuse before the first write if any place is missing
  for (const [name, pattern, convert] of places) {
    const file = path.join(root, name);
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(pattern, (_, before) => before + (convert ? convert(version) : version)));
  }
  return check(root);
}

module.exports = {versionCode, check, set};

if (require.main === module) {
  const root = path.join(__dirname, '..'), [command, version] = process.argv.slice(2);
  try {
    if (command && command !== 'set') throw new Error('usage: node release/version.cjs [set VERSION]');
    const now = command ? set(root, version || '') : check(root);
    console.log(`${now.version} (versionCode ${now.versionCode})`);
  } catch (error) { console.error(error.message); process.exit(1); }
}
