'use strict';
// Compares two builds of one commit, and lets anybody compare a published signed
// package with their own unsigned build: signatures are left out on both sides.
//   node release/compare.cjs A B                     two files or two directories
//   node release/compare.cjs inspect DIR MARKER [PATH...]
//        every program in DIR contains MARKER and none of the local PATHs
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const sha256 = data => crypto.createHash('sha256').update(data).digest('hex');
const isZip = data => data.length > 22 && data.readUInt32LE(0) === 0x04034b50;
const isPe = data => data.length > 0x40 && data.readUInt16LE(0) === 0x5a4d
  && data.readUInt32LE(0x3c) + 24 < data.length && data.readUInt32LE(data.readUInt32LE(0x3c)) === 0x4550;
const isElf = data => data.length > 64 && data.readUInt32BE(0) === 0x7f454c46 && data[4] === 2;

/// Entries by name. The APK signing block lies between them and the central
/// directory, so it never gets here.
function unzip(data) {
  let end = data.length - 22;
  while (end >= 0 && data.readUInt32LE(end) !== 0x06054b50) end--;
  if (end < 0) throw new Error('not a zip archive');
  const entries = new Map();
  for (let count = data.readUInt16LE(end + 10), at = data.readUInt32LE(end + 16); count > 0; count--) {
    if (data.readUInt32LE(at) !== 0x02014b50) throw new Error('damaged zip directory');
    const method = data.readUInt16LE(at + 10), size = data.readUInt32LE(at + 20), local = data.readUInt32LE(at + 42);
    const nameEnd = at + 46 + data.readUInt16LE(at + 28), name = data.toString('utf8', at + 46, nameEnd);
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    const packed = data.subarray(start, start + size);
    if (method !== 0 && method !== 8) throw new Error(`${name}: unknown compression ${method}`);
    if (entries.has(name)) throw new Error(`${name}: listed twice`);
    entries.set(name, {body: method ? zlib.inflateRawSync(packed) : packed, time: data.readUInt32LE(at + 12), method});
    at = nameEnd + data.readUInt16LE(at + 30) + data.readUInt16LE(at + 32);
  }
  return entries;
}

/// The program as it was before Authenticode: no certificate table, no checksum.
function unsignedPe(input) {
  let data = Buffer.from(input);
  const header = data.readUInt32LE(0x3c) + 24, directories = header + (data.readUInt16LE(header) === 0x20b ? 112 : 96);
  data.writeUInt32LE(0, header + 64);
  const table = data.readUInt32LE(directories + 32), size = data.readUInt32LE(directories + 36);
  if (table) {
    if (table + size !== data.length) throw new Error('data after the signature');
    data.fill(0, directories + 32, directories + 40);
    data = data.subarray(0, table);
  }
  // Signing pads the file to 8 bytes; an unsigned file may lack that padding.
  let length = data.length;
  while (length > 0 && data[length - 1] === 0) length--;
  return data.subarray(0, length);
}

function sections(data) {
  const list = [];
  if (isPe(data)) {
    const pe = data.readUInt32LE(0x3c);
    for (let i = 0, at = pe + 24 + data.readUInt16LE(pe + 20); i < data.readUInt16LE(pe + 6); i++, at += 40) {
      list.push([data.toString('latin1', at, at + 8).replace(/\0+$/, ''), data.readUInt32LE(at + 20), data.readUInt32LE(at + 16)]);
    }
  } else if (isElf(data)) {
    const table = Number(data.readBigUInt64LE(40)), size = data.readUInt16LE(58), count = data.readUInt16LE(60);
    const names = Number(data.readBigUInt64LE(table + size * data.readUInt16LE(62) + 24));
    for (let i = 0, at = table; i < count; i++, at += size) {
      const name = names + data.readUInt32LE(at);
      if (data.readUInt32LE(at + 4) !== 8) list.push([data.toString('latin1', name, data.indexOf(0, name)), Number(data.readBigUInt64LE(at + 24)), Number(data.readBigUInt64LE(at + 32))]);
    }
  }
  return list;
}

/// Where two programs differ, in words.
function describe(a, b) {
  const parts = a.length === b.length ? [] : [`size ${a.length} and ${b.length}`];
  const places = new Map(), known = sections(a);
  for (let at = 0; at < Math.min(a.length, b.length); at++) {
    if (a[at] === b[at]) continue;
    const place = known.find(([, start, size]) => at >= start && at < start + size)?.[0] ?? 'headers';
    const seen = places.get(place) ?? {count: 0, first: at};
    seen.count++;
    places.set(place, seen);
  }
  for (const [place, {count, first}] of places) parts.push(`${place}: ${count} bytes, first at 0x${first.toString(16)}`);
  return parts.join('; ') || 'only padding differs';
}

/// Returns [] when equal, otherwise one line per difference.
function compareFiles(a, b, name = 'file') {
  if (a.equals(b)) return [];
  if (isZip(a) && isZip(b)) {
    const [left, right] = [unzip(a), unzip(b)], differences = [];
    for (const entry of new Set([...left.keys(), ...right.keys()])) {
      const [x, y] = [left.get(entry), right.get(entry)];
      if (!x || !y) differences.push(`${name}!${entry}: only in ${x ? 'A' : 'B'}`);
      else if (!x.body.equals(y.body)) differences.push(`${name}!${entry}: ${describe(x.body, y.body)}`);
      else if (x.method !== y.method) differences.push(`${name}!${entry}: compressed differently`);
      else if (x.time !== y.time) differences.push(`${name}!${entry}: different time stamps`);
    }
    if (!differences.length && [...left.keys()].join('\0') !== [...right.keys()].join('\0')) differences.push(`${name}: another order of entries`);
    return differences;
  }
  if (isPe(a) && isPe(b)) {
    const [x, y] = [unsignedPe(a), unsignedPe(b)];
    return x.equals(y) ? [] : [`${name}: ${describe(x, y)}`];
  }
  return [`${name}: ${describe(a, b)}`];
}

function compare(a, b) {
  if (!fs.statSync(a).isDirectory()) return one(a, b, path.basename(a));
  const names = new Set([...fs.readdirSync(a), ...fs.readdirSync(b)]), result = {files: [], differences: []};
  for (const name of [...names].sort()) {
    const [x, y] = [path.join(a, name), path.join(b, name)];
    if (!fs.existsSync(x) || !fs.existsSync(y)) { result.differences.push(`${name}: only in ${fs.existsSync(x) ? 'A' : 'B'}`); continue; }
    const {files, differences} = one(x, y, name);
    result.files.push(...files);
    result.differences.push(...differences);
  }
  return result;
}

function one(a, b, name) {
  const [x, y] = [fs.readFileSync(a), fs.readFileSync(b)], differences = compareFiles(x, y, name);
  const state = x.equals(y) ? 'identical' : differences.length ? 'DIFFERENT' : 'identical apart from the signature';
  return {files: [`${state}  ${name}  ${sha256(x)}  ${sha256(y)}`], differences};
}

/// Programs inside a package too.
function programs(directory) {
  return fs.readdirSync(directory).flatMap(name => {
    const data = fs.readFileSync(path.join(directory, name));
    if (isPe(data)) return [[name, data]];
    if (!isZip(data)) return [];
    return [...unzip(data)].filter(([entry]) => /libME55_messenger\.so$/.test(entry)).map(([entry, {body}]) => [`${name}!${entry}`, body]);
  });
}

function inspect(directory, marker, locals) {
  const problems = [], found = programs(directory);
  if (!found.length) problems.push('no programs found');
  for (const [name, data] of found) {
    if (!data.includes(marker)) problems.push(`${name}: no ${marker}`);
    const text = data.toString('latin1').toLowerCase();
    for (const local of locals) {
      for (const spelling of new Set([local, local.replaceAll('\\', '/')])) {
        // Several spellings of one place would only repeat the message.
        const at = text.indexOf(Buffer.from(spelling, 'utf8').toString('latin1').toLowerCase());
        if (at < 0) continue;
        problems.push(`${name}: local path ${text.slice(at, at + 120).split(/[\0-\x1f]/)[0]}`);
        break;
      }
    }
  }
  return {found: found.map(([name]) => name), problems};
}

module.exports = {unzip, unsignedPe, compareFiles, compare, inspect};

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args[0] === 'inspect' && args.length >= 3) {
    const {found, problems} = inspect(args[1], args[2], args.slice(3));
    found.forEach(name => console.log(`checked  ${name}`));
    problems.forEach(problem => console.error(`PROBLEM  ${problem}`));
    process.exit(problems.length ? 1 : 0);
  }
  if (args.length !== 2) { console.error('usage: node release/compare.cjs A B | inspect DIR MARKER [PATH...]'); process.exit(2); }
  const {files, differences} = compare(...args);
  files.forEach(line => console.log(line));
  differences.forEach(line => console.log(`DIFF  ${line}`));
  process.exit(differences.length ? 1 : 0);
}
