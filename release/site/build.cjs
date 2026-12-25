'use strict';
// Static download page for one release. Reads the signed description, checks the
// signature and the files again and writes a directory that can be put on any
// static host or mirror. No scripts, no requests to other sites, no counters.
//   node release/site/build.cjs --release DIR/release.json --key release-key.pem --files DIR --out NEW_DIR [--authenticode "Name"]
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const platforms = {
  'windows-x86_64': 'Windows 10 и 11, 64 бита',
  android: 'Android 7 и новее',
  'macos-universal': 'macOS',
  'linux-x86_64': 'Сервер для Linux, 64 бита',
};
const escape = text => String(text).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const day = seconds => new Date(seconds * 1000).toISOString().slice(0, 10).split('-').reverse().join('.');
const megabytes = size => `${(size / 1048576).toFixed(1).replace('.', ',')} МБ`;

function rawKey(pem) {
  const key = crypto.createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('the release key is not Ed25519');
  return {key, hex: Buffer.from(key.export({format: 'jwk'}).x, 'base64url').toString('hex')};
}

function render(template, manifest, keyHex, options = {}) {
  const files = manifest.files.map(({platform, name, size, sha256}) => `<div class="file">
<h3>${escape(platforms[platform] ?? platform)}</h3>
<a href="${encodeURIComponent(name)}" download>${escape(name)}</a>
<p>${megabytes(size)}. SHA-256:<br><code>${escape(sha256)}</code></p>
</div>`).join('\n');
  const signers = manifest.files.find(file => file.platform === 'android')?.android_signers ?? [];
  const values = {
    version: escape(manifest.version),
    source_id: escape(manifest.source_id),
    issued: day(manifest.issued_at),
    expires: day(manifest.expires_at),
    pubkey: keyHex,
    example: escape(manifest.files[0].name),
    files,
    candidate: manifest.version.includes('-') ? '<p class="note">Это пробная версия перед выпуском. В ней могут быть ошибки.</p>' : '',
    signers: signers.length ? `<h3>Сертификат APK</h3>
<p>Для тех, у кого есть Android SDK: <code>apksigner verify --print-certs</code> должен показать один из этих отпечатков SHA-256.</p>
<ul>${signers.map(signer => `<li><code>${escape(signer)}</code></li>`).join('')}</ul>` : '',
    authenticode: options.authenticode
      ? `В свойствах файла, на вкладке цифровых подписей, должно быть имя ${escape(options.authenticode)}.`
      : 'У программы нет подписи издателя для Windows: сертификат для неё платный. Поэтому Windows, скорее всего, покажет синее окно "Система Windows защитила ваш компьютер" и напишет, что издатель неизвестен. Такое же окно она покажет и для подменённого файла, поэтому сначала сверьте файл. Сумма совпала - нажмите "Подробнее" и "Выполнить в любом случае". Не совпала - не запускайте.',
    updates: options.updates
      ? 'Программа может проверить, есть ли новая версия, сверить подпись и скачать файл. Установку запускаете вы.'
      : 'В этой версии проверка обновлений выключена, новые версии берите на этой странице.',
    notes: manifest.notes.split('\n').filter(line => line.trim()).map(line => `<p>${escape(line)}</p>`).join('\n'),
  };
  return template.replace(/\{\{(\w+)\}\}/g, (_, name) => {
    if (!(name in values)) throw new Error(`unknown placeholder ${name}`);
    return values[name];
  });
}

function build({release, key, files, out, authenticode, updates}, now = Date.now() / 1000) {
  const body = fs.readFileSync(release), signature = fs.readFileSync(`${release}.sig`), pem = fs.readFileSync(key);
  const {key: publicKey, hex} = rawKey(pem);
  if (signature.length !== 64 || !crypto.verify(null, body, publicKey, signature)) throw new Error('the signature does not match the key');
  const manifest = JSON.parse(body);
  if (manifest.format !== 'me55-release/1') throw new Error('not a release description');
  if (manifest.expires_at <= now) throw new Error('the release description has expired');
  for (const {name, size, sha256} of manifest.files) {
    if (path.basename(name) !== name) throw new Error(`bad file name ${name}`);
    const data = fs.readFileSync(path.join(files, name));
    if (data.length !== size || crypto.createHash('sha256').update(data).digest('hex') !== sha256) throw new Error(`${name} differs from the signed description`);
  }
  const page = render(fs.readFileSync(path.join(__dirname, 'template.html'), 'utf8'), manifest, hex, {authenticode, updates});
  fs.mkdirSync(out); // never into an existing directory
  const put = (name, data) => fs.writeFileSync(path.join(out, name), data, {flag: 'wx'});
  put('index.html', page);
  put('style.css', fs.readFileSync(path.join(__dirname, 'style.css')));
  put('release.json', body);
  put('release.json.sig', signature);
  put('release-key.pem', pem);
  put('SHA256SUMS.txt', manifest.files.map(({name, sha256}) => `${sha256}  ${name}\n`).join(''));
  for (const {name} of manifest.files) fs.copyFileSync(path.join(files, name), path.join(out, name), fs.constants.COPYFILE_EXCL);
  return manifest;
}

module.exports = {render, build, rawKey};

if (require.main === module) {
  const {values} = require('node:util').parseArgs({options: {
    release: {type: 'string'}, key: {type: 'string'}, files: {type: 'string'}, out: {type: 'string'},
    authenticode: {type: 'string'}, updates: {type: 'boolean'},
  }});
  try {
    for (const name of ['release', 'key', 'files', 'out']) if (!values[name]) throw new Error(`--${name} is required`);
    console.log(`Page for ME55 ${build(values).version}: ${values.out}. Nothing was published.`);
  } catch (error) { console.error(error.message); process.exit(1); }
}
