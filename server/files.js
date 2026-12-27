const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

function atomic(file, data, mode = 0o600) {
  const tmp = file + '.' + crypto.randomUUID();
  try {
    fs.writeFileSync(tmp, data, { flag: 'wx', mode });
    fs.renameSync(tmp, file);
  } finally { fs.rmSync(tmp, { force: true }); }
}

// Keep a complete previous set, including a previously exported PFX.
function replaceSet(dir, files, pfxName) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const backup = path.join(dir, '.backups', new Date().toISOString().replace(/:/g, '-') + '-' + crypto.randomUUID());
  const old = new Map();
  for (const name of [...Object.keys(files), pfxName]) {
    const file = path.join(dir, name);
    if (!fs.existsSync(file)) continue;
    if (!fs.lstatSync(file).isFile()) throw new Error('Expected a regular file at ' + file);
    fs.mkdirSync(backup, { recursive: true, mode: 0o700 });
    old.set(name, fs.readFileSync(file));
    atomic(path.join(backup, name), old.get(name));
  }
  try {
    for (const [name, data] of Object.entries(files)) {
      atomic(path.join(dir, name), data, name === 'privkey.pem' ? 0o600 : 0o644);
    }
    if (old.has(pfxName)) fs.unlinkSync(path.join(dir, pfxName));
  } catch (error) {
    for (const name of Object.keys(files)) {
      const file = path.join(dir, name);
      if (old.has(name)) atomic(file, old.get(name));
      else fs.rmSync(file, { force: true });
    }
    throw error;
  }
}

function openssl(args, password = '') {
  if (/[\r\n]/.test(password)) throw new Error('Passwords must be a single line.');
  try {
    return execFileSync('/usr/bin/openssl', args, { input: password + '\n', stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 });
  } catch { throw new Error('OpenSSL could not read this file. Check its format and password.'); }
}

// Windows has no bundled OpenSSL CLI. Decode locally without writing a
// plaintext intermediate file. Some EC bags expose only their ASN.1 value.
function decodePfx(data, password = '') {
  const forge = require('node-forge');
  try {
    const { asn1, pkcs12, pki } = forge;
    const pfx = pkcs12.pkcs12FromAsn1(asn1.fromDer(data.toString('binary')), false, password);
    const parts = [];
    for (const { safeBags } of pfx.safeContents) {
      for (const bag of safeBags) {
        if (bag.type === pki.oids.certBag) {
          parts.push(bag.cert ? pki.certificateToPem(bag.cert) :
            forge.pem.encode({ type: 'CERTIFICATE', body: asn1.toDer(bag.asn1).getBytes() }));
        } else if ([pki.oids.keyBag, pki.oids.pkcs8ShroudedKeyBag].includes(bag.type)) {
          parts.push(bag.key ? pki.privateKeyToPem(bag.key) :
            forge.pem.encode({ type: 'PRIVATE KEY', body: asn1.toDer(bag.asn1).getBytes() }));
        }
      }
    }
    if (!parts.length) throw new Error();
    return parts.join('\n');
  } catch {
    throw new Error('Could not open the PFX. Check the file and its password.');
  }
}

function readBundle({ file, keyFile, password }) {
  if (!file || !path.isAbsolute(file)) throw new Error('Choose a certificate file.');
  const data = /\.(pfx|p12)$/i.test(file)
    ? process.platform === 'win32' ? decodePfx(fs.readFileSync(file), password)
      : openssl(['pkcs12', '-in', file, '-nodes', '-passin', 'stdin'], password)
    : fs.readFileSync(file);
  const blocks = data.toString().match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || [data];
  const certs = blocks.map(b => new crypto.X509Certificate(b));
  const key = keyFile ? fs.readFileSync(keyFile) : data.toString().match(/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/)?.[0];
  const privateKey = key && crypto.createPrivateKey({ key, passphrase: password || '' });
  if (privateKey) {
    const index = certs.findIndex(c => c.checkPrivateKey(privateKey));
    if (index > 0) certs.unshift(...certs.splice(index, 1));
  }
  return { certs, privateKey };
}

function describe(c) {
  return { subject: c.subject, issuer: c.issuer, names: c.subjectAltName || '', serial: c.serialNumber,
    validFrom: c.validFrom, validUntil: c.validTo, fingerprint: c.fingerprint256, algorithm: c.publicKey.asymmetricKeyType };
}

// Only the public request and file paths may cross the desktop API.
async function createRequest(input) {
  const forge = require('node-forge');
  const { isIP } = require('node:net');
  const { output, keySize = 2048, keyPassword = '' } = input;
  if (!path.isAbsolute(output || '') || !/\.csr$/i.test(output)) throw new Error('Choose a file ending in .csr.');
  if (![2048,3072,4096].includes(keySize)) throw new Error('Choose an RSA key size.');
  if (typeof keyPassword !== 'string' || (keyPassword && (keyPassword.length < 8 || Buffer.byteLength(keyPassword)>1024))) {
    throw new Error('Use at least eight characters for the key password or leave it blank.');
  }
  const names = (input.domains || '').split(/[\s,;]+/).filter(Boolean);
  const cn = (input.commonName ?? names.shift() ?? '').trim().toLowerCase();
  if (!cn || cn.length > 64) throw new Error('Enter a common name of up to 64 characters.');
  const unique = new Set([cn,...names.map(name=>name.toLowerCase())]);
  const altNames = [...unique].map(value=>{
    if (isIP(value) && !value.includes('%')) return {type:7,ip:value};
    const labels = value.replace(/^\*\./,'').split('.');
    if (value.length > 253 || labels.length < 2 || /^\d+$/.test(labels.at(-1)) ||
        !labels.every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))) {
      throw new Error('Check the hostname or IP address “'+value.slice(0,80)+'”. Use a DNS name without a URL or port.');
    }
    return {type:2,value};
  });
  const subject = [{shortName:'CN',value:cn}];
  for (const [field,shortName,limit] of [['organization','O',64],['department','OU',64],['city','L',128],['state','ST',128],['country','C',2]]) {
    let value = (input[field] || '').trim();
    if (!value) continue;
    if (field==='country') {
      if (!/^[a-z]{2}$/i.test(value)) throw new Error('Use a two-letter country code, for example FO.');
      value=value.toUpperCase();
    }
    if (/[\x00-\x1f\x7f]/.test(value) || [...value].length>limit) throw new Error('Check the '+field+' field. Maximum '+limit+' characters.');
    subject.push({shortName,value,valueTagClass:field==='country'?forge.asn1.Type.PRINTABLESTRING:forge.asn1.Type.UTF8});
  }
  const keyFile = output + '.key';
  if (fs.existsSync(output) || fs.existsSync(keyFile)) throw new Error('The request or its private key already exists. Choose a new file name.');
  const {privateKey,publicKey} = await require('node:util').promisify(crypto.generateKeyPair)('rsa',{modulusLength:keySize});
  const csr = forge.pki.createCertificationRequest();
  csr.publicKey = forge.pki.publicKeyFromPem(publicKey.export({type:'spki',format:'pem'}));
  csr.setSubject(subject);
  csr.setAttributes([{name:'extensionRequest',extensions:[{name:'subjectAltName',altNames}]}]);
  csr.sign(forge.pki.privateKeyFromPem(privateKey.export({type:'pkcs1',format:'pem'})),forge.md.sha256.create());
  const request = forge.pki.certificationRequestToPem(csr);
  if (!forge.pki.certificationRequestFromPem(request).verify()) throw new Error('CSR signature verification failed.');
  const key = privateKey.export({type:'pkcs8',format:'pem',...(keyPassword ? {cipher:'aes-256-cbc',passphrase:keyPassword} : {})});
  // Exclusive creation prevents overwriting another request or its matching key.
  const created = [];
  try {
    for (const [file,content] of [[keyFile,key],[output,request]]) {
      const fd = fs.openSync(file,'wx',0o600);
      created.push(file);
      try { fs.writeFileSync(fd,content); } finally { fs.closeSync(fd); }
    }
  } catch (err) {
    for (const file of created) fs.rmSync(file,{force:true});
    throw err;
  }
  return {message:'CSR saved. Send only the .csr file to your certificate authority.',request,output,keyFile,encrypted:!!keyPassword};
}

// Certificate tools and dashboard exports can name a saved certificate
// instead of a file. Only its ID is accepted; the paths come from the library.
function savedBundle(auto, id) {
  const cert = auto.listCertificates().find(c => c.id === id);
  if (!cert) throw new Error('Certificate not found.');
  const dir = auto.directory(cert);
  const file = path.join(dir, 'fullchain.pem');
  const keyFile = path.join(dir, 'privkey.pem');
  if (!fs.existsSync(file)) throw new Error('The certificate files are missing from ' + dir);
  return { cert, source: { file, keyFile: fs.existsSync(keyFile) ? keyFile : '' } };
}

// Atomic rename replaces the destination directory entry. Resolve the parent
// even for a new file, and compare case-insensitively on Mac and Windows.
function exportPath(output, source, auto) {
  if (!output || !path.isAbsolute(output)) throw new Error('Choose an export file.');
  const parent = fs.realpathSync.native(path.dirname(output));
  const target = path.join(parent, path.basename(output));
  const canonical = file => (fs.existsSync(file) ? fs.realpathSync.native(file) : path.resolve(file)).toLowerCase();
  const blocked = () => { throw new Error('Choose a different export file. This path is reserved for a certificate, private key or backup.'); };
  const paths = new Set([target.toLowerCase(), canonical(target)]);
  for (const file of [source.file, source.keyFile]) {
    if (file && paths.has(canonical(file))) blocked();
  }
  for (const cert of auto.listCertificates()) {
    const dir = canonical(auto.directory(cert));
    const pfx = auto.sanitizeFolderName(cert.domains[0]).toLowerCase() + '.pfx';
    for (const dest of paths) {
      const relative = path.relative(dir, dest);
      if (['cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem', pfx].includes(relative) ||
          relative.startsWith('.backups' + path.sep)) blocked();
    }
  }
  return target;
}

async function utility(input, auto) {
  const { action, exportPassword } = input;
  if (action === 'csr') return createRequest(input);
  const saved = input.certificateId ? savedBundle(auto, input.certificateId) : null;
  if (saved && action === 'import') throw new Error('This certificate is already on the dashboard.');
  const source = saved ? saved.source : input;
  const { certs, privateKey } = readBundle(source);
  const leaf = certs[0];
  const match = privateKey && leaf.checkPrivateKey(privateKey);
  const pem = certs.map(c => c.toString().trim() + '\n').join('');
  if (action === 'inspect') {
    if (process.platform === 'win32') return { ...describe(leaf), certificates: certs.length,
      keyMatch: privateKey ? (match ? 'Matches' : 'Mismatch') : 'No key supplied',
      trust: 'Local file only. Use Check live TLS to verify a deployed server.' };
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'certify-'));
    let trust;
    try {
      atomic(path.join(dir, 'leaf'), leaf.toString());
      const args = ['verify', '-CAfile', '/etc/ssl/cert.pem'];
      if (certs.length > 1) {
        atomic(path.join(dir, 'chain'), certs.slice(1).map(c => c.toString()).join('\n'));
        args.push('-untrusted', path.join(dir, 'chain'));
      }
      openssl([...args, path.join(dir, 'leaf')]);
      trust = 'Trusted by the system CA file';
    } catch { trust = 'Could not verify against the system CA file'; }
    finally { fs.rmSync(dir, { recursive: true, force: true }); }
    return { ...describe(leaf), trust, certificates: certs.length, keyMatch: privateKey ? (match ? 'Matches' : 'Mismatch') : 'No key supplied' };
  }
  if (privateKey && !match) throw new Error('The private key does not match.');
  const key = privateKey?.export({ type: 'pkcs8', format: 'pem' });
  if (action === 'import') {
    const name = leaf.subjectAltName?.match(/DNS:([^, ]+)/)?.[1];
    if (!name || !/^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/i.test(name)) throw new Error('Import requires a DNS subject alternative name.');
    const folder = path.join(auto.DATA_DIR, 'imports', crypto.randomUUID());
    const dir = path.join(folder, auto.sanitizeFolderName(name));
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    atomic(path.join(dir, 'cert.pem'), leaf.toString());
    atomic(path.join(dir, 'fullchain.pem'), pem);
    atomic(path.join(dir, 'chain.pem'), certs.slice(1).map(c => c.toString()).join('\n'));
    if (key) atomic(path.join(dir, 'privkey.pem'), key);
    auto.addCertificate({ domains: leaf.subjectAltName.split(', ').filter(s => s.startsWith('DNS:')).map(s => s.slice(4)), env: 'imported', folder, autoRenew: false });
    return { message: 'Imported into ' + dir };
  }
  const output = exportPath(input.output, source, auto);
  if (action === 'pfx') {
    if (!key || !exportPassword) throw new Error('Supply a matching private key and an export password.');
    if (privateKey.asymmetricKeyType !== 'rsa') throw new Error('Windows PFX export requires an RSA key.');
    atomic(output, auto.buildPfx(key, pem, exportPassword, saved ? saved.cert.domains[0] : 'Certify'));
  } else if (action === 'pem') {
    if (input.includeKey && !key) throw new Error('No private key found.');
    atomic(output, pem + (input.includeKey ? key : ''));
  } else if (['der', 'cer'].includes(action)) atomic(output, leaf.raw);
  else throw new Error('Unknown conversion.');
  if (saved) require('./state').audit('Exported certificate', saved.cert.domains[0], null,
    action.toUpperCase() + (action === 'pfx' || (action === 'pem' && input.includeKey) ? ' with private key' : ''));
  return { message: 'Saved ' + input.output };
}

module.exports = { atomic, replaceSet, utility, describe, decodePfx };

// Preview and apply re-read the files. Confirm both fingerprints so changes
// between selecting a file and approving it invalidate the preview.
function replaceImported(auto, cert, input) {
  if (cert.env !== 'imported' || cert.revoked) throw new Error('Select an imported certificate.');
  const dir = auto.directory(cert);
  const old = new crypto.X509Certificate(fs.readFileSync(path.join(dir, 'cert.pem')));
  const { certs, privateKey } = readBundle(input);
  const next = certs[0];
  if (!privateKey || !next.checkPrivateKey(privateKey)) throw new Error('Supply the matching private key for the replacement.');
  if (Date.parse(next.validTo) <= Date.now() || Date.parse(next.validFrom) > Date.now()) throw new Error('Replacement is outside its validity period.');
  const names = (next.subjectAltName || '').split(', ').filter(s => s.startsWith('DNS:')).map(s => s.slice(4).toLowerCase());
  if (!names.includes(cert.domains[0].toLowerCase())) throw new Error('The new certificate must include ' + cert.domains[0]);
  const removed = cert.domains.filter(n => !names.includes(n.toLowerCase()));
  const added = names.filter(n => !cert.domains.includes(n));
  const preview = { current: describe(old), replacement: describe(next), removed, added };
  if (!input.apply) return preview;
  if (input.before !== old.fingerprint256 || input.after !== next.fingerprint256) throw new Error('Files changed. Compare them again.');
  if (removed.length && !input.acceptRemoved) throw new Error('Confirm the removed DNS names.');
  const domains = [cert.domains[0], ...names.filter(n => n !== cert.domains[0].toLowerCase())];
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const pem = certs.map(c => c.toString().trim() + '\n').join('');
  auto.writeCertFiles(cert.folder, domains, key, pem);
  const destinations = auto.destinations(cert).map(d => ({ ...d, retry: null, verified: null, error: null }));
  auto.record(cert.id, 'Replaced imported certificate', null, { domains, destinations, delivery: undefined,
    lastReminder: null, checkedAt: null, monitorError: null, deploymentError: null, exportRetry: null, exportError: null },
    old.fingerprint256 + ' → ' + next.fingerprint256);
  return { ok: true };
}
module.exports.replaceImported = replaceImported;
