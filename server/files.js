const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const acme = require('acme-client');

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

async function utility(input, auto) {
  const { action, output, domains, exportPassword } = input;
  if (action === 'csr') {
    const names = domains.split(/[\s,]+/).filter(Boolean);
    if (!names.length || names.some(n => !/^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/i.test(n))) throw new Error('Enter DNS names separated by commas.');
    const [key, csr] = await acme.crypto.createCsr({ commonName: names[0], altNames: names }, await acme.crypto.createPrivateRsaKey(2048));
    fs.writeFileSync(output + '.key', key, { flag: 'wx', mode: 0o600 });
    atomic(output, csr);
    return { message: 'Saved CSR and private key at ' + output + ' and ' + output + '.key' };
  }
  const { certs, privateKey } = readBundle(input);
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
  if (action === 'pfx') {
    if (!key || !exportPassword) throw new Error('Supply a matching private key and an export password.');
    if (privateKey.asymmetricKeyType !== 'rsa') throw new Error('Windows PFX export requires an RSA key.');
    atomic(output, auto.buildPfx(key, pem, exportPassword, 'Certify'));
  } else if (action === 'pem') {
    if (input.includeKey && !key) throw new Error('No private key found.');
    atomic(output, pem + (input.includeKey ? key : ''));
  } else if (['der', 'cer'].includes(action)) atomic(output, leaf.raw);
  else throw new Error('Unknown conversion.');
  return { message: 'Saved ' + output };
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
