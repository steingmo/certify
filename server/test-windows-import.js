// Exercise the shipped file reader with a generated certificate, no external CLI.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const forge = require('node-forge');

test('import a password-protected PFX into an empty Windows inventory', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'certify-import-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  process.env.CERTIFY_DATA_DIR = root;
  process.env.CERTIFY_NO_SCHEDULER = '1';
  const { utility } = require('./files');
  const auto = require('./automation');
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const certificate = forge.pki.createCertificate();
  certificate.publicKey = keys.publicKey;
  certificate.serialNumber = '01';
  certificate.validity.notAfter = new Date(Date.now() + 90 * 86400000);
  certificate.setSubject([{ name: 'commonName', value: 'example.org' }]);
  certificate.setIssuer(certificate.subject.attributes);
  certificate.setExtensions([{ name: 'subjectAltName', altNames: [{ type: 2, value: 'example.org' }] }]);
  certificate.sign(keys.privateKey, forge.md.sha256.create());
  const file = path.join(root, 'example.pfx');
  const bundle = forge.pkcs12.toPkcs12Asn1(keys.privateKey, [certificate], 'test', { algorithm: 'aes256' });
  fs.writeFileSync(file, Buffer.from(forge.asn1.toDer(bundle).getBytes(), 'binary'));
  await assert.rejects(utility({ action: 'import', file, password: 'incorrect' }, auto));
  assert.equal(auto.listCertificates().length, 0);
  const details = await utility({ action: 'inspect', file, password: 'test' }, auto);
  assert.equal(details.keyMatch, 'Matches');
  await utility({ action: 'import', file, password: 'test' }, auto);
  const [saved] = auto.listCertificates();
  assert.deepEqual(saved.domains, ['example.org']);
  assert.equal(auto.certificateInfo(saved).fingerprint, details.fingerprint);
});
