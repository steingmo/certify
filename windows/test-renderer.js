// Run with npm run test:ui and a local Chrome or Edge installation.
const { chromium } = require('playwright-core');
const { pathToFileURL } = require('node:url');
const path = require('node:path');
const assert = require('node:assert/strict');
const test = require('node:test');

test('Windows inventory, import, requests and navigation', async t => {
  const browser = await chromium.launch({ channel: process.env.TEST_BROWSER || 'chrome' });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1120, height: 730 } });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on('pageerror', err => errors.push(err.message));
  const specs = require('../server/destinations.json');
  await page.addInitScript(integrations => {
    const data = { integrations, team:{addresses:['127.0.0.1'],rows:[{id:'a',domain:'example.org',host:'linux',target:'/srv',kind:'nginx',endpoint:'example.org',status:'Failed'}]}, certificates: [], providers: [{ id: 'id', name: 'My DNS' }], types: [], profiles: [] };
    window.testData = data;
    window.certify = {
      getConfig: async () => ({ version: 'test' }), setTraySummary() {}, onProgress() {},
      chooseFile: async () => 'test.pfx',
      saveFile: async () => 'company.csr',
      copyCSR: async request => { window.copiedRequest=request; },
      request: async (route, body) => {
        window.calls = [...(window.calls || []), [route, body]];
        if (route==='tools' && body.action==='csr') return {data:{message:'Saved',request:'PUBLIC REQUEST',output:body.output,keyFile:body.output+'.key',encrypted:true}};
        if (route.startsWith('acme-profiles')) return { data: { profiles: [{ name: 'classic' }, { name: 'shortlived' }] } };
        if (route.endsWith('/preview')) {
          const cert = data.certificates.find(c => route.includes('/' + c.id + '/'));
          return { data: { blockers: cert.blocked ? ['The certificate has expired.'] : [], ready: false, items: cert.destinations.filter(d => body.ids.includes(d.id)).map(d =>
            ({ ...d, comparison:[{label:'Issuer',after:'Test CA'}], change: 'First deployment', effect: 'Uploads the four PEM files over SFTP.', verify: 'No live TLS check is configured.', warnings: ['The saved login for this destination is missing.'] })) } };
        }
        if (route.endsWith('/annotate')) { Object.assign(data.certificates.find(c => route.includes('/' + c.id + '/')), { tags: body.tags.split(',').map(t => t.trim()), notes: body.notes }); return { data: { ok: true } }; }
        if (route === 'tools' && body.action === 'import') {
          if (body.password !== 'test') return { error: 'Try again' };
          data.certificates = ['example.com', 'portal.example.org', 'shop.example.com', 'internal.example.com'].map((name,i) =>
            ({ id: String(i), domains: [name], env: i === 0 ? 'imported' : 'production', autoRenew: i === 2,
              destinations: i === 0 ? [{ id: 'srv', kind: 'sftp', host: 'test.example.org', target: '/srv' }] : [],
              notAfter: new Date(Date.now() + [4, 20, 85, 125][i] * 86400000).toISOString() }));
          Object.assign(data.certificates[2], {calendar:[{at:new Date().toISOString(),label:'Retry renewal'}], tags: ['Customer A'], notes: 'Owned by the web team', renewAt: new Date(Date.now() + 9 * 86400000).toISOString(),
            renewSource: 'ari', renewalWindow: { start: new Date().toISOString(), end: new Date(Date.now() + 86400000).toISOString(), explanationURL: '' },
            renewRetry: { count: 2, at: new Date(Date.now() + 7200000).toISOString() }, profile: 'shortlived' });
          Object.assign(data.certificates[3], { ca: 'adcs', env: 'imported', autoRenew: true, adcs: { host: 'ca.example.org', ca: 'Example CA', template: 'WebServer' }, adcsPending: { requestId: 41 } });
          return { data: {} };
        }
        return { data };
      },
    };
  }, specs);
  await page.goto(pathToFileURL(path.resolve(__dirname, 'renderer/index.html')).href);
  const click = selector => page.locator(selector).click();
  await page.waitForSelector('#first-import');
  if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, 'empty.png') });
  await click('[data-page="request"]');
  await page.fill('#req-domains','*.example.org\nexample.org');
  await click('#req-csr');
  assert.equal(await page.inputValue('#csr-commonName'),'*.example.org');
  assert.equal(await page.inputValue('#csr-domains'),'example.org');
  await page.fill('#csr-city','Tórshavn');
  await page.selectOption('#csr-keySize','4096');
  await page.fill('#csr-keyPassword','test-only');
  await click('#t-run');
  assert.match(await page.innerText('#feedback'),/Passwords must match/);
  await page.fill('#csr-confirm','test-only');
  await click('#t-run');
  await click('#csr-copy');
  await page.waitForFunction(()=>window.copiedRequest==='PUBLIC REQUEST');
  assert.equal(await page.evaluate(()=>window.calls.find(([r,b])=>r==='tools' && b.action==='csr')[1].keySize),4096);
  await click('[data-page="dashboard"]');
  await click('#first-import');
  assert.equal(await page.inputValue('#t-action'), 'import');
  await click('[data-pick="t-file"]');
  await click('#t-run');
  await page.getByText('Try again', { exact: false }).waitFor();
  assert.equal(await page.inputValue('#t-file'), 'test.pfx');
  await page.fill('#t-pass', 'test');
  await click('.reveal');
  assert.equal(await page.getAttribute('#t-pass','type'), 'text');
  await click('#t-run');
  await page.waitForSelector('#dash-search');
  await page.click('[data-sort="Expires"]');
  assert.equal(await page.locator('[data-cert]').first().getAttribute('data-cert'), '3');
  await page.click('[data-sort="Expires"]');
  assert.equal(await page.locator('[data-cert="0"] .urgent').count(), 1);
  assert.equal(await page.locator('[data-cert="1"] .soon').count(), 1);
  await page.click('#compact');
  assert.equal(await page.locator('.expiry-date').first().isVisible(), false);
  await click('[data-page="tools"]');
  await click('[data-page="dashboard"]');
  await page.waitForSelector('#results.compact');
  await page.click('#compact');
  await page.click('[data-cert="2"]', {button:'right'});
  await page.click('[data-action="automation"]');
  assert.equal(await page.locator('[data-mtab="automation"].active').count(), 1);
  await page.click('#m-close');
  assert.equal(await page.locator('[data-cert]').count(), 4);
  if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, 'inventory.png') });
  const lastTool = () => page.evaluate(() => window.calls.filter(([r]) => r === 'tools').at(-1)[1]);
  await click('[data-export="1"]');
  assert(await page.isVisible('#x-pass'));
  assert(await page.isHidden('#x-key'));
  await click('#question button[value=accept]');
  assert(await page.isVisible('#question'), 'a PFX needs a password');
  await page.selectOption('#x-format', 'pem');
  assert(await page.isHidden('#x-pass'));
  await page.check('#x-key input');
  if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, 'export.png') });
  await click('#question button[value=accept]');
  await page.waitForFunction(() => window.calls.some(([r, b]) => r === 'tools' && b.certificateId === '1'));
  assert.deepEqual(await lastTool(), { action: 'pem', certificateId: '1', output: 'company.csr', exportPassword: '', includeKey: true });
  await page.click('[data-cert="2"]', { button: 'right' });
  await click('[data-action="export"]');
  await page.fill('#question [name=password]', 'secret');
  await click('#question button[value=accept]');
  await page.waitForFunction(() => window.calls.some(([r, b]) => r === 'tools' && b.certificateId === '2'));
  assert.equal((await lastTool()).exportPassword, 'secret');
  await click('[data-page="tools"]');
  await page.selectOption('#t-action', 'convert');
  assert(await page.isVisible('#t-file'));
  await page.selectOption('#t-source', '1');
  assert(await page.isHidden('#t-file'));
  await page.selectOption('#t-format', 'cer');
  assert(await page.isHidden('#t-include'));
  if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, 'tools-source.png') });
  await click('#t-run');
  await page.waitForFunction(() => window.calls.some(([r, b]) => r === 'tools' && b.action === 'cer'));
  assert.deepEqual(await lastTool(), { action: 'cer', host: '', exportPassword: '', includeKey: false, certificateId: '1' , output: 'company.csr' });
  await page.selectOption('#t-action', 'import');
  assert.equal(await page.locator('#t-source').count(), 0);
  await click('[data-page="dashboard"]');
  await page.keyboard.press('Control+k');
  await page.keyboard.type('portal');
  assert.equal(await page.locator('[data-cert]').count(), 1);
  assert.equal(await page.inputValue('#dash-search'), 'portal');
  await page.fill('#dash-search', 'web team');
  assert.equal(await page.locator('[data-cert]').count(), 1, 'notes are searchable');
  assert.match(await page.innerText('[data-cert="2"]'), /Customer A/);
  await page.fill('#dash-search', '');
  await click('[data-cert="2"]');
  await click('[data-mtab="automation"]');
  await page.waitForFunction(() => document.querySelectorAll('#m-profile option').length === 3);
  assert.equal(await page.inputValue('#m-profile'), 'shortlived');
  assert.match(await page.innerText('#m-profile-hint'), /Six-day/);
  assert.match(await page.innerText('.renewal-plan'), /renewal window suggested by the certificate authority[\s\S]*Retry 2 of 5/);
  await click('[data-mtab="details"]');
  await page.fill('#m-tags', 'Customer B, prod');
  await click('#m-save-notes');
  await page.waitForFunction(() => window.calls.some(([r]) => r.endsWith('/annotate')));
  await click('#m-close');
  await click('[data-cert="3"]');
  await click('[data-mtab="automation"]');
  assert.equal(await page.inputValue('#m-adcs-host'), 'ca.example.org');
  assert(await page.isHidden('#m-provider'));
  assert.match(await page.innerText('.renewal-plan'), /#41 awaits approval/);
  await click('#m-close');
  await page.keyboard.press('Control+k');
  await page.keyboard.type('portal');
  await click('[data-filter="auto"]');
  await click('#clear-filter');
  assert.equal(await page.locator('[data-cert]').count(), 4);
  await click('[data-filter="expiring"]');
  assert.equal(await page.locator('[data-cert]').count(), 2);
  await click('[data-cert="0"]');
  await click('#m-export-pfx');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await page.waitForSelector('#modal-backdrop', { state: 'hidden' });
  await click('[data-page="deployments"]');
  await click('[data-page="calendar"]');
  assert.match(await page.innerText('#content'),/Retry renewal/);
  await click('[data-page="servers"]');
  assert(await page.isDisabled('#check-services'));
  await click('[data-page="deployments"]');
  await click('[data-policy="0"]');
  await page.check('#question [name=sequential]');
  await page.fill('#question [name=start]', '23:00');
  await page.keyboard.press('Escape');
  await click('[data-rehearse="0"]');
  assert.match(await page.innerText('#question'), /temporary keystore/);
  await page.keyboard.press('Escape');
  await click('[data-batch="0"]');
  assert.match(await page.innerText('#question'), /test.example.org[\s\S]*First deployment[\s\S]*saved login/);
  assert.match(await page.innerText('#question'), /Compare with last deployment/);
  assert(await page.isEnabled('#question button[value=accept]'));
  await page.keyboard.press('Escape');
  await page.evaluate(() => { window.testData.certificates[0].blocked = true; });
  await click('[data-batch="0"]');
  assert.match(await page.innerText('#question'), /has expired/);
  assert(await page.isDisabled('#question button[value=accept]'));
  await page.keyboard.press('Escape');
  await page.evaluate(() => { window.testData.certificates[0].blocked = false; });
  await click('[data-page="dashboard"]');
  await click('#btn-new-cert');
  await page.fill('#req-email', 'me@example.com');
  await page.waitForFunction(() => document.querySelectorAll('#req-profile option').length === 3);
  await page.selectOption('#req-profile', 'shortlived');
  assert(await page.isDisabled('#req-autorenew'));
  await page.selectOption('#req-provider', 'id');
  assert(await page.isChecked('#req-autorenew'));
  await click('#btn-refresh');
  assert.equal(await page.inputValue('#req-email'), 'me@example.com');
  await page.selectOption('#req-ca', 'zerossl');
  assert(await page.isDisabled('#req-submit'));
  await click('[data-page="health"]');
  assert.equal(await page.locator('.care-row progress').count(), 4);
  await click('#setup');
  await page.keyboard.press('Escape');
  await click('[data-page="preferences"]');
  await page.selectOption('#theme','Dark');
  assert(await page.locator('html.dark').count());
  await page.selectOption('#theme','System');
  await click('[data-page="deployments"]');
  await click('[data-edit-dest]');
  assert.equal(await page.inputValue('#dm-host'), 'test.example.org');
  await click('#dm-close');
  await click('[data-page="dashboard"]');
  await page.dragAndDrop('[data-cert="0"]', '.card .flex-row button');
  await page.waitForSelector('#question[open]');
  await page.keyboard.press('Escape');
  await click('[data-page="team"]');
  await click('#failed-servers');
  assert.equal(await page.innerText('#total'),'1 selected');
  await click('#deploy');
  assert.match(await page.innerText('#question'), /example.org/);
  await page.keyboard.press('Escape');
  await click('[data-team="1"]');
  assert.equal(await page.getAttribute('#ca-password','type'),'password');
  assert(await page.isChecked('#ca-renew'));
  await click('[data-team="2"]');
  assert.equal(await page.inputValue('#bind'),'127.0.0.1');
  await page.selectOption('#role','Operator');
  await click('[data-team="3"]');
  await page.getByText('No deployments recorded yet.').waitFor();
  await click('[data-page="deployments"]');
  await click('[data-add-dest="0"]');
  for (const kind of ['cloudflare','pfsense','fortigate','unifi']) {
    await page.selectOption('#dm-kind',kind);
    assert(await page.isHidden('#dm-user'));
    assert.equal(await page.getAttribute('#dm-pass','type'),'password');
    assert(await page.isVisible('#dm-target'));
  }
  for (const [kind,spec] of Object.entries(specs)) {
    await page.selectOption('#dm-kind',kind);
    assert.equal(await page.getAttribute('#dm-host','placeholder'),spec.hint);
    assert.equal(await page.isVisible('#dm-user'),!!spec.user,kind);
    assert.equal(await page.isVisible('#dm-pass'),!!spec.secret,kind);
    if (spec.choices) assert.equal(await page.inputValue('#dm-target'),spec.choices[0]);
    else assert.equal(await page.getAttribute('#dm-target','placeholder'),spec.example);
  }
  await click('#dm-close');
  await click('[data-page="servers"]');
  for (const [kind,spec] of Object.entries(specs)) {
    await page.selectOption('#s-kind',kind);
    assert.equal(await page.isVisible('#s-user'),!!spec.user,kind);
    assert.equal(await page.isVisible('#s-pass'),!!spec.secret,kind);
  }
  await page.emulateMedia({ colorScheme: 'dark' });
  await page.setViewportSize({ width: 920, height: 600 });
  for (const id of await page.locator('[data-page]').evaluateAll(items => items.map(b => b.dataset.page))) {
    await click('[data-page="' + id + '"]');
    assert.equal(await page.locator('#content').evaluate(el => el.scrollWidth <= el.clientWidth), true, id);
    if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, id + '.png') });
  }
  assert.deepEqual(errors, []);
});
