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
    window.certify = {
      getConfig: async () => ({ version: 'test' }), setTraySummary() {}, onProgress() {},
      chooseFile: async () => 'test.pfx',
      request: async (route, body) => {
        if (route === 'tools' && body.action === 'import') {
          if (body.password !== 'test') return { error: 'Try again' };
          data.certificates = ['example.com', 'portal.example.org', 'shop.example.com', 'internal.example.com'].map((name,i) =>
            ({ id: String(i), domains: [name], env: i === 0 ? 'imported' : 'production', autoRenew: i === 2,
              destinations: i === 0 ? [{ id: 'srv', kind: 'sftp', host: 'test.example.org', target: '/srv' }] : [],
              notAfter: new Date(Date.now() + [4, 20, 85, 125][i] * 86400000).toISOString() }));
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
  assert.equal(await page.locator('[data-cert]').count(), 4);
  if (process.env.UI_SHOTS) await page.screenshot({ path: path.join(process.env.UI_SHOTS, 'inventory.png') });
  await page.keyboard.press('Control+k');
  await page.keyboard.type('portal');
  assert.equal(await page.locator('[data-cert]').count(), 1);
  assert.equal(await page.inputValue('#dash-search'), 'portal');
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
  await click('[data-batch="0"]');
  assert.match(await page.innerText('#question'), /test.example.org/);
  await page.keyboard.press('Escape');
  await click('[data-page="dashboard"]');
  await click('#btn-new-cert');
  await page.fill('#req-email', 'me@example.com');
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
