/* Certify Windows Desktop Renderer */
const PAGES = [
  { id: 'dashboard', label: 'Certificates' },
  { id: 'request', label: 'New certificate' },
  { id: 'health', label: 'Action center' },
  { id: 'deployments', label: 'Deployments' },
  { id: 'providers', label: 'DNS providers' },
  { id: 'servers', label: 'Servers' },
  { id: 'team', label: 'Team & fleet' },
  { id: 'calendar', label: 'Renewal calendar' },
  { id: 'activity', label: 'Activity' },
  { id: 'tools', label: 'Certificate tools' },
  { id: 'alerts', label: 'Notifications' },
  { id: 'preferences', label: 'Settings' },
];

const navIcons = ['certificate', 'circle-plus', 'shield-check', 'rocket', 'globe', 'server', 'globe', 'calendar-days', 'history', 'wrench', 'bell', 'settings-2'];
const navGroups = { dashboard: 'Workspace', providers: 'Infrastructure', calendar: 'Management' };
const icon = (name, size = 18) => `<svg class="icon" width="${size}" height="${size}" aria-hidden="true"><use href="#${name}"/></svg>`;

const DEST_NAMES = {
  cloudflare:'Cloudflare custom SSL',fortigate:'FortiGate',pfsense:'pfSense REST API v2',unifi:'UniFi Network (Linux)',
  sftp: 'SFTP',
  nginx: 'Nginx',
  apache: 'Apache',
  iis: 'Windows IIS (SSH)',
  rds: 'Remote Desktop Services (SSH)',
  'winrm-iis': 'Windows IIS (WinRM)',
  'winrm-rds': 'Remote Desktop Services (WinRM)',
  azure: 'Azure Key Vault',
  synology: 'Synology DSM',
  script: 'Custom executable',
};
const isWinRM = (k) => k === 'winrm-iis' || k === 'winrm-rds';
let integrations = {};
const usesLogin = (k) => !!integrations[k]?.secret || !!devices[k] || k === 'synology' || isWinRM(k);

const state = {
  config: null,
  page: 'dashboard',
  sort: 'Expires', descending: false, counts: {}, lastRefresh: 0,
  certificates: [],
  providers: [],
  types: [],
  profiles: [],
  schedule: { time: '03:17', reminders: [30, 14, 7, 1] },
  zerosslConfigured: false,
  events: [],
  schedulerError: '',
  busy: false,
  progress: '',
  notice: '',
  error: '',
  filter: 'all',
  query: '',
  deployByServer: false,
  activityFailuresOnly: false,
  calMonth: new Date(),
  calSelectedDay: null,
  selectedCertId: null,
  certTab: 'details',
  pendingOrder: null,
  tool: 'inspect',
  toolOutput: null,
};

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/* ------------------------------------------------ 4.3 renewal helpers */
const PROFILE_NOTES = {
  '': 'The certificate authority’s default, currently 90-day certificates for most CAs.',
  classic: '90-day certificates with the long-standing defaults.',
  tlsserver: 'Server-only certificates following the newer baseline. Let’s Encrypt plans to shorten lifetimes through this profile first.',
  shortlived: 'Six-day certificates. Use only with automatic renewal and deployment; Certify then renews several times a week.',
};
const when = t => t ? new Date(t).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '';

/** Fills a <select> with the profiles the CA advertises and keeps its hint in sync. */
async function loadProfiles(select, hint, ca, env, current = '') {
  if (!select) return;
  const describe = () => { if (hint) hint.textContent = PROFILE_NOTES[select.value] ?? 'Offered by this certificate authority.'; };
  select.onchange = describe;
  select.innerHTML = '<option value="">Default</option>' + (current ? `<option value="${esc(current)}">${esc(current)}</option>` : '');
  select.value = current;
  describe();
  try {
    const { profiles = [], error } = await api(`acme-profiles?ca=${encodeURIComponent(ca)}&env=${encodeURIComponent(env)}`);
    const names = profiles.map(p => p.name);
    if (current && !names.includes(current)) names.push(current);
    select.innerHTML = '<option value="">Default</option>' + names.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('');
    select.value = current;
    describe();
    if (error && hint) hint.textContent = 'Could not load profiles: ' + error;
  } catch (err) { if (hint) hint.textContent = 'Could not load profiles: ' + err.message; }
}

/** When the certificate renews next and why, plus retry and approval state. */
function renewalHtml(c) {
  const parts = [];
  if (c.autoRenew && c.renewAt) parts.push(`<div>${icon('clock-3',15)} Renews around <strong>${esc(when(c.renewAt))}</strong>, based on ${c.renewSource === 'ari' ? 'the renewal window suggested by the certificate authority' : 'two-thirds of the certificate’s lifetime'}.</div>`);
  if (c.renewalWindow) parts.push(`<div class="row-sub">Suggested window: ${esc(when(c.renewalWindow.start))} – ${esc(when(c.renewalWindow.end))}${c.renewalWindow.explanationURL ? ` · <a href="${esc(c.renewalWindow.explanationURL)}" target="_blank" rel="noreferrer">Why it changed</a>` : ''}</div>`);
  if (c.renewRetry) parts.push(c.renewRetry.at
    ? `<div class="status-orange">Renewal failed. Retry ${c.renewRetry.count || 1} of 5 at ${esc(when(c.renewRetry.at))}.</div>`
    : '<div class="status-red">Renewal retries used up. Certify tries again at the next daily check.</div>');
  if (c.adcsPending) parts.push(`<div class="status-orange">Renewal request #${esc(c.adcsPending.requestId)} awaits approval on the CA.</div>`);
  return parts.length ? `<div class="field renewal-plan">${parts.join('')}</div>` : '';
}

function certDays(c) {
  if (!c.notAfter) return null;
  return Math.ceil((Date.parse(c.notAfter) - Date.now()) / 86400000);
}

function destHealth(c, d) {
  if (d.retry?.queued) return 'Queued';
  if (d.error) return 'Failed';
  if (!c.fingerprint) return 'Missing files';
  if (d.verified && d.verified === c.fingerprint) return 'Verified live';
  if (d.fingerprint && d.fingerprint === c.fingerprint) return 'Deployed';
  return d.lastRun ? 'Out of date' : 'Not deployed';
}

function certStatus(c) {
  if (c.revoked) return { text: 'Revoked', cls: 'status-red' };
  const days = certDays(c);
  if (days === null) return { text: 'Missing', cls: 'status-red' };
  if (days <= 0) return { text: 'Expired', cls: 'status-red' };
  if (c.lastError || c.exportError || c.deploymentError || c.monitorError) return { text: 'Check failed', cls: 'status-red' };
  if (days <= 7) return { text: 'Critical', cls: 'status-red' };
  if ((c.destinations || []).some((d) => destHealth(c, d) === 'Out of date')) return { text: 'Out of date', cls: 'status-orange' };
  if (c.due || days <= (c.warnDays || 0)) return { text: 'Due soon', cls: 'status-orange' };
  return { text: 'Healthy', cls: 'status-green' };
}

/* --------------------------------------------------------------- API */
async function api(route, body = null, method = null) {
  const result = await window.certify.request(route, body, method);
  if (result.error) throw new Error(result.error);
  return result.data;
}

window.certify.onProgress(line => {
  state.progress = line;
  renderFeedback();
});

function navigate(page) {
  if (page === state.page) return;
  state.page = page;
  state.notice = state.error = '';
  document.getElementById('content').scrollTop = 0;
  render();
  if (page === 'activity') refresh(true).catch(showError);
}

function showError(error) {
  state.error = error.message;
  renderFeedback();
}

function startImport() {
  state.tool = 'import';
  state.toolOutput = null;
  navigate('tools');
}

const inventoryFilters = [
  ['all', 'All certificates', 'certificate', () => true],
  ['attention', 'Needs attention', 'triangle-alert', c => certStatus(c).text !== 'Healthy'],
  ['expiring', 'Expires in 30 days', 'clock-3', c => !c.revoked && certDays(c) > 0 && certDays(c) <= 30],
  ['auto', 'Auto-renewal', 'repeat-2', c => c.autoRenew && !c.revoked],
];

const sortValue = {
  Domain: c => c.domains?.[0] || '',
  Status: c => certStatus(c).text,
  Renewal: c => c.revoked ? 'Off' : c.autoRenew ? 'Auto' : 'Manual',
};
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

async function refresh(background = false) {
  const reqs = [api('bootstrap')];
  if (state.page === 'activity') reqs.push(api('activity?limit=500'));
  const [boot, act] = await Promise.all(reqs);
  integrations = boot.integrations || {};
  for (const [kind, spec] of Object.entries(integrations)) DEST_NAMES[kind] = spec.name;
  state.team = boot.team || {};
  state.health = boot.health || {};
  state.installed = boot.scheduler?.installed;
  state.profiles = boot.profiles || [];
  state.schedule = boot.schedule || state.schedule;
  state.zerosslConfigured = !!boot.zerosslConfigured;
  state.providers = boot.providers || [];
  state.types = boot.types || [];
  state.schedulerError = boot.scheduler?.error || '';
  state.certificates = (boot.certificates || []).sort((a, b) => (Date.parse(a.notAfter) || 0) - (Date.parse(b.notAfter) || 0));
  if (act) state.events = act.events || [];
  state.lastRefresh = Date.now();
  state.counts = Object.fromEntries(inventoryFilters.map(([id,,, matches]) =>
    [id, state.certificates.filter(matches).length]));
  const attention = state.counts.attention;
  window.certify.setTraySummary(`${state.certificates.length} certificates · ${attention} need attention`);
  // Keep live form values and the selection in the user's current control.
  if (background && (!['dashboard', 'health', 'activity', 'calendar', 'deployments'].includes(state.page)
      || document.querySelector('.modal-backdrop:not(.hidden), dialog[open], :popover-open, input:focus, select:focus, textarea:focus'))) {
    renderNav();
    return;
  }
  render();
}

async function perform(title, fn, refreshOnError = false) {
  if (state.busy) return;
  state.busy = true;
  state.progress = title;
  state.notice = '';
  state.error = '';
  renderFeedback();
  try {
    await fn();
  } catch (err) {
    state.error = err.message || String(err);
  } finally {
    state.busy = false;
    state.progress = '';
    if (!state.error || refreshOnError) {
      try { await refresh(); } catch (e) { state.error ||= e.message; }
    }
    renderFeedback();
  }
}

/* ----------------------------------------------------------- Render */
// Apply the same label and secret controls to dynamically generated forms.
let fieldNumber = 0;
function enhanceFields(container) {
  for (const label of container.querySelectorAll('.field > label:not([for])')) {
    const control = label.parentElement.querySelector('input,select,textarea');
    if (!control || label.contains(control)) continue;
    if (!control.id) control.id = 'control-' + ++fieldNumber;
    label.htmlFor = control.id;
  }
  for (const field of container.querySelectorAll('input[type=password]')) {
    if (field.closest('.password-wrap')) continue;
    const wrap = document.createElement('div');
    wrap.className = 'password-wrap';
    field.before(wrap);
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'reveal';
    wrap.append(field, toggle);
    const update = () => {
      const hidden = field.type === 'password';
      toggle.title = hidden ? 'Show password' : 'Hide password';
      toggle.setAttribute('aria-label', toggle.title);
      toggle.innerHTML = icon(hidden ? 'eye' : 'eye-off');
    };
    toggle.onclick = () => { field.type = field.type === 'password' ? 'text' : 'password'; update(); };
    update();
  }
}

function ask(title, fields, action) {
  const dialog = document.getElementById('question');
  dialog.innerHTML = `<form method="dialog"><h2 id="question-title">${esc(title)}</h2>${fields}
    <div class="flex-row"><button type="button" class="btn">Cancel</button>
    <button class="btn btn-primary" value="accept">${esc(action)}</button></div></form>`;
  dialog.setAttribute('aria-labelledby', 'question-title');
  dialog.returnValue = '';
  dialog.querySelector('.flex-row button').onclick = () => dialog.close();
  enhanceFields(dialog);
  return new Promise(resolve => {
    dialog.onclose = () => {
      const data = dialog.returnValue === 'accept' ? Object.fromEntries(new FormData(dialog.querySelector('form'))) : null;
      dialog.replaceChildren();
      resolve(data);
    };
    dialog.showModal();
  });
}

const backdrop = document.getElementById('modal-backdrop');
let previousFocus;
new MutationObserver(() => {
  const open = !backdrop.classList.contains('hidden');
  if (open) previousFocus = document.activeElement;
  document.querySelector('.shell').inert = open;
  if (open) backdrop.querySelector('button')?.focus();
  else {
    document.getElementById('modal').replaceChildren();
    previousFocus?.focus();
    renderFeedback();
  }
}).observe(backdrop, { attributes: true, attributeFilter: ['class'] });

document.addEventListener('keydown', event => {
  if (document.querySelector('dialog[open]')) return;
  if (!backdrop.classList.contains('hidden')) {
    if (event.key === 'Escape') backdrop.querySelector('#m-close, #dm-close')?.click();
    return;
  }
  if (event.ctrlKey && event.key.toLowerCase() === 'k' && state.certificates.length) {
    event.preventDefault();
    navigate('dashboard');
    document.getElementById('dash-search')?.select();
  }
});

function renderNav() {
  const nav = document.getElementById('nav');
  const attention = state.counts.attention;
  const failedDest = state.certificates.reduce((n, c) => n + (c.destinations || []).filter((d) => d.error).length, 0);
  nav.innerHTML = PAGES.map((p, i) => {
    let badge = '';
    if (p.id === 'dashboard' && attention > 0) badge = `<span class="badge">${attention}</span>`;
    if (p.id === 'deployments' && failedDest > 0) badge = `<span class="badge">${failedDest}</span>`;
    const active = state.page === p.id;
    return `${navGroups[p.id] ? `<div class="nav-caption">${navGroups[p.id]}</div>` : ''}
      <button class="nav-item ${active ? 'active' : ''}" ${active ? 'aria-current="page"' : ''} data-page="${p.id}">
        ${icon(navIcons[i])}<span>${esc(p.label)}</span>${badge}
      </button>`;
  }).join('');
  nav.querySelectorAll('button').forEach(btn => { btn.onclick = () => navigate(btn.dataset.page); });
}

function renderFeedback() {
  const footer = document.getElementById('feedback');
  const modal = document.getElementById('modal');
  const inside = !document.getElementById('modal-backdrop').classList.contains('hidden');
  let el = footer;
  if (inside) {
    footer.replaceChildren();
    footer.classList.add('hidden');
    el = modal.querySelector('.feedback') || modal.appendChild(document.createElement('div'));
    el.setAttribute('role', 'status');
  }
  if (state.busy) {
    el.className = 'feedback';
    el.innerHTML = `<span>⏳ ${esc(state.progress || 'Working…')}</span>`;
  } else if (state.error) {
    el.className = 'feedback error';
    el.innerHTML = `<span>⚠ ${esc(state.error)}</span><button class="btn btn-sm" id="dismiss-fb">Dismiss</button>`;
  } else if (state.notice) {
    el.className = 'feedback ok';
    el.innerHTML = `<span>✓ ${esc(state.notice)}</span><button class="btn btn-sm" id="dismiss-fb">Dismiss</button>`;
  } else {
    el.className = 'feedback hidden';
    el.innerHTML = '';
  }
  const dismiss = document.getElementById('dismiss-fb');
  if (dismiss) dismiss.onclick = () => { state.notice = ''; state.error = ''; renderFeedback(); };
}

function render() {
  renderNav();
  renderFeedback();
  const meta = PAGES.find((p) => p.id === state.page) || PAGES[0];
  document.getElementById('page-title').textContent = meta.label;
  document.getElementById('topbar-actions').innerHTML = '';
  const root = document.getElementById('content');

  if (state.page === 'dashboard') renderDashboard(root);
  else if (state.page === 'health') renderHealth(root);
  else if (state.page === 'request') renderRequest(root);
  else if (state.page === 'deployments') renderDeployments(root);
  else if (state.page === 'providers') renderProviders(root);
  else if (state.page === 'servers') renderServers(root);
  else if (state.page === 'team') renderTeam(root);
  else if (state.page === 'calendar') renderCalendar(root);
  else if (state.page === 'activity') renderActivity(root);
  else if (state.page === 'tools') renderTools(root);
  else if (state.page === 'alerts') renderAlerts(root);
  else if (state.page === 'preferences') renderSettings(root);

  enhanceFields(root);
  if (state.selectedCertId) renderCertModal();
  renderFeedback();
}

/* --------------------------------------------------------- Dashboard */
function setup() {
  const steps = [
    ['Add a certificate', 'Import a PFX or PEM file, or request a new certificate.', 'request', 'Request', true],
    ['Connect a server', 'Save a server profile, then use Deployments to test your connection before sending a key.', 'servers', 'Add server'],
    ['Stay informed', 'Choose how to receive renewal and website alerts.', 'alerts', 'Set up alerts']
  ];
  (async () => {
    for (const [title, hint, page, label, allowImport] of steps.slice(Number(localStorage.setupStep || 0) % steps.length)) {
      const result = await ask(title, '<p>' + hint + '</p><div class="field"><label>Next step</label><select name="next"><option value="open">' + label + '</option>' +
        (allowImport ? '<option value="import">Import file</option>' : '') + '<option value="skip">Skip this step</option></select></div>', 'Continue');
      if (!result) return;
      if (result.next !== 'skip') {
        localStorage.setupStep = String(steps.findIndex(s => s[0] === title) + 1);
        if (result.next === 'import') startImport(); else navigate(page);
        state.notice = 'Return to the setup guide in Action center to continue.';
        renderFeedback();
        return;
      }
    }
    localStorage.setupStep = '0';
    navigate('health');
  })().catch(showError);
}

async function previousVersions(c) {
  const { versions } = await api('manage/' + c.id + '/versions', {});
  if (!versions.length) return ask('No earlier versions', '<p>No different, unexpired backup with a matching key was found.</p>', 'OK');
  const data = await ask('Restore ' + c.domains[0] + '?',
    '<p>The current files will be backed up. Review DNS names before deploying.</p><div class="field"><label>Backup</label><select name="version">' +
    versions.map((v,i) => '<option value="' + i + '">' + esc(v.saved + ' · expires ' + v.expires.slice(0,10) + ' · ' + v.fingerprint.slice(0,11)) + '</option>').join('') +
    '</select></div>' + (c.env !== 'staging' && c.destinations?.length ? '<label><input type="checkbox" name="redeploy"> Immediately send the restored certificate and key to all saved destinations</label>' : ''), 'Restore');
  if (!data) return;
  const v = versions[data.version];
  await perform('Restoring files…', async () => {
    await api('manage/' + c.id + '/rollback', { id:v.id, fingerprint:v.fingerprint, before:c.fingerprint });
    if (data.redeploy) await api('manage/' + c.id + '/batch', {ids:c.destinations.map(d=>d.id)});
    state.notice = data.redeploy ? 'Restored and deployed.' : 'Previous version restored.';
  });

}

async function transfer(action) {
  const backup = action === 'backup';
  const file = backup ? await window.certify.saveFile('Certify-' + Date.now() + '.certify') : await window.certify.chooseFile(false);
  if (!file) return;
  const data = await ask(backup ? 'Encrypt certificates and keys' : 'Restore imported copies',
    '<p>' + (backup ? 'Keep the password safe. It cannot be recovered.' : 'Only restore trusted files. Existing certificates stay in place. Reconnect logins before deployment.') +
    '</p><div class="field"><label>Archive password</label><input type="password" name="password" required minlength="12" placeholder="At least 12 characters"></div>' +
    (backup ? '<div class="field"><label>Confirm password</label><input type="password" required name="confirm"></div>' : ''), backup ? 'Encrypt' : 'Restore');
  if (!data) return;
  if (backup && data.password !== data.confirm) throw new Error('Passwords do not match.');
  await perform('Processing archive…', async () => {
    state.notice = (await api('archive', { action, file, password:data.password })).message;
  });
}

function renderHealth(root) {
  const { sites = [], heartbeat = {}, portable, needed } = state.health || {};
  const date = t => t ? new Date(t).toLocaleString() : 'No run recorded';
  const certs = state.certificates;
  const problems = certs.filter(c => certStatus(c).text !== 'Healthy');
  const retries = r => r?.at ? ' · Retry in ' + Math.max(0,Math.ceil((Date.parse(r.at)-Date.now())/60000)) + ' min' : '';
  root.innerHTML = `
    <section class="card"><h2>Background checks</h2>
      <p>${esc(portable ? 'Portable mode · Open the installed app to enable background checks.' : state.schedulerError || (state.installed ? 'Scheduled · Daily at ' + state.schedule.time + ' local time' : needed ? 'Waiting for scheduler · Refresh to check' : 'No scheduled tasks'))}</p>
      ${state.health?.stale ? '<p class="status-orange">No check in the past hour. If this PC has been awake, save the schedule again in Settings.</p>' : ''}
      <div class="grid-2"><div>Last run<p class="row-sub">${date(heartbeat.at)}</p></div><div>Last successful check<p class="row-sub">${date(heartbeat.success)}</p></div></div>
      <button class="btn" id="setup">Setup guide</button>
    </section>
    <section class="card"><h2>Needs attention · ${problems.length}</h2>
    ${problems.map((c,i) => `<div class="care-row"><strong>${esc(c.domains[0])}</strong> · ${esc(certStatus(c).text)}
      <p>${esc(c.guidance)}</p><p class="row-sub">${esc([c.lastError,c.monitorError,c.exportError && c.exportError + retries(c.exportRetry),...(c.destinations||[]).filter(d=>d.error).map(d=>d.host+' · '+d.error+retries(d.retry))].filter(Boolean).join(' · ') || c.deploymentError)}</p>
      <div class="flex-row"><button class="btn" data-review="${i}">Review certificate</button>
      ${c.destinations?.some(d=>d.error || destHealth(c,d)==='Out of date') ? '<button class="btn" data-retry="'+i+'">Review deployment…</button>' : ''}</div></div>`).join('') || '<p>No certificate issues.</p>'}</section>
    <section class="card"><h2>Website monitoring</h2>
    <p class="row-sub">Daily HTTPS checks with alerts for TLS errors and expiry within 14 days. No certificate file needed.</p>
    <form class="flex-row" id="watch"><input required placeholder="www.example.com:443" aria-label="Website" id="website"><button class="btn btn-primary">Add and check</button></form>
    ${sites.map((s,i)=>`<div class="care-row"><strong>${esc(s.host)}</strong><p class="row-sub">${esc(s.error || (s.expires ? 'Valid until '+date(s.expires) : 'Pending'))} · ${date(s.checked)}</p><button class="btn" data-check="${i}">Check now</button> <button class="btn" data-remove="${i}">Stop monitoring</button></div>`).join('')}</section>
    <section class="card"><h2>Expiry timeline · next 90 days</h2>
    ${certs.filter(c=>!c.revoked && c.notAfter).map(c=>`<div class="care-row">${esc(c.domains[0])} · ${certDays(c)} days left
      <progress max="90" value="${Math.max(0, certDays(c))}"></progress>
      <div class="row-sub">${c.autoRenew && c.notBefore ? 'Renewal due '+date(c.renewAt) : 'Manual renewal'} · Expires ${date(c.notAfter)}</div></div>`).join('')}</section>`;
  root.querySelector('#setup').onclick = setup;
  const watch = (host,remove=false) => perform('Updating website…',()=>api('websites',{host,remove}));
  root.querySelector('#watch').onsubmit = e => { e.preventDefault(); watch(root.querySelector('#website').value); };
  root.querySelectorAll('[data-check]').forEach(b=>b.onclick=()=>watch(sites[b.dataset.check].host));
  root.querySelectorAll('[data-remove]').forEach(b=>b.onclick=()=>watch(sites[b.dataset.remove].host,true));
  root.querySelectorAll('[data-review]').forEach(b=>b.onclick=()=>{state.selectedCertId=problems[b.dataset.review].id; state.certTab='details'; renderCertModal();});
  root.querySelectorAll('[data-retry]').forEach(b=>b.onclick=()=>{
    const c=problems[b.dataset.retry];
    deploy(c,c.destinations.filter(d=>d.error || destHealth(c,d)==='Out of date'));
  });
}

function dropTargets(root) {
  const wrap = document.createElement('section');
  wrap.className = 'card';
  wrap.innerHTML = '<h2>Drop a certificate on a saved destination</h2><div class="flex-row"></div>';
  for (const c of state.certificates) {
    if (c.revoked || c.env === 'staging') continue;
    for (const d of c.destinations || []) {
      const button = document.createElement('button');
      button.className = 'btn';
      button.textContent = c.domains[0] + ' → ' + [d.host,d.target].filter(Boolean).join(' · ');
      button.onclick = () => deploy(c,[d]);
      button.ondragover = e => { e.preventDefault(); button.focus(); };
      button.ondrop = e => {
        e.preventDefault();
        if (e.dataTransfer.getData('application/x-certify') === c.id) deploy(c,[d]);
        else showError(new Error('Choose a destination linked to this certificate.'));
      };
      wrap.lastElementChild.append(button);
    }
  }
  if (wrap.lastElementChild.childElementCount) root.append(wrap);
}

function renderDashboard(root) {
  const top = document.getElementById('topbar-actions');
  top.innerHTML = `
    <button class="btn" id="quick">${state.certificates.length ? 'Action center' : 'Setup guide'}</button>
    <button class="btn btn-ghost" id="btn-csv"  ${state.certificates.length ? '' : 'hidden'}>${icon('download',16)}Export CSV</button>
    <button class="btn" id="btn-import">${icon('cloud-upload')}Import</button>
    <button class="btn btn-primary" id="btn-new-cert">${icon('plus')}New certificate</button>`;
  document.getElementById('quick').onclick = state.certificates.length ? () => navigate('health') : setup;
  document.getElementById('btn-new-cert').onclick = () => navigate('request');
  document.getElementById('btn-import').onclick = startImport;
  document.getElementById('btn-csv').onclick = async () => {
    const filePath = await window.certify.saveFile('certify-inventory.csv');
    if (!filePath) return;
    const rows = [['Domain', 'Environment', 'Status', 'Days left', 'Expires', 'Provider', 'Auto-renew']];
    for (const c of state.certificates) {
      rows.push([c.domains?.[0] || '', c.env || '', certStatus(c).text, certDays(c) ?? '', c.notAfter || '', c.provider || '', c.autoRenew ? 'Yes' : 'No']);
    }
    const csv = rows.map((r) => r.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\r\n');
    await window.certify.writeText(filePath, csv);
    state.notice = 'Exported inventory CSV.';
    renderFeedback();
  };

  const filters = inventoryFilters;
  const inventory = state.certificates;
  root.innerHTML = `
    ${state.schedulerError ? `<div class="card status-orange">${icon('triangle-alert')} ${esc(state.schedulerError)}</div>` : ''}
    ${inventory.length ? `
      <div class="metrics" aria-label="Filter certificates">
        ${filters.map(([id, title, glyph]) => `
          <button data-filter="${id}" aria-pressed="${state.filter === id}">
            <span class="metric-icon">${icon(glyph, 19)}</span>
            <strong>${state.counts[id]}</strong><span>${title}</span>
          </button>`).join('')}
      </div>
      <section class="inventory">
        <div class="inventory-bar">
          <h2>Inventory <span id="result-count"></span></h2>
          <button class="btn" id="compact" aria-pressed="${localStorage.compactInventory === 'true'}">Compact</button>
          <label class="searchbox">${icon('search',17)}<input type="search" id="dash-search" aria-label="Search certificates" placeholder="Search domain, tag, note or provider" value="${esc(state.query)}" />
            <kbd>Ctrl K</kbd>
          </label>
        </div>
        <div id="results"></div>
        <div id="cert-actions" popover>
          <button data-action="export">Export…</button>
          <button data-action="automation">Renewal settings…</button>
          <button data-action="deployment">Deployment…</button>
          <button data-action="copy">Copy domain</button>
          <button data-action="files">Show in Explorer</button>
        </div>
      </section>` : `
      <section class="welcome">
        <div class="art" aria-hidden="true"><div class="paper">${icon('certificate',46)}<i></i><i></i><span>${icon('shield-check',30)}</span></div></div>
        <h2>Add your first certificate</h2>
        <p>Bring in a certificate you already have or request a new one.<br>Track its expiry and manage your servers here.</p>
        <div class="choices">
          <button id="first-import">${icon('folder-open',24)}<strong>Import a file</strong><span>PFX, P12, PEM or DER</span>${icon('arrow-right')}</button>
          <button id="first-request">${icon('circle-plus',24)}<strong>Request a certificate</strong><span>Let’s Encrypt or ZeroSSL</span>${icon('arrow-right')}</button>
        </div>
      </section>`}
  `;
  if (!inventory.length) {
    root.querySelector('#first-import').onclick = startImport;
    root.querySelector('#first-request').onclick = () => navigate('request');
    return;
  }
  const results = root.querySelector('#results');
  const search = root.querySelector('#dash-search');
  const compact = root.querySelector('#compact');
  results.classList.toggle('compact', localStorage.compactInventory === 'true');
  compact.onclick = () => {
    const enabled = results.classList.toggle('compact');
    compact.setAttribute('aria-pressed', enabled);
    localStorage.compactInventory = String(enabled);
  };
  function updateRows() {
    const matches = filters.find(([id]) => state.filter === id)[3];
    const rows = inventory.filter(c => matches(c) && [...(c.domains || []), ...(c.tags || []), c.notes, c.provider, c.env, c.ca]
      .join(' ').toLowerCase().includes(state.query.trim().toLowerCase()));
    const key = sortValue[state.sort];
    if (key) rows.sort((a, b) => collator.compare(key(a), key(b)));
    if (state.descending) rows.reverse();
    root.querySelector('#result-count').textContent = rows.length;
    results.innerHTML = rows.length ? `
      <div class="inventory-row column-labels">
        ${['Domain','Status','Expires','Renewal'].map(label => `
          <button data-sort="${label}" aria-pressed="${state.sort === label}">${label}${state.sort === label ? (state.descending ? ' ↓' : ' ↑') : ''}</button>`).join('')}
      </div>
      ${rows.map(c => {
        const status = certStatus(c);
        const days = certDays(c);
        const domain = c.domains?.[0] || 'Unknown';
        const details = [c.ca === 'adcs' ? 'Microsoft AD CS' : c.env === 'imported' ? 'Imported' : [c.env === 'staging' ? 'Staging' : c.ca === 'zerossl' ? 'ZeroSSL' : 'Let’s Encrypt', c.provider || 'Manual'].join(' · '), ...(c.tags || [])].join(' · ');
        return `<div class="inventory-item"><button class="inventory-row" draggable="true" data-cert="${esc(c.id)}">
          <span class="domain-cell"><span class="domain-icon">${icon('shield-check',20)}</span>
          <span><strong title="${esc(domain)}">${esc(domain)}</strong><small>${esc(details)}</small></span></span>
          <span class="pill ${status.cls}">${esc(status.text)}</span>
          <span><span class="expiry-date">${days === null ? 'Unknown' : esc(new Date(c.notAfter).toLocaleDateString(undefined, {month:'short', day:'numeric', year:'numeric'}))}
          </span><small class="${days === null ? '' : days <= 7 ? 'urgent' : days <= 30 ? 'soon' : ''}">${days === null ? 'Check files' : days > 0 ? `${days} day${days === 1 ? '' : 's'} left` : 'Expired'}</small></span>
          <span class="renewal">${c.revoked ? 'Off' : c.autoRenew ? icon('repeat-2',15) + 'Auto' : 'Manual'}</span>${icon('chevron-right',16)}
        </button><button class="row-export" data-export="${esc(c.id)}" title="Export certificate" aria-label="Export ${esc(domain)}">${icon('download',18)}</button></div>`;
      }).join('')}` : `<div class="empty"><h3>No matching certificates</h3><button class="btn" id="clear-filter">Clear filters</button></div>`;
  }
  root.querySelectorAll('[data-filter]').forEach(btn => {
    btn.onclick = () => {
      state.filter = btn.dataset.filter;
      root.querySelectorAll('[data-filter]').forEach(b => b.setAttribute('aria-pressed', b === btn));
      updateRows();
    };
  });
  updateRows();
  results.ondragstart = e => {
    const row = e.target.closest('[data-cert]');
    if (row) e.dataTransfer.setData('application/x-certify',row.dataset.cert);
  };
  dropTargets(root);
  search.oninput = () => { state.query = search.value; updateRows(); };
  const menu = root.querySelector('#cert-actions');
  results.oncontextmenu = e => {
    const row = e.target.closest('[data-cert]');
    if (!row) return;
    e.preventDefault();
    const cert = inventory.find(c => c.id === row.dataset.cert);
    menu.querySelector('[data-action="automation"]').hidden = !!cert.revoked;
    menu.showPopover();
    const rect = row.getBoundingClientRect();
    menu.style.left = Math.max(0, Math.min(e.clientX || rect.left, innerWidth - menu.offsetWidth)) + 'px';
    menu.style.top = Math.max(0, Math.min(e.clientY || rect.top, innerHeight - menu.offsetHeight)) + 'px';
    menu.querySelector('button').focus();
    menu.onclick = event => {
      const action = event.target.dataset.action;
      if (!action) return;
      menu.hidePopover();
      if (action === 'copy') return navigator.clipboard.writeText(cert.domains?.[0] || '').catch(showError);
      if (action === 'export') return exportCertificate(cert);
      if (action === 'files') return window.certify.showFile(cert.outDir);
      state.selectedCertId = cert.id;
      state.certTab = action;
      renderCertModal();
    };
  };
  results.onclick = e => {
    const column = e.target.closest('[data-sort]')?.dataset.sort;
    if (column) {
      state.descending = column === state.sort && !state.descending;
      state.sort = column;
      updateRows();
      results.querySelector('[aria-pressed="true"]').focus();
      return;
    }
    if (e.target.closest('#clear-filter')) {
      search.value = state.query = '';
      root.querySelector('[data-filter="all"]').click();
      search.focus();
    }
    const exported = e.target.closest('[data-export]')?.dataset.export;
    if (exported) return exportCertificate(inventory.find(c => c.id === exported));
    const row = e.target.closest('[data-cert]');
    if (!row) return;
    state.selectedCertId = row.dataset.cert;
    state.certTab = 'details';
    renderCertModal();
  };
}

/* ------------------------------------------------------- Cert Modal */
function renderCertModal() {
  const backdrop = document.getElementById('modal-backdrop');
  const modal = document.getElementById('modal');
  const cert = state.certificates.find((c) => c.id === state.selectedCertId);
  if (!cert) { backdrop.classList.add('hidden'); return; }
  backdrop.classList.remove('hidden');

  const st = certStatus(cert);
  const tab = state.certTab;
  let bodyHtml = '';

  if (tab === 'details') {
    bodyHtml = `
      <div class="field"><label>Domains</label><div>${esc((cert.domains || []).join(', '))}</div></div>
      <div class="grid-2">
        <div class="field"><label>Status</label><div class="${st.cls}">${esc(st.text)}</div></div>
        <div class="field"><label>Expires</label><div>${esc(cert.notAfter ? new Date(cert.notAfter).toLocaleString() : 'Unknown')}</div></div>
      </div>
      <div class="field"><label>Folder</label><div class="row-sub">${esc(cert.outDir || '')}</div></div>
      <div class="field"><label>Tags</label><input type="text" id="m-tags" value="${esc((cert.tags || []).join(', '))}" placeholder="Customer A, production, web" /><div class="hint">Separate tags with commas. Dashboard search finds tags and notes.</div></div>
      <div class="field"><label>Notes</label><textarea id="m-notes" rows="3" placeholder="Owner, purpose, where it is installed…">${esc(cert.notes || '')}</textarea></div>
      <button class="btn" id="m-save-notes">Save tags and notes</button>
      <div class="flex-row" style="margin-top:14px">
        ${cert.revoked ? '' : '<button class="btn" id="versions">Previous versions…</button>'}
        <button class="btn" id="m-open" >Show in Explorer</button>
        ${cert.env !== 'imported' && cert.providerId && !cert.revoked ? `<button class="btn btn-primary" id="m-renew">Renew now</button><button class="btn" id="m-dry">Staging test</button>` : ''}
        ${cert.env === 'imported' ? `<button class="btn btn-primary" id="m-replace">Replace PFX…</button>` : ''}
        <button class="btn" id="m-export-pfx">Export PFX…</button>
        ${cert.env !== 'imported' && !cert.revoked ? `<button class="btn btn-danger" id="m-revoke">Revoke</button>` : ''}
        <button class="btn btn-danger" id="m-delete">Remove</button>
      </div>
    `;
  } else if (tab === 'automation') {
    const adcs = cert.ca === 'adcs';
    const target = cert.adcs || {};
    bodyHtml = adcs && !cert.revoked ? `
      <h3>Automatic AD CS renewal</h3>
      <p class="row-sub">Certify submits a new request with a new key when a third of the lifetime remains. Requests that need approval are retrieved daily. The Windows login is stored with Windows data protection.</p>
      <div class="grid-2">
        <div class="field"><label>CA server</label><input type="text" id="m-adcs-host" value="${esc(target.host || '')}" placeholder="ca.example.com:5986" /></div>
        <div class="field"><label>CA common name</label><input type="text" id="m-adcs-ca" value="${esc(target.ca || '')}" placeholder="Contoso Issuing CA" /></div>
        <div class="field"><label>Template short name</label><input type="text" id="m-adcs-template" value="${esc(target.template || 'WebServer')}" placeholder="WebServer" /></div>
        <div class="field"><label>Windows username</label><input type="text" id="m-adcs-user" placeholder="${cert.autoRenew ? 'Saved — enter to replace' : 'user@example.com'}" /></div>
        <div class="field"><label>Windows password</label><input type="password" id="m-adcs-password" placeholder="${cert.autoRenew ? 'Saved — enter to replace' : 'Stored for renewal'}" /></div>
      </div>
      ${renewalHtml(cert)}
      <div class="flex-row">
        <button class="btn btn-primary" id="m-adcs-save">${cert.autoRenew ? 'Save changes' : 'Turn on automatic renewal'}</button>
        ${cert.autoRenew ? '<button class="btn" id="m-renew-adcs">Renew now</button><button class="btn btn-danger" id="m-adcs-off">Turn off</button>' : ''}
      </div>
      <hr />` : '';
    bodyHtml += `
      <div class="grid-2" ${adcs ? 'hidden' : ''}>
        <div class="field">
          <label>DNS provider</label>
          <select id="m-provider">
            <option value="">Manual</option>
            ${state.providers.map((p) => `<option value="${esc(p.id)}" ${p.id === cert.providerId ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}
          </select>
        </div>
        <div class="field"><label>Contact email</label><input type="email" id="m-email" value="${esc(cert.email || '')}" placeholder="admin@example.com" /></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>Monitor TLS endpoint</label><input type="text" id="m-monitor" value="${esc(cert.monitor || '')}" placeholder="www.example.com:443" /></div>
        <div class="field"><label>Expiry reminders (days)</label><input type="text" id="m-reminders" value="${esc((cert.reminders || [cert.warnDays || 30]).join(', '))}" placeholder="30, 14, 7, 1" /></div>
      </div>
      <div class="field" ${adcs ? 'hidden' : ''}><label><input type="checkbox" id="m-autorenew" ${cert.autoRenew ? 'checked' : ''} /> Enable automatic renewal</label></div>
      ${cert.env !== 'imported' && !cert.revoked ? `<div class="field"><label>Certificate profile</label><select id="m-profile"></select><div class="hint" id="m-profile-hint"></div></div>
      <p class="row-sub">Certify checks every 15 minutes for the certificate authority’s renewal window, and daily at the scheduled time. Failed renewals retry after 1, 2, 4, 8 and 16 hours.</p>
      ${renewalHtml(cert)}` : ''}
      <div class="flex-row">
        <button class="btn btn-primary" id="m-save-auto">Save automation</button>
        ${cert.monitor ? `<button class="btn" id="m-check-tls">Check TLS now</button>` : ''}
      </div>
    `;
  } else if (tab === 'deployment') {
    const dests = cert.destinations || [];
    bodyHtml = `
      ${cert.env === 'staging' || cert.revoked ? '<p class="row-sub">Deployment is available for active production and imported certificates.</p>' : `
        <div class="flex-row" style="margin-bottom:12px">
          ${dests.length ? `<button class="btn btn-primary" id="m-deploy-all">Deploy all (${dests.length})</button>` : ''}
          <button class="btn" id="m-manage-dest">Manage destinations →</button>
        </div>
        <div class="list">
          ${dests.length ? dests.map((d) => `
            <div class="row-item">
              <div>
                <div class="row-title">${esc(DEST_NAMES[d.kind] || d.kind)} · ${esc(d.host || d.target)}</div>
                <div class="row-sub">${esc(destHealth(cert, d))}${d.error ? ` — ${esc(d.error)}` : ''}</div>
              </div>
              <button class="btn btn-sm btn-primary" data-deploy-one="${esc(d.id)}">Deploy</button>
            </div>
          `).join('') : '<div class="row-sub">No destinations configured yet.</div>'}
        </div>
      `}
    `;
  } else if (tab === 'history') {
    const hist = cert.history || [];
    bodyHtml = hist.length ? `<div class="list">${hist.map((h) => `
      <div class="row-item">
        <div>
          <div class="row-title">${esc(h.action)}</div>
          <div class="row-sub">${esc(h.detail || '')}${h.error ? ` · <span class="status-red">${esc(h.error)}</span>` : ''}</div>
        </div>
        <div class="row-sub">${esc(new Date(h.at).toLocaleString())}</div>
      </div>
    `).join('')}</div>` : '<div class="row-sub">No history yet.</div>';
  }

  modal.innerHTML = `
    <div class="flex-row" style="margin-bottom:10px">
      <h2 style="margin:0">${esc(cert.domains?.[0] || 'Certificate')}</h2>
      <div class="spacer"></div>
      <button class="btn btn-sm" id="m-close">Close</button>
    </div>
    <div class="tabs">
      ${['details', 'automation', 'deployment', 'history'].map((t) => `<button class="${tab === t ? 'active' : ''}" data-mtab="${t}">${t[0].toUpperCase() + t.slice(1)}</button>`).join('')}
    </div>
    ${bodyHtml}
  `;

  enhanceFields(modal);
  document.getElementById('m-close').onclick = () => { state.selectedCertId = null; backdrop.classList.add('hidden'); };
  backdrop.onclick = (e) => { if (e.target === backdrop) { state.selectedCertId = null; backdrop.classList.add('hidden'); } };
  modal.querySelectorAll('[data-mtab]').forEach((b) => { b.onclick = () => { state.certTab = b.dataset.mtab; renderCertModal(); }; });

  const versions = document.getElementById('versions');
  if (versions) versions.onclick = () => previousVersions(cert).catch(showError);
  const openBtn = document.getElementById('m-open');
  if (openBtn) openBtn.onclick = () => window.certify.showFile(cert.outDir);

  const renewBtn = document.getElementById('m-renew');
  if (renewBtn) renewBtn.onclick = () => perform('Renewing certificate…', async () => {
    await api(`certificates/${cert.id}/renew`, {});
    state.notice = 'Certificate renewed.';
  });

  const dryBtn = document.getElementById('m-dry');
  if (dryBtn) dryBtn.onclick = () => perform('Running staging dry-run…', async () => {
    await api(`manage/${cert.id}/dry`, {});
    state.notice = 'Staging test succeeded.';
  });

  const pfxBtn = document.getElementById('m-export-pfx');
  if (pfxBtn) pfxBtn.onclick = async () => {
    const input = await ask('Export PFX', `
      <div class="field"><label>New PFX password</label><input type="password" name="password" required autofocus placeholder="Protect the exported file"></div>
      <label><input type="checkbox" name="remember"> Remember for future renewals</label>`, 'Export PFX');
    if (!input) return;
    const password = input.password, remember = !!input.remember;
    perform('Exporting PFX…', async () => {
      const res = await api(`manage/${cert.id}/export`, { password, remember });
      state.notice = 'Exported ' + res.file;
    });
  };

  const replaceBtn = document.getElementById('m-replace');
  if (replaceBtn) replaceBtn.onclick = async () => {
    const file = await window.certify.chooseFile(false);
    if (!file) return;
    const input = await ask('Compare replacement', `<p class="row-sub">${esc(file)}</p>
      <div class="field"><label>File password (if encrypted)</label><input type="password" name="password" autofocus placeholder="Enter file password"></div>
      <div class="field"><label>Separate PEM key (optional)</label><input type="text" name="keyFile" placeholder="Full path to the matching private key"></div>`, 'Compare');
    if (!input) return;
    perform('Checking replacement…', async () => {
      const route = `manage/${cert.id}/replacement`;
      const { current, replacement, removed } = await api(route, { file, ...input });
      const ok = await ask('Replace ' + cert.domains[0] + '?', `
        <dl class="pair"><dt>Current expiry</dt><dd>${esc(current.validUntil)}</dd>
        <dt>New expiry</dt><dd>${esc(replacement.validUntil)}</dd>
        <dt>New names</dt><dd>${esc(replacement.names)}</dd>
        <dt>Fingerprint</dt><dd>${esc(replacement.fingerprint)}</dd></dl>
        <p>Server settings stay in place. Deploy the new certificate separately.</p>
        ${removed.length ? `<label class="status-red"><input required type="checkbox" name="accept">I understand these names will lose coverage: ${esc(removed.join(', '))}</label>` : ''}`, 'Replace certificate');
      if (!ok) return;
      await api(route, { file, ...input, apply: true, before: current.fingerprint, after: replacement.fingerprint, acceptRemoved: !!ok.accept });
      state.notice = 'Certificate replaced. Deploy to push to servers.';
    });
  };

  const revokeBtn = document.getElementById('m-revoke');
  if (revokeBtn) revokeBtn.onclick = () => {
    if (!confirm(`Revoke ${cert.domains[0]}? This cannot be undone.`)) return;
    perform('Revoking certificate…', async () => {
      await api(`manage/${cert.id}/revoke`, {});
      state.notice = 'Certificate revoked.';
    });
  };

  const delBtn = document.getElementById('m-delete');
  if (delBtn) delBtn.onclick = () => {
    if (!confirm(`Remove ${cert.domains[0]} from Certify? Files on disk stay untouched.`)) return;
    perform('Removing certificate…', async () => {
      await api(`certificates/${cert.id}`, null, 'DELETE');
      state.selectedCertId = null;
      backdrop.classList.add('hidden');
      state.notice = 'Certificate removed.';
    });
  };

  const saveAuto = document.getElementById('m-save-auto');
  if (saveAuto) saveAuto.onclick = () => perform('Saving automation…', async () => {
    const reminders = document.getElementById('m-reminders').value;
    await api(`manage/${cert.id}/save`, {
      providerId: document.getElementById('m-provider').value || null,
      email: document.getElementById('m-email').value.trim(),
      monitor: document.getElementById('m-monitor').value.trim(),
      reminders,
      warnDays: Number(reminders.split(',')[0]) || 0,
      autoRenew: document.getElementById('m-autorenew').checked,
      ...(document.getElementById('m-profile') && { profile: document.getElementById('m-profile').value }),
    });
    state.notice = 'Automation settings saved.';
  });

  loadProfiles(document.getElementById('m-profile'), document.getElementById('m-profile-hint'), cert.ca || 'letsencrypt', cert.env, cert.profile || '');

  const saveNotes = document.getElementById('m-save-notes');
  if (saveNotes) saveNotes.onclick = () => perform('Saving tags and notes…', async () => {
    await api(`manage/${cert.id}/annotate`, { tags: document.getElementById('m-tags').value, notes: document.getElementById('m-notes').value });
    state.notice = 'Tags and notes saved.';
  });

  const adcsSave = document.getElementById('m-adcs-save');
  if (adcsSave) adcsSave.onclick = () => {
    const input = { autoRenew: true, host: document.getElementById('m-adcs-host').value.trim(), ca: document.getElementById('m-adcs-ca').value.trim(),
      template: document.getElementById('m-adcs-template').value.trim(), user: document.getElementById('m-adcs-user').value.trim(),
      password: document.getElementById('m-adcs-password').value };
    document.getElementById('m-adcs-password').value = '';
    perform('Saving AD CS renewal…', async () => {
      await api(`manage/${cert.id}/adcs-renewal`, input);
      state.notice = 'Automatic AD CS renewal is on.';
    });
  };
  const adcsOff = document.getElementById('m-adcs-off');
  if (adcsOff) adcsOff.onclick = () => perform('Turning off renewal…', async () => {
    await api(`manage/${cert.id}/adcs-renewal`, { autoRenew: false });
    state.notice = 'Automatic AD CS renewal is off.';
  });
  const adcsRenew = document.getElementById('m-renew-adcs');
  if (adcsRenew) adcsRenew.onclick = () => perform('Renewing through AD CS…', async () => {
    const result = await api(`certificates/${cert.id}/renew`, {});
    state.notice = result?.message || 'Certificate renewed.';
  });

  const checkTls = document.getElementById('m-check-tls');
  if (checkTls) checkTls.onclick = () => perform('Checking live TLS…', async () => {
    await api(`manage/${cert.id}/monitor`, {});
    state.notice = 'Live TLS certificate matches.';
  });

  const deployAll = document.getElementById('m-deploy-all');
  if (deployAll) deployAll.onclick = () => deploy(cert, cert.destinations);

  const manageDest = document.getElementById('m-manage-dest');
  if (manageDest) manageDest.onclick = () => { state.selectedCertId = null; backdrop.classList.add('hidden'); state.page = 'deployments'; render(); };

  modal.querySelectorAll('[data-deploy-one]').forEach((b) => {
    b.onclick = () => deploy(cert, cert.destinations.filter(d => d.id === b.dataset.deployOne));
  });
}

/* ----------------------------------------------------- New Request */
function renderRequest(root) {
  root.innerHTML = `
    <div class="card" ${state.pendingOrder ? 'hidden' : ''}>
      <div class="flex-row"><h2><span class="step">1</span>Certificate details</h2>
        <div class="spacer"></div><button class="btn" id="req-csr">Create CSR…</button></div>
      <div class="field"><label>Domains (one per line)</label><textarea id="req-domains" placeholder="example.com&#10;*.example.com"></textarea></div>
      <div class="grid-2">
        <div class="field"><label>Certificate authority</label><select id="req-ca"><option value="letsencrypt">Let's Encrypt</option><option value="zerossl">ZeroSSL</option></select></div>
        <div class="field"><label>Environment</label><select id="req-env"><option value="staging">Staging (test)</option><option value="production">Production</option></select></div>
      </div>
      <div class="hint" id="req-ca-hint" style="margin-bottom:12px"></div>
      <div class="field"><label>Certificate profile</label><select id="req-profile"><option value="">Default</option></select><div class="hint" id="req-profile-hint"></div></div>
      </div><div class="card" ${state.pendingOrder ? 'hidden' : ''}><h2><span class="step">2</span>Verification and renewal</h2>
      <div class="grid-2">
        <div class="field"><label>Contact email</label><input type="email" id="req-email" placeholder="admin@example.com" /></div>
        <div class="field">
          <label>DNS provider</label>
          <select id="req-provider">
            <option value="">Add TXT records manually</option>
            ${state.providers.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')}
          </select>
        </div>
      </div>
      <div class="field">
        <label>Save folder</label>
        <div class="field-row">
          <input type="text" id="req-folder" placeholder="Default Certify folder" />
          <button class="btn" id="req-browse">Browse…</button>
        </div>
      </div>
      <div class="field"><label><input type="checkbox" id="req-autorenew" checked /> Renew automatically</label><div class="hint" id="req-renew-hint"></div></div>
      <button class="btn btn-primary" id="req-submit">Request certificate</button>
    </div>
    ${state.pendingOrder ? `
      <div class="card">
        <h2><span class="step">3</span>Add these DNS TXT records</h2><p>Save each record at your DNS provider, then check DNS before issuing.</p>
        <div class="pre">${esc(state.pendingOrder.records.map((r) => `${r.name}  TXT  ${r.value}`).join('\n'))}</div>
        <div class="flex-row" style="margin-top:10px">
          <button class="btn" id="req-reset">Start over</button><div class="spacer"></div><button class="btn" id="req-check-dns">Check DNS</button>
          <button class="btn btn-primary" id="req-issue">Verify & Issue</button>
        </div>
      </div>
    ` : ''}
  `;

  document.getElementById('req-csr').onclick=()=>{
    state.csrNames=document.getElementById('req-domains').value;
    state.tool='csr'; state.toolOutput=null;
    navigate('tools');
  };
  const updateCa = () => {
    const ca = document.getElementById('req-ca').value;
    const envEl = document.getElementById('req-env');
    const hint = document.getElementById('req-ca-hint');
    if (ca === 'zerossl') {
      envEl.value = 'production';
      envEl.disabled = true;
      hint.textContent = state.zerosslConfigured
        ? 'ZeroSSL issues production 90-day certificates using your saved EAB credentials.'
        : 'ZeroSSL requires EAB credentials — save your EAB KID and HMAC Key in Settings first.';
    } else {
      envEl.disabled = false;
      hint.textContent = envEl.value === 'staging' ? 'Test your setup without issuing a trusted certificate. Choose Production for a live server.' : 'Production issues a trusted certificate and counts toward issuance limits.';
    }
    document.getElementById('req-submit').disabled = ca === 'zerossl' && !state.zerosslConfigured;
    const profile = root.querySelector('#req-profile');
    if (profile.dataset.source !== ca + envEl.value) {
      profile.dataset.source = ca + envEl.value;
      loadProfiles(profile, root.querySelector('#req-profile-hint'), ca, ca === 'zerossl' ? 'production' : envEl.value, profile.value);
    }
  };
  const dns = root.querySelector('#req-provider');
  const renew = root.querySelector('#req-autorenew');
  function updateRenewal() {
    renew.disabled = !dns.value;
    renew.checked = !!dns.value;
    root.querySelector('#req-renew-hint').textContent = dns.value ? 'Certify can update DNS records through this provider.' : 'Manual verification requires a TXT record for each request. Add an account under DNS providers to enable automatic renewal.';
  }
  dns.onchange = updateRenewal;
  updateRenewal();
  document.getElementById('req-env').onchange = updateCa;
  document.getElementById('req-ca').onchange = () => {
    if (root.querySelector('#req-ca').value === 'letsencrypt') root.querySelector('#req-env').value = 'staging';
    updateCa();
  };
  updateCa();

  document.getElementById('req-browse').onclick = async () => {
    const dir = await window.certify.chooseFile(true);
    if (dir) document.getElementById('req-folder').value = dir;
  };
  document.getElementById('req-submit').onclick = () => perform('Requesting certificate…', async () => {
    const providerId = document.getElementById('req-provider').value;
    const ca = document.getElementById('req-ca').value;
    const body = {
      domains: document.getElementById('req-domains').value,
      email: document.getElementById('req-email').value.trim(),
      ca,
      environment: ca === 'zerossl' ? 'production' : document.getElementById('req-env').value,
      saveFolder: document.getElementById('req-folder').value.trim(),
      providerId,
      autoRenew: document.getElementById('req-autorenew').checked,
      profile: document.getElementById('req-profile').value,
    };
    const res = await api(providerId ? 'auto-issue' : 'order', body);
    if (providerId) {
      state.pendingOrder = null;
      state.notice = 'Certificate issued!';
      state.page = 'dashboard';
    } else {
      state.pendingOrder = res;
      state.notice = 'Order created. Add the TXT records and click Verify & Issue.';
    }
  });
  const reset = root.querySelector('#req-reset');
  if (reset) reset.onclick = () => { if (confirm('Leave this order and start a new request?')) { state.pendingOrder = null; state.notice = ''; render(); } };
  const chk = document.getElementById('req-check-dns');
  if (chk) chk.onclick = () => perform('Checking DNS…', async () => {
    const res = await api('check-dns?id=' + state.pendingOrder.id);
    state.notice = res.allFound ? 'All TXT records are visible in DNS!' : 'Not all TXT records found yet.';
  });
  const iss = document.getElementById('req-issue');
  if (iss) iss.onclick = () => perform('Issuing certificate…', async () => {
    await api('issue', { id: state.pendingOrder.id });
    state.pendingOrder = null;
    state.notice = 'Certificate issued!';
    state.page = 'dashboard';
  });
}

/* ----------------------------------------------------- Deployments */
async function deploy(cert, targets) {
  if (state.busy || !targets.length) return;
  let plan;
  try { plan = await api(`manage/${cert.id}/preview`, { ids: targets.map(d => d.id) }); }
  catch (err) { showError(err); return; }
  plan = { blockers: plan?.blockers || [], items: plan?.items || [], ready: !!plan?.ready };
  const blocked = plan.blockers.length > 0;
  const question = ask('Deploy ' + cert.domains[0] + '?', `
    <p>Each destination below receives the certificate and its private key.</p>
    ${plan.blockers.map(b => `<p class="status-red">${icon('triangle-alert',15)} ${esc(b)}</p>`).join('')}
    <div class="list preview-list">${plan.items.map(item => `
      <div class="row-item"><div>
        <div class="row-title">${item.warnings.length ? icon('triangle-alert',15) : icon('circle-check',15)} ${esc(DEST_NAMES[item.kind] || item.kind)} · ${esc([item.host, item.target].filter(Boolean).join(' · '))}</div>
        <div><strong>${esc(item.change)}</strong></div>
        ${item.comparison?.length ? `<details><summary>Compare with last deployment</summary>
          ${item.comparison.map(f=>`<p style="overflow-wrap:anywhere"><strong>${esc(f.label)}</strong><br><span class="row-sub">${esc(f.before || 'Earlier value unavailable')}</span><br>→ <span class="${f.changed?'status-orange':''}">${esc(f.after)}</span></p>`).join('')}</details>` : ''}
        <div class="row-sub">${esc(item.effect)}</div>
        <div class="row-sub">${esc(item.verify)}</div>
        ${item.warnings.map(w => `<div class="status-orange">${esc(w)}</div>`).join('')}
      </div></div>`).join('')}</div>
    ${!blocked && !plan.ready ? '<p class="status-orange">Review the warnings before deploying.</p>' : ''}`,
    'Deploy to ' + targets.length + (targets.length === 1 ? ' destination' : ' destinations'));
  if (blocked) document.querySelector('#question button[value=accept]').disabled = true;
  const accepted = await question;
  if (!accepted || blocked) return;
  await perform('Deploying certificate…', async () => {
    await api(`manage/${cert.id}/batch`, { ids: targets.map(d => d.id) });
    state.notice = 'Deployment complete.';
  }, true);
}

function renderDeployments(root) {
  const eligible = state.certificates.filter((c) => c.env !== 'staging' && !c.revoked);
  root.innerHTML = `
    <div class="toolbar">
      <div class="segmented">
        <button data-dm="cert" class="${!state.deployByServer ? 'active' : ''}">By certificate</button>
        <button data-dm="srv" class="${state.deployByServer ? 'active' : ''}">By server</button>
      </div>
      <div class="spacer"></div>
      <button class="btn btn-primary" id="dep-import">Import certificate…</button>
    </div>
    ${eligible.length === 0 ? '<div class="card empty">Import a certificate or issue a production certificate to configure server deployments.</div>' :
      state.deployByServer ? renderByServerHtml(eligible) : eligible.map((c) => {
        const dests = c.destinations || [];
        const failed = dests.filter((d) => d.error);
        const verifiable = dests.filter((d) => d.endpoint);
        return `
          <div class="card">
            <div class="flex-row" style="margin-bottom:10px">
              <div>
                <div class="row-title">${esc(c.domains?.[0])}</div>
                <div class="row-sub">${c.env === 'imported' ? 'Imported · Manual deployment' : c.autoRenew ? 'Production · Auto-deploys on renewal' : 'Production'}</div>
              </div>
              <div class="spacer"></div>
              ${dests.length ? `<button class="btn btn-sm btn-primary" data-batch="${esc(c.id)}">Deploy all (${dests.length})</button>` : ''}
              ${failed.length ? `<button class="btn btn-sm" data-retry="${esc(c.id)}">Retry failed (${failed.length})</button>` : ''}
              ${verifiable.length ? `<button class="btn btn-sm" data-verify="${esc(c.id)}">Verify all (${verifiable.length})</button>` : ''}
              <button class="btn btn-sm" data-add-dest="${esc(c.id)}">+ Add destination</button>
            </div>
            ${dests.length ? `<div class="flex-row" style="margin-bottom:12px">
              <button class="btn btn-sm" data-policy="${esc(c.id)}">Deployment schedule</button>
              <button class="btn btn-sm" data-rehearse="${esc(c.id)}">Rehearse…</button>
              <span class="row-sub">${c.policy?.paused ? 'Automatic deployment paused' : c.policy?.start ? esc(c.policy.start+' – '+c.policy.end)+' local' : 'Any time'}${c.policy?.sequential ? ' · Sequential' : ''}</span>
            </div>` : ''}
            <div class="list">
              ${dests.length ? dests.map((d) => {
                const h = destHealth(c, d);
                const cls = h === 'Verified live' ? 'status-green' : h === 'Failed' ? 'status-red' : h === 'Out of date' ? 'status-orange' : 'status-muted';
                return `
                  <div class="row-item">
                    <div>
                      <div class="row-title">${esc(DEST_NAMES[d.kind] || d.kind)} · ${esc([d.host, d.target].filter(Boolean).join(' · '))}</div>
                      ${d.timeline ? `<details><summary>Deployment timeline · ${esc(new Date(d.timeline.at).toLocaleString())}</summary>
                        ${d.timeline.steps.map(step=>`<div class="row-sub">+${(step.elapsed/1000).toFixed(2)} s · ${esc(step.label)}</div>`).join('')}</details>` : ''}
                      ${d.advice ? '<div class="row-sub">'+esc(d.advice)+'</div>':''}
                      <div class="row-sub"><span class="${cls}">${esc(h)}</span>${d.endpoint ? ` · ${esc(d.endpoint)}` : ''}${d.error ? ` — <span class="status-red">${esc(d.error)}</span>` : ''}</div>
                    </div>
                    <div class="flex-row">
                      ${d.endpoint ? `<button class="btn btn-sm" data-vone="${esc(c.id)}|${esc(d.id)}">Verify</button>` : ''}
                      <button class="btn btn-sm btn-primary" data-done="${esc(c.id)}|${esc(d.id)}">${d.error ? 'Retry' : 'Deploy'}</button>
                      <button class="btn btn-sm" data-edit-dest="${esc(c.id)}|${esc(d.id)}">Edit</button>
                      <button class="btn btn-sm btn-danger" data-rdest="${esc(c.id)}|${esc(d.id)}">Remove</button>
                    </div>
                  </div>
                `;
              }).join('') : '<div class="row-sub">No destinations configured.</div>'}
            </div>
          </div>
        `;
      }).join('')
    }
  `;

  root.querySelectorAll('[data-dm]').forEach((b) => { b.onclick = () => { state.deployByServer = b.dataset.dm === 'srv'; render(); }; });
  document.getElementById('dep-import').onclick = startImport;
  root.querySelectorAll('[data-policy]').forEach(b => b.onclick = async () => {
    const c = eligible.find(c=>c.id===b.dataset.policy), p = c.policy || {};
    const data = await ask('Deployment schedule', `
      <p>Local time, daily. Leave both blank for any time. Allow at least 15 minutes for a scheduled check. Renewals and manual deployments continue.</p>
      <div class="field"><label>Start</label><input type="time" name="start" value="${esc(p.start || '')}"></div>
      <div class="field"><label>End</label><input type="time" name="end" value="${esc(p.end || '')}"></div>
      <p><label><input name="paused" type="checkbox" ${p.paused?'checked':''}> Pause automatic deployments and retries</label></p>
      <p><label><input name="sequential" type="checkbox" ${p.sequential?'checked':''}> Deploy to one server at a time</label></p>`, 'Save schedule');
    if (data) await perform('Saving schedule…',()=>api('manage/'+c.id+'/policy',{...data,paused:!!data.paused,sequential:!!data.sequential}));
  });
  root.querySelectorAll('[data-rehearse]').forEach(b => b.onclick = async () => {
    const c = eligible.find(c=>c.id===b.dataset.rehearse);
    if (await ask('Check all destinations?', '<p>Checks certificate files and destination access. Tomcat receives the private key over SSH for a temporary keystore import. No services restart or scripts run.</p>', 'Rehearse'))
      await perform('Checking deployment…',async()=>{await api('manage/'+c.id+'/batch',{ids:c.destinations.map(d=>d.id),rehearse:true});state.notice='Rehearsal passed. No live files were replaced.';});
  });
  root.querySelectorAll('[data-batch]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.batch);
    b.onclick = () => deploy(c, c.destinations);
  });
  root.querySelectorAll('[data-retry]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.retry);
    b.onclick = () => deploy(c, c.destinations.filter(d => d.error));
  });
  root.querySelectorAll('[data-verify]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.verify);
    b.onclick = () => perform('Verifying live certificates…', async () => { await api(`manage/${c.id}/batch`, { ids: c.destinations.filter((d) => d.endpoint).map((d) => d.id), verify: true }); state.notice = 'All endpoints verified.'; }, true);
  });
  root.querySelectorAll('[data-edit-dest]').forEach(b => {
    const [cid,did] = b.dataset.editDest.split('|');
    const cert = eligible.find(c => c.id === cid);
    b.onclick = () => openDestinationModal(cid,cert.destinations.find(d => d.id === did));
  });
  root.querySelectorAll('[data-done]').forEach((b) => {
    const [cid, did] = b.dataset.done.split('|');
    const c = eligible.find(x => x.id === cid);
    b.onclick = () => deploy(c, c.destinations.filter(d => d.id === did));
  });
  root.querySelectorAll('[data-vone]').forEach((b) => {
    const [cid, did] = b.dataset.vone.split('|');
    b.onclick = () => perform('Verifying…', async () => { await api(`manage/${cid}/batch`, { ids: [did], verify: true }); state.notice = 'Live certificate verified.'; }, true);
  });
  root.querySelectorAll('[data-rdest]').forEach((b) => {
    const [cid, did] = b.dataset.rdest.split('|');
    b.onclick = () => {
      if (!confirm('Remove this destination?')) return;
      perform('Removing destination…', async () => { await api(`manage/${cid}/remove-destination`, { destinationId: did }); state.notice = 'Destination removed.'; });
    };
  });
  root.querySelectorAll('[data-add-dest]').forEach((b) => {
    b.onclick = () => openDestinationModal(b.dataset.addDest);
  });
}

function renderByServerHtml(eligible) {
  const groups = Object.create(null);
  for (const c of eligible) {
    for (const d of c.destinations || []) {
      const host = d.host || 'Local scripts';
      (groups[host] ||= []).push({ cert: c, dest: d });
    }
  }
  const hosts = Object.keys(groups).sort();
  if (!hosts.length) return '<div class="card empty">No server destinations configured yet.</div>';
  return hosts.map((h) => `
    <div class="card">
      <h3>${esc(h)}</h3>
      <div class="list">
        ${groups[h].map(({ cert, dest }) => `
          <div class="row-item">
            <div>
              <div class="row-title">${esc(cert.domains?.[0])}</div>
              <div class="row-sub">${esc(DEST_NAMES[dest.kind] || dest.kind)} · ${esc(dest.target)}</div>
              ${dest.checkedAt ? '<div class="row-sub">Checked '+esc(new Date(dest.checkedAt).toLocaleString())+'</div>':''}
              ${dest.error ? '<div class="status-red">'+esc(dest.error)+'</div>':''}
              <div class="row-sub">${esc(dest.advice || '')}</div>
            </div>
            <div class="${destHealth(cert, dest) === 'Verified live' ? 'status-green' : dest.error ? 'status-red' : 'status-muted'}">${esc(destHealth(cert, dest))}</div>
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');
}

function openDestinationModal(certId, initial = {}) {
  const backdrop = document.getElementById('modal-backdrop');
  const modal = document.getElementById('modal');
  backdrop.classList.remove('hidden');

  let kind = initial.kind || 'winrm-iis';
  let profileId = initial.profileId || '';

  function draw() {
    const prof = state.profiles.find((p) => p.id === profileId);
    const service = prof ? prof.kind : kind;
    modal.innerHTML = `
      <div class="flex-row" style="margin-bottom:12px">
        <h2 style="margin:0">${initial.id ? 'Edit' : 'Add'} deployment destination</h2>
        <div class="spacer"></div>
        <button class="btn btn-sm" id="dm-close">Cancel</button>
      </div>
      <div class="field">
        <details style="margin-bottom:14px"><summary>Setup guide · ${esc(DEST_NAMES[service] || service)}</summary>
          <ol><li>Choose a server profile or enter a custom connection.</li>
          <li>${['tomcat','sftp','nginx','apache','docker','haproxy','qnap','traefik','unifi','iis','rds'].includes(service) ? 'Confirm the SSH fingerprint, key login, write access and required non-interactive sudo rules.' : 'Check the account or CLI profile and grant access to this target.'}
          ${service==='tomcat'?'Use the keystore under conf, its password and alias. Check keytool and both restart scripts.':''}</li>
          <li>Test connection below, add a TLS address, save and rehearse before deploying.</li></ol>
        </details>
        <label>Server profile</label>
        <select id="dm-profile">
          <option value="">Custom connection</option>
          ${state.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === profileId ? 'selected' : ''}>${esc(p.name)} (${esc(DEST_NAMES[p.kind] || p.kind)})</option>`).join('')}
        </select>
      </div>
      ${prof ? `<div class="field row-sub">${esc(DEST_NAMES[prof.kind] || prof.kind)} · ${esc(prof.host)}</div>` : `
        <div class="field">
          <label>Destination type</label>
          <select id="dm-kind">${Object.entries(DEST_NAMES).map(([k, v]) => `<option value="${k}" ${k === kind ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select>
        </div>
        ${service !== 'script' ? `<div class="field"><label>${service === 'azure' ? 'Vault name' : service === 'synology' ? 'DSM host' : isWinRM(service) ? 'WinRM host' : 'SSH login'}</label><input type="text" id="dm-host" placeholder="${service === 'azure' ? 'my-vault' : service === 'synology' ? 'nas.example.com:5001' : isWinRM(service) ? 'server.example.com:5986' : 'Administrator@server.example.com'}" /></div>` : ''}
      `}
      <div class="field">
        <label>${service === 'script' ? 'Executable path' : service === 'azure' ? 'Certificate name' : service === 'synology' ? 'Certificate description' : (service === 'rds' || service === 'winrm-rds') ? 'RDS role' : (service === 'iis' || service === 'winrm-iis') ? 'HTTPS binding hostname' : 'Remote directory'}</label>
        ${(service === 'rds' || service === 'winrm-rds')
          ? `<select id="dm-target">${['RDGateway', 'RDWebAccess', 'RDPublishing', 'RDRedirector'].map((r) => `<option value="${r}">${r}</option>`).join('')}</select>`
          : `<div class="field-row"><input type="text" id="dm-target" placeholder="${service === 'iis' || service === 'winrm-iis' ? 'www.example.com' : service === 'script' ? 'C:\\Scripts\\deploy.cmd' : '/etc/ssl/example.com'}" />${service === 'script' ? '<button class="btn" id="dm-pick">Browse…</button>' : ''}</div>`
        }
      </div>
      ${!prof && usesLogin(service) ? `
        <div class="grid-2">
          <div class="field"><label>Username</label><input type="text" id="dm-user" placeholder="${isWinRM(service) ? 'Administrator or DOMAIN\\admin' : 'DSM user'}" /></div>
          <div class="field"><label>Password</label><input type="password" id="dm-pass" placeholder="Enter password" /></div>
        </div>
      ` : ''}
      <div class="field"><label>HTTPS health path (optional, requires TLS and HTTP 2xx)</label><input type="text" id="dm-health" placeholder="/health" /></div>
      <div class="field"><label>Verify TLS at (optional)</label><input type="text" id="dm-endpoint" placeholder="www.example.com:443" /></div>
      <div class="flex-row" style="margin-top:12px">
        <button class="btn btn-primary" id="dm-save">Save destination</button>
        ${isWinRM(service) ? '<button class="btn" id="discover">Discover targets</button><div id="targets"></div>' : ''}
        <button class="btn" id="dm-test" >Test connection</button>
      </div>
    `;

    const spec=integrations[service];
    if (spec) {
      const field=(id,label,hint)=>{
        const input=modal.querySelector('#'+id);
        input.closest('.field').querySelector('label').textContent=label;
        input.placeholder=hint;
        return input;
      };
      const target=field('dm-target',spec.target,spec.example);
      const note=document.createElement('p');
      note.className='row-sub';
      note.textContent=spec.note;
      target.closest('.field').append(note);
      if (spec.choices) {
        const picker=document.createElement('select');
        picker.id='dm-target';
        for (const item of spec.choices) picker.add(new Option(item,item));
        target.replaceWith(picker);
      }
      if (!prof) {
        field('dm-host',spec.host,spec.hint);
        if (spec.secret) {
          const keep=initial.kind===service && !initial.profileId;
          field('dm-pass',spec.secret, keep?'Leave blank to keep login':'Required');
          if (spec.user) field('dm-user',spec.user,keep?'Leave blank to keep login':'Enter username');
          else modal.querySelector('#dm-user').closest('.field').hidden=true;
        }
      }
    }
    const device=devices[service];
    if (device) {
      const target=modal.querySelector('#dm-target');
      target.placeholder=device[3];
      target.closest('.field').querySelector('label').textContent=device[2];
      const note=document.createElement('p');
      note.className='row-sub';note.textContent=device[5];target.closest('.field').append(note);
      if (!prof) {
        for (const [id,label,hint] of [['dm-host',device[0],device[1]],['dm-pass',device[4],initial.id?'Leave blank to keep saved secret':'Required']]) {
          const el=modal.querySelector('#'+id);el.placeholder=hint;el.closest('.field').querySelector('label').textContent=label;
        }
        modal.querySelector('#dm-user').closest('.field').hidden=true;
      }
    }
    enhanceFields(modal);
    document.getElementById('dm-close').onclick = () => backdrop.classList.add('hidden');
    document.getElementById('dm-profile').onchange = (e) => { profileId = e.target.value; draw(); };
    const kEl = document.getElementById('dm-kind');
    if (kEl) kEl.onchange = (e) => { kind = e.target.value; draw(); };
    const pick = document.getElementById('dm-pick');
    if (pick) pick.onclick = async () => { const f = await window.certify.chooseFile(false); if (f) document.getElementById('dm-target').value = f; };

    if (initial.id && initial.kind === service) {
      if (!prof && service !== 'script') modal.querySelector('#dm-host').value = initial.host;
      modal.querySelector('#dm-target').value = initial.target;
      modal.querySelector('#dm-health').value = initial.healthPath || '';
      modal.querySelector('#dm-endpoint').value = initial.endpoint || '';
    }
    const collect = () => ({
      destinationId: initial.id || '',
      retryScript: initial.retryScript === true && initial.target === modal.querySelector('#dm-target').value.trim(),
      kind: service,
      profileId,
      host: prof ? prof.host : (document.getElementById('dm-host')?.value.trim() || ''),
      target: document.getElementById('dm-target').value.trim(),
      user: (device || service==='rest') && !prof && modal.querySelector('#dm-pass').value ? 'api' : document.getElementById('dm-user')?.value.trim() || '',
      password: document.getElementById('dm-pass')?.value || '',
      healthPath: document.getElementById('dm-health').value.trim(),
      endpoint: document.getElementById('dm-endpoint').value.trim(),
    });

    document.getElementById('dm-save').onclick = () => perform('Saving destination…', async () => {
      await api(`manage/${certId}/destination`, collect());
      backdrop.classList.add('hidden');
      state.notice = 'Destination saved.';
    });
    const discover = modal.querySelector('#discover');
    if (discover) discover.onclick = async () => {
      const list = modal.querySelector('#targets');
      discover.disabled = true;
      list.textContent = 'Reading Windows configuration…';
      try {
        const {targets} = await api('manage/'+certId+'/discover', collect());
        list.textContent = targets.length ? 'Select a unique target' : 'No targets found.';
        for (const t of targets) {
          const b = document.createElement('button');
          b.className='btn'; b.disabled=!t.available;
          b.textContent=t.label+(t.available?'':' (ambiguous or unnamed)');
          b.onclick=()=>{modal.querySelector('#dm-target').value=t.target;};
          list.append(b);
        }
      } catch (error) {list.textContent=error.message;} finally {discover.disabled=false;}
    };
    document.getElementById('dm-test').onclick = () => perform('Testing connection…', async () => {
      const res = await api(`manage/${certId}/preflight`, collect());
      state.notice = res.message || 'Connection verified.';
    });
  }
  draw();
}

/* --------------------------------------------------- DNS Providers */
function renderProviders(root) {
  root.innerHTML = `
    <div class="card">
      <h2>Configured DNS providers</h2>
      <div class="list">
        ${state.providers.length ? state.providers.map((p) => `
          <div class="row-item">
            <div>
              <div class="row-title">${esc(p.name)}</div>
              <div class="row-sub">${esc(p.type)}</div>
            </div>
            <div class="flex-row">
              <button class="btn btn-sm" data-ptest="${esc(p.id)}">Test TXT</button>
              <button class="btn btn-sm btn-danger" data-pdel="${esc(p.id)}">Remove</button>
            </div>
          </div>
        `).join('') : '<div class="row-sub">No DNS providers configured yet.</div>'}
      </div>
    </div>
    <div class="card">
      <h2>Add DNS provider</h2>
      <div class="grid-2">
        <div class="field"><label>Provider</label><select id="p-type">${state.types.map((t) => `<option value="${esc(t.type)}">${esc(t.label)}</option>`).join('')}</select></div>
        <div class="field"><label>Account label</label><input type="text" id="p-name" placeholder="Production DNS" /></div>
      </div>
      <div id="p-fields"></div>
      <button class="btn btn-primary" id="p-add">Save provider</button>
    </div>
  `;

  function drawFields() {
    const type = document.getElementById('p-type').value;
    const def = state.types.find((t) => t.type === type);
    document.getElementById('p-fields').innerHTML = (def?.fields || []).map((f) => `
      <div class="field"><label>${esc(f.label)}</label><input type="${f.secret ? 'password' : 'text'}" data-pf="${esc(f.key)}" placeholder="${esc(f.label)}" /></div>
    `).join('') + (def?.hint ? `<div class="hint" style="margin-bottom:10px">${esc(def.hint)}</div>` : '');
  }
  document.getElementById('p-type').onchange = () => { drawFields(); enhanceFields(root); };
  drawFields();

  document.getElementById('p-add').onclick = () => perform('Saving DNS provider…', async () => {
    const values = {};
    document.querySelectorAll('[data-pf]').forEach((el) => { values[el.dataset.pf] = el.value; });
    await api('providers', { type: document.getElementById('p-type').value, name: document.getElementById('p-name').value.trim(), values });
    state.notice = 'DNS provider saved.';
  });
  root.querySelectorAll('[data-ptest]').forEach((b) => {
    b.onclick = async () => {
      const result = await ask('Test DNS provider', `<div class="field"><label>Domain without wildcard</label>
        <input type="text" name="domain" required autofocus placeholder="example.com"></div>
        <p>Certify creates and removes a temporary TXT record.</p>`, 'Test provider');
      if (!result) return;
      const domain = result.domain;
      perform('Testing DNS provider…', async () => {
        const res = await api(`providers/${b.dataset.ptest}/test`, { domain: domain.trim() });
        state.notice = res.message;
      });
    };
  });
  root.querySelectorAll('[data-pdel]').forEach((b) => {
    b.onclick = () => {
      if (!confirm('Remove this DNS provider?')) return;
      perform('Removing provider…', async () => { await api(`providers/${b.dataset.pdel}`, null, 'DELETE'); state.notice = 'Provider removed.'; });
    };
  });
}

/* --------------------------------------------------------- Servers */
const devices = {
  cloudflare:['Zone ID','32-character zone ID','Custom certificate ID','32-character certificate ID','Cloudflare API token','Updates an existing custom edge certificate.'],
  fortigate:['FortiGate host','firewall.example.com:443','Local certificate name','office-web','FortiGate API token','Imports a global certificate. Existing objects are never deleted. Assign the new certificate to services on the device.'],
  pfsense:['pfSense host','gateway.example.com','Certificate reference ID','Existing server certificate refid','REST API key','Requires the pfSense REST API v2 package. Reload affected services on the device.'],
  unifi:['SSH login','admin@controller.example.com','Keystore path','/var/lib/unifi/keystore','Keystore password','Self-hosted Linux Network Server only. Requires Java keytool, RSA and permission to restart the unifi service.']
};

function renderTeam(root) {
  const { members=[], rows=[], pending=[], addresses=[], url='' }=state.team || {};
  const sections=['Server fleet','Microsoft AD CS','Team access','Deployment audit'];
  const tab=state.teamTab || 0;
  const field=(label,id,hint,type='text')=>`<div class="field"><label>${label}</label><input type="${type}" id="${id}" placeholder="${hint}"></div>`;
  const byId=id=>root.querySelector('#'+id);
  const value=id=>byId(id).value.trim();
  root.innerHTML=`<div class="segmented">${sections.map((s,i)=>`<button class="${i===tab?'active':''}" data-team="${i}">${s}</button>`).join('')}</div><div id="team-content"></div>`;
  root.querySelectorAll('[data-team]').forEach(b=>b.onclick=()=>{state.teamTab=Number(b.dataset.team);render();});
  const body=byId('team-content');
  if (tab===0) {
    body.innerHTML=`<section class="card"><h2>Manage servers</h2>
      <p class="row-sub">Select destinations across certificates. Review every target before sending keys.</p>
      <div class="flex-row"><button class="btn" id="all-servers">Select all</button><button class="btn" id="failed-servers">Failed or outdated</button><span id="total"></span></div>
      ${rows.map((r,i)=>`<label class="fleet-row"><input type="checkbox" data-row="${i}"><span><strong>${esc(r.domain)}</strong> · ${esc(DEST_NAMES[r.kind])}<small>${esc(r.host)} · ${esc(r.target)}</small></span><span>${esc(r.status)}</span></label>`).join('') || '<p>Add your first destination in Deployments.</p>'}
      <div class="flex-row"><button class="btn" id="check">Test connections</button><button class="btn" id="verify">Verify TLS</button><button class="btn btn-primary" id="deploy">Review deployment…</button></div></section>`;
    const boxes=[...body.querySelectorAll('[data-row]')];
    const selected=()=>boxes.filter(b=>b.checked).map(b=>rows[b.dataset.row]);
    const update=()=>{
      const items=selected();
      byId('total').textContent=items.length+' selected';
      byId('check').disabled=byId('deploy').disabled=!items.length;
      byId('verify').disabled=!items.some(r=>r.endpoint);
      byId('verify').textContent='Verify TLS ('+items.filter(r=>r.endpoint).length+')';
      byId('all-servers').textContent=items.length && items.length===rows.length?'Clear selection':'Select all';
    };
    boxes.forEach(b=>b.onchange=update);
    byId('all-servers').onclick=()=>{const all=selected().length!==rows.length;boxes.forEach(b=>b.checked=all);update();};
    byId('failed-servers').onclick=()=>{boxes.forEach((b,i)=>b.checked=['Failed','Out of date'].includes(rows[i].status));update();};
    update();
    for (const mode of ['check','verify','deploy']) byId(mode).onclick=async()=>{
      const items=selected().filter(r=>mode!=='verify'||r.endpoint);
      if (mode==='deploy' && !await ask('Send certificates and private keys?',
        '<p>Configured scripts and service restarts will run.</p><ul>'+items.map(r=>'<li>'+esc(r.domain+' → '+r.host+' · '+r.target)+'</li>').join('')+'</ul>','Deploy to '+items.length)) return;
      perform('Processing servers…',async()=>{state.notice=(await api('team/batch',{ids:items.map(r=>r.id),mode})).message;},true);
    };
  } else if (tab===1) {
    body.innerHTML=`<section class="card"><h2>Request an internal certificate</h2>
      <p class="row-sub">Connect directly to the issuing CA over WinRM HTTPS. The RSA key stays here. Use a server template that accepts DNS names in the request.</p>
      <div class="grid-2">${field('CA server','ca-host','ca.example.com:5986')}${field('CA common name','ca-name','Contoso Issuing CA')}${field('Template short name','ca-template','WebServer')}${field('DNS names','ca-names','app.example.com, internal.example.com')}</div>
      <h3>Windows credentials for submission or retrieval</h3>
      <div class="grid-2">${field('Windows username','ca-user','user@example.com')}${field('Windows password','ca-password','Stored for renewal when automatic renewal is on','password')}</div>
      <div class="field"><label><input type="checkbox" id="ca-renew" checked> Renew automatically</label><div class="hint">Stores this login with Windows data protection and requests a replacement when a third of the lifetime remains.</div></div>
      <button class="btn btn-primary" id="enroll">Review request…</button></section>
      <section class="card"><h2>Pending approval</h2>${pending.map((p,i)=>`<div class="care-row">${esc(p.names.join(', '))} · ${esc(p.host)} · #${p.requestId} <button class="btn" data-get="${i}">Retrieve</button> <button class="btn" data-discard="${i}">Discard…</button></div>`).join('')||'No pending requests.'}</section>`;
    const enroll=async(p,discard=false)=>{
      const data=p?{id:p.id,discard}:{host:value('ca-host'),ca:value('ca-name'),template:value('ca-template'),domains:value('ca-names'),autoRenew:byId('ca-renew').checked};
      if (!p && !await ask('Submit to Microsoft AD CS?', '<p>'+esc(data.domains+' → '+data.host+' · '+data.ca+' · '+data.template)+'</p>', 'Submit')) return;
      if (discard && !await ask('Discard local request?', '<p>This deletes the pending private key. The CA request stays in place.</p>', 'Discard')) return;
      if (!discard) {data.user=value('ca-user');data.password=byId('ca-password').value;}
      byId('ca-password').value='';
      perform('Updating AD CS request…',async()=>{ state.notice=(await api('team/enroll',data)).message; });
    };
    byId('enroll').onclick=()=>enroll();
    body.querySelectorAll('[data-get]').forEach(b=>b.onclick=()=>enroll(pending[b.dataset.get]));
    body.querySelectorAll('[data-discard]').forEach(b=>b.onclick=()=>enroll(pending[b.dataset.discard],true));
  } else if (tab===2) {
    body.innerHTML=`<section class="card"><h2>HTTPS dashboard</h2>
      <p class="row-sub">Only available while Certify runs. Point DNS at the selected interface and use a trusted certificate for that name. Restart sharing after certificate rotation.</p>
      ${url?`<p>${esc(url)}</p><button class="btn btn-danger" id="stop">Stop sharing</button>`:`
      <div class="grid-2"><div class="field"><label>Listen on</label><select id="bind">${addresses.map(a=>'<option>'+esc(a)+'</option>').join('')}</select></div>
      ${field('Dashboard DNS name','hostname','certify.example.com')}${field('Port','port','8443')}
      <div class="field"><label>TLS certificate</label><select id="tls"><option value="">Choose certificate</option>${state.certificates.filter(c=>!c.revoked&&c.env!=='staging').map(c=>'<option value="'+esc(c.id)+'">'+esc(c.domains[0]+' · '+(c.notAfter||'').slice(0,10))+'</option>').join('')}</select></div></div>
      <button class="btn btn-primary" id="share">Start HTTPS dashboard</button>`}</section>
      <section class="card"><h2>Team members</h2>
      <p class="row-sub">Viewers see certificate and server status. Operators can also verify saved TLS endpoints. Only this desktop can deploy or manage access. Tokens expire after 30 days.</p>
      <div class="grid-2">${field('Member name','member','Name or email')}<div class="field"><label>Permission</label><select id="role"><option>Viewer</option><option>Operator</option></select></div></div>
      <button class="btn" id="grant">Create token</button>
      ${members.map((m,i)=>`<div class="care-row">${esc(m.name)} · ${esc(m.role)} · Expires ${esc(m.expires.slice(0,10))} <button class="btn" data-revoke="${i}">Revoke</button></div>`).join('')}</section>`;
    if (url) byId('stop').onclick=()=>perform('Stopping…',()=>api('team/share',{stop:true}));
    else {
      byId('port').value='8443';
      byId('share').onclick=()=>perform('Starting dashboard…',()=>api('team/share',{address:value('bind'),port:value('port'),hostname:value('hostname'),id:value('tls')}));
    }
    byId('grant').onclick=()=>perform('Creating access…',async()=>{
      const {token}=await api('team/member',{name:value('member'),role:value('role')});
      await ask('Copy this token now','<p>Shown once. Share privately with this member.</p><input type="text" readonly aria-label="Token" value="'+esc(token)+'">','Done');
    });
    body.querySelectorAll('[data-revoke]').forEach(b=>b.onclick=async()=>{
      const m=members[b.dataset.revoke];
      if (await ask('Revoke access?', '<p>'+esc(m.name)+'</p>','Revoke')) perform('Revoking…',()=>api('team/member',{remove:true,id:m.id}));
    });
  } else {
    body.innerHTML='<section class="card"><div class="flex-row"><h2>Deployment audit</h2><button class="btn" id="export-log">Verify and export all…</button></div><p class="row-sub">Latest 100 events. Export checks the links and hashes in the full local history.</p><div id="ledger">Loading…</div></section>';
    const ledger=byId('ledger');
    api('team/events').then(({events=[]})=>{ledger.innerHTML=events.map(e=>`<div class="care-row"><strong>${esc(e.domain)}</strong> · ${esc(e.action)} · ${esc(e.result)}
      <p>${esc(e.host)} · ${esc(e.target)}</p><small>${esc(new Date(e.at).toLocaleString())} · ${esc(e.actor)} · ${esc(e.source)}</small>
      <p class="row-sub">${esc(e.fingerprint)} ${esc(e.error)}</p></div>`).join('')||'No deployments recorded yet.';}).catch(showError);
    byId('export-log').onclick=async()=>{
      const file=await window.certify.saveFile('certify-audit-'+Date.now()+'.jsonl');
      if (file) perform('Checking history…',async()=>{state.notice=(await api('team/export',{file})).message;});
    };
  }
}

function renderServers(root) {
  const active = state.certificates.filter(c=>!c.revoked && c.env!=='staging');
  const rows = active.flatMap(c=>(c.destinations||[]).map(d=>({c,d})));
  const checks = rows.filter(r=>r.d.endpoint);
  root.innerHTML = `
    <div class="card">
      <h2>Server health</h2>
      <div class="flex-row">
        ${['Verified live','Out of date','Failed','Queued'].map(label=>`<span class="${label==='Failed'?'status-red':label==='Verified live'?'status-green':'row-sub'}">${rows.filter(r=>destHealth(r.c,r.d)===label).length} ${label}</span>`).join('')}
        <button class="btn btn-sm" id="check-services" ${checks.length?'':'disabled'}>Check live services (${checks.length})</button>
      </div>
      ${rows.length ? '<details><summary>View server bindings</summary>'+renderByServerHtml(active)+'</details>' : ''}
    </div><div class="card">
      <h2>Reusable server profiles</h2>
      <div class="list" style="margin-bottom:14px">
        ${state.profiles.length ? state.profiles.map((p) => `
          <div class="row-item">
            <div>
              <div class="row-title">${esc(p.name)}</div>
              <div class="row-sub">${esc(DEST_NAMES[p.kind] || p.kind)} · ${esc(p.host)}</div>
            </div>
            <button class="btn btn-sm btn-danger" data-sdel="${esc(p.id)}">Remove</button>
          </div>
        `).join('') : '<div class="row-sub">No saved server profiles yet.</div>'}
      </div>
      <h3>Add server profile</h3>
      <div class="grid-2">
        <div class="field"><label>Profile name</label><input type="text" id="s-name" placeholder="IIS-01" /></div>
        <div class="field"><label>Service</label><select id="s-kind">${Object.entries(DEST_NAMES).filter(([k]) => k !== 'script').map(([k, v]) => `<option value="${k}" ${k === 'winrm-iis' ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select></div>
      </div>
      <div class="field"><label>Host / login</label><input type="text" id="s-host" placeholder="server.example.com:5986" /></div>
      <div class="grid-2" id="s-creds">
        <div class="field"><label>Username</label><input type="text" id="s-user" placeholder="Administrator or DOMAIN\\admin" /></div>
        <div class="field"><label>Password</label><input type="password" id="s-pass" placeholder="Enter password" /></div>
      </div>
      <p class="row-sub" id="s-note"></p>
      <button class="btn btn-primary" id="s-save">Save profile</button>
    </div>
  `;

  document.getElementById('check-services').onclick = ()=>perform('Checking services…',async()=>{
    const failed = [];
    for (const {c,d} of checks) {
      try { await api('manage/'+c.id+'/batch',{ids:[d.id],verify:true}); }
      catch { failed.push(d.host || d.endpoint); }
    }
    state.notice = failed.length?'Check failed for '+failed.join(', '):'All selected services verified.';
  });
  const toggleCreds = () => {
    const k = document.getElementById('s-kind').value;
    const host = document.getElementById('s-host');
    host.placeholder = isWinRM(k) ? 'server.example.com:5986' : k === 'synology' ? 'nas.example.com:5001' : k === 'azure' ? 'my-vault' : 'user@server.example.com';
    const device=devices[k];
    const spec=integrations[k];
    if (device || spec) host.placeholder=spec?.hint || device[1];
    host.closest('.field').querySelector('label').textContent=spec?.host || device?.[0] || 'Host / login';
    const user=root.querySelector('#s-user');
    user.closest('.field').hidden=!!device || k==='rest' || (!!spec && !spec.user);
    user.closest('.field').querySelector('label').textContent=spec?.user || 'Username';
    user.placeholder=spec?.user || 'Enter username';
    root.querySelector('#s-note').textContent=spec?.note || device?.[5] || '';
    root.querySelector('#s-pass').closest('.field').querySelector('label').textContent=spec?.secret || device?.[4] || 'Password';
    document.getElementById('s-creds').style.display = usesLogin(k) ? 'grid' : 'none';
  };
  document.getElementById('s-kind').onchange = () => {
    for (const id of ['s-host','s-user','s-pass']) document.getElementById(id).value = '';
    toggleCreds();
  };
  toggleCreds();

  document.getElementById('s-save').onclick = () => perform('Saving server profile…', async () => {
    await api('profiles', {
      name: document.getElementById('s-name').value.trim(),
      kind: document.getElementById('s-kind').value,
      host: document.getElementById('s-host').value.trim(),
      user: (devices[root.querySelector('#s-kind').value] || root.querySelector('#s-kind').value==='rest') ? 'api' : document.getElementById('s-user').value.trim(),
      password: document.getElementById('s-pass').value,
    });
    state.notice = 'Server profile saved.';
  });
  root.querySelectorAll('[data-sdel]').forEach((b) => {
    b.onclick = () => {
      if (!confirm('Remove this server profile?')) return;
      perform('Removing profile…', async () => { await api('profiles', { id: b.dataset.sdel, remove: true }); state.notice = 'Profile removed.'; });
    };
  });
}

/* -------------------------------------------------------- Calendar */
function renderCalendar(root) {
  const m = state.calMonth;
  const year = m.getFullYear();
  const month = m.getMonth();
  const firstDay = new Date(year, month, 1).getDay();
  const daysInMonth = new Date(year, month + 1, 0).getDate();
  const monthCerts = state.certificates.flatMap(c=>(c.calendar || []).map(event=>({...c,event})))
    .filter(c=>{const date = new Date(c.event.at); return date.getFullYear()===year && date.getMonth()===month;})
    .sort((a,b)=>Date.parse(a.event.at)-Date.parse(b.event.at));

  const cells = [];
  for (let i = 0; i < firstDay; i++) cells.push('<div></div>');
  for (let day = 1; day <= daysInMonth; day++) {
    const matching = monthCerts.filter((c) => new Date(c.event.at).getDate() === day);
    cells.push(`
      <button class="cal-cell ${state.calSelectedDay === day ? 'active' : ''}" data-day="${day}">
        <div class="cal-day">${day}</div>
        ${matching.length ? `<div class="cal-cert ${certStatus(matching[0]).cls}">${esc(matching.length === 1 ? matching[0].event.label : `${matching.length} events`)}</div>` : ''}
      </button>
    `);
  }

  const visible = state.calSelectedDay ? monthCerts.filter((c) => new Date(c.event.at).getDate() === state.calSelectedDay) : monthCerts;
  root.innerHTML = `
    <div class="card">
      <div class="flex-row" style="margin-bottom:12px">
        <h2 style="margin:0">${esc(m.toLocaleString(undefined, { month: 'long', year: 'numeric' }))}</h2>
        <div class="spacer"></div>
        <button class="btn btn-sm" id="cal-prev">◀</button>
        <button class="btn btn-sm" id="cal-today">Today</button>
        <button class="btn btn-sm" id="cal-next">▶</button>
      </div>
      <p class="row-sub">Renewal and deployment times are estimates in local time. Paused deployments have no scheduled date.</p><div class="calendar-grid">
        ${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map((d) => `<div class="cal-head">${d}</div>`).join('')}
        ${cells.join('')}
      </div>
    </div>
    <div class="card">
      <h3>${state.calSelectedDay ? `Events on day ${state.calSelectedDay}` : 'This month'}</h3>
      ${visible.length ? `<div class="list">${visible.map((c) => `
        <div class="row-item clickable" data-cc="${esc(c.id)}">
          <div class="row-title">${esc(c.event.label)} · ${esc(c.domains?.[0])}</div>
          <div class="row-sub">${esc(new Date(c.event.at).toLocaleString())}</div>
        </div>
      `).join('')}</div>` : '<div class="row-sub">No events in this period.</div>'}
    </div>
  `;

  document.getElementById('cal-prev').onclick = () => { state.calMonth = new Date(year, month - 1, 1); state.calSelectedDay = null; render(); };
  document.getElementById('cal-next').onclick = () => { state.calMonth = new Date(year, month + 1, 1); state.calSelectedDay = null; render(); };
  document.getElementById('cal-today').onclick = () => { state.calMonth = new Date(); state.calSelectedDay = null; render(); };
  root.querySelectorAll('[data-day]').forEach((b) => { b.onclick = () => { const d = Number(b.dataset.day); state.calSelectedDay = state.calSelectedDay === d ? null : d; render(); }; });
  root.querySelectorAll('[data-cc]').forEach((el) => { el.onclick = () => { state.selectedCertId = el.dataset.cc; state.certTab = 'details'; renderCertModal(); }; });
}

/* -------------------------------------------------------- Activity */
function renderActivity(root) {
  const rows = state.events.filter((e) => !state.activityFailuresOnly || e.error);
  root.innerHTML = `
    <div class="toolbar">
      <label><input type="checkbox" id="act-fail" ${state.activityFailuresOnly ? 'checked' : ''} /> Failures only</label>
      <div class="spacer"></div>
      <button class="btn btn-sm" id="act-ref">Refresh</button>
    </div>
    <div class="list">
      ${rows.length ? rows.map((e) => `
        <div class="row-item">
          <div>
            <div class="row-title">${esc(e.action)} ${e.domain ? `· ${esc(e.domain)}` : ''}</div>
            <div class="row-sub">${esc(e.detail || '')}${e.error ? ` <span class="status-red">${esc(e.error)}</span>` : ''}</div>
          </div>
          <div class="row-sub">${esc(e.at ? new Date(e.at).toLocaleString() : '')}</div>
        </div>
      `).join('') : '<div class="card empty">No activity recorded yet.</div>'}
    </div>
  `;
  document.getElementById('act-fail').onchange = (e) => { state.activityFailuresOnly = e.target.checked; render(); };
  document.getElementById('act-ref').onclick = () => refresh();
}

/* ----------------------------------------------------------- Tools */
function drawCSR(root) {
  const form = root.querySelector('#tool-fields');
  const output = state.toolOutput;
  if (output?.request) {
    form.innerHTML = `<h2>Request created and signature verified</h2>
      <p>Send only the CSR to your certificate authority. Keep the private key for importing the signed certificate.</p>
      <dl class="pair"><dt>CSR</dt><dd>${esc(output.output)}</dd>
        <dt>${output.encrypted?'Encrypted':'Unencrypted'} key</dt><dd>${esc(output.keyFile)}</dd></dl>
      <div class="flex-row"><button class="btn btn-primary" id="csr-copy">Copy CSR</button>
        <button class="btn" id="csr-show">Show in folder</button><button class="btn" id="csr-new">New request</button></div>
      <pre style="white-space:pre-wrap;overflow-wrap:anywhere;user-select:text">${esc(output.request)}</pre>`;
    form.querySelector('#csr-copy').onclick = async () => {
      try { await window.certify.copyCSR(output.request); state.notice='CSR copied.'; renderFeedback(); }
      catch (err) { showError(err); }
    };
    form.querySelector('#csr-show').onclick = () => window.certify.showFile(output.output);
    form.querySelector('#csr-new').onclick = () => {state.toolOutput=null; state.notice=''; render();};
    return;
  }
  const field = (id,label,hint,type='text') => `<div class="field"><label>${label}</label><input type="${type}" id="csr-${id}" placeholder="${hint}"></div>`;
  form.innerHTML = `<h2>Certificate signing request</h2>
    ${field('commonName','Common name','www.example.com or *.example.com')}
    <div class="field"><label>Alternative names</label><textarea id="csr-domains" placeholder="Optional DNS names or IP addresses, one per line"></textarea></div>
    <p class="hint">The common name is included automatically.</p>
    <h3>Organization details · optional</h3>
    <div class="grid-2">${field('organization','Organization','Registered company name')}${field('department','Department','IT')}
    ${field('city','City','Tórshavn')}${field('state','State or province','Streymoy')}
    ${field('country','Country code','FO')}
    <div class="field"><label>RSA key size</label><select id="csr-keySize"><option>2048</option><option>3072</option><option>4096</option></select></div>
    ${field('keyPassword','Key password','Optional · at least 8 characters','password')}
    ${field('confirm','Confirm password','Repeat key password','password')}</div>
    <p class="hint">The .csr.key file is saved beside the request. Without a password it is unencrypted. Keep it private.</p>
    <button class="btn btn-primary" id="t-run">Create CSR…</button>`;
  const names=(state.csrNames || '').split(/[\s,;]+/).filter(Boolean);
  state.csrNames='';
  const control = name => form.querySelector('#csr-'+name);
  control('commonName').value=names.shift() || '';
  control('domains').value=names.join('\n');
  enhanceFields(form);
  form.querySelector('#t-run').onclick=async()=>{
    const data={action:'csr',keySize:Number(control('keySize').value)};
    for(const key of ['commonName','domains','organization','department','city','state','country','keyPassword']) data[key]=control(key).value;
    if (!data.commonName.trim()) return showError(new Error('Enter a common name.'));
    if (data.keyPassword!==control('confirm').value) return showError(new Error('Passwords must match.'));
    const file=await window.certify.saveFile('certificate.csr');
    if (!file) return;
    data.output=/\.csr$/i.test(file)?file:file+'.csr';
    await perform('Creating signing request…',async()=>{
      const result=await api('tools',data);
      if (state.tool==='csr') state.toolOutput=result;
      state.notice=result.message;
    });
  };
}

const exportFormats = { pfx: 'PFX with private key', pem: 'PEM certificate chain', der: 'DER certificate', cer: 'CER certificate' };
const exportName = cert => cert?.outDir?.split(/[\\/]/).filter(Boolean).pop() || 'certificate';

// Dashboard export in any format offered by Certificate tools.
async function exportCertificate(cert) {
  if (state.busy) return;
  const answer = ask('Export ' + cert.domains[0], `
    <div class="field"><label>Save as</label><select name="format" id="x-format">${Object.entries(exportFormats).map(([id, name]) => `<option value="${id}">${name}</option>`).join('')}</select></div>
    <div id="x-pass"><div class="field"><label>New PFX password</label><input type="password" name="password" required placeholder="Protect the exported file"></div></div>
    <label id="x-key" hidden><input type="checkbox" name="includeKey"> Include unencrypted private key</label>`, 'Export…');
  const format = document.getElementById('x-format');
  format.onchange = () => {
    const pass = document.getElementById('x-pass');
    pass.hidden = format.value !== 'pfx';
    pass.querySelector('input').required = !pass.hidden;
    document.getElementById('x-key').hidden = format.value !== 'pem';
  };
  const input = await answer;
  if (!input) return;
  const output = await window.certify.saveFile(exportName(cert) + '.' + input.format);
  if (!output) return;
  perform('Exporting…', async () => {
    const result = await api('tools', { action: input.format, certificateId: cert.id, output,
      exportPassword: input.format === 'pfx' ? input.password : '', includeKey: input.format === 'pem' && !!input.includeKey });
    state.notice = result.message;
  });
}

function renderTools(root) {
  const actions = { inspect: 'Inspect certificate', import: 'Import certificate', convert: 'Convert certificate', csr: 'Create CSR', tls: 'Check live TLS' };
  root.innerHTML = `<section class="card">
    <div class="field"><label>Tool</label><select id="t-action">${Object.entries(actions).map(([id, name]) =>
      `<option value="${id}" ${state.tool === id ? 'selected' : ''}>${name}</option>`).join('')}</select></div>
    <div id="tool-fields"></div></section><div id="tool-result"></div>`;
  const select = root.querySelector('#t-action');
  function draw() {
    const action = select.value;
    root.querySelector('#tool-result').replaceChildren();
    if (action === 'csr') return drawCSR(root);
    const pick = (id, label, placeholder) => `<div class="field"><label>${label}</label>
      <div class="field-row"><input id="${id}" type="text" placeholder="${placeholder}"><button class="btn" data-pick="${id}">${icon('folder-open',16)}Browse…</button></div></div>`;
    const secret = (id, label, hint) => `<div class="field"><label>${label}</label><input id="${id}" type="password" placeholder="${hint}"></div>`;
    const sources = ['inspect', 'convert'].includes(action) ? state.certificates : [];
    if (!sources.some(c => c.id === state.toolSource)) state.toolSource = '';
    root.querySelector('#tool-fields').innerHTML = `
      ${sources.length ? `<div class="field"><label>Certificate from</label><select id="t-source"><option value="">A file</option>${sources.map(c =>
        `<option value="${esc(c.id)}" ${state.toolSource === c.id ? 'selected' : ''}>${esc([c.domains[0], c.env === 'imported' ? 'Imported' : c.env === 'staging' ? 'Staging' : '', c.notAfter?.slice(0, 10)].filter(Boolean).join(' · '))}</option>`).join('')}</select></div>
        <p class="hint" id="t-saved">Uses the certificate and private key saved by Certify.</p>` : ''}
      <div id="t-files">${action === 'tls' ? '<div class="field"><label>Server address</label><input type="text" id="t-host" placeholder="example.com:443"></div>'
      : `${pick('t-file', 'Certificate file', 'Select a PFX, P12, PEM or DER file')}
         ${secret('t-pass', 'File password (if encrypted)', 'Enter the password for this file')}
         <details><summary>Use a separate private key</summary>${pick('t-key', 'PEM private key', 'Select a matching key file')}</details>`}</div>
      ${action === 'import' ? '<p class="hint">Certify saves a local copy. Imported private keys are stored unencrypted in your user profile. You need a matching key to deploy.</p>' : ''}
      ${action === 'convert' ? `<div class="field"><label>Save as</label><select id="t-format">
        ${['pem', 'pfx', 'der', 'cer'].map(id => `<option value="${id}">${exportFormats[id]}</option>`).join('')}
      </select></div><div id="export-pass" hidden>${secret('t-export','New PFX password','Protect the exported file')}</div>
      <label id="export-key"><input type="checkbox" id="t-include"> Include unencrypted private key</label>` : ''}
      <button class="btn btn-primary" id="t-run">${actions[action]}${action === 'convert' ? '…' : ''}</button>`;
    root.querySelectorAll('[data-pick]').forEach(b => {
      b.onclick = async () => {
        const file = await window.certify.chooseFile(false);
        if (file) root.querySelector('#' + b.dataset.pick).value = file;
      };
    });
    const format = root.querySelector('#t-format');
    if (format) format.onchange = () => {
      root.querySelector('#export-pass').hidden = format.value !== 'pfx';
      root.querySelector('#export-key').hidden = format.value !== 'pem';
    };
    const source = root.querySelector('#t-source');
    const showSource = () => {
      root.querySelector('#t-files').hidden = !!state.toolSource;
      if (source) root.querySelector('#t-saved').hidden = !state.toolSource;
    };
    if (source) source.onchange = () => {
      state.toolSource = source.value;
      state.toolOutput = null;
      root.querySelector('#tool-result').replaceChildren();
      showSource();
    };
    showSource();
    enhanceFields(root);
    const value = id => root.querySelector('#t-' + id)?.value || '';
    root.querySelector('#t-run').onclick = async () => {
      const operation = format?.value || action;
      const saved = source && state.certificates.find(c => c.id === source.value);
      const data = { action: operation, host: value('host').trim(), exportPassword: operation === 'pfx' ? value('export') : '',
        includeKey: operation === 'pem' && !!root.querySelector('#t-include')?.checked,
        ...(saved ? { certificateId: saved.id } : { file: value('file').trim(), keyFile: value('key').trim(), password: value('pass') }) };
      if (action === 'convert') {
        data.output = await window.certify.saveFile(exportName(saved) + '.' + operation);
        if (!data.output) return;
      }
      perform(actions[action] + '…', async () => {
        const result = await api('tools', data);
        if (action === 'import') {
          state.query = '';
          state.filter = 'all';
          state.page = 'dashboard';
          state.notice = 'Certificate imported. Select it to review details or set up deployment.';
        } else {
          state.toolOutput = result;
          state.notice = result.message || 'Check complete.';
        }
      });
    };
    root.querySelector('#tool-result').innerHTML = state.toolOutput ? `<section class="card"><h2>Result</h2>
      <dl class="pair">${Object.entries(state.toolOutput).map(([key, val]) =>
        `<dt>${esc(key.replace(/([A-Z])/g, ' $1').replace(/^./, c => c.toUpperCase()))}</dt><dd>${esc(val)}</dd>`).join('')}</dl></section>` : '';
  }
  select.onchange = () => { state.tool = select.value; state.toolOutput = null; draw(); };
  draw();
}

/* --------------------------------------------------- Notifications */
function renderAlerts(root) {
  root.innerHTML = `
    <div class="card">
      <h2>Notification channels</h2>
      <div class="field"><label>Slack webhook URL</label><input type="password" id="n-slack" placeholder="https://hooks.slack.com/services/..." /></div>
      <div class="field"><label>Microsoft Teams webhook URL</label><input type="password" id="n-teams" placeholder="https://..." /></div>
      <div class="field"><label>Generic HTTPS webhook URL</label><input type="password" id="n-webhook" placeholder="https://..." /></div>
      <div class="grid-2">
        <div class="field"><label>SMTP server</label><input type="text" id="n-smtp" placeholder="smtp.office365.com:587" /></div>
        <div class="field"><label>Recipient email</label><input type="email" id="n-to" placeholder="ops@example.com" /></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>SMTP username</label><input type="text" id="n-user" placeholder="alerts@example.com" /></div>
        <div class="field"><label>SMTP password</label><input type="password" id="n-pass" placeholder="App password" /></div>
      </div>
      <div class="flex-row">
        <button class="btn btn-primary" id="n-save">Save notifications</button>
        <button class="btn" id="n-test">Test all saved</button>
        <button class="btn" id="n-slack-test">Test saved Slack</button>
        <button class="btn" id="n-teams-test">Test saved Teams</button>
        <button class="btn btn-danger" id="n-clear">Clear saved</button>
      </div>
    </div>
  `;
  document.getElementById('n-save').onclick = () => perform('Saving notifications…', async () => {
    await api('notifications', {
      slack: document.getElementById('n-slack').value.trim(),
      teams: document.getElementById('n-teams').value.trim(),
      webhook: document.getElementById('n-webhook').value.trim(),
      smtp: document.getElementById('n-smtp').value.trim(),
      to: document.getElementById('n-to').value.trim(),
      user: document.getElementById('n-user').value.trim(),
      password: document.getElementById('n-pass').value,
    });
    state.notice = 'Notification settings saved.';
  });
  for (const channel of ['slack','teams']) {
    document.getElementById('n-'+channel+'-test').onclick = async () => {
      try { await api('notifications',{test:true,channel}); state.error=''; state.notice='Webhook accepted the test.'; renderFeedback(); }
      catch (err) { showError(err); }
    };
  }
  document.getElementById('n-test').onclick = () => perform('Sending test notification…', async () => {
    await api('notifications', { test: true });
    state.notice = 'Test notification sent.';
  });
  document.getElementById('n-clear').onclick = () => perform('Clearing notifications…', async () => {
    await api('notifications', { clear: true });
    state.notice = 'Notification settings cleared.';
  });
}

/* -------------------------------------------------------- Settings */
function renderSettings(root) {
  root.innerHTML = `
    <div class="card"><h2>Appearance</h2><select aria-label="Appearance" id="theme"><option>System</option><option>Light</option><option>Dark</option></select></div>
    <div class="card"><h2>Encrypted certificate archive</h2>
    <p class="row-sub">Move active production and imported certificates, private keys, email, reminders and destination targets between computers. Excludes logins, scripts and monitoring. Restores as new manual imports.</p>
    <div class="flex-row"><button class="btn" id="encrypt">Create archive…</button><button class="btn" id="decrypt">Restore archive…</button></div></div>
    <div class="card">
      <h2>Daily check schedule & reminders</h2>
      <div class="grid-2">
        <div class="field"><label>Daily check time (local)</label><input type="time" id="set-time" value="${esc(state.schedule.time || '03:17')}" /></div>
        <div class="field"><label>Default expiry reminders (days)</label><input type="text" id="set-rem" value="${esc((state.schedule.reminders || [30, 14, 7, 1]).join(', '))}" /></div>
      </div>
      <button class="btn btn-primary" id="set-save">Save schedule</button>
    </div>
    <div class="card">
      <h2>ZeroSSL ACME credentials</h2>
      <p class="row-sub">${state.zerosslConfigured ? 'ZeroSSL EAB credentials are saved. Enter new values to replace them.' : 'Generate EAB credentials in your ZeroSSL dashboard under Developer → EAB Credentials for ACME Clients.'}</p>
      <div class="grid-2">
        <div class="field"><label>EAB KID</label><input type="text" id="z-kid" placeholder="ZeroSSL EAB KID" /></div>
        <div class="field"><label>EAB HMAC Key</label><input type="password" id="z-hmac" placeholder="ZeroSSL EAB HMAC Key" /></div>
      </div>
      <div class="flex-row">
        <button class="btn btn-primary" id="z-save">Save ZeroSSL credentials</button>
        ${state.zerosslConfigured ? '<button class="btn btn-danger" id="z-clear">Clear</button>' : ''}
      </div>
    </div>
    <div class="card">
      <h2>Backup & restore settings</h2>
      <p class="row-sub">Backups exclude private keys and stored credentials and can be restored on this installation.</p>
      <div class="flex-row">
        <button class="btn" id="set-backup">Back up settings…</button>
        <button class="btn" id="set-restore">Restore backup…</button>
      </div>
    </div>
  `;
  const theme = root.querySelector('#theme');
  theme.value=localStorage.theme || 'System';
  theme.onchange=()=>{localStorage.theme=theme.value; applyTheme();};
  root.querySelector('#encrypt').onclick=()=>transfer('backup').catch(showError);
  root.querySelector('#decrypt').onclick=()=>transfer('restore').catch(showError);
  document.getElementById('set-save').onclick = () => perform('Updating schedule…', async () => {
    await api('settings', {
      action: 'schedule',
      time: document.getElementById('set-time').value,
      reminders: document.getElementById('set-rem').value,
    });
    state.notice = 'Schedule updated.';
  });
  document.getElementById('z-save').onclick = () => perform('Saving ZeroSSL credentials…', async () => {
    await api('settings', {
      action: 'zerossl',
      kid: document.getElementById('z-kid').value.trim(),
      hmacKey: document.getElementById('z-hmac').value.trim(),
    });
    state.notice = 'ZeroSSL EAB credentials saved.';
  });
  const zClear = document.getElementById('z-clear');
  if (zClear) zClear.onclick = () => perform('Clearing ZeroSSL credentials…', async () => {
    await api('settings', { action: 'zerossl', clear: true });
    state.notice = 'ZeroSSL credentials cleared.';
  });
  document.getElementById('set-backup').onclick = async () => {
    const file = await window.certify.saveFile('certify-backup.json');
    if (!file) return;
    perform('Backing up settings…', async () => { await api('settings', { action: 'backup', file }); state.notice = 'Settings backed up.'; });
  };
  document.getElementById('set-restore').onclick = async () => {
    const file = await window.certify.chooseFile(false);
    if (!file) return;
    if (!confirm('Restore settings from this backup?')) return;
    perform('Restoring settings…', async () => { await api('settings', { action: 'restore', file }); state.notice = 'Settings restored.'; });
  };
}

/* ------------------------------------------------------------ Boot */
function applyTheme() {
  document.documentElement.classList.toggle('dark',localStorage.theme==='Dark' ||
    (localStorage.theme!=='Light' && matchMedia('(prefers-color-scheme: dark)').matches));
}
async function init() {
  applyTheme();
  matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
  document.getElementById('logo').innerHTML = icon('shield-check', 24);
  document.getElementById('btn-refresh').innerHTML = icon('refresh-cw', 16) + 'Refresh';
  document.getElementById('btn-updates').innerHTML = icon('download', 16) + 'Check for updates';
  state.config = await window.certify.getConfig();
  document.getElementById('version-label').textContent = 'v' + state.config.version;
  document.getElementById('btn-refresh').onclick = async () => {
    if (state.busy) return;
    try { await refresh(true); state.notice = 'Certificate data refreshed.'; state.error = ''; renderFeedback(); }
    catch (error) { showError(error); }
  };
  document.getElementById('btn-updates').onclick = () => window.certify.checkUpdates();
  await refresh();
  document.title = 'Certify ' + state.config.version;
  const refreshIfDue = () => {
    if (!state.busy && Date.now() - state.lastRefresh >= (document.hidden ? 300000 : 59000)) {
      refresh(true).catch(showError);
    }
  };
  setInterval(refreshIfDue, 60000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshIfDue(); });
}

init().catch((err) => {
  state.error = err.message || String(err);
  renderFeedback();
});
