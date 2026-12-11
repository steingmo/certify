/* Certify Windows Desktop Renderer */
const PAGES = [
  { id: 'dashboard', label: 'Certificates' },
  { id: 'request', label: 'New certificate' },
  { id: 'deployments', label: 'Deployments' },
  { id: 'providers', label: 'DNS providers' },
  { id: 'servers', label: 'Servers' },
  { id: 'calendar', label: 'Expiry calendar' },
  { id: 'activity', label: 'Activity' },
  { id: 'tools', label: 'Certificate tools' },
  { id: 'alerts', label: 'Notifications' },
  { id: 'preferences', label: 'Settings' },
];

const DEST_NAMES = {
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
const usesLogin = (k) => k === 'synology' || isWinRM(k);

const state = {
  config: null,
  page: 'dashboard',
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
  toolOutput: '',
};

const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function certDays(c) {
  if (!c.notAfter) return null;
  return Math.ceil((Date.parse(c.notAfter) - Date.now()) / 86400000);
}

function destHealth(c, d) {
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
  const headers = { Authorization: 'Bearer ' + state.config.token };
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${state.config.url}/api/${route}`, {
    method: method || (body === null ? 'GET' : 'POST'),
    headers,
    body: body === null ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  if (data.jobId) return streamJob(data.jobId);
  return data;
}

async function streamJob(jobId) {
  const res = await fetch(`${state.config.url}/api/jobs/${jobId}/stream`, {
    headers: { Authorization: 'Bearer ' + state.config.token },
  });
  if (!res.ok || !res.body) throw new Error('Could not stream job progress.');
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf('\n\n')) !== -1) {
      const frame = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 2);
      if (!frame.startsWith('data:')) continue;
      const job = JSON.parse(frame.slice(5).trim());
      if (job.log?.length) {
        state.progress = job.log[job.log.length - 1];
        renderFeedback();
      }
      if (job.status === 'error') throw new Error(job.error || 'Operation failed.');
      if (job.status === 'done') return job.result || {};
    }
  }
  return {};
}

async function refresh() {
  const reqs = [api('bootstrap')];
  if (state.page === 'activity') reqs.push(api('activity?limit=500'));
  const [boot, act] = await Promise.all(reqs);
  state.profiles = boot.profiles || [];
  state.schedule = boot.schedule || state.schedule;
  state.zerosslConfigured = !!boot.zerosslConfigured;
  state.providers = boot.providers || [];
  state.types = boot.types || [];
  state.schedulerError = boot.scheduler?.error || '';
  state.certificates = (boot.certificates || []).sort((a, b) => (certDays(a) ?? -1) - (certDays(b) ?? -1));
  if (act) state.events = act.events || [];
  const attention = state.certificates.filter((c) => certStatus(c).text !== 'Healthy').length;
  window.certify.setTraySummary(`${state.certificates.length} certificates · ${attention} need attention`);
  render();
}

async function perform(title, fn) {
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
    try { await refresh(); } catch (e) { state.error = e.message; }
    renderFeedback();
  }
}

/* ----------------------------------------------------------- Render */
function renderNav() {
  const nav = document.getElementById('nav');
  const attention = state.certificates.filter((c) => certStatus(c).text !== 'Healthy').length;
  const failedDest = state.certificates.reduce((n, c) => n + (c.destinations || []).filter((d) => d.error).length, 0);
  nav.innerHTML = PAGES.map((p) => {
    let badge = '';
    if (p.id === 'dashboard' && attention > 0) badge = `<span class="badge">${attention}</span>`;
    if (p.id === 'deployments' && failedDest > 0) badge = `<span class="badge">${failedDest}</span>`;
    return `<button class="nav-item ${state.page === p.id ? 'active' : ''}" data-page="${p.id}"><span>${esc(p.label)}</span>${badge}</button>`;
  }).join('');
  nav.querySelectorAll('button').forEach((btn) => {
    btn.onclick = () => {
      state.page = btn.dataset.page;
      state.notice = '';
      state.error = '';
      refresh().catch((e) => { state.error = e.message; renderFeedback(); });
    };
  });
}

function renderFeedback() {
  const el = document.getElementById('feedback');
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
  else if (state.page === 'request') renderRequest(root);
  else if (state.page === 'deployments') renderDeployments(root);
  else if (state.page === 'providers') renderProviders(root);
  else if (state.page === 'servers') renderServers(root);
  else if (state.page === 'calendar') renderCalendar(root);
  else if (state.page === 'activity') renderActivity(root);
  else if (state.page === 'tools') renderTools(root);
  else if (state.page === 'alerts') renderAlerts(root);
  else if (state.page === 'preferences') renderSettings(root);

  if (state.selectedCertId) renderCertModal();
}

/* --------------------------------------------------------- Dashboard */
function renderDashboard(root) {
  const top = document.getElementById('topbar-actions');
  top.innerHTML = `
    <button class="btn" id="btn-csv">Export CSV…</button>
    <button class="btn btn-primary" id="btn-new-cert">+ New certificate</button>
  `;
  document.getElementById('btn-new-cert').onclick = () => { state.page = 'request'; render(); };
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

  const attention = state.certificates.filter((c) => certStatus(c).text !== 'Healthy').length;
  const filtered = state.certificates.filter((c) => {
    const text = [...(c.domains || []), c.provider || '', c.env || ''].join(' ').toLowerCase();
    if (state.query && !text.includes(state.query.toLowerCase())) return false;
    if (state.filter === 'attention') return certStatus(c).text !== 'Healthy';
    if (state.filter === 'auto') return !!c.autoRenew;
    return true;
  });

  root.innerHTML = `
    ${state.schedulerError ? `<div class="card status-orange">⚠ ${esc(state.schedulerError)}</div>` : ''}
    <div class="toolbar">
      <div class="segmented">
        <button data-f="all" class="${state.filter === 'all' ? 'active' : ''}">All (${state.certificates.length})</button>
        <button data-f="attention" class="${state.filter === 'attention' ? 'active' : ''}">Needs attention (${attention})</button>
        <button data-f="auto" class="${state.filter === 'auto' ? 'active' : ''}">Automatic</button>
      </div>
      <div class="spacer"></div>
      <input type="text" class="search-input" id="dash-search" placeholder="Search domain, environment or provider…" value="${esc(state.query)}" />
    </div>
    ${filtered.length === 0 ? `
      <div class="card empty">
        <h3>${state.certificates.length ? 'No matching certificates' : 'No certificates yet'}</h3>
        <p>Request a new Let's Encrypt certificate or import an existing PEM/PFX file.</p>
        <button class="btn btn-primary" id="btn-go-import">Import certificate…</button>
      </div>
    ` : `
      <div class="list">
        ${filtered.map((c) => {
          const st = certStatus(c);
          const days = certDays(c);
          return `
            <div class="row-item clickable" data-cert="${esc(c.id)}">
              <div>
                <div class="row-title">${esc(c.domains?.[0] || 'Unknown')}</div>
                <div class="row-sub">${esc((c.env || '').toUpperCase())} · ${esc(c.provider || 'Manual')}${c.autoRenew ? ' · Auto-renew' : ''}</div>
              </div>
              <div style="text-align:right">
                <div class="${st.cls}">${esc(st.text)}</div>
                <div class="row-sub">${days === null ? 'Check files' : days > 0 ? `${days} days left` : 'Expired'}</div>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    `}
  `;

  root.querySelectorAll('.segmented button').forEach((b) => {
    b.onclick = () => { state.filter = b.dataset.f; render(); };
  });
  const search = document.getElementById('dash-search');
  if (search) search.oninput = () => { state.query = search.value; render(); };
  const imp = document.getElementById('btn-go-import');
  if (imp) imp.onclick = () => { state.page = 'tools'; render(); };
  root.querySelectorAll('[data-cert]').forEach((el) => {
    el.onclick = () => { state.selectedCertId = el.dataset.cert; state.certTab = 'details'; renderCertModal(); };
  });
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
      <div class="flex-row" style="margin-top:14px">
        <button class="btn" id="m-open">Show in Explorer</button>
        ${cert.env !== 'imported' && cert.providerId && !cert.revoked ? `<button class="btn btn-primary" id="m-renew">Renew now</button><button class="btn" id="m-dry">Staging test</button>` : ''}
        ${cert.env === 'imported' ? `<button class="btn btn-primary" id="m-replace">Replace PFX…</button>` : ''}
        <button class="btn" id="m-export-pfx">Export PFX…</button>
        ${cert.env !== 'imported' && !cert.revoked ? `<button class="btn btn-danger" id="m-revoke">Revoke</button>` : ''}
        <button class="btn btn-danger" id="m-delete">Remove</button>
      </div>
    `;
  } else if (tab === 'automation') {
    bodyHtml = `
      <div class="grid-2">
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
      <div class="field"><label><input type="checkbox" id="m-autorenew" ${cert.autoRenew ? 'checked' : ''} /> Enable automatic renewal</label></div>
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

  document.getElementById('m-close').onclick = () => { state.selectedCertId = null; backdrop.classList.add('hidden'); };
  backdrop.onclick = (e) => { if (e.target === backdrop) { state.selectedCertId = null; backdrop.classList.add('hidden'); } };
  modal.querySelectorAll('[data-mtab]').forEach((b) => { b.onclick = () => { state.certTab = b.dataset.mtab; renderCertModal(); }; });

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
    const password = prompt('Enter PFX export password:');
    if (!password) return;
    const remember = confirm('Remember this password for automatic renewals?');
    perform('Exporting PFX…', async () => {
      const res = await api(`manage/${cert.id}/export`, { password, remember });
      state.notice = 'Exported ' + res.file;
    });
  };

  const replaceBtn = document.getElementById('m-replace');
  if (replaceBtn) replaceBtn.onclick = async () => {
    const file = await window.certify.chooseFile(false);
    if (!file) return;
    const password = prompt('Enter PFX password (leave blank if PEM):') || '';
    perform('Inspecting replacement…', async () => {
      const check = await api(`manage/${cert.id}/replacement`, { file, password, confirm: false });
      const ok = confirm(`Replace ${cert.domains[0]}?\nNew expiry: ${check.validUntil}\nContinue?`);
      if (!ok) return;
      await api(`manage/${cert.id}/replacement`, { file, password, confirm: true });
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
    });
    state.notice = 'Automation settings saved.';
  });

  const checkTls = document.getElementById('m-check-tls');
  if (checkTls) checkTls.onclick = () => perform('Checking live TLS…', async () => {
    await api(`manage/${cert.id}/monitor`, {});
    state.notice = 'Live TLS certificate matches.';
  });

  const deployAll = document.getElementById('m-deploy-all');
  if (deployAll) deployAll.onclick = () => perform('Deploying to all servers…', async () => {
    await api(`manage/${cert.id}/batch`, { ids: cert.destinations.map((d) => d.id) });
    state.notice = 'Deployed to all servers.';
  });

  const manageDest = document.getElementById('m-manage-dest');
  if (manageDest) manageDest.onclick = () => { state.selectedCertId = null; backdrop.classList.add('hidden'); state.page = 'deployments'; render(); };

  modal.querySelectorAll('[data-deploy-one]').forEach((b) => {
    b.onclick = () => perform('Deploying…', async () => {
      await api(`manage/${cert.id}/batch`, { ids: [b.dataset.deployOne] });
      state.notice = 'Deployment succeeded.';
    });
  });
}

/* ----------------------------------------------------- New Request */
function renderRequest(root) {
  root.innerHTML = `
    <div class="card">
      <h2>Request an ACME certificate</h2>
      <div class="field"><label>Domains (one per line)</label><textarea id="req-domains" placeholder="example.com&#10;*.example.com"></textarea></div>
      <div class="grid-2">
        <div class="field"><label>Certificate authority</label><select id="req-ca"><option value="letsencrypt">Let's Encrypt</option><option value="zerossl">ZeroSSL</option></select></div>
        <div class="field"><label>Environment</label><select id="req-env"><option value="staging">Staging (test)</option><option value="production">Production</option></select></div>
      </div>
      <div class="hint" id="req-ca-hint" style="margin-bottom:12px"></div>
      <div class="grid-2">
        <div class="field"><label>Contact email</label><input type="email" id="req-email" placeholder="admin@example.com" /></div>
        <div class="field">
          <label>DNS provider</label>
          <select id="req-provider">
            <option value="">Manual DNS-01</option>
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
      <div class="field"><label><input type="checkbox" id="req-autorenew" checked /> Enable automatic renewal (when using a DNS provider)</label></div>
      <button class="btn btn-primary" id="req-submit">Request certificate</button>
    </div>
    ${state.pendingOrder ? `
      <div class="card">
        <h3>Add these DNS TXT records</h3>
        <div class="pre">${esc(state.pendingOrder.records.map((r) => `${r.name}  TXT  ${r.value}`).join('\n'))}</div>
        <div class="flex-row" style="margin-top:10px">
          <button class="btn" id="req-check-dns">Check DNS</button>
          <button class="btn btn-primary" id="req-issue">Verify & Issue</button>
        </div>
      </div>
    ` : ''}
  `;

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
      hint.textContent = '';
    }
  };
  document.getElementById('req-ca').onchange = updateCa;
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
            <div class="list">
              ${dests.length ? dests.map((d) => {
                const h = destHealth(c, d);
                const cls = h === 'Verified live' ? 'status-green' : h === 'Failed' ? 'status-red' : h === 'Out of date' ? 'status-orange' : 'status-muted';
                return `
                  <div class="row-item">
                    <div>
                      <div class="row-title">${esc(DEST_NAMES[d.kind] || d.kind)} · ${esc([d.host, d.target].filter(Boolean).join(' · '))}</div>
                      <div class="row-sub"><span class="${cls}">${esc(h)}</span>${d.endpoint ? ` · ${esc(d.endpoint)}` : ''}${d.error ? ` — <span class="status-red">${esc(d.error)}</span>` : ''}</div>
                    </div>
                    <div class="flex-row">
                      ${d.endpoint ? `<button class="btn btn-sm" data-vone="${esc(c.id)}|${esc(d.id)}">Verify</button>` : ''}
                      <button class="btn btn-sm btn-primary" data-done="${esc(c.id)}|${esc(d.id)}">${d.error ? 'Retry' : 'Deploy'}</button>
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
  document.getElementById('dep-import').onclick = () => { state.page = 'tools'; render(); };
  root.querySelectorAll('[data-batch]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.batch);
    b.onclick = () => perform('Deploying all…', async () => { await api(`manage/${c.id}/batch`, { ids: c.destinations.map((d) => d.id) }); state.notice = 'All deployments finished.'; });
  });
  root.querySelectorAll('[data-retry]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.retry);
    b.onclick = () => perform('Retrying failed…', async () => { await api(`manage/${c.id}/batch`, { ids: c.destinations.filter((d) => d.error).map((d) => d.id) }); state.notice = 'Retry finished.'; });
  });
  root.querySelectorAll('[data-verify]').forEach((b) => {
    const c = eligible.find((x) => x.id === b.dataset.verify);
    b.onclick = () => perform('Verifying live certificates…', async () => { await api(`manage/${c.id}/batch`, { ids: c.destinations.filter((d) => d.endpoint).map((d) => d.id), verify: true }); state.notice = 'All endpoints verified.'; });
  });
  root.querySelectorAll('[data-done]').forEach((b) => {
    const [cid, did] = b.dataset.done.split('|');
    b.onclick = () => perform('Deploying…', async () => { await api(`manage/${cid}/batch`, { ids: [did] }); state.notice = 'Deployed successfully.'; });
  });
  root.querySelectorAll('[data-vone]').forEach((b) => {
    const [cid, did] = b.dataset.vone.split('|');
    b.onclick = () => perform('Verifying…', async () => { await api(`manage/${cid}/batch`, { ids: [did], verify: true }); state.notice = 'Live certificate verified.'; });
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
  const groups = {};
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
            </div>
            <div class="${destHealth(cert, dest) === 'Verified live' ? 'status-green' : dest.error ? 'status-red' : 'status-muted'}">${esc(destHealth(cert, dest))}</div>
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');
}

function openDestinationModal(certId) {
  const backdrop = document.getElementById('modal-backdrop');
  const modal = document.getElementById('modal');
  backdrop.classList.remove('hidden');

  let kind = 'winrm-iis';
  let profileId = '';

  function draw() {
    const prof = state.profiles.find((p) => p.id === profileId);
    const service = prof ? prof.kind : kind;
    modal.innerHTML = `
      <div class="flex-row" style="margin-bottom:12px">
        <h2 style="margin:0">Add deployment destination</h2>
        <div class="spacer"></div>
        <button class="btn btn-sm" id="dm-close">Cancel</button>
      </div>
      <div class="field">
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
      <div class="field"><label>Verify TLS at (optional)</label><input type="text" id="dm-endpoint" placeholder="www.example.com:443" /></div>
      <div class="flex-row" style="margin-top:12px">
        <button class="btn btn-primary" id="dm-save">Save destination</button>
        <button class="btn" id="dm-test">Test connection</button>
      </div>
    `;

    document.getElementById('dm-close').onclick = () => backdrop.classList.add('hidden');
    document.getElementById('dm-profile').onchange = (e) => { profileId = e.target.value; draw(); };
    const kEl = document.getElementById('dm-kind');
    if (kEl) kEl.onchange = (e) => { kind = e.target.value; draw(); };
    const pick = document.getElementById('dm-pick');
    if (pick) pick.onclick = async () => { const f = await window.certify.chooseFile(false); if (f) document.getElementById('dm-target').value = f; };

    const collect = () => ({
      kind: service,
      profileId,
      host: prof ? prof.host : (document.getElementById('dm-host')?.value.trim() || ''),
      target: document.getElementById('dm-target').value.trim(),
      user: document.getElementById('dm-user')?.value.trim() || '',
      password: document.getElementById('dm-pass')?.value || '',
      endpoint: document.getElementById('dm-endpoint').value.trim(),
    });

    document.getElementById('dm-save').onclick = () => perform('Saving destination…', async () => {
      await api(`manage/${certId}/destination`, collect());
      backdrop.classList.add('hidden');
      state.notice = 'Destination saved.';
    });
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
  document.getElementById('p-type').onchange = drawFields;
  drawFields();

  document.getElementById('p-add').onclick = () => perform('Saving DNS provider…', async () => {
    const values = {};
    document.querySelectorAll('[data-pf]').forEach((el) => { values[el.dataset.pf] = el.value; });
    await api('providers', { type: document.getElementById('p-type').value, name: document.getElementById('p-name').value.trim(), values });
    state.notice = 'DNS provider saved.';
  });
  root.querySelectorAll('[data-ptest]').forEach((b) => {
    b.onclick = () => {
      const domain = prompt('Enter a domain (without wildcard) to test TXT record creation:');
      if (!domain) return;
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
function renderServers(root) {
  root.innerHTML = `
    <div class="card">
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
      <button class="btn btn-primary" id="s-save">Save profile</button>
    </div>
  `;

  const toggleCreds = () => {
    const k = document.getElementById('s-kind').value;
    document.getElementById('s-creds').style.display = usesLogin(k) ? 'grid' : 'none';
  };
  document.getElementById('s-kind').onchange = toggleCreds;
  toggleCreds();

  document.getElementById('s-save').onclick = () => perform('Saving server profile…', async () => {
    await api('profiles', {
      name: document.getElementById('s-name').value.trim(),
      kind: document.getElementById('s-kind').value,
      host: document.getElementById('s-host').value.trim(),
      user: document.getElementById('s-user').value.trim(),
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
  const monthCerts = state.certificates.filter((c) => {
    if (!c.notAfter) return false;
    const d = new Date(c.notAfter);
    return d.getFullYear() === year && d.getMonth() === month;
  });

  const cells = [];
  for (let i = 0; i < firstDay; i++) cells.push('<div></div>');
  for (let day = 1; day <= daysInMonth; day++) {
    const matching = monthCerts.filter((c) => new Date(c.notAfter).getDate() === day);
    cells.push(`
      <button class="cal-cell ${state.calSelectedDay === day ? 'active' : ''}" data-day="${day}">
        <div class="cal-day">${day}</div>
        ${matching.length ? `<div class="cal-cert ${certStatus(matching[0]).cls}">${esc(matching.length === 1 ? matching[0].domains[0] : `${matching.length} expiring`)}</div>` : ''}
      </button>
    `);
  }

  const visible = state.calSelectedDay ? monthCerts.filter((c) => new Date(c.notAfter).getDate() === state.calSelectedDay) : monthCerts;
  root.innerHTML = `
    <div class="card">
      <div class="flex-row" style="margin-bottom:12px">
        <h2 style="margin:0">${esc(m.toLocaleString(undefined, { month: 'long', year: 'numeric' }))}</h2>
        <div class="spacer"></div>
        <button class="btn btn-sm" id="cal-prev">◀</button>
        <button class="btn btn-sm" id="cal-today">Today</button>
        <button class="btn btn-sm" id="cal-next">▶</button>
      </div>
      <div class="calendar-grid">
        ${['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].map((d) => `<div class="cal-head">${d}</div>`).join('')}
        ${cells.join('')}
      </div>
    </div>
    <div class="card">
      <h3>${state.calSelectedDay ? `Expiring on day ${state.calSelectedDay}` : 'Expiring this month'}</h3>
      ${visible.length ? `<div class="list">${visible.map((c) => `
        <div class="row-item clickable" data-cc="${esc(c.id)}">
          <div class="row-title">${esc(c.domains?.[0])}</div>
          <div class="row-sub">${esc(new Date(c.notAfter).toLocaleString())}</div>
        </div>
      `).join('')}</div>` : '<div class="row-sub">No certificates expire in this period.</div>'}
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
function renderTools(root) {
  root.innerHTML = `
    <div class="card">
      <h2>Inspect, Import or Convert Certificate</h2>
      <div class="grid-2">
        <div class="field">
          <label>Operation</label>
          <select id="t-action">
            <option value="inspect">Inspect PEM / PFX / DER</option>
            <option value="import">Import to Dashboard</option>
            <option value="convert">Convert format (PEM / PFX / DER)</option>
            <option value="csr">Generate CSR + Private Key</option>
            <option value="tls">Check Remote TLS Server</option>
          </select>
        </div>
        <div class="field" id="t-fmt-wrap"><label>Output format / Host</label><input type="text" id="t-extra" placeholder="pem, pfx, der or host:443" /></div>
      </div>
      <div class="field" id="t-file-wrap">
        <label>Certificate file</label>
        <div class="field-row"><input type="text" id="t-file" placeholder="C:\\certs\\certificate.pfx" /><button class="btn" id="t-pick">Browse…</button></div>
      </div>
      <div class="grid-2">
        <div class="field"><label>Private key file (optional for PEM)</label><div class="field-row"><input type="text" id="t-key" placeholder="Optional privkey.pem" /><button class="btn" id="t-pick-key">Browse…</button></div></div>
        <div class="field"><label>Password (for PFX)</label><input type="password" id="t-pass" placeholder="PFX password" /></div>
      </div>
      <button class="btn btn-primary" id="t-run">Run tool</button>
      ${state.toolOutput ? `<div class="pre" style="margin-top:12px">${esc(state.toolOutput)}</div>` : ''}
    </div>
  `;
  document.getElementById('t-pick').onclick = async () => { const f = await window.certify.chooseFile(false); if (f) document.getElementById('t-file').value = f; };
  document.getElementById('t-pick-key').onclick = async () => { const f = await window.certify.chooseFile(false); if (f) document.getElementById('t-key').value = f; };
  document.getElementById('t-run').onclick = () => perform('Running certificate tool…', async () => {
    const action = document.getElementById('t-action').value;
    const extra = document.getElementById('t-extra').value.trim();
    const res = await api('tools', {
      action,
      host: extra,
      format: extra || 'pem',
      domains: extra,
      file: document.getElementById('t-file').value.trim(),
      keyFile: document.getElementById('t-key').value.trim(),
      password: document.getElementById('t-pass').value,
    });
    state.toolOutput = JSON.stringify(res, null, 2);
    state.notice = action === 'import' ? 'Imported certificate to Dashboard.' : 'Tool finished.';
  });
}

/* --------------------------------------------------- Notifications */
function renderAlerts(root) {
  root.innerHTML = `
    <div class="card">
      <h2>Notification channels</h2>
      <div class="field"><label>Slack webhook URL</label><input type="text" id="n-slack" placeholder="https://hooks.slack.com/services/..." /></div>
      <div class="field"><label>Microsoft Teams webhook URL</label><input type="text" id="n-teams" placeholder="https://..." /></div>
      <div class="field"><label>Generic HTTPS webhook URL</label><input type="text" id="n-webhook" placeholder="https://..." /></div>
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
        <button class="btn" id="n-test">Send test</button>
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
async function init() {
  state.config = await window.certify.getConfig();
  document.getElementById('version-label').textContent = 'v' + state.config.version;
  document.getElementById('btn-refresh').onclick = () => perform('Refreshing…', async () => {});
  document.getElementById('btn-updates').onclick = () => window.certify.checkUpdates();
  await refresh();
  setInterval(() => { if (!state.busy) refresh().catch(() => {}); }, 60000);
}

init().catch((err) => {
  state.error = err.message || String(err);
  renderFeedback();
});
