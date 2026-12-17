/* Admin dashboard logic. Sections: tabs, overview+charts, incidents, users, activity, simulation, reports. */

const SEV_COLORS = { LOW: '#38bdf8', MEDIUM: '#fbbf24', HIGH: '#fb923c', CRITICAL: '#f43f5e' };
const charts = {};          // Chart.js instances by canvas id (so they can be destroyed before redrawing)
let currentTab = 'overview';
let lastUnread = null;
let lastPendingAppeals = null;
let usersCache = {};
let appealsCache = {};

// ============================================================ tabs
document.getElementById('nav').addEventListener('click', (e) => {
  const b = e.target.closest('button[data-tab]');
  if (b) showTab(b.dataset.tab);
});
document.getElementById('bell').addEventListener('click', () => showTab('incidents'));

function showTab(tab) {
  currentTab = tab;
  document.querySelectorAll('.content > section').forEach(s => s.classList.add('hidden'));
  document.getElementById('tab-' + tab).classList.remove('hidden');
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
  refreshCurrent();
}

function refreshCurrent() {
  const loaders = { overview: loadOverview, incidents: loadAlerts, users: loadUsers, appeals: loadAppeals,
                    activity: loadFeed, simulation: loadSimulation, reports: () => {} };
  (loaders[currentTab] || (() => {}))();
}

// ============================================================ notifications (bell)
/** Polls unread-alert and pending-appeal counters every 5 seconds and shows a toast on updates. */
async function pollUnread() {
  try {
    const { unread, pendingAppeals = 0 } = await api('/api/admin/alerts/unread-count');
    const badge = document.getElementById('bellCount');
    badge.textContent = unread;
    badge.classList.toggle('hidden', unread === 0);

    const aBadge = document.getElementById('appealsBadge');
    aBadge.textContent = pendingAppeals;
    aBadge.classList.toggle('hidden', pendingAppeals === 0);

    let changed = false;
    if (lastUnread !== null && unread > lastUnread) {
      toast(`${unread - lastUnread} new security alert(s)`, true);
      changed = true;
    }
    if (lastPendingAppeals !== null && pendingAppeals > lastPendingAppeals) {
      toast(`${pendingAppeals - lastPendingAppeals} new ban appeal(s)`, true);
      changed = true;
    }
    if (changed) refreshCurrent();
    lastUnread = unread;
    lastPendingAppeals = pendingAppeals;
  } catch (e) { /* redirected to login if the session ended */ }
}

// ============================================================ overview
async function loadOverview() {
  const [s, c, alerts] = await Promise.all([
    api('/api/admin/summary'), api('/api/admin/charts'), api('/api/admin/alerts')]);

  const kpi = (n, l, cls = '') => `<div class="kpi ${cls}"><div class="n">${n}</div><div class="l">${l}</div></div>`;
  document.getElementById('kpis').innerHTML =
    kpi(s.employees, 'Accounts') + kpi(s.logins24h, 'Logins (24h)') + kpi(s.failedLogins24h, 'Failed logins (24h)') +
    kpi(s.openIncidents, 'Open incidents', s.openIncidents ? 'alertk' : '') +
    kpi(s.criticalOpen + s.highOpen, 'Critical / High open', (s.criticalOpen + s.highOpen) ? 'alertk' : '') +
    kpi(s.lockedAccounts, 'Locked accounts') +
    kpi(s.bannedAccounts, 'Banned accounts', s.bannedAccounts ? 'alertk' : '') +
    kpi(s.pendingAppeals, 'Pending appeals', s.pendingAppeals ? 'alertk' : '') +
    kpi(s.modelReady ? 'Active' : 'Not trained', 'ML model');

  const sevLabels = Object.keys(c.severity);
  draw('chSeverity', 'doughnut', {
    labels: sevLabels,
    datasets: [{ data: sevLabels.map(k => c.severity[k]), backgroundColor: sevLabels.map(k => SEV_COLORS[k]), borderWidth: 0 }]
  }, { plugins: { legend: { position: 'right' } } });

  draw('chDays', 'bar', {
    labels: c.alertDays.map(d => d.slice(5)),
    datasets: Object.keys(c.alertsPerDay).map(k => ({ label: k, data: c.alertsPerDay[k], backgroundColor: SEV_COLORS[k] }))
  }, { scales: { x: { stacked: true }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } } });

  draw('chHours', 'line', {
    labels: [...Array(24).keys()].map(h => h + 'h'),
    datasets: [
      { label: 'Successful', data: c.loginsOk, borderColor: '#2dd4bf', tension: .3 },
      { label: 'Failed', data: c.loginsFailed, borderColor: '#f43f5e', tension: .3 }]
  }, { scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } });

  draw('chTypes', 'bar', {
    labels: Object.keys(c.activityTypes).map(k => k.replace('FILE_', '')),
    datasets: [{ data: Object.values(c.activityTypes), backgroundColor: '#2dd4bf' }]
  }, { plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } });

  draw('chUsers', 'bar', {
    labels: Object.keys(c.topRiskyUsers),
    datasets: [{ data: Object.values(c.topRiskyUsers), backgroundColor: '#fb923c' }]
  }, { indexAxis: 'y', plugins: { legend: { display: false } }, scales: { x: { min: 0, max: 100 } } });

  document.getElementById('latest').innerHTML = alerts.slice(0, 6).map(a => `
    <tr class="click" onclick="openAlert(${a.id})"><td>${esc(a.username)}<br><span class="muted">${esc(a.eventType)}</span></td>
    <td>${sevBadge(a.severity)}</td><td class="score">${a.riskScore}</td></tr>`).join('')
    || '<tr><td class="muted">No alerts yet - try the Simulation tab</td></tr>';
}

/** (Re)draw a Chart.js chart. Dark-theme colours are applied through Chart.defaults. */
function draw(id, type, data, options = {}) {
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(document.getElementById(id), {
    type, data,
    options: { responsive: true, maintainAspectRatio: false, animation: false, ...options }
  });
}
if (window.Chart) {
  Chart.defaults.color = '#8fa1bd';
  Chart.defaults.borderColor = '#24334f';
}

// ============================================================ incidents
document.getElementById('fStatus').addEventListener('change', loadAlerts);
document.getElementById('fSeverity').addEventListener('change', loadAlerts);
document.getElementById('ackAll').addEventListener('click', async () => {
  await api('/api/admin/alerts/ack-all', { method: 'POST' });
  loadAlerts(); pollUnread();
});

async function loadAlerts() {
  const q = new URLSearchParams({ status: val('fStatus'), severity: val('fSeverity') });
  const rows = await api('/api/admin/alerts?' + q);
  document.getElementById('alerts').innerHTML = rows.map(a => `
    <tr class="click ${a.acknowledged ? '' : 'unread'}" onclick="openAlert(${a.id})">
      <td>${fmtTime(a.createdAt)}</td>
      <td>${esc(a.username)}</td>
      <td>${esc(a.eventType)}</td>
      <td class="score">${a.riskScore}</td>
      <td>${sevBadge(a.severity)}</td>
      <td><span class="badge act">${esc(a.responseAction)}</span></td>
      <td>${statusBadge(a.status)}</td></tr>`).join('')
    || '<tr><td colspan="7" class="muted">No incidents match the filter</td></tr>';
}

/** Incident detail dialog: explanation of the score + status / notes editing. */
async function openAlert(id) {
  const [all, users] = await Promise.all([api('/api/admin/alerts'), api('/api/admin/users')]);
  cacheUsers(users);
  const a = all.find(x => x.id === id);
  if (!a) return;
  const user = usersCache[a.employeeId];
  api(`/api/admin/alerts/${id}/ack`, { method: 'POST' }).then(pollUnread);

  const statuses = ['OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'];
  showModal(`
    <div class="head">
      <div><h2>Incident #${a.id} ${sevBadge(a.severity)}</h2>
        <div class="muted">${fmtTime(a.createdAt)} &middot; ${esc(a.fullName)} (${esc(a.username)})</div></div>
      <button class="small" onclick="closeModal()">Close</button>
    </div>
    <dl class="kv" style="margin-top:.75rem">
      <dt>Event</dt><dd>${esc(a.description)}</dd>
      <dt>Risk score</dt><dd><b>${a.riskScore}</b> / 100 &nbsp; <span class="muted">(rules ${a.ruleScore}, Isolation Forest raw ${a.mlScore})</span></dd>
      <dt>Automated response</dt><dd><span class="badge act">${esc(a.responseAction)}</span></dd>
    </dl>
    <h3 style="margin-top:1rem">Why was this flagged?</h3>
    <div class="reasons mono">${esc(a.reasons)}</div>
    <label for="mStatus">Status</label>
    <select id="mStatus">${statuses.map(s => `<option ${s === a.status ? 'selected' : ''}>${s}</option>`).join('')}</select>
    <label for="mNotes">Investigation notes</label>
    <textarea id="mNotes" rows="3">${esc(a.adminNotes || '')}</textarea>
    <div class="row" style="margin-top:.9rem">
      <button class="primary" onclick="saveAlert(${a.id})">Save</button>
      ${a.employeeId != null ? `<button onclick="saveAlertAndUnlock(${a.id}, ${a.employeeId})" title="Mark as false positive and unlock the account">False positive + unlock user</button>` : ''}
      ${user && user.role !== 'ADMIN' && !user.banned ? `<button class="danger" onclick="openBanModal(${a.employeeId})">Ban user</button>` : ''}
    </div>`);
}

async function saveAlert(id) {
  await api('/api/admin/alerts/' + id, { method: 'PUT', body: { status: val('mStatus'), notes: val('mNotes') } });
  closeModal(); toast('Incident updated'); refreshCurrent(); pollUnread();
}

async function saveAlertAndUnlock(id, userId) {
  await api('/api/admin/alerts/' + id, { method: 'PUT', body: { status: 'FALSE_POSITIVE', notes: val('mNotes') } });
  await api(`/api/admin/users/${userId}/unlock`, { method: 'POST' });
  closeModal(); toast('Marked as false positive, account unlocked'); refreshCurrent();
}

// ============================================================ users
function cacheUsers(users) {
  usersCache = {};
  users.forEach(u => { usersCache[u.id] = u; });
}

function accountStatusBadge(u) {
  if (u.banned) {
    const reason = u.banReason ? `<div class="muted" style="font-size:12px">${esc(u.banReason)}</div>` : '';
    return `<span class="badge sev-CRITICAL">BANNED</span>${reason}`;
  }
  if (u.locked) {
    return `<span class="badge bad">LOCKED until ${new Date(u.lockedUntil).toLocaleTimeString()}</span>`;
  }
  return '<span class="badge st-RESOLVED">Active</span>';
}

async function loadUsers() {
  const users = await api('/api/admin/users');
  cacheUsers(users);
  document.getElementById('users').innerHTML = users.map(u => `
    <tr><td>${esc(u.fullName)}<br><span class="muted">${esc(u.username)}</span></td>
      <td>${esc(u.department)}</td><td>${esc(u.role)}</td><td>${u.alerts}</td><td class="score">${u.maxRisk}</td>
      <td>${accountStatusBadge(u)}</td>
      <td class="row">
        <button class="small" onclick="openProfile(${u.id})">Behaviour profile</button>
        ${u.locked && !u.banned ? `<button class="small primary" onclick="unlockUser(${u.id})">Unlock</button>` : ''}
        ${u.role !== 'ADMIN' ? (u.banned
          ? `<button class="small primary" onclick="unbanUser(${u.id})">Unban</button>`
          : `<button class="small danger" onclick="openBanModal(${u.id})">Ban</button>`) : ''}
      </td></tr>`).join('');
}

async function unlockUser(id) {
  await api(`/api/admin/users/${id}/unlock`, { method: 'POST' });
  toast('Account unlocked'); loadUsers();
}

async function openBanModal(id) {
  if (!usersCache[id]) cacheUsers(await api('/api/admin/users'));
  const u = usersCache[id];
  if (!u) return;
  showModal(`
    <div class="head">
      <div><h2>Ban user: ${esc(u.fullName)}</h2>
        <div class="muted">${esc(u.username)} &middot; ${esc(u.department)}</div></div>
      <button class="small" onclick="closeModal()">Close</button>
    </div>
    <p class="muted" style="margin-top:.75rem">Banning this account will immediately terminate any active sessions and block future logins until an administrator unbans it.</p>
    <label for="banReason">Reason (optional)</label>
    <input id="banReason" type="text" maxlength="200" placeholder="e.g. Confirmed insider threat / policy violation">
    <div class="row" style="margin-top:.9rem">
      <button class="danger" onclick="confirmBan(${u.id})">Confirm ban</button>
      <button onclick="closeModal()">Cancel</button>
    </div>`);
}

async function confirmBan(id) {
  try {
    await api(`/api/admin/users/${id}/ban`, { method: 'POST', body: { reason: val('banReason') } });
    closeModal();
    toast('User banned');
    refreshCurrent();
  } catch (err) {
    if (err.message !== 'unauthorised') toast(err.message, true);
  }
}

async function unbanUser(id) {
  try {
    await api(`/api/admin/users/${id}/unban`, { method: 'POST' });
    toast('User unbanned');
    refreshCurrent();
  } catch (err) {
    if (err.message !== 'unauthorised') toast(err.message, true);
  }
}

// ============================================================ ban appeals
document.getElementById('fAppealStatus').addEventListener('change', loadAppeals);

async function loadAppeals() {
  const q = new URLSearchParams({ status: val('fAppealStatus') });
  const rows = await api('/api/admin/appeals?' + q);
  appealsCache = {};
  rows.forEach(a => { appealsCache[a.id] = a; });
  document.getElementById('appeals').innerHTML = rows.map(a => `
    <tr>
      <td>${fmtTime(a.createdAt)}</td>
      <td>${esc(a.fullName)}<br><span class="muted">${esc(a.username)} &middot; ${esc(a.department)}</span></td>
      <td>${a.banReason ? esc(a.banReason) : '<span class="muted">-</span>'}</td>
      <td style="max-width:300px;white-space:pre-wrap">${esc(a.message)}</td>
      <td>${statusBadge(a.status)}</td>
      <td>${a.reviewedBy ? `${esc(a.reviewedBy)}<div class="muted">${fmtTime(a.reviewedAt)}</div>${a.adminNotes ? `<div class="muted">${esc(a.adminNotes)}</div>` : ''}` : '<span class="muted">Awaiting review</span>'}</td>
      <td class="row">
        ${a.status === 'PENDING' ? `<button class="small primary" onclick="openAppeal(${a.id})">Review</button>` : ''}
      </td>
    </tr>`).join('')
    || '<tr><td colspan="7" class="muted">No ban appeals match the filter</td></tr>';
}

function openAppeal(id) {
  const a = appealsCache[id];
  if (!a) return;
  showModal(`
    <div class="head">
      <div><h2>Ban appeal #${a.id} ${statusBadge(a.status)}</h2>
        <div class="muted">${fmtTime(a.createdAt)} &middot; ${esc(a.fullName)} (${esc(a.username)})</div></div>
      <button class="small" onclick="closeModal()">Close</button>
    </div>
    <dl class="kv" style="margin-top:.75rem">
      <dt>Department</dt><dd>${esc(a.department)}</dd>
      <dt>Ban reason</dt><dd>${a.banReason ? esc(a.banReason) : '<span class="muted">None recorded</span>'}</dd>
    </dl>
    <h3 style="margin-top:1rem">User's appeal</h3>
    <div class="reasons">${esc(a.message)}</div>
    <label for="appealNotes">Administrator notes (optional)</label>
    <textarea id="appealNotes" rows="3" maxlength="1000" placeholder="Reason for approving or rejecting this appeal..."></textarea>
    <div class="row" style="margin-top:.9rem">
      <button class="primary" onclick="decideAppeal(${a.id}, 'approve')">Approve &amp; unban</button>
      <button class="danger" onclick="decideAppeal(${a.id}, 'reject')">Reject appeal</button>
      <button onclick="closeModal()">Cancel</button>
    </div>`);
}

async function decideAppeal(id, decision) {
  try {
    await api(`/api/admin/appeals/${id}/${decision}`, { method: 'POST', body: { notes: val('appealNotes') } });
    closeModal();
    toast(decision === 'approve' ? 'Appeal approved and user unbanned' : 'Appeal rejected');
    loadAppeals();
    pollUnread();
  } catch (err) {
    if (err.message !== 'unauthorised') toast(err.message, true);
  }
}

/** Shows what the User Behaviour Analytics module has learned about one employee. */
async function openProfile(id) {
  const p = await api(`/api/admin/users/${id}/profile`);
  const list = (arr) => arr.length ? arr.map(x => `<span class="badge act">${esc(x)}</span>`).join(' ') : '<span class="muted">none</span>';
  showModal(`
    <div class="head"><div><h2>Behaviour profile: ${esc(p.fullName)}</h2>
      <div class="muted">Learned from the last 30 days of trusted (low-risk) activity</div></div>
      <button class="small" onclick="closeModal()">Close</button></div>
    <dl class="kv" style="margin-top:.75rem">
      <dt>Usual login time</dt><dd>${esc(p.usualLoginHour)} (&plusmn; ${p.loginHourSpread} h)</dd>
      <dt>Known IP addresses</dt><dd>${list(p.knownIps)}</dd>
      <dt>Known devices</dt><dd>${list(p.knownDevices)}</dd>
      <dt>Avg downloads / day</dt><dd>${p.avgDownloadsPerDay}</dd>
      <dt>Trusted events</dt><dd>${p.trustedLogins} logins, ${p.trustedActivities} file actions</dd>
    </dl>
    <h3 style="margin-top:1rem">Recent alerts</h3>
    ${p.recentAlerts.length ? p.recentAlerts.map(a =>
      `<div>${sevBadge(a.severity)} ${esc(a.eventType)} &middot; risk ${a.riskScore} <span class="muted">${fmtTime(a.createdAt)}</span></div>`).join('')
      : '<div class="muted">No alerts</div>'}
    <h3 style="margin-top:1rem">Recent file activity</h3>
    ${p.recentActivity.length ? p.recentActivity.map(a =>
      `<div class="mono">${fmtTime(a.timestamp)} ${esc(a.type)} ${esc(a.resourceName)} (risk ${a.riskScore})</div>`).join('')
      : '<div class="muted">No activity</div>'}`);
}

// ============================================================ activity monitor
async function loadFeed() {
  const rows = await api('/api/admin/activity');
  document.getElementById('feed').innerHTML = rows.map(r => `
    <tr><td>${fmtTime(r.time)}</td><td>${esc(r.user)}</td>
    <td>${r.type === 'LOGIN_FAILED' ? '<span class="badge bad">LOGIN FAILED</span>' : esc(r.type.replace('_', ' '))}</td>
    <td>${esc(r.detail)}</td><td class="mono">${esc(r.ip)}</td><td>${esc(r.device)}</td>
    <td class="score" style="color:${r.risk >= 60 ? '#f43f5e' : r.risk >= 30 ? '#fbbf24' : 'inherit'}">${r.risk}</td></tr>`).join('');
}

// ============================================================ simulation & ML model
const SCENARIOS = [
  ['NORMAL', 'Normal behaviour', 'Usual time, device and IP, a few everyday files. Expect NO alert.'],
  ['BRUTE_FORCE', 'Brute-force login', '6 wrong passwords from an unknown IP within 30 seconds.'],
  ['NIGHT_LOGIN', 'Night login, new device', 'Correct password at ~3 AM from a never-seen device.'],
  ['MASS_DOWNLOAD', 'Insider data theft', 'Normal login, then 40 sensitive files downloaded in 2 minutes.'],
  ['COMPROMISED_ACCOUNT', 'Compromised account', 'Password guessed, night login from a new IP, then data theft.']
];

async function loadSimulation() {
  const users = (await api('/api/admin/users')).filter(u => u.role === 'EMPLOYEE');
  const sel = document.getElementById('simUser');
  const keep = sel.value;
  sel.innerHTML = users.map(u => `<option value="${esc(u.username)}">${esc(u.fullName)} (${esc(u.username)})${u.banned ? ' - BANNED' : u.locked ? ' - LOCKED' : ''}</option>`).join('');
  if (keep) sel.value = keep;

  document.getElementById('scenarios').innerHTML = SCENARIOS.map(s => `
    <div class="scenario"><div><b>${s[1]}</b><div class="muted">${s[2]}</div></div>
    <button class="small primary" data-sc="${s[0]}">Run</button></div>`).join('');
  loadModel();
}

document.getElementById('scenarios').addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-sc]');
  if (!b) return;
  b.disabled = true;
  try {
    const r = await api('/api/admin/simulate', { method: 'POST', body: { scenario: b.dataset.sc, username: val('simUser') } });
    showSimulation(r);
    pollUnread();
    loadSimulation();   // refresh the user list (the account may now be locked)
  } catch (err) {
    if (err.message !== 'unauthorised') toast(err.message, true);
  } finally { b.disabled = false; }
});

function showSimulation(r) {
  const card = document.getElementById('simResultCard');
  card.classList.remove('hidden');
  if (r.error) {
    document.getElementById('simSummary').textContent = r.error;
    document.getElementById('simSteps').innerHTML = '';
    return;
  }
  document.getElementById('simSummary').textContent =
    `Scenario ${r.scenario} on ${r.user}` + (r.stoppedByResponse ? ' - stopped by the automated response.' : ' - completed.');
  document.getElementById('simSteps').innerHTML = r.steps.map(s => `
    <tr><td class="mono">${new Date(s.time).toLocaleTimeString()}</td>
    <td>${esc(s.action)}<div class="muted mono">${esc(s.ip || '')} ${esc(s.device || '')}</div></td>
    <td class="score">${s.risk}</td><td>${sevBadge(s.severity)}</td>
    <td>${s.response ? `<span class="badge act">${esc(s.response)}</span>` : '<span class="muted">-</span>'}</td></tr>`).join('');
  card.scrollIntoView({ behavior: 'smooth' });
}

async function loadModel() {
  const m = await api('/api/admin/model');
  document.getElementById('modelInfo').innerHTML = `
    <dt>Algorithm</dt><dd>${esc(m.algorithm)}</dd>
    <dt>Status</dt><dd>${m.trained ? '<span class="badge st-RESOLVED">Trained</span>' : '<span class="badge bad">Not trained</span>'}</dd>
    <dt>Training events</dt><dd>${m.trainedOnEvents}</dd>
    <dt>Trained at</dt><dd>${m.trainedAt ? fmtTime(m.trainedAt) : '-'}</dd>
    <dt>Normal-score ceiling</dt><dd>${m.baselineScore}</dd>
    <dt>Features</dt><dd class="mono">${m.features.map(esc).join(', ')}</dd>`;
}

document.getElementById('retrain').addEventListener('click', async () => {
  const m = await api('/api/admin/model/retrain', { method: 'POST' });
  toast(m.retrained ? 'Model retrained' : 'Not enough data to train', !m.retrained);
  loadModel();
});

// ============================================================ reports
document.getElementById('csvBtn').addEventListener('click', () => {
  const q = new URLSearchParams({ status: val('rStatus'), severity: val('rSeverity') });
  window.location.href = '/api/admin/reports/alerts.csv?' + q;   // browser downloads the file
});

document.getElementById('printBtn').addEventListener('click', async () => {
  const r = await api('/api/admin/reports/summary');
  const s = r.summary;
  document.getElementById('printArea').innerHTML = `
    <h1>ThreatSense Security Report</h1>
    <p>Generated: ${fmtTime(r.generatedAt)}</p>
    <h2>Summary</h2>
    <ul>
      <li>Accounts monitored: ${s.employees}</li>
      <li>Logins (24h): ${s.logins24h}, failed: ${s.failedLogins24h}</li>
      <li>Total alerts: ${s.totalAlerts}, open: ${s.openIncidents}, under investigation: ${s.investigating}</li>
      <li>Critical / High open: ${s.criticalOpen} / ${s.highOpen}; locked accounts: ${s.lockedAccounts}; banned accounts: ${s.bannedAccounts}</li>
      <li>Alerts by severity: ${Object.entries(r.charts.severity).map(([k, v]) => k + ' ' + v).join(', ')}</li>
      <li>ML model: ${esc(r.model.algorithm)}, trained on ${r.model.trainedOnEvents} events</li>
    </ul>
    <h2>Top incidents by risk</h2>
    <table><thead><tr><th>Time</th><th>User</th><th>Event</th><th>Risk</th><th>Severity</th><th>Response</th><th>Status</th></tr></thead><tbody>
    ${r.topIncidents.map(a => `<tr><td>${fmtTime(a.createdAt)}</td><td>${esc(a.username)}</td><td>${esc(a.eventType)}</td>
      <td>${a.riskScore}</td><td><span class="badge">${esc(a.severity)}</span></td><td>${esc(a.responseAction)}</td><td>${esc(a.status)}</td></tr>`).join('')}
    </tbody></table>`;
  window.print();
});

// ============================================================ modal + helpers
function showModal(html) {
  document.getElementById('modal').innerHTML = html;
  document.getElementById('modalBg').classList.remove('hidden');
}
function closeModal() { document.getElementById('modalBg').classList.add('hidden'); }
document.getElementById('modalBg').addEventListener('click', (e) => { if (e.target.id === 'modalBg') closeModal(); });
function val(id) { return document.getElementById(id).value; }

// ============================================================ start-up
(async function init() {
  const me = await api('/api/auth/me');
  if (me.role !== 'ADMIN') { window.location.href = '/portal.html'; return; }
  document.getElementById('who').textContent = me.fullName;
  showTab('overview');
  pollUnread();
  setInterval(pollUnread, 5000);
  setInterval(() => { if (['overview', 'activity'].includes(currentTab)) refreshCurrent(); }, 15000);
})().catch(() => { /* api() already redirected to the login page */ });
