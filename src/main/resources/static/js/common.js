/* Helpers shared by all pages. */

/** Escape text before putting it in innerHTML (usernames, devices etc. come from users = untrusted). */
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/** Calls a JSON API. On 401 (not logged in / session terminated) goes back to the login page. */
async function api(path, options = {}) {
  const opts = { credentials: 'same-origin', ...options };
  if (opts.body && typeof opts.body !== 'string') {
    opts.body = JSON.stringify(opts.body);
    opts.headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty body */ }

  if (res.status === 401 && !path.startsWith('/api/auth/login')) {
    const msg = encodeURIComponent((data && data.error) || 'Please sign in');
    window.location.href = '/index.html?msg=' + msg;
    throw new Error('unauthorised');
  }
  if (!res.ok) {
    const err = new Error((data && data.error) || ('Request failed (' + res.status + ')'));
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

async function logout() {
  try { await api('/api/auth/logout', { method: 'POST' }); } catch (e) { /* ignore */ }
  window.location.href = '/index.html';
}

function fmtTime(t) {
  if (!t) return '';
  const d = new Date(t);
  return isNaN(d) ? esc(t) : d.toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' });
}

function sevBadge(s) { return s ? `<span class="badge sev-${esc(s)}">${esc(s)}</span>` : '<span class="muted">-</span>'; }
function statusBadge(s) { return `<span class="badge st-${esc(s)}">${esc(String(s).replace('_', ' '))}</span>`; }

function toast(msg, bad = false) {
  let area = document.querySelector('.toast-area');
  if (!area) { area = document.createElement('div'); area.className = 'toast-area'; document.body.appendChild(area); }
  const el = document.createElement('div');
  el.className = 'toast' + (bad ? ' bad' : '');
  el.textContent = msg;
  area.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}
