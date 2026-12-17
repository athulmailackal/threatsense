/* Employee portal: list files and send monitored file actions to the server. */
let files = [];

function fmtSize(kb) { return kb >= 1024 ? (kb / 1024).toFixed(1) + ' MB' : kb + ' KB'; }

/** Show a blocked message and go back to the login page (the server terminated the session). */
function handleTerminated(err) {
  if (err.status === 403 && err.data && err.data.terminated) {
    window.location.href = '/index.html?msg=' + encodeURIComponent(err.message);
    return true;
  }
  return false;
}

async function load() {
  const me = await api('/api/auth/me');
  document.getElementById('who').textContent = me.fullName + ' (' + me.department + ')';
  files = await api('/api/portal/files');
  renderFiles();
  loadActivity();
}

function renderFiles() {
  document.getElementById('files').innerHTML = files.map(f => `
    <tr>
      <td><input type="checkbox" class="pick" value="${f.id}"></td>
      <td>${esc(f.name)} ${f.sensitive ? '<span class="badge bad">sensitive</span>' : ''}</td>
      <td>${esc(f.department)}</td>
      <td>${fmtSize(f.sizeKb)}</td>
      <td class="row">
        <button class="small" data-id="${f.id}" data-act="view">View</button>
        <button class="small" data-id="${f.id}" data-act="download">Download</button>
        <button class="small" data-id="${f.id}" data-act="upload">Upload</button>
        <button class="small danger" data-id="${f.id}" data-act="delete">Delete</button>
      </td>
    </tr>`).join('');
}

async function loadActivity() {
  const rows = await api('/api/portal/activity');
  document.getElementById('activity').innerHTML = rows.length
    ? rows.map(a => `<tr><td>${fmtTime(a.timestamp)}</td><td>${esc(a.type.replace('FILE_', ''))}</td><td>${esc(a.resourceName)}</td></tr>`).join('')
    : '<tr><td colspan="3" class="muted">No activity yet</td></tr>';
}

/** Send one action to the server (it will be analysed for suspicious behaviour). */
async function act(id, action) {
  try {
    const r = await api(`/api/portal/files/${id}/${action}`, { method: 'POST' });
    toast(r.message);
    return true;
  } catch (err) {
    if (err.message === 'unauthorised') return false;
    if (handleTerminated(err)) return false;
    toast(err.message, true);
    return false;
  }
}

// One click handler for all per-row buttons (event delegation)
document.getElementById('files').addEventListener('click', async (e) => {
  const b = e.target.closest('button[data-act]');
  if (!b) return;
  if (b.dataset.act === 'delete' && !confirm('Delete this file?')) return;
  await act(b.dataset.id, b.dataset.act);
  loadActivity();
});

// "Download selected": downloads the ticked files one after another.
document.getElementById('bulkBtn').addEventListener('click', async () => {
  const ids = [...document.querySelectorAll('.pick:checked')].map(c => c.value);
  if (!ids.length) { toast('Tick some files first'); return; }
  const info = document.getElementById('bulkInfo');
  for (let i = 0; i < ids.length; i++) {
    info.textContent = `Downloading ${i + 1} / ${ids.length} ...`;
    if (!(await act(ids[i], 'download'))) break; // stop if blocked
  }
  info.textContent = '';
  loadActivity();
});

load().catch(() => { /* redirect already handled in api() */ });
