/* Login page logic (including ban appeal submission). */
const form = document.getElementById('loginForm');
const errorBox = document.getElementById('error');
const appealPrompt = document.getElementById('appealPrompt');
const appealNotice = document.getElementById('appealNotice');
const openAppealBtn = document.getElementById('openAppealBtn');
const appealForm = document.getElementById('appealForm');
const appealFeedback = document.getElementById('appealFeedback');

function showError(msg) { errorBox.textContent = msg; errorBox.classList.remove('hidden'); }

function showAppealBox() {
  document.getElementById('appealUser').value = document.getElementById('username').value;
  document.getElementById('appealPass').value = document.getElementById('password').value;
  appealFeedback.className = 'hidden';
  appealForm.classList.remove('hidden');
  document.getElementById('appealMsg').focus();
}

function showBanAppealState(data) {
  appealPrompt.classList.remove('hidden');
  if (data && data.appealStatus === 'PENDING') {
    appealNotice.textContent = 'Your ban appeal is currently pending administrator review.';
    openAppealBtn.classList.add('hidden');
  } else {
    if (data && data.appealStatus === 'REJECTED') {
      const notes = data.appealAdminNotes ? ` (${data.appealAdminNotes})` : '';
      appealNotice.textContent = 'Your previous appeal was rejected' + notes + '. You may submit a new appeal.';
    } else {
      appealNotice.textContent = 'Think this ban was a mistake? You can submit an appeal for review.';
    }
    openAppealBtn.classList.remove('hidden');
  }
}

// A message may be passed by other pages (e.g. "session terminated by the security system" or auto-ban).
const msg = new URLSearchParams(location.search).get('msg');
if (msg) {
  showError(msg);
  if (msg.toLowerCase().includes('banned')) showBanAppealState(null);
}

// "Quick fill" chips
document.querySelectorAll('[data-fill]').forEach(btn => btn.addEventListener('click', () => {
  const [u, p] = btn.dataset.fill.split('|');
  document.getElementById('username').value = u;
  document.getElementById('password').value = p;
}));

openAppealBtn.addEventListener('click', showAppealBox);
document.getElementById('appealLink').addEventListener('click', (e) => {
  e.preventDefault();
  showAppealBox();
});
document.getElementById('appealCancelBtn').addEventListener('click', () => {
  appealForm.classList.add('hidden');
});

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  errorBox.classList.add('hidden');
  appealPrompt.classList.add('hidden');
  const btn = document.getElementById('submitBtn');
  btn.disabled = true;
  try {
    // The server checks the password AND analyses the behaviour of this login.
    const user = await api('/api/auth/login', {
      method: 'POST',
      body: {
        username: document.getElementById('username').value,
        password: document.getElementById('password').value,
        demoIp: document.getElementById('demoIp').value,
        demoDevice: document.getElementById('demoDevice').value
      }
    });
    window.location.href = user.role === 'ADMIN' ? '/admin.html' : '/portal.html';
  } catch (err) {
    if (err.message !== 'unauthorised') showError(err.message);
    if (err.data && err.data.banned) showBanAppealState(err.data);
  } finally {
    btn.disabled = false;
  }
});

appealForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  appealFeedback.className = 'hidden';
  const btn = document.getElementById('appealSubmitBtn');
  btn.disabled = true;
  try {
    const r = await api('/api/auth/appeal', {
      method: 'POST',
      body: {
        username: document.getElementById('appealUser').value,
        password: document.getElementById('appealPass').value,
        message: document.getElementById('appealMsg').value
      }
    });
    appealFeedback.textContent = r.message;
    appealFeedback.className = 'success';
    document.getElementById('appealMsg').value = '';
    showBanAppealState({ appealStatus: 'PENDING' });
  } catch (err) {
    if (err.message !== 'unauthorised') {
      appealFeedback.textContent = err.message;
      appealFeedback.className = 'error';
    }
  } finally {
    btn.disabled = false;
  }
});
