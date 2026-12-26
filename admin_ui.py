"""Self-contained dark-mode Admin Dashboard HTML served at GET /admin."""

ADMIN_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>cashapp ++ Admin — Access Keys &amp; Lookup History</title>
<style>
  :root {
    --bg: #000000;
    --surface: #121214;
    --surface-2: #1c1c1e;
    --border: #2a2a2d;
    --text: #ffffff;
    --muted: #8e8e93;
    --green: #00e013;
    --green-dim: rgba(0, 224, 19, 0.14);
    --amber: #f59e0b;
    --amber-dim: rgba(245, 158, 11, 0.15);
    --red: #ff453a;
    --red-dim: rgba(255, 69, 58, 0.16);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1080px; margin: 0 auto; padding: 28px 20px 64px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    gap: 16px; flex-wrap: wrap; margin-bottom: 24px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .lock-badge {
    width: 44px; height: 44px; border-radius: 50%; background: var(--surface-2);
    display: grid; place-items: center; border: 1px solid var(--border);
  }
  h1 { margin: 0; font-size: 22px; font-weight: 800; letter-spacing: -0.3px; }
  .sub { color: var(--muted); font-size: 13px; margin-top: 2px; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 6px 12px;
    border-radius: 999px; font-size: 12px; font-weight: 600;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--muted);
  }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green); }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 18px; padding: 20px; margin-bottom: 20px;
  }
  .card h2 { margin: 0 0 14px; font-size: 16px; font-weight: 700; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
  input, select {
    width: 100%; background: var(--surface-2); color: var(--text);
    border: 1px solid var(--border); border-radius: 12px; padding: 11px 13px;
    font-size: 14px; outline: none;
  }
  input:focus, select:focus { border-color: var(--green); }
  button {
    border: 0; border-radius: 999px; padding: 10px 18px; font-size: 14px;
    font-weight: 700; cursor: pointer; transition: opacity 0.15s;
  }
  button:hover { opacity: 0.88; }
  .btn-primary { background: var(--green); color: #000; }
  .btn-ghost { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
  .btn-sm { padding: 6px 11px; font-size: 12px; border-radius: 10px; }
  .btn-danger { background: var(--red-dim); color: var(--red); }
  .btn-warn { background: var(--amber-dim); color: var(--amber); }
  .btn-ok { background: var(--green-dim); color: var(--green); }
  .row-actions { display: flex; gap: 6px; flex-wrap: wrap; }
  .secret-banner {
    background: var(--green-dim); border: 1px solid var(--green); border-radius: 14px;
    padding: 14px 16px; margin-top: 14px; display: none; align-items: center;
    justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }
  .secret-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; font-weight: 800; color: var(--green); }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; }
  .tab { background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }
  .tab.active { background: var(--text); color: #000; border-color: var(--text); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 11px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 700; text-transform: uppercase;
  }
  .b-active { background: var(--green-dim); color: var(--green); }
  .b-inactive, .b-disabled { background: var(--amber-dim); color: var(--amber); }
  .b-revoked, .b-expired, .b-banned { background: var(--red-dim); color: var(--red); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .err { color: var(--red); font-size: 13px; margin-top: 10px; }
  .avatar { width: 28px; height: 28px; border-radius: 50%; object-fit: cover; background: var(--surface-2); vertical-align: middle; margin-right: 8px; }
  .login-box { max-width: 400px; margin: 72px auto; text-align: center; }
  .hidden { display: none !important; }
  .table-wrap { overflow-x: auto; }
</style>
</head>
<body>
<div class="wrap">
  <div id="loginView" class="card login-box">
    <div class="lock-badge" style="margin: 0 auto 14px;">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <rect x="4" y="11" width="16" height="10" rx="2"></rect>
        <path d="M8 11V7a4 4 0 0 1 8 0v4"></path>
      </svg>
    </div>
    <h1>cashapp ++ Admin</h1>
    <p class="sub" style="margin-bottom:18px;">Enter your ADMIN_SECRET to manage Access Keys</p>
    <input id="secretInput" type="password" placeholder="Admin secret" />
    <button class="btn-primary" style="width:100%;margin-top:12px;" onclick="signIn()">Sign In</button>
    <div id="loginErr" class="err"></div>
  </div>

  <div id="appView" class="hidden">
    <header>
      <div class="brand">
        <div class="lock-badge">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="11" width="16" height="10" rx="2"></rect>
            <path d="M8 11V7a4 4 0 0 1 8 0v4"></path>
          </svg>
        </div>
        <div>
          <h1>cashapp ++ Admin</h1>
          <div class="sub">Access Key Management &amp; $Cashtag Lookup History</div>
        </div>
      </div>
      <div style="display:flex;align-items:center;gap:10px;">
        <span id="backendPill" class="pill"><span class="dot"></span><span id="backendName">Connecting...</span></span>
        <button class="btn-ghost btn-sm" onclick="refreshAll()">Refresh</button>
        <button class="btn-ghost btn-sm" onclick="signOut()">Sign Out</button>
      </div>
    </header>

    <div class="card">
      <h2>Generate New Access Key</h2>
      <div class="grid">
        <div>
          <label>Label / Plan</label>
          <input id="fLabel" placeholder="e.g. Monthly VIP" />
        </div>
        <div>
          <label>Owner Name</label>
          <input id="fOwner" placeholder="e.g. Alex" />
        </div>
        <div>
          <label>Contact (Telegram / Email)</label>
          <input id="fContact" placeholder="e.g. @alex" />
        </div>
        <div>
          <label>Expiration</label>
          <select id="fExpiry">
            <option value="">Never expires</option>
            <option value="1">1 day</option>
            <option value="7">7 days</option>
            <option value="30" selected>30 days</option>
            <option value="90">90 days</option>
            <option value="365">1 year</option>
          </select>
        </div>
        <div>
          <label>Custom Key (optional)</label>
          <input id="fCustomKey" placeholder="Auto-generated if blank" />
        </div>
      </div>
      <div style="margin-top:14px;display:flex;align-items:center;gap:12px;">
        <button class="btn-primary" onclick="createKey()">Generate Access Key</button>
        <span id="createErr" class="err" style="margin:0;"></span>
      </div>
      <div id="newKeyBanner" class="secret-banner">
        <div>
          <div style="font-size:12px;color:var(--muted);margin-bottom:3px;">New Access Key (shown once — copy it now):</div>
          <div id="newKeyValue" class="secret-code"></div>
        </div>
        <button class="btn-primary btn-sm" onclick="copyNewKey()">Copy Key</button>
      </div>
    </div>

    <div class="tabs">
      <button id="tabKeys" class="tab active" onclick="showTab('keys')">Access Keys (<span id="keyCount">0</span>)</button>
      <button id="tabHistory" class="tab" onclick="showTab('history')">Lookup History (<span id="histCount">0</span>)</button>
    </div>

    <div id="keysPanel" class="card table-wrap">
      <table>
        <thead>
          <tr>
            <th>Key Prefix</th>
            <th>Label / Owner</th>
            <th>Status</th>
            <th>Expires</th>
            <th>Uses</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody id="keysBody"></tbody>
      </table>
    </div>

    <div id="historyPanel" class="card table-wrap hidden">
      <table>
        <thead>
          <tr>
            <th>$Cashtag</th>
            <th>Profile</th>
            <th>Result</th>
            <th>Source</th>
            <th>Time</th>
          </tr>
        </thead>
        <tbody id="historyBody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
let adminSecret = sessionStorage.getItem('cashapp_admin_secret') || '';

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: {
      'Content-Type': 'application/json',
      'X-Admin-Secret': adminSecret,
      ...(opts.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

async function signIn() {
  const val = document.getElementById('secretInput').value.trim();
  const err = document.getElementById('loginErr');
  err.textContent = '';
  if (!val) { err.textContent = 'Enter your admin secret.'; return; }
  adminSecret = val;
  try {
    await refreshAll();
    sessionStorage.setItem('cashapp_admin_secret', adminSecret);
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('appView').classList.remove('hidden');
  } catch (e) {
    adminSecret = '';
    err.textContent = e.message || 'Authentication failed.';
  }
}

function signOut() {
  sessionStorage.removeItem('cashapp_admin_secret');
  adminSecret = '';
  document.getElementById('appView').classList.add('hidden');
  document.getElementById('loginView').classList.remove('hidden');
}

function showTab(name) {
  document.getElementById('keysPanel').classList.toggle('hidden', name !== 'keys');
  document.getElementById('historyPanel').classList.toggle('hidden', name !== 'history');
  document.getElementById('tabKeys').classList.toggle('active', name === 'keys');
  document.getElementById('tabHistory').classList.toggle('active', name === 'history');
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function fmtDate(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString();
}

async function refreshAll() {
  const [health, keysRes, histRes] = await Promise.all([
    fetch('/health').then(r => r.json()),
    api('/api/admin/keys'),
    api('/api/admin/history'),
  ]);
  document.getElementById('backendName').textContent =
    health.storage_backend === 'supabase_postgres' ? 'Supabase PostgreSQL' : 'Local SQLite Fallback';

  const keys = keysRes.keys || [];
  document.getElementById('keyCount').textContent = keys.length;
  document.getElementById('keysBody').innerHTML = keys.length === 0
    ? '<tr><td colspan="6" style="color:var(--muted);text-align:center;padding:24px;">No access keys yet. Generate one above.</td></tr>'
    : keys.map(k => {
        const effStatus = k.isExpired && k.status === 'active' ? 'expired' : k.status;
        return `<tr>
          <td class="mono">
            <div>${esc(k.keyPrefix)}</div>
            <div class="sub">${k.lastDeviceId ? '🔒 1 device bound' : 'Unbound'}</div>
          </td>
          <td><div><strong>${esc(k.label || 'Untitled')}</strong></div><div class="sub">${esc(k.ownerName)} ${esc(k.ownerContact)}</div></td>
          <td>
            <span class="badge b-${esc(effStatus)}">${esc(effStatus)}</span>
            ${k.banReason ? `<div class="sub" style="margin-top:4px;color:var(--red);">${esc(k.banReason)}</div>` : ''}
          </td>
          <td>${esc(fmtDate(k.expiresAt))}</td>
          <td>${esc(k.usageCount || 0)}</td>
          <td>
            <div class="row-actions">
              ${k.status !== 'active' ? `<button class="btn-ok btn-sm" onclick="setStatus('${esc(k.id)}','active')">${k.status === 'banned' ? 'Unban' : 'Enable'}</button>` : ''}
              ${k.status === 'active' ? `<button class="btn-warn btn-sm" onclick="setStatus('${esc(k.id)}','disabled')">Disable</button>` : ''}
              ${k.status !== 'banned' ? `<button class="btn-danger btn-sm" onclick="banKey('${esc(k.id)}')">Ban</button>` : ''}
              ${k.lastDeviceId ? `<button class="btn-ghost btn-sm" onclick="resetDevice('${esc(k.id)}')">Reset Device</button>` : ''}
              <button class="btn-ghost btn-sm" onclick="deleteKey('${esc(k.id)}')">Delete</button>
            </div>
          </td>
        </tr>`;
      }).join('');

  const history = histRes.history || [];
  document.getElementById('histCount').textContent = history.length;
  document.getElementById('historyBody').innerHTML = history.length === 0
    ? '<tr><td colspan="5" style="color:var(--muted);text-align:center;padding:24px;">No $Cashtag lookups recorded yet.</td></tr>'
    : history.map(h => `<tr>
        <td class="mono">${esc(h.cashtag)}</td>
        <td>${h.avatarUrl ? `<img class="avatar" src="${esc(h.avatarUrl)}" alt="" />` : ''}${esc(h.displayName || '—')}</td>
        <td><span class="badge ${h.found ? 'b-active' : 'b-revoked'}">${h.found ? 'Found' : 'Not Found'}</span></td>
        <td>${esc(h.source)}</td>
        <td>${esc(fmtDate(h.createdAt))}</td>
      </tr>`).join('');
}

async function createKey() {
  const err = document.getElementById('createErr');
  err.textContent = '';
  const body = {
    label: document.getElementById('fLabel').value.trim(),
    ownerName: document.getElementById('fOwner').value.trim(),
    ownerContact: document.getElementById('fContact').value.trim(),
    expiresInDays: document.getElementById('fExpiry').value || null,
    customKey: document.getElementById('fCustomKey').value.trim() || null,
  };
  try {
    const res = await api('/api/admin/keys', { method: 'POST', body: JSON.stringify(body) });
    document.getElementById('newKeyValue').textContent = res.accessKey;
    document.getElementById('newKeyBanner').style.display = 'flex';
    document.getElementById('fCustomKey').value = '';
    await refreshAll();
  } catch (e) {
    err.textContent = e.message;
  }
}

function copyNewKey() {
  const txt = document.getElementById('newKeyValue').textContent;
  navigator.clipboard.writeText(txt).then(() => alert('Copied access key to clipboard!'));
}

async function setStatus(id, status, banReason = '') {
  const payload = { status };
  if (banReason) payload.banReason = banReason;
  await api(`/api/admin/keys/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
  await refreshAll();
}

async function banKey(id) {
  const reason = prompt('Optional ban reason (shown to the user):', '');
  if (reason === null) return;
  await setStatus(id, 'banned', reason.trim());
}

async function resetDevice(id) {
  if (!confirm('Unbind this key from its current device so it can be activated on a new phone?')) return;
  await api(`/api/admin/keys/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify({ resetDevice: true }),
  });
  await refreshAll();
}

async function deleteKey(id) {
  if (!confirm('Permanently delete this access key?')) return;
  await api(`/api/admin/keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
  await refreshAll();
}

if (adminSecret) {
  refreshAll().then(() => {
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('appView').classList.remove('hidden');
  }).catch(() => signOut());
}
</script>
</body>
</html>
"""
