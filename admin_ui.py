"""
Advanced Dark-Theme Admin Control Center UI served at GET /admin.
Lets you manage Access Keys, diagnose & fix Profile Search issues, hot-swap Proxy/Cache settings,
and inspect live error logs & lookup history from any phone or browser.
"""

ADMIN_DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>cashapp ++ Control Center</title>
<style>
  :root {
    --bg: #000000;
    --surface: #111114;
    --surface-2: #18181c;
    --border: #26262c;
    --text: #ffffff;
    --muted: #8e8e93;
    --green: #00e013;
    --green-dim: rgba(0, 224, 19, 0.14);
    --red: #ff453a;
    --red-dim: rgba(255, 69, 58, 0.14);
    --amber: #ff9f0a;
    --amber-dim: rgba(255, 159, 10, 0.15);
    --blue: #0a84ff;
    --blue-dim: rgba(10, 132, 255, 0.16);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 16px 72px; }
  .header {
    display: flex; align-items: center; justify-content: space-between;
    flex-wrap: wrap; gap: 14px; margin-bottom: 18px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 42px; height: 42px; border-radius: 12px;
    background: var(--green); color: #000;
    display: grid; place-items: center; font-weight: 900; font-size: 22px;
  }
  h1 { margin: 0; font-size: 21px; letter-spacing: -0.4px; }
  .sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 16px; padding: 18px; margin-bottom: 16px;
  }
  .card h2 { margin: 0 0 12px; font-size: 16px; letter-spacing: -0.2px; }
  .stats-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px; margin-bottom: 16px;
  }
  .stat-box {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 14px; padding: 12px 14px;
  }
  .stat-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; }
  .stat-val { font-size: 15px; font-weight: 700; margin-top: 4px; word-break: break-word; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 10px; }
  label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 5px; }
  input, select {
    width: 100%; height: 42px; padding: 0 12px; border-radius: 10px;
    background: var(--surface-2); border: 1px solid var(--border);
    color: var(--text); font-size: 13.5px; outline: none;
  }
  input:focus, select:focus { border-color: var(--green); }
  button {
    height: 40px; padding: 0 14px; border-radius: 999px; border: 0;
    font-size: 13px; font-weight: 600; cursor: pointer;
    transition: opacity 0.15s ease, transform 0.1s ease;
  }
  button:active { transform: scale(0.98); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn-primary { background: #fff; color: #000; }
  .btn-green { background: var(--green); color: #000; }
  .btn-blue { background: var(--blue-dim); color: var(--blue); }
  .btn-ghost { background: var(--surface-2); color: #fff; border: 1px solid var(--border); }
  .btn-danger { background: var(--red-dim); color: var(--red); }
  .btn-warn { background: var(--amber-dim); color: var(--amber); }
  .btn-ok { background: var(--green-dim); color: var(--green); }
  .btn-sm { height: 30px; padding: 0 10px; font-size: 12px; }
  .banner {
    display: none; background: var(--green-dim); border: 1px solid rgba(0,224,19,0.4);
    border-radius: 12px; padding: 12px 14px; margin-top: 12px;
    align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .banner-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; font-weight: 700; color: var(--green); }
  .diag-box {
    display: none; margin-bottom: 16px; background: var(--surface);
    border: 1px solid var(--border); border-radius: 14px; padding: 14px;
  }
  .diag-row {
    display: flex; align-items: center; justify-content: space-between;
    gap: 10px; padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 13px;
  }
  .diag-row:last-child { border-bottom: 0; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap; }
  .tab { background: var(--surface); color: var(--muted); border: 1px solid var(--border); }
  .tab.active { background: #fff; color: #000; border-color: #fff; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: middle; }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.4px; }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 700; text-transform: uppercase;
  }
  .b-active, .b-ok { background: var(--green-dim); color: var(--green); }
  .b-inactive, .b-disabled { background: var(--amber-dim); color: var(--amber); }
  .b-revoked, .b-expired, .b-banned, .b-fail { background: var(--red-dim); color: var(--red); }
  .row-actions { display: flex; gap: 5px; flex-wrap: wrap; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .login-box { max-width: 400px; margin: 90px auto; text-align: center; }
  .err { color: var(--red); font-size: 13px; margin-top: 10px; min-height: 18px; }
  .ok-msg { color: var(--green); font-size: 13px; margin-top: 10px; min-height: 18px; }
  .avatar { width: 32px; height: 32px; border-radius: 50%; object-fit: cover; background: #222; vertical-align: middle; margin-right: 8px; }
  .avatar-fallback {
    display: inline-grid; place-items: center; width: 32px; height: 32px;
    border-radius: 50%; font-weight: 700; font-size: 13px; color: #fff;
    margin-right: 8px; vertical-align: middle;
  }
  .check-inline { display: flex; align-items: center; gap: 8px; height: 42px; font-size: 13px; color: var(--text); }
  .check-inline input[type="checkbox"] { width: 18px; height: 18px; accent-color: var(--green); }
  .hidden { display: none !important; }
  .table-wrap { overflow-x: auto; }
  .test-result {
    margin-top: 12px; padding: 12px 14px; border-radius: 12px;
    background: var(--surface-2); border: 1px solid var(--border); display: none;
  }
</style>
</head>
<body>
<div class="wrap">
  <!-- Login View -->
  <div id="loginView" class="card login-box">
    <div class="logo" style="margin:0 auto 14px;">$</div>
    <h1>cashapp ++ Control Center</h1>
    <div class="sub" style="margin-bottom:20px;">Made by TECH SOCIALS · Admin Access</div>
    <input id="secretInput" type="password" placeholder="Enter Admin Secret" autocomplete="current-password" />
    <div id="loginErr" class="err"></div>
    <button class="btn-primary" style="width:100%;margin-top:10px;" onclick="signIn()">Sign In</button>
  </div>

  <!-- Main Dashboard -->
  <div id="appView" class="hidden">
    <div class="header">
      <div class="brand">
        <div class="logo">$</div>
        <div>
          <h1>cashapp ++ Control Center</h1>
          <div class="sub">24/7 Diagnostics · Profile Fixer · Proxy &amp; Cache · Access Keys</div>
        </div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn-green" id="diagBtn" onclick="runDiagnostics()">⚡ Run Self-Test</button>
        <button class="btn-ghost" onclick="refreshAll()">↻ Refresh</button>
        <button class="btn-danger" onclick="signOut()">Sign Out</button>
      </div>
    </div>

    <!-- Live System Health Stats -->
    <div class="stats-grid">
      <div class="stat-box">
        <div class="stat-label">Storage</div>
        <div class="stat-val" id="stBackend">—</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Proxy Status</div>
        <div class="stat-val" id="stProxy">—</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Memory Cache</div>
        <div class="stat-val" id="stCache">—</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Related Search</div>
        <div class="stat-val" id="stRelated">—</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Errors Logged</div>
        <div class="stat-val" id="stErrors">0</div>
      </div>
      <div class="stat-box">
        <div class="stat-label">Uptime</div>
        <div class="stat-val" id="stUptime">—</div>
      </div>
    </div>

    <!-- Diagnostics Results -->
    <div id="diagBox" class="diag-box"></div>

    <!-- Tabs -->
    <div class="tabs">
      <button id="tabKeys" class="tab active" onclick="showTab('keys')">🔑 Access Keys (<span id="keyCount">0</span>)</button>
      <button id="tabProfiles" class="tab" onclick="showTab('profiles')">👤 Profile Search &amp; Fixer (<span id="profCount">0</span>)</button>
      <button id="tabSystem" class="tab" onclick="showTab('system')">⚙️ Proxy &amp; Cache Fixer</button>
      <button id="tabLogs" class="tab" onclick="showTab('logs')">🩺 Errors &amp; History (<span id="errCountBadge">0</span>)</button>
    </div>

    <!-- TAB 1: ACCESS KEYS -->
    <div id="keysPanel">
      <div class="card">
        <h2>Generate New Access Key</h2>
        <div class="grid">
          <div><label>Label / Plan</label><input id="fLabel" placeholder="VIP 30-Day" /></div>
          <div><label>Owner Name</label><input id="fOwner" placeholder="Customer name" /></div>
          <div><label>Contact (@telegram)</label><input id="fContact" placeholder="@username" /></div>
          <div><label>Expiry (days, blank = never)</label><input id="fExpiry" type="number" min="1" placeholder="30" /></div>
          <div><label>Custom Key (optional)</label><input id="fCustomKey" placeholder="Auto-generated if blank" style="text-transform:uppercase" /></div>
        </div>
        <div style="margin-top:12px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
          <button class="btn-green" onclick="createKey()">Generate Access Key</button>
          <span id="createErr" class="err" style="margin:0;"></span>
        </div>
        <div id="newKeyBanner" class="banner">
          <div>
            <div style="font-size:12px;color:#b4f8b9;">Copy this key now — only its SHA-256 hash is stored:</div>
            <div id="newKeyValue" class="banner-code"></div>
          </div>
          <button class="btn-primary btn-sm" onclick="copyNewKey()">Copy Key</button>
        </div>
      </div>

      <div class="card">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
          <h2 style="margin:0;">All Access Keys</h2>
          <input id="keyFilter" placeholder="Filter by label, owner, prefix, status..." style="max-width:290px;height:36px;" oninput="renderKeys()" />
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Key / Device</th><th>Label &amp; Owner</th><th>Status</th><th>Expires</th><th>Uses</th><th>Actions</th></tr>
            </thead>
            <tbody id="keysBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- TAB 2: PROFILE SEARCH & FIXER -->
    <div id="profilesPanel" class="hidden">
      <div class="card">
        <h2>🔍 Live Test Any $Cashtag Lookup</h2>
        <div class="sub" style="margin-bottom:12px;">Bypasses cache and tests live Cash App lookup through your active proxy so you can instantly see if a tag works or why it fails.</div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <input id="testTagInput" placeholder="Enter $cashtag (e.g. john, lol, cashapp)" style="flex:1;min-width:200px;" />
          <button class="btn-green" id="testTagBtn" onclick="runTestLookup()">Test Live</button>
        </div>
        <div id="testTagOut" class="test-result"></div>
      </div>

      <div class="card">
        <h2>🛠️ Fix / Manually Override Any Profile</h2>
        <div class="sub" style="margin-bottom:12px;">If a profile picture is missing, name is wrong, or Cash App blocks a tag, save a manual fix here — it updates Supabase + live cache immediately for all phones!</div>
        <div class="grid">
          <div><label>$Cashtag *</label><input id="pTag" placeholder="e.g. elon or $elon" /></div>
          <div><label>Display Name *</label><input id="pName" placeholder="e.g. Elon Musk" /></div>
          <div><label>Profile Photo URL (optional)</label><input id="pPfp" placeholder="https://..." /></div>
          <div><label>Accent Color</label><input id="pColor" value="#00E013" placeholder="#00E013" /></div>
          <div class="check-inline"><input id="pVerified" type="checkbox" /><label for="pVerified" style="margin:0;color:#fff;">Verified Blue Check</label></div>
          <div class="check-inline"><input id="pBusiness" type="checkbox" /><label for="pBusiness" style="margin:0;color:#fff;">Business Account</label></div>
        </div>
        <div style="margin-top:12px;display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
          <button class="btn-primary" onclick="saveManualProfile()">Save Profile Fix</button>
          <span id="profMsg" class="ok-msg" style="margin:0;"></span>
        </div>
      </div>

      <div class="card">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px;">
          <h2 style="margin:0;">Cached Profiles in Database</h2>
          <div style="display:flex;gap:8px;">
            <input id="profSearchInput" placeholder="Search cached tags/names..." style="width:220px;height:36px;" onkeydown="if(event.key==='Enter') loadProfiles()" />
            <button class="btn-ghost btn-sm" style="height:36px;" onclick="loadProfiles()">Search</button>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Profile</th><th>$Cashtag</th><th>Status</th><th>Updated</th><th>Actions</th></tr>
            </thead>
            <tbody id="profilesBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- TAB 3: PROXY & CACHE FIXER -->
    <div id="systemPanel" class="hidden">
      <div class="card">
        <h2>🌐 Live Proxy Hot-Swap (No Redeploy Needed)</h2>
        <div class="sub" style="margin-bottom:12px;">Active proxy: <span id="activeProxyLabel" class="mono" style="color:#fff;">—</span></div>
        <div class="grid">
          <div style="grid-column: span 2;">
            <label>New Proxy URL (http://user:pass@host:port — leave empty to go Direct)</label>
            <input id="newProxyInput" placeholder="http://user:pass@p.webshare.io:80" />
          </div>
          <div>
            <label>Memory Cache TTL (seconds)</label>
            <select id="cacheTtlSelect">
              <option value="120">2 minutes (120s)</option>
              <option value="300" selected>5 minutes (300s)</option>
              <option value="900">15 minutes (900s)</option>
              <option value="3600">1 hour (3600s)</option>
            </select>
          </div>
          <div class="check-inline">
            <input id="relatedSearchToggle" type="checkbox" checked />
            <label for="relatedSearchToggle" style="margin:0;color:#fff;">Fast Related-Tag Search</label>
          </div>
        </div>
        <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-green" onclick="saveRuntimeSettings(false)">Save Settings</button>
          <button class="btn-ghost" onclick="saveRuntimeSettings(true)">Reset Proxy to Env Default</button>
        </div>
        <div id="sysMsg" class="ok-msg"></div>
      </div>

      <div class="card">
        <h2>🧹 Instant Cache Controls</h2>
        <div class="sub" style="margin-bottom:14px;">If a valid tag is stuck showing "Not Found" or an old profile photo is cached, clear the cache right here.</div>
        <div style="display:flex;gap:10px;flex-wrap:wrap;">
          <button class="btn-warn" onclick="clearCache('negative')">Clear "Not Found" Cache Only</button>
          <button class="btn-danger" onclick="clearCache('all')">Clear Entire Memory Cache</button>
        </div>
        <div id="cacheMsg" class="ok-msg"></div>
      </div>
    </div>

    <!-- TAB 4: LIVE ERRORS & LOOKUP HISTORY -->
    <div id="logsPanel" class="hidden">
      <div class="card">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;">
          <h2 style="margin:0;">🚨 Recent Server / Proxy Errors</h2>
          <button class="btn-danger btn-sm" onclick="clearErrors()">Clear Error Log</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Time (UTC)</th><th>Endpoint</th><th>Target</th><th>Error</th></tr>
            </thead>
            <tbody id="errorsBody"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h2>📜 Recent $Cashtag Lookup History (<span id="histCount">0</span>)</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>$Cashtag</th><th>Profile</th><th>Result</th><th>Source</th><th>Time</th><th>Fix</th></tr>
            </thead>
            <tbody id="historyBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
let adminSecret = sessionStorage.getItem('cashapp_admin_secret') || '';
let allKeysCache = [];
let profilesMap = {};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtDate(iso) {
  if (!iso) return 'Never';
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}
function fmtUptime(sec) {
  sec = Number(sec || 0);
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${s}s` : `${s}s`;
}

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
  const errEl = document.getElementById('loginErr');
  errEl.textContent = '';
  if (!val) { errEl.textContent = 'Please enter the Admin Secret.'; return; }
  adminSecret = val;
  try {
    await refreshAll();
    sessionStorage.setItem('cashapp_admin_secret', adminSecret);
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('appView').classList.remove('hidden');
  } catch (e) {
    adminSecret = '';
    errEl.textContent = e.message || 'Invalid admin secret.';
  }
}

function signOut() {
  adminSecret = '';
  sessionStorage.removeItem('cashapp_admin_secret');
  document.getElementById('appView').classList.add('hidden');
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('secretInput').value = '';
}

function showTab(name) {
  ['keys', 'profiles', 'system', 'logs'].forEach(t => {
    document.getElementById(t + 'Panel').classList.toggle('hidden', t !== name);
    document.getElementById('tab' + t[0].toUpperCase() + t.slice(1)).classList.toggle('active', t === name);
  });
  if (name === 'profiles') loadProfiles();
}

function renderKeys() {
  const q = (document.getElementById('keyFilter')?.value || '').trim().toLowerCase();
  const list = q
    ? allKeysCache.filter(k =>
        `${k.keyPrefix} ${k.label} ${k.ownerName} ${k.ownerContact} ${k.status}`.toLowerCase().includes(q)
      )
    : allKeysCache;
  document.getElementById('keysBody').innerHTML = list.length === 0
    ? '<tr><td colspan="6" style="color:var(--muted);text-align:center;padding:24px;">No matching access keys.</td></tr>'
    : list.map(k => {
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
              ${k.lastDeviceId ? `<button class="btn-blue btn-sm" onclick="resetDevice('${esc(k.id)}')">Reset Device</button>` : ''}
              <button class="btn-ghost btn-sm" onclick="deleteKey('${esc(k.id)}')">Delete</button>
            </div>
          </td>
        </tr>`;
      }).join('');
}

async function refreshAll() {
  const [keysRes, histRes, errRes, setRes] = await Promise.all([
    api('/api/admin/keys'),
    api('/api/admin/history'),
    api('/api/admin/errors'),
    api('/api/admin/settings'),
  ]);

  document.getElementById('stBackend').textContent =
    setRes.storageBackend === 'supabase_postgres' ? 'Supabase PG' : 'Local SQLite';
  document.getElementById('stProxy').innerHTML = setRes.proxyConfigured
    ? `<span style="color:var(--green)">Active</span>`
    : `<span style="color:var(--amber)">Direct (No Proxy)</span>`;
  document.getElementById('stCache').textContent = `${setRes.cacheFound || 0} / ${setRes.cacheTotal || 0}`;
  document.getElementById('stRelated').textContent = setRes.relatedSearchEnabled ? 'ON' : 'OFF';
  document.getElementById('stErrors').textContent = String((errRes.errors || []).length);
  document.getElementById('stUptime').textContent = fmtUptime(setRes.uptimeSeconds);

  document.getElementById('activeProxyLabel').textContent =
    `${setRes.proxyMasked || 'None'}${setRes.proxyOverridden ? ' (Admin Override)' : ' (Env Default)'}`;
  document.getElementById('cacheTtlSelect').value = String(setRes.cacheTtlSeconds || 300);
  document.getElementById('relatedSearchToggle').checked = !!setRes.relatedSearchEnabled;

  allKeysCache = keysRes.keys || [];
  document.getElementById('keyCount').textContent = allKeysCache.length;
  renderKeys();

  const errs = errRes.errors || [];
  document.getElementById('errCountBadge').textContent = errs.length;
  document.getElementById('errorsBody').innerHTML = errs.length === 0
    ? '<tr><td colspan="4" style="color:var(--green);text-align:center;padding:18px;">✓ No recent errors logged.</td></tr>'
    : errs.map(e => `<tr>
        <td class="mono">${esc(fmtDate(e.time))}</td>
        <td class="mono">${esc(e.endpoint)}</td>
        <td class="mono">${esc(e.target || '—')}</td>
        <td style="color:var(--red);">${esc(e.error)}</td>
      </tr>`).join('');

  const history = histRes.history || [];
  document.getElementById('histCount').textContent = history.length;
  document.getElementById('historyBody').innerHTML = history.length === 0
    ? '<tr><td colspan="6" style="color:var(--muted);text-align:center;padding:24px;">No $Cashtag lookups recorded yet.</td></tr>'
    : history.map(h => `<tr>
        <td class="mono">${esc(h.cashtag)}</td>
        <td>${h.avatarUrl ? `<img class="avatar" src="${esc(h.avatarUrl)}" alt="" />` : ''}${esc(h.displayName || '—')}</td>
        <td><span class="badge ${h.found ? 'b-active' : 'b-revoked'}">${h.found ? 'Found' : 'Not Found'}</span></td>
        <td>${esc(h.source)}</td>
        <td>${esc(fmtDate(h.createdAt))}</td>
        <td><button class="btn-blue btn-sm" onclick="quickRetest('${esc(h.cashtag)}')">Re-test</button></td>
      </tr>`).join('');
}

async function runDiagnostics() {
  const btn = document.getElementById('diagBtn');
  const box = document.getElementById('diagBox');
  btn.disabled = true;
  btn.textContent = 'Testing...';
  box.style.display = 'block';
  box.innerHTML = '<div style="color:var(--muted);font-size:13px;">Running live DB, Proxy, and Cash App lookup tests...</div>';
  try {
    const res = await api('/api/admin/diagnostics', { method: 'POST', body: '{}' });
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <strong>${res.ok ? '✅ All Systems Healthy' : '⚠️ Issue Detected'}</strong>
        <span class="sub mono">Proxy: ${esc(res.proxyMasked)}</span>
      </div>
      ${(res.checks || []).map(c => `
        <div class="diag-row">
          <div><strong>${esc(c.name)}</strong><div class="sub">${esc(c.detail)}</div></div>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="mono sub">${c.ms}ms</span>
            <span class="badge ${c.ok ? 'b-ok' : 'b-fail'}">${c.ok ? 'PASS' : 'FAIL'}</span>
          </div>
        </div>
      `).join('')}
    `;
  } catch (e) {
    box.innerHTML = `<div class="err">Diagnostics failed: ${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
    btn.textContent = '⚡ Run Self-Test';
  }
}

async function runTestLookup(prefillTag) {
  const input = document.getElementById('testTagInput');
  if (prefillTag) input.value = prefillTag;
  const tag = input.value.trim();
  const out = document.getElementById('testTagOut');
  const btn = document.getElementById('testTagBtn');
  if (!tag) return;
  btn.disabled = true;
  out.style.display = 'block';
  out.innerHTML = '<span style="color:var(--muted);">Testing live lookup...</span>';
  try {
    const data = await api('/api/admin/test-lookup', {
      method: 'POST',
      body: JSON.stringify({ tag, forceLive: true }),
    });
    const r = data.result || {};
    if (r.exists) {
      out.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
          <div style="display:flex;align-items:center;gap:10px;">
            ${r.pfp_url ? `<img class="avatar" style="width:42px;height:42px;margin:0;" src="${esc(r.pfp_url)}" />` : `<div class="avatar-fallback" style="width:42px;height:42px;background:#00e013;color:#000;margin:0;">$</div>`}
            <div>
              <strong>${esc(r.display_name || r.cashtag)}</strong>
              <div class="sub mono">${esc(r.cashtag)} · ${data.elapsedMs}ms · LIVE</div>
            </div>
          </div>
          <span class="badge b-active">FOUND</span>
        </div>`;
    } else {
      out.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;">
        <span>Not found on Cash App (${esc(r.cashtag || tag)}) · ${data.elapsedMs}ms</span>
        <span class="badge b-revoked">NOT FOUND</span>
      </div>`;
    }
    refreshAll();
  } catch (e) {
    out.innerHTML = `<div class="err" style="margin:0;">Error: ${esc(e.message)}</div>`;
  } finally {
    btn.disabled = false;
  }
}

function quickRetest(tag) {
  showTab('profiles');
  runTestLookup(tag);
}

async function loadProfiles() {
  const q = (document.getElementById('profSearchInput')?.value || '').trim();
  try {
    const res = await api('/api/admin/profiles?q=' + encodeURIComponent(q) + '&limit=60');
    const list = res.profiles || [];
    profilesMap = {};
    list.forEach(p => { profilesMap[p.cashtag] = p; });
    document.getElementById('profCount').textContent = list.length;
    document.getElementById('profilesBody').innerHTML = list.length === 0
      ? '<tr><td colspan="5" style="color:var(--muted);text-align:center;padding:24px;">No cached profiles found.</td></tr>'
      : list.map(p => `<tr>
          <td>
            ${p.avatar_url
              ? `<img class="avatar" src="${esc(p.avatar_url)}" alt="" />`
              : `<span class="avatar-fallback" style="background:${esc(p.accent_color || '#333')}">${esc((p.display_name || p.cashtag || '?')[0].toUpperCase())}</span>`}
            <strong>${esc(p.display_name || '—')}</strong>
          </td>
          <td class="mono">${esc(p.formatted_cashtag || '$' + p.cashtag)}</td>
          <td><span class="badge ${p.exists_flag ? 'b-active' : 'b-revoked'}">${p.exists_flag ? 'Active' : 'Missing'}</span></td>
          <td>${esc(fmtDate(p.updated_at))}</td>
          <td>
            <div class="row-actions">
              <button class="btn-blue btn-sm" onclick="runTestLookup('${esc(p.cashtag)}')">Refresh Live</button>
              <button class="btn-ghost btn-sm" onclick="prefillEditProfile('${esc(p.cashtag)}')">Edit</button>
              <button class="btn-danger btn-sm" onclick="deleteProfile('${esc(p.cashtag)}')">Delete</button>
            </div>
          </td>
        </tr>`).join('');
  } catch (e) {
    document.getElementById('profilesBody').innerHTML = `<tr><td colspan="5" class="err">${esc(e.message)}</td></tr>`;
  }
}

function prefillEditProfile(tag) {
  const p = profilesMap[tag] || {};
  document.getElementById('pTag').value = tag || '';
  document.getElementById('pName').value = p.display_name || '';
  document.getElementById('pPfp').value = p.avatar_url || '';
  document.getElementById('pColor').value = p.accent_color || '#00E013';
  document.getElementById('pVerified').checked = !!p.is_verified;
  document.getElementById('pBusiness').checked = !!p.is_business;
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

async function saveManualProfile() {
  const msg = document.getElementById('profMsg');
  msg.className = 'ok-msg';
  msg.textContent = '';
  try {
    await api('/api/admin/profiles', {
      method: 'POST',
      body: JSON.stringify({
        cashtag: document.getElementById('pTag').value.trim(),
        displayName: document.getElementById('pName').value.trim(),
        pfpUrl: document.getElementById('pPfp').value.trim(),
        accentColor: document.getElementById('pColor').value.trim(),
        isVerified: document.getElementById('pVerified').checked,
        isBusiness: document.getElementById('pBusiness').checked,
      }),
    });
    msg.textContent = '✓ Profile fixed & synced to Supabase + live cache!';
    loadProfiles();
    refreshAll();
  } catch (e) {
    msg.className = 'err';
    msg.textContent = e.message;
  }
}

async function deleteProfile(tag) {
  if (!confirm(`Delete cached profile $${tag}?`)) return;
  await api('/api/admin/profiles/' + encodeURIComponent(tag), { method: 'DELETE' });
  loadProfiles();
  refreshAll();
}

async function saveRuntimeSettings(resetProxy) {
  const msg = document.getElementById('sysMsg');
  msg.className = 'ok-msg';
  msg.textContent = '';
  const body = {
    cacheTtlSeconds: Number(document.getElementById('cacheTtlSelect').value),
    relatedSearchEnabled: document.getElementById('relatedSearchToggle').checked,
  };
  if (resetProxy) {
    body.resetProxy = true;
  } else {
    const p = document.getElementById('newProxyInput').value.trim();
    if (p !== '') body.proxyUrl = p;
  }
  try {
    const res = await api('/api/admin/settings', { method: 'POST', body: JSON.stringify(body) });
    document.getElementById('newProxyInput').value = '';
    msg.textContent = `✓ Saved! Active proxy: ${res.proxyMasked}`;
    refreshAll();
  } catch (e) {
    msg.className = 'err';
    msg.textContent = e.message;
  }
}

async function clearCache(mode) {
  const msg = document.getElementById('cacheMsg');
  msg.className = 'ok-msg';
  try {
    const res = await api('/api/admin/cache/clear', { method: 'POST', body: JSON.stringify({ mode }) });
    msg.textContent = `✓ Cleared ${res.cleared} cached entries (${res.remaining} remaining).`;
    refreshAll();
  } catch (e) {
    msg.className = 'err';
    msg.textContent = e.message;
  }
}

async function clearErrors() {
  await api('/api/admin/errors', { method: 'DELETE' });
  refreshAll();
}

async function createKey() {
  const err = document.getElementById('createErr');
  err.textContent = '';
  const body = {
    label: document.getElementById('fLabel').value.trim(),
    ownerName: document.getElementById('fOwner').value.trim(),
    ownerContact: document.getElementById('fContact').value.trim(),
    expiresInDays: document.getElementById('fExpiry').value || null,
    customKey: (document.getElementById('fCustomKey').value.trim() || '').toUpperCase() || null,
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
