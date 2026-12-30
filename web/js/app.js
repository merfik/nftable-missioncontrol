// SPDX-License-Identifier: MIT
import { FirewallModule } from './modules/firewall.js';
import { NetworkModule } from './modules/network.js';
import { ServicesModule } from './modules/services.js';
import { TerminalModule } from './modules/terminal.js';
import { LogsModule } from './modules/logs.js';
import { DiagnosticsModule } from './modules/diagnostics.js';
import { ClusterModule } from './modules/cluster.js';
import { PoliciesModule } from './modules/policies.js';
import { ApprovalsModule } from './modules/approvals.js';
import { AlertsModule } from './modules/alerts.js';
import { UsersModule } from './modules/users.js';
import { AuditModule } from './modules/audit.js';
import { FeedsModule } from './modules/feeds.js';
import { DPIModule } from './modules/dpi.js';
import { api, getToken, setToken, getServer, setServer } from './lib/api.js';
import { ui } from './lib/ui.js';

const modules = {
  firewall: new FirewallModule(api),
  network: new NetworkModule(api),
  services: new ServicesModule(api),
  terminal: new TerminalModule(api),
  logs: new LogsModule(api),
  diagnostics: new DiagnosticsModule(api),
  cluster: new ClusterModule(api),
  policies: new PoliciesModule(api),
  approvals: new ApprovalsModule(api),
  alerts: new AlertsModule(api),
  users: new UsersModule(api),
  audit: new AuditModule(api),
  feeds: new FeedsModule(api),
  dpi: new DPIModule(api),
};

let currentModule = null;
// Authentication state is independent of the bearer token: certificate (mTLS)
// sessions have no token but are still authenticated.
let authenticated = false;

function showLogin() {
  document.getElementById('login-screen').classList.remove('hidden');
  document.getElementById('login-password').focus();
}

function hideLogin() {
  document.getElementById('login-screen').classList.add('hidden');
}

/* Drop any module hash so an unauthenticated deep link (#/policies) no
   longer advertises a module route when the login screen is shown. */
function clearHashRoute() {
  if (location.hash) history.replaceState(null, '', location.pathname + location.search);
}

function setUserLabel(me) {
  const el = document.getElementById('user-name');
  if (el) el.textContent = (me && me.username) || 'admin';
  /* Feed configuration is admin-only; hide the tab for everyone else. */
  const feedsTab = document.querySelector('.tab[data-tab="feeds"]');
  if (feedsTab) feedsTab.classList.toggle('hidden', !me || me.role !== 'admin');
  const dpiTab = document.querySelector('.tab[data-tab="dpi"]');
  if (dpiTab) dpiTab.classList.toggle('hidden', !me || me.role !== 'admin');
}

async function init() {
  ui.initTheme();
  document.getElementById('theme-toggle')?.addEventListener('click', () => ui.toggleTheme());
  setupTabs();
  setupServerSelect();
  setupLogout();
  setupSessions();
  setupSecurity();
  setupLogin();

  window.addEventListener('hashchange', () => switchModule(location.hash.slice(1)));
  window.addEventListener('nftmc:unauthorized', () => { authenticated = false; clearHashRoute(); showLogin(); });

  if (!getToken()) {
    // No password session: a client certificate may still authenticate us.
    try {
      const me = await api.auth.me();
      authenticated = true;
      setUserLabel(me);
      hideLogin();
      await loadServerOptions();
      await switchModule(location.hash.slice(1) || 'firewall');
    } catch {
      clearHashRoute();
      showLogin();
    }
    return;
  }
  try {
    const me = await api.auth.me();
    authenticated = true;
    setUserLabel(me);
    hideLogin();
    await loadServerOptions();
    await switchModule(location.hash.slice(1) || 'firewall');
  } catch {
    clearHashRoute();
    showLogin();
  }
}

async function certLogin() {
  try {
    const me = await api.auth.me();
    authenticated = true;
    setUserLabel(me);
    hideLogin();
    await loadServerOptions();
    await switchModule(location.hash.slice(1) || 'firewall');
  } catch {
    ui.toast('No valid client certificate presented', 'warning');
  }
}

function setupLogin() {
  document.getElementById('cert-login').addEventListener('click', certLogin);
  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const btn = document.getElementById('login-submit');
    if (!username || !password) return ui.toast('Username and password required', 'warning');
    btn.disabled = true;
    try {
      const code = document.getElementById('login-code').value.trim();
      const res = await api.auth.login(username, password, code);
      setToken(res.token);
      /* Do not duplicate the token into a second storage key; the
         removeItem calls below purge the legacy copy on upgrade. */
      authenticated = true;
      setUserLabel(res);
      document.getElementById('login-password').value = '';
      hideLogin();
      await loadServerOptions();
      await switchModule(location.hash.slice(1) || 'firewall');
    } catch {
      ui.toast('Invalid credentials', 'danger');
    } finally {
      btn.disabled = false;
    }
  });
}

function setupTabs() {
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', e => {
      e.preventDefault();
      location.hash = tab.dataset.tab;
    });
  });
}

async function switchModule(name) {
  if (!authenticated) return;
  if (!modules[name]) name = 'firewall';
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  if (currentModule && currentModule.destroy) currentModule.destroy();
  currentModule = modules[name];
  const content = document.getElementById('content');
  content.innerHTML = '';
  if (currentModule.render) {
    await currentModule.render(content);
  }
}

function setupServerSelect() {
  const select = document.getElementById('server-select');
  if (!select) return;
  select.innerHTML = '<option value="local">Local (this server)</option>';
  select.value = getServer();
  select.addEventListener('change', async () => {
    setServer(select.value);
    await switchModule(location.hash.slice(1) || 'firewall');
  });
}

async function loadServerOptions() {
  const select = document.getElementById('server-select');
  if (!select) return;
  let servers = [];
  try {
    servers = await api.cluster.list();
  } catch {
    servers = [];
  }
  const current = getServer();
  const options = ['<option value="local">Local (this server)</option>'];
  for (const s of servers) {
    const status = s.status || 'offline';
    options.push(`<option value="${ui.escapeHtml(String(s.id))}">${ui.escapeHtml(s.name)} · ${ui.escapeHtml(status)}</option>`);
  }
  select.innerHTML = options.join('');
  if (current !== 'local' && !servers.some(s => String(s.id) === current)) {
    setServer('local');
  }
  select.value = getServer();
}

function setupLogout() {
  document.getElementById('logout-btn').addEventListener('click', async () => {
    try { await api.auth.logout(); } catch { /* ignore */ }
    authenticated = false;
    setToken(null);
    localStorage.removeItem('nftmc_user');
    showLogin();
  });
}

function setupSessions() {
  document.getElementById('sessions-btn').addEventListener('click', showSessions);
}

function setupSecurity() {
  document.getElementById('security-btn').addEventListener('click', showSecurity);
}

async function showSecurity() {
  let enabled = false;
  try {
    enabled = (await api.auth.mfaStatus()).enabled;
  } catch (e) {
    return ui.toast(e.message, 'danger');
  }
  const body = enabled
    ? `<p>Two-factor authentication is <strong>enabled</strong> for this account.</p>
       <div class="form-group"><label>Confirm with your password</label><input id="mfa-pass" type="password" autocomplete="current-password"></div>`
    : `<p>Two-factor authentication is <strong>disabled</strong>.</p>
       <p class="text-muted">Use an authenticator app (Aegis, Google Authenticator, 1Password, …).</p>
       <div class="form-group"><label>Confirm with your password</label><input id="mfa-pass" type="password" autocomplete="current-password"></div>
       <div id="mfa-setup-box"></div>`;
  const footer = enabled
    ? '<button class="btn btn-danger" id="mfa-disable">Disable MFA</button>'
    : '<button class="btn btn-primary" id="mfa-start">Set up MFA</button>';
  const modal = ui.showModal(ui.modal('Security', body, footer));

  if (enabled) {
    modal.querySelector('#mfa-disable').onclick = async () => {
      const password = modal.querySelector('#mfa-pass').value;
      if (!password) return ui.toast('Password required', 'warning');
      try {
        await api.auth.mfaDisable(password);
        modal.remove();
        ui.toast('MFA disabled', 'success');
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
    return;
  }

  modal.querySelector('#mfa-start').onclick = async () => {
    const password = modal.querySelector('#mfa-pass').value;
    if (!password) return ui.toast('Password required', 'warning');
    try {
      const setup = await api.auth.mfaSetup(password);
      modal.querySelector('#mfa-setup-box').innerHTML = `
        <div class="form-group"><label>Secret (manual entry)</label>
          <input readonly value="${ui.escapeHtml(setup.secret)}"></div>
        <div class="form-group"><label>otpauth URI (for a QR generator)</label>
          <input readonly value="${ui.escapeHtml(setup.uri)}"></div>
        <div class="form-group"><label>6-digit code from your app</label>
          <input id="mfa-code" inputmode="numeric" autocomplete="one-time-code"></div>
        <button class="btn btn-primary" id="mfa-activate">Activate</button>`;
      modal.querySelector('#mfa-activate').onclick = async () => {
        const code = modal.querySelector('#mfa-code').value.trim();
        try {
          await api.auth.mfaActivate(code);
          modal.remove();
          // Activating MFA revokes all sessions server-side: sign in again.
          ui.toast('MFA enabled — please sign in again', 'success');
          setToken(null);
          localStorage.removeItem('nftmc_user');
          showLogin();
        } catch (e) { ui.toast(e.message, 'danger'); }
      };
    } catch (e) { ui.toast(e.message, 'danger'); }
  };
}

async function showSessions() {
  try {
    const sessions = await api.auth.sessions();
    const rows = sessions.map(s => `
      <tr>
        <td>${ui.escapeHtml(s.ip || '-')}</td>
        <td class="code">${ui.escapeHtml((s.user_agent || '-').slice(0, 60))}</td>
        <td>${ui.escapeHtml(s.created_at || '')}</td>
        <td>${ui.escapeHtml(s.expires_at || '')}</td>
        <td>${s.current
          ? ui.badge('current', 'success')
          : `<button class="btn-ghost-sm" data-revoke="${ui.escapeHtml(s.id)}">Revoke</button>`}</td>
      </tr>`).join('');
    const body = `
      <div class="table-wrap"><table>
        <thead><tr><th>IP</th><th>Client</th><th>Created</th><th>Expires</th><th></th></tr></thead>
        <tbody>${rows}</tbody>
      </table></div>`;
    const modal = ui.showModal(ui.modal('Active Sessions', body,
      '<button class="btn btn-danger" id="logout-all">Log out everywhere</button>'));
    modal.querySelectorAll('[data-revoke]').forEach(b => b.onclick = async () => {
      try {
        await api.auth.revokeSession(b.dataset.revoke);
        b.closest('tr').remove();
        ui.toast('Session revoked', 'success');
      } catch (e) { ui.toast(e.message, 'danger'); }
    });
    modal.querySelector('#logout-all').onclick = async () => {
      try {
        await api.auth.logoutAll();
        modal.remove();
        authenticated = false;
        setToken(null);
        localStorage.removeItem('nftmc_user');
        showLogin();
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  } catch (e) { ui.toast(e.message, 'danger'); }
}

document.addEventListener('DOMContentLoaded', init);
