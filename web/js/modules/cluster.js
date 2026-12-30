// SPDX-License-Identifier: MIT
import { getServer, setServer } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const STATUS_TYPE = { online: 'success', degraded: 'warning', offline: 'danger' };

export class ClusterModule {
  constructor(api) {
    this.api = api;
    this.container = null;
    this.timer = null;
    this.servers = [];
  }

  async render(container) {
    this.container = container;
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Cluster</h3>
          <div>
            <button class="btn btn-ghost-sm" id="cluster-refresh">Refresh</button>
            <button class="btn btn-primary" id="cluster-add">Add server</button>
          </div>
        </div>
        <div class="card-body" id="cluster-body">
          <div class="empty">Loading…</div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Control-plane replication</h3>
          <button class="btn btn-ghost-sm" id="repl-refresh">Refresh</button>
        </div>
        <div class="card-body" id="repl-body"><div class="empty">Loading…</div></div>
      </div>`;
    container.querySelector('#cluster-refresh').onclick = () => this.load();
    container.querySelector('#cluster-add').onclick = () => this.edit(null);
    container.querySelector('#repl-refresh').onclick = () => this.loadReplication();
    await this.load();
    await this.loadReplication();
    this.timer = setInterval(() => this.load(), 15000);
  }

  async loadReplication() {
    const el = this.container?.querySelector('#repl-body');
    if (!el) return;
    try {
      const s = await this.api.replication.status();
      const role = s.role || 'standalone';
      const lag = s.seconds_behind_master === null || s.seconds_behind_master === undefined
        ? '-' : `${s.seconds_behind_master}s`;
      el.innerHTML = `<div class="table-wrap"><table><tbody>
        <tr><th>Role</th><td>${ui.badge(role, role === 'primary' ? 'success' : role === 'standby' ? 'warning' : 'neutral')}</td></tr>
        <tr><th>Server id</th><td>${ui.escapeHtml(s.server_id || '')}</td></tr>
        <tr><th>read_only</th><td>${ui.escapeHtml(s.read_only || '')}</td></tr>
        <tr><th>Binary log</th><td>${ui.escapeHtml(s.log_bin || '')} (${ui.escapeHtml(s.binlog_format || '')})</td></tr>
        <tr><th>GTID binlog</th><td class="code">${ui.escapeHtml(s.gtid_binlog_pos || '-')}</td></tr>
        <tr><th>GTID slave</th><td class="code">${ui.escapeHtml(s.gtid_slave_pos || '-')}</td></tr>
        <tr><th>Replica IO/SQL</th><td>${ui.escapeHtml(s.replica_io_running || '-')} / ${ui.escapeHtml(s.replica_sql_running || '-')}</td></tr>
        <tr><th>Seconds behind</th><td>${ui.escapeHtml(lag)}</td></tr>
      </tbody></table></div>`;
    } catch (e) {
      el.innerHTML = `<div class="empty">${ui.escapeHtml(e.message)}</div>`;
    }
  }

  async load() {
    if (!this.container) return;
    const body = this.container.querySelector('#cluster-body');
    if (!body) return;
    try {
      this.servers = await this.api.cluster.list();
    } catch (e) {
      body.innerHTML = `<div class="empty">${ui.escapeHtml(e.message)}</div>`;
      return;
    }
    body.innerHTML = this.renderTable();
    body.querySelectorAll('[data-action]').forEach(btn => {
      btn.onclick = () => this.action(btn.dataset.action, parseInt(btn.dataset.id, 10));
    });
  }

  renderTable() {
    if (!this.servers.length) {
      return '<div class="empty">No servers registered yet. Add a node to manage it from this panel.</div>';
    }
    const rows = this.servers.map(s => {
      const status = s.status || 'offline';
      const role = s.role || 'secondary';
      const selected = String(getServer()) === String(s.id);
      return `<tr>
        <td><strong>${ui.escapeHtml(s.name)}</strong>${selected ? ' <span class="badge badge-neutral">selected</span>' : ''}</td>
        <td class="code">${ui.escapeHtml(s.endpoint)}</td>
        <td>${ui.badge(role, role === 'primary' ? 'success' : 'neutral')}</td>
        <td>${ui.badge(status, STATUS_TYPE[status] || 'neutral')}</td>
        <td>${s.latency_ms === null || s.latency_ms === undefined ? '-' : `${ui.escapeHtml(String(s.latency_ms))} ms`}</td>
        <td>${ui.escapeHtml(s.last_seen || 'never')}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-action="use" data-id="${s.id}">Use</button>
          <button class="btn-ghost-sm" data-action="test" data-id="${s.id}">Test</button>
          <button class="btn-ghost-sm" data-action="edit" data-id="${s.id}">Edit</button>
          <button class="btn-ghost-sm" data-action="promote" data-id="${s.id}" ${role === 'primary' ? 'disabled' : ''}>${role === 'primary' ? 'Primary' : 'Make primary'}</button>
          <button class="btn-ghost-sm text-danger" data-action="delete" data-id="${s.id}">Delete</button>
        </td>
      </tr>`;
    }).join('');
    return `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Endpoint</th><th>Role</th><th>Status</th><th>Latency</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${rows}</tbody></table></div>`;
  }

  async action(action, id) {
    const server = this.servers.find(s => s.id === id);
    if (!server) return;
    try {
      if (action === 'use') {
        setServer(id);
        ui.toast(`Using ${server.name}`, 'success');
        await this.load();
      } else if (action === 'test') {
        const res = await this.api.cluster.test(id);
        ui.toast(res.success ? `Online (${res.latency_ms} ms)` : `Offline: ${res.error || res.status}`,
          res.success ? 'success' : 'danger');
        await this.load();
      } else if (action === 'edit') {
        this.edit(server);
      } else if (action === 'promote') {
        if (!(await ui.confirmModal(`Promote ${server.name} to primary?`))) return;
        await this.api.cluster.promote(id);
        ui.toast(`${server.name} promoted to primary`, 'success');
        await this.load();
      } else if (action === 'delete') {
        if (!(await ui.confirmModal(`Remove ${server.name} from the cluster?`))) return;
        await this.api.cluster.remove(id);
        if (String(getServer()) === String(id)) setServer('local');
        ui.toast('Server removed', 'success');
        await this.load();
      }
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  edit(server) {
    const s = server || {};
    const body = `
      <div class="form-group"><label>Name</label>
        <input id="cs-name" value="${ui.escapeHtml(s.name || '')}" maxlength="63"></div>
      <div class="form-group"><label>Endpoint</label>
        <input id="cs-endpoint" placeholder="https://node.example.com" value="${ui.escapeHtml(s.endpoint || '')}"></div>
      <div class="form-group"><label>Role</label>
        <select id="cs-role">
          <option value="secondary"${s.role === 'secondary' || !s.role ? ' selected' : ''}>Secondary</option>
          <option value="primary"${s.role === 'primary' ? ' selected' : ''}>Primary</option>
          <option value="standalone"${s.role === 'standalone' ? ' selected' : ''}>Standalone</option>
        </select></div>
      <div class="form-group"><label>Priority (0-1000)</label>
        <input id="cs-priority" type="number" min="0" max="1000" value="${ui.escapeHtml(String(s.priority ?? 100))}"></div>
      <div class="form-group"><label>Certificate pin (SHA-256, optional)</label>
        <input id="cs-pin" value="${ui.escapeHtml(s.cert_fingerprint || '')}" placeholder="AB:CD:…"></div>
      <div class="form-group"><label><input type="checkbox" id="cs-enabled" ${String(s.enabled) === '0' ? '' : 'checked'}> Enabled</label></div>
      <div class="form-group"><label><input type="checkbox" id="cs-verify" ${String(s.tls_verify) === '0' ? '' : 'checked'}> Verify node TLS certificate</label></div>`;
    const modal = ui.showModal(ui.modal(server ? 'Edit server' : 'Add server', body,
      '<button class="btn btn-primary" id="cs-save">Save</button>'));
    modal.querySelector('#cs-save').onclick = async () => {
      const data = {
        name: modal.querySelector('#cs-name').value.trim(),
        endpoint: modal.querySelector('#cs-endpoint').value.trim(),
        role: modal.querySelector('#cs-role').value,
        priority: parseInt(modal.querySelector('#cs-priority').value, 10) || 0,
        cert_fingerprint: modal.querySelector('#cs-pin').value.trim(),
        enabled: modal.querySelector('#cs-enabled').checked ? 1 : 0,
        tls_verify: modal.querySelector('#cs-verify').checked ? 1 : 0,
      };
      try {
        if (server) await this.api.cluster.update(server.id, data);
        else await this.api.cluster.create(data);
        modal.remove();
        ui.toast('Server saved', 'success');
        await this.load();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  destroy() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.container = null;
  }
}
