// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const SEVERITY_TYPE = { info: 'info', warning: 'warning', critical: 'danger' };
const STATE_TYPE = { open: 'warning', ack: 'neutral', resolved: 'success' };

const EVENT_TYPES = [
  'node_offline',
  'node_degraded',
  'cert_expiring',
  'apply_failed',
  'drift',
  'replication_lag',
];

const esc = ui.escapeHtml;

export class AlertsModule {
  constructor(apiClient) {
    this.api = apiClient;
    this.container = null;
    this.state = 'open';
    this.events = [];
    this.channels = [];
    this.rules = [];
    this.servers = [];
  }

  async render(container) {
    this.container = container;
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Alert events</h3>
          <div>
            <select id="al-state">
              <option value="open">Open</option>
              <option value="ack">Acknowledged</option>
              <option value="resolved">Resolved</option>
              <option value="all">All</option>
            </select>
            <button class="btn btn-ghost-sm" id="al-refresh">Refresh</button>
          </div>
        </div>
        <div class="card-body" id="al-events"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Notification channels</h3>
          <button class="btn btn-primary" id="al-channel-add">Add channel</button>
        </div>
        <div class="card-body" id="al-channels"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Alert rules</h3>
          <button class="btn btn-primary" id="al-rule-add">Add rule</button>
        </div>
        <div class="card-body" id="al-rules"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header"><h3 class="card-title">Drift baseline</h3></div>
        <div class="card-body">
          <div class="form-group"><label>Server</label>
            <select id="al-baseline-server"></select></div>
          <button class="btn btn-ghost-sm" id="al-baseline-set">Set baseline from current node config</button>
        </div>
      </div>`;

    container.querySelector('#al-state').value = this.state;
    container.querySelector('#al-state').onchange = (e) => {
      this.state = e.target.value;
      this.loadEvents();
    };
    container.querySelector('#al-refresh').onclick = () => this.loadAll();
    container.querySelector('#al-channel-add').onclick = () => this.channelForm();
    container.querySelector('#al-rule-add').onclick = () => this.ruleForm();
    container.querySelector('#al-baseline-set').onclick = () => this.setBaseline();
    await this.loadAll();
  }

  destroy() {
    this.container = null;
  }

  async loadAll() {
    await Promise.all([this.loadServers(), this.loadEvents(), this.loadChannels(), this.loadRules()]);
  }

  async loadServers() {
    try {
      this.servers = await this.api.cluster.list();
    } catch {
      this.servers = [];
    }
    const select = this.container?.querySelector('#al-baseline-server');
    if (select) {
      select.innerHTML = this.servers.length
        ? this.servers.map((s) => `<option value="${s.id}">${esc(s.name)} (${esc(s.status || 'offline')})</option>`).join('')
        : '<option value="0">(no servers)</option>';
    }
  }

  async loadEvents() {
    try {
      this.events = await this.api.alerts.events(this.state === 'all' ? '' : this.state);
      this.renderEvents();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  async loadChannels() {
    try {
      this.channels = await this.api.alerts.channels();
      this.renderChannels();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  async loadRules() {
    try {
      this.rules = await this.api.alerts.rules();
      this.renderRules();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderEvents() {
    const el = this.container?.querySelector('#al-events');
    if (!el) return;
    if (!this.events.length) {
      el.innerHTML = '<div class="empty">No alert events.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Type</th><th>Severity</th><th>Server</th><th>State</th><th>Message</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${this.events.map((e) => `<tr>
        <td>${esc(e.id)}</td>
        <td class="code">${esc(e.event_type)}</td>
        <td>${ui.badge(e.severity, SEVERITY_TYPE[e.severity] || 'neutral')}</td>
        <td>${esc(e.server_name || (e.server_id ? e.server_id : '-'))}</td>
        <td>${ui.badge(e.state, STATE_TYPE[e.state] || 'neutral')}</td>
        <td>${esc(e.message)}</td>
        <td>${esc(e.last_seen)}</td>
        <td class="cluster-actions">
          ${e.state === 'open' ? `<button class="btn-ghost-sm" data-action="ack" data-id="${esc(e.id)}">Ack</button>` : ''}
          ${e.state !== 'resolved' ? `<button class="btn-ghost-sm" data-action="resolve" data-id="${esc(e.id)}">Resolve</button>` : ''}
        </td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-action]').forEach((b) => {
      b.onclick = async () => {
        try {
          if (b.dataset.action === 'ack') await this.api.alerts.ack(b.dataset.id);
          else await this.api.alerts.resolve(b.dataset.id);
          ui.toast('Event updated', 'success');
          await this.loadEvents();
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

  renderChannels() {
    const el = this.container?.querySelector('#al-channels');
    if (!el) return;
    if (!this.channels.length) {
      el.innerHTML = '<div class="empty">No channels yet.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Kind</th><th>Target</th><th>Enabled</th><th></th></tr></thead>
      <tbody>${this.channels.map((c) => `<tr>
        <td><strong>${esc(c.name)}</strong></td>
        <td>${ui.badge(c.kind, 'neutral')}</td>
        <td class="code">${esc(c.target || '-')}</td>
        <td>${c.enabled === '1' ? ui.badge('yes', 'success') : ui.badge('no', 'neutral')}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-test="${esc(c.id)}">Test</button>
          <button class="btn-ghost-sm text-danger" data-del="${esc(c.id)}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-test]').forEach((b) => {
      b.onclick = async () => {
        try {
          await this.api.alerts.testChannel(b.dataset.test);
          ui.toast('Test notification sent', 'success');
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
    el.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete this channel? Rules using it are unlinked.'))) return;
        try {
          await this.api.alerts.removeChannel(b.dataset.del);
          ui.toast('Channel deleted', 'success');
          await Promise.all([this.loadChannels(), this.loadRules()]);
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

  renderRules() {
    const el = this.container?.querySelector('#al-rules');
    if (!el) return;
    if (!this.rules.length) {
      el.innerHTML = '<div class="empty">No rules. Events are recorded but not delivered.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Event</th><th>Severity</th><th>Channel</th><th>Min interval</th><th>Enabled</th><th></th></tr></thead>
      <tbody>${this.rules.map((r) => `<tr>
        <td class="code">${esc(r.event_type)}</td>
        <td>${ui.badge(r.severity, SEVERITY_TYPE[r.severity] || 'neutral')}</td>
        <td>${esc(r.channel_name || '-')}</td>
        <td>${esc(r.min_interval_seconds)} s</td>
        <td>${r.enabled === '1' ? ui.badge('yes', 'success') : ui.badge('no', 'neutral')}</td>
        <td><button class="btn-ghost-sm text-danger" data-del="${esc(r.id)}">Delete</button></td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete this rule?'))) return;
        try {
          await this.api.alerts.removeRule(b.dataset.del);
          ui.toast('Rule deleted', 'success');
          await this.loadRules();
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

  channelForm() {
    const html = `
      <div class="form-group"><label>Name</label><input id="ch-name" maxlength="63"></div>
      <div class="form-group"><label>Kind</label>
        <select id="ch-kind">
          <option value="journal">journal (syslog)</option>
          <option value="webhook">webhook</option>
          <option value="email">email (sendmail)</option>
        </select></div>
      <div class="form-group"><label>Target</label>
        <input id="ch-target" placeholder="https://hooks.example/... or ops@example.com">
        <small>Journal channels ignore the target.</small></div>`;
    const overlay = ui.showModal(ui.modal('Add channel', html,
      '<button class="btn btn-primary" id="ch-save">Create</button>'));
    overlay.querySelector('#ch-save').onclick = async () => {
      try {
        await this.api.alerts.createChannel({
          name: overlay.querySelector('#ch-name').value.trim(),
          kind: overlay.querySelector('#ch-kind').value,
          target: overlay.querySelector('#ch-target').value.trim(),
          enabled: 1,
        });
        overlay.remove();
        ui.toast('Channel created', 'success');
        await this.loadChannels();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  ruleForm() {
    const channels = this.channels.map((c) => `<option value="${c.id}">${esc(c.name)}</option>`).join('');
    const html = `
      <div class="form-group"><label>Event type</label>
        <input id="ru-event" list="ru-events" placeholder="node_offline">
        <datalist id="ru-events">${EVENT_TYPES.map((e) => `<option value="${e}">`).join('')}</datalist></div>
      <div class="form-group"><label>Severity</label>
        <select id="ru-severity"><option value="info">info</option><option value="warning" selected>warning</option><option value="critical">critical</option></select></div>
      <div class="form-group"><label>Channel</label>
        <select id="ru-channel">${channels || '<option value="0">(create a channel first)</option>'}</select></div>
      <div class="form-group"><label>Minimum interval (seconds)</label>
        <input id="ru-interval" type="number" min="0" max="86400" value="300"></div>`;
    const overlay = ui.showModal(ui.modal('Add rule', html,
      '<button class="btn btn-primary" id="ru-save">Create</button>'));
    overlay.querySelector('#ru-save').onclick = async () => {
      try {
        await this.api.alerts.createRule({
          event_type: overlay.querySelector('#ru-event').value.trim(),
          severity: overlay.querySelector('#ru-severity').value,
          channel_id: Number(overlay.querySelector('#ru-channel').value),
          min_interval_seconds: Number(overlay.querySelector('#ru-interval').value),
          enabled: 1,
        });
        overlay.remove();
        ui.toast('Rule created', 'success');
        await this.loadRules();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async setBaseline() {
    const serverId = Number(this.container?.querySelector('#al-baseline-server').value || 0);
    if (!serverId) return ui.toast('No server selected', 'warning');
    try {
      const res = await this.api.alerts.setBaseline(serverId);
      ui.toast(`Baseline set (${res.config_checksum.slice(0, 12)}…)`, 'success');
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }
}
