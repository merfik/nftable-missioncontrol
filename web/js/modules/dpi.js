// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

export class DPIModule {
  constructor(apiClient) {
    this.api = apiClient;
    this.container = null;
    this.apps = [];
    this.profiles = [];
    this.servers = [];
    this.selectedApp = null;
    this.selectedServer = null;
  }

  async render(container) {
    this.container = container;
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">DPI applications</h3>
          <button class="btn btn-ghost-sm" id="dpi-apps-refresh">Refresh</button>
        </div>
        <div class="card-body" id="dpi-apps"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Application profiles</h3>
          <button class="btn btn-primary" id="dpi-profile-add">Add profile</button>
        </div>
        <div class="card-body" id="dpi-profiles"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Proxy enforcement</h3>
          <label class="form-label" style="margin-bottom: 8px">Proxy DPI enforcement to enforcement point</label>
          <select id="dpi-proxy-server" class="select" style="width: 200px; margin-bottom: 8px"></select>
          <div class="form-group" style="display: flex; gap: 8px">
            <input id="dpi-proxy-path" type="text" placeholder="/api/v1/dpi/apps" class="input" style="flex: 1">
            <button class="btn btn-primary" id="dpi-proxy-execute">Proxy request</button>
          </div>
          <div class="card-body" id="dpi-proxy-result"><div class="empty">Select a server and path to proxy DPI requests</div></div>
        </div>
      </div>`;

    container.querySelector('#dpi-apps-refresh').onclick = () => this.loadAll();
    container.querySelector('#dpi-profile-add').onclick = () => this.profileForm();
    container.querySelector('#dpi-proxy-execute').onclick = () => this.proxyDpi();
    await this.loadAll();
  }

  destroy() {
    this.container = null;
  }

  async loadAll() {
    await Promise.all([this.loadApps(), this.loadProfiles(), this.loadServers()]);
  }

  async loadApps() {
    try {
      this.apps = await this.api.dpi.apps();
      this.renderApps();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderApps() {
    const el = this.container?.querySelector('#dpi-apps');
    if (!el) return;
    if (!this.apps.length) {
      el.innerHTML = '<div class="empty">No DPI flows detected yet. Steer traffic into NFQUEUE on fw-a/fw-b to start seeing applications.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Application</th><th>Flows</th><th>Packets</th><th>First seen</th><th>Last seen</th><th></th></tr></thead>
      <tbody>${this.apps.map((a) => `<tr>
        <td><strong class="code">${esc(a.app_proto)}</strong></td>
        <td>${Number(a.flow_count || 0).toLocaleString()}</td>
        <td>${Number(a.packet_count || 0).toLocaleString()}</td>
        <td>${esc(a.first_seen)}</td>
        <td>${esc(a.last_seen)}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-action="flows" data-app="${esc(a.app_proto)}">Flows</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-action="flows"]').forEach((b) => {
      b.onclick = async () => {
        this.selectedApp = b.dataset.app;
        await this.loadAppFlows();
      };
    });
  }

  async loadAppFlows() {
    if (!this.selectedApp) return;
    try {
      const flows = await this.api.dpi.appFlows(this.selectedApp);
      this.renderAppFlows(flows);
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderAppFlows(flows) {
    const el = this.container?.querySelector('#dpi-apps');
    if (!el) return;
    if (!flows.length) {
      el.innerHTML = `<div class="empty">No flows for <strong>${esc(this.selectedApp)}</strong>.</div>
        <button class="btn btn-ghost-sm" id="dpi-apps-back">← Back to applications</button>`;
    } else {
      el.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Source</th><th>Destination</th><th>SPort</th><th>DPort</th><th>Proto</th><th>Conf.</th><th>Packets</th><th>First seen</th><th>Last seen</th></tr></thead>
        <tbody>${flows.map((f) => `<tr>
          <td class="code">${esc(f.src_ip)}</td>
          <td class="code">${esc(f.dst_ip)}</td>
          <td>${esc(f.src_port)}</td>
          <td>${esc(f.dst_port)}</td>
          <td>${esc(f.ip_proto)}</td>
          <td>${Number(f.confidence || 0)}%</td>
          <td>${Number(f.packet_count || 1).toLocaleString()}</td>
          <td>${esc(f.first_seen)}</td>
          <td>${esc(f.last_seen)}</td>
        </tr>`).join('')}</tbody></table></div>
        <button class="btn btn-ghost-sm" id="dpi-apps-back">← Back to applications</button>`;
    }
    el.querySelector('#dpi-apps-back').onclick = () => {
      this.selectedApp = null;
      this.renderApps();
    };
  }

  async loadProfiles() {
    try {
      this.profiles = await this.api.dpi.appProfiles.list();
      this.renderProfiles();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderProfiles() {
    const el = this.container?.querySelector('#dpi-profiles');
    if (!el) return;
    if (!this.profiles.length) {
      el.innerHTML = '<div class="empty">No application profiles yet. Create one to allow/drop/reject traffic by application.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Application</th><th>Action</th><th>Created</th><th></th></tr></thead>
      <tbody>${this.profiles.map((p) => `<tr>
        <td><strong>${esc(p.name)}</strong></td>
        <td class="code">${esc(p.app_proto)}</td>
        <td>${ui.badge(p.action, p.action === 'drop' ? 'danger' : p.action === 'reject' ? 'warning' : 'success')}</td>
        <td>${esc(p.created_at)}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-edit="${esc(p.id)}">Edit</button>
          <button class="btn-ghost-sm text-danger" data-del="${esc(p.id)}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-edit]').forEach((b) => {
      b.onclick = async () => this.profileForm(b.dataset.edit);
    });
    el.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete this application profile?'))) return;
        try {
          await this.api.dpi.appProfiles.delete(b.dataset.del);
          ui.toast('Profile deleted', 'success');
          await this.loadProfiles();
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

    overlay.querySelector('#dpi-profile-save').onclick = async () => {
      try {
        const payload = {
          name: overlay.querySelector('#dpi-profile-name').value.trim(),
          app_proto: overlay.querySelector('#dpi-profile-app').value.trim(),
          action: overlay.querySelector('#dpi-profile-action').value,
        };
        if (!payload.name || !payload.app_proto) {
          return ui.toast('Name and application are required', 'warning');
        }
        if (profile) {
          await this.api.dpi.appProfiles.update(profile.id, { action: payload.action });
          ui.toast('Profile updated', 'success');
        } else {
          await this.api.dpi.appProfiles.create(payload);
          ui.toast('Profile created', 'success');
        }
        overlay.remove();
        await this.loadProfiles();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async loadServers() {
    try {
      this.servers = await this.api.dpi.proxies.list();
    } catch {
      this.servers = [];
    }
    const el = this.container?.querySelector('#dpi-proxy-server');
    if (!el) return;
    el.innerHTML = '<option value="">Select enforcement point</option>' +
      this.servers.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.status || 'offline')})</option>`).join('');
  }

  async loadAppFlows() {
    if (!this.selectedApp) return;
    try {
      const flows = await this.api.dpi.appFlows(this.selectedApp);
      this.renderAppFlows(flows);
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderAppFlows(flows) {
    const el = this.container?.querySelector('#dpi-apps');
    if (!el) return;
    if (!flows.length) {
      el.innerHTML = `<div class="empty">No flows for <strong>${esc(this.selectedApp)}</strong>.</div>
        <button class="btn btn-ghost-sm" id="dpi-apps-back">← Back to applications</button>`;
    } else {
      el.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Source</th><th>Destination</th><th>SPort</th><th>DPort</th><th>Proto</th><th>Conf.</th><th>Packets</th><th>First seen</th><th>Last seen</th></tr></thead>
        <tbody>${flows.map((f) => `<tr>
          <td class="code">${esc(f.src_ip)}</td>
          <td class="code">${esc(f.dst_ip)}</td>
          <td>${esc(f.src_port)}</td>
          <td>${esc(f.dst_port)}</td>
          <td>${esc(f.ip_proto)}</td>
          <td>${Number(f.confidence || 0)}%</td>
          <td>${Number(f.packet_count || 1).toLocaleString()}</td>
          <td>${esc(f.first_seen)}</td>
          <td>${esc(f.last_seen)}</td>
        </tr>`).join('')}</tbody></table></div>
        <button class="btn btn-ghost-sm" id="dpi-apps-back">← Back to applications</button>`;
    }
    el.querySelector('#dpi-apps-back').onclick = () => {
      this.selectedApp = null;
      this.renderApps();
    };
  }

  async loadProfiles() {
    try {
      this.profiles = await this.api.dpi.appProfiles.list();
      this.renderProfiles();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderProfiles() {
    const el = this.container?.querySelector('#dpi-profiles');
    if (!el) return;
    if (!this.profiles.length) {
      el.innerHTML = '<div class="empty">No application profiles yet. Create one to allow/drop/reject traffic by application.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Application</th><th>Action</th><th>Created</th><th></th></tr></thead>
      <tbody>${this.profiles.map((p) => `<tr>
        <td><strong>${esc(p.name)}</strong></td>
        <td class="code">${esc(p.app_proto)}</td>
        <td>${ui.badge(p.action, p.action === 'drop' ? 'danger' : p.action === 'reject' ? 'warning' : 'success')}</td>
        <td>${esc(p.created_at)}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-edit="${esc(p.id)}">Edit</button>
          <button class="btn-ghost-sm text-danger" data-del="${esc(p.id)}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-edit]').forEach((b) => {
      b.onclick = async () => this.profileForm(b.dataset.edit);
    });
    el.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete this application profile?'))) return;
        try {
          await this.api.dpi.appProfiles.delete(b.dataset.del);
          ui.toast('Profile deleted', 'success');
          await this.loadProfiles();
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

  async profileForm(id) {
    const profile = this.profiles.find((p) => String(p.id) === String(id)) || null;
    const actions = ['allow', 'drop', 'reject'];
    const html = `
      <div class="form-group"><label>Name</label><input id="dpi-profile-name" maxlength="128" value="${esc(profile?.name || '')}"></div>
      <div class="form-group"><label>Application protocol</label>
        <input id="dpi-profile-app" list="dpi-profile-apps" value="${esc(profile?.app_proto || '')}">
        <datalist id="dpi-profile-apps">${this.apps.map((a) => `<option value="${esc(a.app_proto)}">`).join('')}</datalist></div>
      <div class="form-group"><label>Action</label>
        <select id="dpi-profile-action">${actions.map((a) => `<option value="${a}" ${profile?.action === a ? 'selected' : ''}>${a}</option>`).join('')}</select></div>`;
    const overlay = ui.showModal(ui.modal(
      profile ? 'Edit application profile' : 'Add application profile',
      html,
      `<button class="btn btn-primary" id="dpi-profile-save">${profile ? 'Save' : 'Create'}</button>`));
    overlay.querySelector('#dpi-profile-save').onclick = async () => {
      try {
        const payload = {
          name: overlay.querySelector('#dpi-profile-name').value.trim(),
          app_proto: overlay.querySelector('#dpi-profile-app').value.trim(),
          action: overlay.querySelector('#dpi-profile-action').value,
        };
        if (!payload.name || !payload.app_proto) {
          return ui.toast('Name and application are required', 'warning');
        }
        if (profile) {
          await this.api.dpi.appProfiles.update(profile.id, { action: payload.action });
          ui.toast('Profile updated', 'success');
        } else {
          await this.api.dpi.appProfiles.create(payload);
          ui.toast('Profile created', 'success');
        }
        overlay.remove();
        await this.loadProfiles();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async proxyDpi() {
    const serverSelect = this.container?.querySelector('#dpi-proxy-server');
    const pathInput = this.container?.querySelector('#dpi-proxy-path');
    const resultEl = this.container?.querySelector('#dpi-proxy-result');
    if (!serverSelect || !pathInput || !resultEl) return;

    const serverId = serverSelect.value;
    const path = pathInput.value.trim();
    if (!serverId) return ui.toast('Select an enforcement point', 'warning');
    if (!path) return ui.toast('Enter a proxy path', 'warning');

    try {
      const data = await this.api.dpi.proxies.dpi(serverId, path);
      resultEl.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>Key</th><th>Value</th></tr></thead>
        <tbody>${Object.entries(data).map(([k, v]) => `<tr><td>${esc(k)}</td><td class="code">${esc(JSON.stringify(v))}</td></tr>`).join('')}</tbody></table></div>`;
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }
}
