// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

function activeBadge(active) {
  const type = active === 'active' ? 'success' : active === 'failed' ? 'danger' : 'neutral';
  return ui.badge(active || '-', type);
}

export class ServicesModule {
  constructor(api) { this.api = api; this.filter = ''; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Systemd Services</h3>
          <div style="display:flex; gap: var(--sp-2);">
            <input id="svc-filter" placeholder="Filter units…" style="width: 220px;">
            <button class="btn btn-ghost-sm" id="refresh-services">Refresh</button>
          </div>
        </div>
        <div class="card-body" id="svc-list"></div>
      </div>
    `;
    document.getElementById('refresh-services').onclick = () => this.load();
    document.getElementById('svc-filter').oninput = e => { this.filter = e.target.value.toLowerCase(); this.renderRows(); };
    await this.load();
  }

  async load() {
    try {
      this.units = await this.api.system.services();
      this.renderRows();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  renderRows() {
    const el = document.getElementById('svc-list');
    if (!el || !this.units) return;
    const rows = this.units.filter(u =>
      !this.filter ||
      (u.unit || '').toLowerCase().includes(this.filter) ||
      (u.description || '').toLowerCase().includes(this.filter));
    el.innerHTML = ui.createTable(['Unit', 'Active', 'Sub', 'Description'], rows, u =>
      `<td>${esc(u.unit)}</td>
       <td>${activeBadge(u.active)}</td>
       <td>${esc(u.sub || '-')}</td>
       <td>${esc(u.description || '')}</td>`);
  }

  destroy() {}
}
