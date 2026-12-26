// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

export class NetworkModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Interfaces</h3>
          <button class="btn btn-ghost-sm" id="refresh-ifaces">Refresh</button>
        </div>
        <div class="card-body" id="net-ifaces"></div>
      </div>
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Routes</h3>
          <button class="btn btn-ghost-sm" id="refresh-routes">Refresh</button>
        </div>
        <div class="card-body" id="net-routes"></div>
      </div>
    `;
    document.getElementById('refresh-ifaces').onclick = () => this.loadIfaces();
    document.getElementById('refresh-routes').onclick = () => this.loadRoutes();
    await Promise.all([this.loadIfaces(), this.loadRoutes()]);
  }

  async loadIfaces() {
    try {
      const ifaces = await this.api.network.interfaces();
      const el = document.getElementById('net-ifaces');
      el.innerHTML = ui.createTable(['Interface', 'State', 'MTU', 'Addresses'], ifaces, i => {
        const addrs = (i.addr_info || [])
          .map(a => `${a.local}${a.prefixlen !== undefined ? '/' + a.prefixlen : ''}`)
          .map(esc).join('<br>');
        const state = i.operstate || '-';
        return `<td>${esc(i.ifname)}</td>
          <td>${ui.badge(state, state === 'UP' ? 'success' : 'neutral')}</td>
          <td>${esc(i.mtu)}</td>
          <td class="code">${addrs || '-'}</td>`;
      });
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async loadRoutes() {
    try {
      const routes = await this.api.network.routes();
      const el = document.getElementById('net-routes');
      el.innerHTML = ui.createTable(['Destination', 'Gateway', 'Device', 'Protocol', 'Metric'], routes, r =>
        `<td class="code">${esc(r.dst || 'default')}</td>
         <td class="code">${esc(r.gateway || '-')}</td>
         <td>${esc(r.dev || '-')}</td>
         <td>${esc(r.protocol || '-')}</td>
         <td>${esc(r.metric ?? '-')}</td>`);
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  destroy() {}
}
