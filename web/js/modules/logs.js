// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

const PRIORITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];

function priorityName(value) {
  const idx = parseInt(value, 10);
  return Number.isNaN(idx) ? '-' : (PRIORITIES[idx] || String(idx));
}

function fieldValue(value) {
  if (Array.isArray(value)) return value.join(' ');
  if (value === null || value === undefined) return '';
  return String(value);
}

function entryTime(entry) {
  const usec = Number(entry.__REALTIME_TIMESTAMP);
  if (!Number.isFinite(usec)) return '';
  return new Date(usec / 1000).toLocaleString();
}

function priorityBadge(entry) {
  const name = priorityName(entry.PRIORITY);
  const type = name === 'err' || name === 'crit' || name === 'emerg' || name === 'alert'
    ? 'danger' : name === 'warning' ? 'warning' : 'neutral';
  return ui.badge(name, type);
}

export class LogsModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Journal (last 100)</h3>
          <button class="btn btn-ghost-sm" id="refresh-logs">Refresh</button>
        </div>
        <div class="card-body" id="logs-list"></div>
      </div>
    `;
    document.getElementById('refresh-logs').onclick = () => this.load();
    await this.load();
  }

  async load() {
    try {
      const entries = await this.api.system.logs();
      const el = document.getElementById('logs-list');
      el.innerHTML = ui.createTable(['Time', 'Priority', 'Unit', 'Message'], entries, e =>
        `<td style="white-space:nowrap;">${esc(entryTime(e))}</td>
         <td>${priorityBadge(e)}</td>
         <td>${esc(e._SYSTEMD_UNIT || e.SYSLOG_IDENTIFIER || '-')}</td>
         <td class="code">${esc(fieldValue(e.MESSAGE))}</td>`);
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  destroy() {}
}
