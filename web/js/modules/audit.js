// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

function statusOf(diff) {
  if (!diff) return '';
  try {
    const parsed = typeof diff === 'string' ? JSON.parse(diff) : diff;
    return parsed.status ?? '';
  } catch { return ''; }
}

function statusBadge(status) {
  if (status === '') return ui.badge('-');
  const s = String(status);
  if (s.startsWith('2')) return ui.badge(s, 'success');
  if (s === '403' || s === '429') return ui.badge(s, 'warning');
  return ui.badge(s, 'danger');
}

export class AuditModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Audit Log</h3>
          <select id="audit-limit" class="select">
            <option value="50">50 entries</option>
            <option value="100" selected>100 entries</option>
            <option value="500">500 entries</option>
            <option value="1000">1000 entries</option>
          </select>
        </div>
        <div class="card-body" id="audit-list"></div>
      </div>
    `;
    document.getElementById('audit-limit').onchange = e => this.load(parseInt(e.target.value, 10));
    await this.load(100);
  }

  async load(limit) {
    try {
      const rows = await this.api.audit.list(limit);
      const el = document.getElementById('audit-list');
      el.innerHTML = ui.createTable(
        ['ID', 'User', 'Action', 'Target', 'IP', 'Status', 'Time'],
        rows,
        r => {
          const target = r.target_id ? `${esc(r.target_type)} #${esc(r.target_id)}` : esc(r.target_type);
          return `<td>${esc(r.id)}</td>
            <td>${esc(r.username || r.user_id || '-')}</td>
            <td>${esc(r.action)}</td>
            <td>${target}</td>
            <td>${esc(r.ip || '-')}</td>
            <td>${statusBadge(statusOf(r.diff))}</td>
            <td>${esc(r.created_at)}</td>`;
        }
      );
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  destroy() {}
}
