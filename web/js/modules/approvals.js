// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const STATUS_TYPE = {
  pending: 'warning',
  approved: 'success',
  rejected: 'danger',
  expired: 'neutral',
  consumed: 'neutral',
};

const RECOMMENDED_ACTIONS = [
  'firewall.apply',
  'firewall.rollback',
  'firewall.restore',
  'cluster.server.delete',
  'cluster.server.promote',
  'rollout.start',
  'rollout.advance',
  'users.update',
  'replication.promote',
];

const esc = ui.escapeHtml;

export class ApprovalsModule {
  constructor(apiClient) {
    this.api = apiClient;
    this.container = null;
    this.status = 'pending';
    this.requests = [];
    this.policies = [];
    this.groups = [];
    this.servers = [];
  }

  async render(container) {
    this.container = container;
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Approvals</h3>
          <div>
            <select id="ap-filter">
              <option value="pending">Pending</option>
              <option value="approved">Approved</option>
              <option value="rejected">Rejected</option>
              <option value="consumed">Consumed</option>
              <option value="all">All</option>
            </select>
            <button class="btn btn-ghost-sm" id="ap-refresh">Refresh</button>
          </div>
        </div>
        <div class="card-body" id="ap-body"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Approval policies</h3>
          <button class="btn btn-primary" id="ap-policy-add">Add policy</button>
        </div>
        <div class="card-body" id="ap-policies"><div class="empty">Loading…</div></div>
      </div>`;
    container.querySelector('#ap-filter').value = this.status;
    container.querySelector('#ap-filter').onchange = (e) => {
      this.status = e.target.value;
      this.loadRequests();
    };
    container.querySelector('#ap-refresh').onclick = () => this.loadAll();
    container.querySelector('#ap-policy-add').onclick = () => this.policyForm();
    await this.loadAll();
  }

  destroy() {
    this.container = null;
  }

  async loadAll() {
    await Promise.all([this.loadScopes(), this.loadRequests(), this.loadPolicies()]);
  }

  async loadScopes() {
    [this.groups, this.servers] = await Promise.all([
      this.api.groups.list(),
      this.api.cluster.list(),
    ]);
  }

  async loadRequests() {
    try {
      this.requests = await this.api.approvals.list(this.status === 'all' ? '' : this.status);
      this.renderRequests();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  async loadPolicies() {
    try {
      this.policies = await this.api.approvals.policies();
      this.renderPolicies();
    } catch (e) {
      ui.toast(e.message, 'danger');
    }
  }

  renderRequests() {
    const el = this.container?.querySelector('#ap-body');
    if (!el) return;
    if (!this.requests.length) {
      el.innerHTML = '<div class="empty">No approval requests.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Action</th><th>Target</th><th>Requester</th><th>Status</th><th>Votes</th><th>Requested</th><th>Expires</th><th></th></tr></thead>
      <tbody>${this.requests.map((r) => {
        const status = r.status || 'pending';
        return `<tr>
          <td>${esc(r.id)}</td>
          <td class="code">${esc(r.action)}</td>
          <td>${esc(r.target_type)} ${esc(r.target_id)}</td>
          <td>${esc(r.requester || '-')}</td>
          <td>${ui.badge(status, STATUS_TYPE[status] || 'neutral')}</td>
          <td>${esc(r.approve_votes || 0)}/${esc(r.required_approvals || 1)}</td>
          <td>${esc(r.requested_at)}</td>
          <td>${esc(r.expires_at)}</td>
          <td class="cluster-actions">
            ${status === 'pending' ? `
              <button class="btn-ghost-sm" data-action="approve" data-id="${esc(r.id)}">Approve</button>
              <button class="btn-ghost-sm text-danger" data-action="reject" data-id="${esc(r.id)}">Reject</button>` : ''}
          </td>
        </tr>`;
      }).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-action]').forEach((b) => {
      b.onclick = () => this.decide(Number(b.dataset.id), b.dataset.action === 'approve');
    });
  }

  renderPolicies() {
    const el = this.container?.querySelector('#ap-policies');
    if (!el) return;
    if (!this.policies.length) {
      el.innerHTML = '<div class="empty">No approval policies. High-impact actions run without a second approver.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Action</th><th>Scope</th><th>Approver role</th><th>Expires</th><th>Enabled</th><th></th></tr></thead>
      <tbody>${this.policies.map((p) => `<tr>
        <td class="code">${esc(p.action)}</td>
        <td>${esc(p.scope_type)}: ${esc(p.scope_name)}</td>
        <td>${ui.badge(p.approver_role, p.approver_role === 'admin' ? 'danger' : 'warning')}</td>
        <td>${esc(p.expires_minutes)} min</td>
        <td>${p.enabled === '1' ? ui.badge('yes', 'success') : ui.badge('no', 'neutral')}</td>
        <td><button class="btn-ghost-sm text-danger" data-del="${esc(p.id)}">Delete</button></td>
      </tr>`).join('')}</tbody></table></div>`;
    el.querySelectorAll('[data-del]').forEach((b) => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete this approval policy?'))) return;
        try {
          await this.api.approvals.removePolicy(b.dataset.del);
          ui.toast('Policy deleted', 'success');
          await this.loadPolicies();
        } catch (e) {
          ui.toast(e.message, 'danger');
        }
      };
    });
  }

  async decide(id, approve) {
    const overlay = ui.showModal(ui.modal(
      `${approve ? 'Approve' : 'Reject'} request #${id}`,
      `<div class="form-group"><label>Comment (optional)</label>
         <textarea id="ap-comment" rows="3"></textarea></div>`,
      `<button class="btn btn-primary" id="ap-decide">${approve ? 'Approve' : 'Reject'}</button>`,
    ));
    overlay.querySelector('#ap-decide').onclick = async () => {
      const comment = overlay.querySelector('#ap-comment').value.trim();
      try {
        const result = approve
          ? await this.api.approvals.approve(id, comment)
          : await this.api.approvals.reject(id, comment);
        overlay.remove();
        if (result && result.status === 'pending') {
          ui.toast(`Approval recorded (${result.approvals}/${result.required})`, 'success');
        } else {
          ui.toast(`Request ${result.status}`, 'success');
        }
        await this.loadRequests();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  policyForm() {
    const html = `
      <div class="form-group"><label>Action</label>
        <input id="ap-action" list="ap-action-list" placeholder="firewall.apply">
        <datalist id="ap-action-list">${RECOMMENDED_ACTIONS.map((a) => `<option value="${a}">`).join('')}</datalist>
      </div>
      <div class="form-group"><label>Scope</label>
        <select id="ap-scope">
          <option value="global">Global</option>
          <option value="group">Group</option>
          <option value="server">Server</option>
        </select></div>
      <div class="form-group" id="ap-target-wrap" style="display:none"><label>Target</label>
        <select id="ap-target"></select></div>
      <div class="form-group"><label>Approver role</label>
        <select id="ap-role">
          <option value="admin">admin</option>
          <option value="operator">operator</option>
        </select></div>
      <div class="form-group"><label>Required approvals</label>
        <input id="ap-required" type="number" min="1" max="5" value="1"></div>
      <div class="form-group"><label>Approval validity (minutes)</label>
        <input id="ap-expires" type="number" min="1" max="1440" value="30"></div>`;
    const overlay = ui.showModal(ui.modal('Add approval policy', html,
      '<button class="btn btn-primary" id="ap-policy-save">Create</button>'));
    const wrap = overlay.querySelector('#ap-target-wrap');
    const target = overlay.querySelector('#ap-target');
    const refresh = () => {
      const scope = overlay.querySelector('#ap-scope').value;
      if (scope === 'global') {
        wrap.style.display = 'none';
        target.innerHTML = '';
        return;
      }
      wrap.style.display = '';
      const items = scope === 'group' ? this.groups : this.servers;
      target.innerHTML = items.length
        ? items.map((x) => `<option value="${x.id}">${esc(x.name)}</option>`).join('')
        : '<option value="0">(none available)</option>';
    };
    overlay.querySelector('#ap-scope').onchange = refresh;
    refresh();
    overlay.querySelector('#ap-policy-save').onclick = async () => {
      const action = overlay.querySelector('#ap-action').value.trim();
      if (!action) return ui.toast('Action required', 'warning');
      const scope_type = overlay.querySelector('#ap-scope').value;
      try {
        await this.api.approvals.createPolicy({
          action,
          scope_type,
          scope_id: scope_type === 'global' ? 0 : Number(target.value),
          approver_role: overlay.querySelector('#ap-role').value,
          expires_minutes: Number(overlay.querySelector('#ap-expires').value),
          required_approvals: Number(overlay.querySelector('#ap-required').value),
          enabled: 1,
        });
        overlay.remove();
        ui.toast('Policy created', 'success');
        await this.loadPolicies();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }
}
