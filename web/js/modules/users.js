// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

export class UsersModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Users</h3>
          <button class="btn btn-primary" id="add-user">Add User</button>
        </div>
        <div class="card-body" id="users-list"></div>
      </div>
    `;
    document.getElementById('add-user').onclick = () => this.showCreateModal();
    await this.load();
  }

  async load() {
    try {
      const users = await this.api.users.list();
      const el = document.getElementById('users-list');
      el.innerHTML = ui.createTable(
        ['ID', 'Username', 'Role', 'Created', 'Actions'],
        users,
        u => `<td>${esc(u.id)}</td><td>${esc(u.username)}</td>
          <td>${ui.badge(u.role, u.role === 'admin' ? 'danger' : u.role === 'operator' ? 'warning' : 'info')}</td>
          <td>${esc(u.created_at)}</td>
          <td><button class="btn-ghost-sm" data-action="edit" data-id="${esc(u.id)}" data-name="${esc(u.username)}" data-role="${esc(u.role)}">Edit</button>
              <button class="btn-ghost-sm" data-action="scopes" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Scopes</button>
              <button class="btn-ghost-sm btn-danger" data-action="delete" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="edit"]').forEach(b => b.onclick = () => this.showEditModal(b.dataset));
      el.querySelectorAll('[data-action="scopes"]').forEach(b => b.onclick = () => this.showScopesModal(b.dataset));
      el.querySelectorAll('[data-action="delete"]').forEach(b => b.onclick = () => this.deleteUser(b.dataset));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  showCreateModal() {
    const html = `
      <div class="form-group"><label>Username</label><input id="user-name" placeholder="operator1"></div>
      <div class="form-group"><label>Password</label><input id="user-pass" type="password" autocomplete="new-password"></div>
      <div class="form-group"><label>Role</label>
        <select id="user-role">
          <option value="viewer">viewer (read-only)</option>
          <option value="operator">operator (firewall)</option>
          <option value="admin">admin (everything)</option>
        </select></div>
    `;
    const modal = ui.showModal(ui.modal('Add User', html, '<button class="btn btn-primary" id="save-user">Create</button>'));
    modal.querySelector('#save-user').onclick = async () => {
      const username = modal.querySelector('#user-name').value.trim();
      const password = modal.querySelector('#user-pass').value;
      const role = modal.querySelector('#user-role').value;
      if (!username || !password) return ui.toast('Username and password required', 'warning');
      try {
        await this.api.users.create({ username, password, role });
        modal.remove();
        ui.toast('User created', 'success');
        await this.load();
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  showEditModal(dataset) {
    const html = `
      <div class="form-group"><label>Role for ${esc(dataset.name)}</label>
        <select id="edit-role">
          <option value="viewer" ${dataset.role === 'viewer' ? 'selected' : ''}>viewer (read-only)</option>
          <option value="operator" ${dataset.role === 'operator' ? 'selected' : ''}>operator (firewall)</option>
          <option value="admin" ${dataset.role === 'admin' ? 'selected' : ''}>admin (everything)</option>
        </select></div>
      <div class="form-group"><label>New password (leave empty to keep)</label>
        <input id="edit-pass" type="password" autocomplete="new-password"></div>
    `;
    const modal = ui.showModal(ui.modal('Edit User', html, '<button class="btn btn-primary" id="save-edit">Save</button>'));
    modal.querySelector('#save-edit').onclick = async () => {
      const role = modal.querySelector('#edit-role').value;
      const password = modal.querySelector('#edit-pass').value;
      const data = { role };
      if (password) data.password = password;
      try {
        await this.api.users.update(dataset.id, data);
        modal.remove();
        ui.toast('User updated (sessions revoked)', 'success');
        await this.load();
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  async deleteUser(dataset) {
    if (!(await ui.confirmModal(`Delete user ${dataset.name}?`))) return;
    try {
      await this.api.users.delete(dataset.id);
      ui.toast('User deleted', 'success');
      await this.load();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async showScopesModal(dataset) {
    let bindings, groups, servers;
    try {
      [bindings, groups, servers] = await Promise.all([
        this.api.users.bindings(dataset.id),
        this.api.groups.list(),
        this.api.cluster.list(),
      ]);
    } catch (e) {
      return ui.toast(e.message, 'danger');
    }
    const rows = bindings.map(b => `<tr>
      <td>${ui.badge(b.role, b.role === 'admin' ? 'danger' : b.role === 'operator' ? 'warning' : 'info')}</td>
      <td>${esc(b.scope_type)}</td>
      <td>${esc(b.scope_name)}</td>
      <td><button class="btn-ghost-sm text-danger" data-del="${esc(b.id)}">Remove</button></td>
    </tr>`).join('');
    const html = `
      <div class="table-wrap"><table>
        <thead><tr><th>Role</th><th>Scope</th><th>Name</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="4" class="empty">No extra scopes</td></tr>'}</tbody>
      </table></div>
      <h4 style="margin-top:14px">Add binding</h4>
      <div class="form-group"><label>Role</label>
        <select id="b-role">
          <option value="viewer">viewer</option>
          <option value="operator">operator</option>
          <option value="admin">admin</option>
        </select></div>
      <div class="form-group"><label>Scope</label>
        <select id="b-scope">
          <option value="global">Global</option>
          <option value="group">Group</option>
          <option value="server">Server</option>
        </select></div>
      <div class="form-group" id="b-target-wrap" style="display:none"><label>Target</label>
        <select id="b-target"></select></div>`;
    const modal = ui.showModal(ui.modal(`Scopes for ${dataset.name}`, html,
      '<button class="btn btn-primary" id="b-add">Add binding</button>'));
    const targetWrap = modal.querySelector('#b-target-wrap');
    const targetSelect = modal.querySelector('#b-target');
    const refreshTargets = () => {
      const scope = modal.querySelector('#b-scope').value;
      if (scope === 'global') {
        targetWrap.style.display = 'none';
        targetSelect.innerHTML = '';
        return;
      }
      targetWrap.style.display = '';
      const items = scope === 'group' ? groups : servers;
      targetSelect.innerHTML = items.length
        ? items.map(x => `<option value="${x.id}">${esc(x.name)}</option>`).join('')
        : '<option value="0">(none available)</option>';
    };
    modal.querySelector('#b-scope').onchange = refreshTargets;
    refreshTargets();
    modal.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => {
      try {
        await this.api.users.removeBinding(dataset.id, b.dataset.del);
        modal.remove();
        ui.toast('Binding removed', 'success');
        await this.showScopesModal(dataset);
      } catch (e) { ui.toast(e.message, 'danger'); }
    });
    modal.querySelector('#b-add').onclick = async () => {
      const scope_type = modal.querySelector('#b-scope').value;
      const data = {
        role: modal.querySelector('#b-role').value,
        scope_type,
        scope_id: scope_type === 'global' ? 0 : Number(targetSelect.value),
      };
      try {
        await this.api.users.addBinding(dataset.id, data);
        modal.remove();
        ui.toast('Binding added', 'success');
        await this.showScopesModal(dataset);
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  destroy() {}
}
