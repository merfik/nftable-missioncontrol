// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const ROLLOUT_BADGE = {
  pending: 'neutral',
  canary_running: 'warning',
  canary_ok: 'success',
  rolling: 'warning',
  paused: 'warning',
  failed: 'danger',
  completed: 'success',
  aborted: 'neutral',
  rolled_back: 'neutral',
};

const TARGET_BADGE = {
  pending: 'neutral',
  running: 'warning',
  applied: 'success',
  failed: 'danger',
  skipped: 'neutral',
  rolled_back: 'neutral',
  rollback_failed: 'danger',
};

const esc = (v) => ui.escapeHtml(v);

function diffText(d) {
  if (!d) return '-';
  const parts = [
    `tables +${d.tables_added}/-${d.tables_removed}`,
    `chains +${d.chains_added}/-${d.chains_removed}`,
    `rules +${d.rules_added}/-${d.rules_removed}/~${d.rules_changed}`,
  ];
  const sets = (d.sets_added || 0) + (d.sets_removed || 0) + (d.sets_changed || 0);
  const elems = (d.set_elements_added || 0) + (d.set_elements_removed || 0) +
    (d.set_elements_changed || 0);
  if (sets || elems) {
    parts.push(`sets +${d.sets_added || 0}/-${d.sets_removed || 0}/~${d.sets_changed || 0}`);
    parts.push(`set elements +${d.set_elements_added || 0}/-${d.set_elements_removed || 0}/~${d.set_elements_changed || 0}`);
  }
  return parts.join(', ');
}

function parseJsonField(value, label) {
  try {
    return JSON.parse(value);
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
}

export class PoliciesModule {
  constructor(apiClient) {
    this.api = apiClient;
    this.container = null;
    this.groups = [];
    this.tags = [];
    this.templates = [];
    this.rollouts = [];
    this.servers = [];
  }

  async render(container) {
    this.container = container;
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Server groups</h3>
          <div><button class="btn btn-primary" data-action="group-add">Add group</button></div>
        </div>
        <div class="card-body" id="groups-body"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Tags</h3>
          <div>
            <button class="btn btn-ghost-sm" data-action="tag-assign">Assign tags</button>
            <button class="btn btn-primary" data-action="tag-add">Add tag</button>
          </div>
        </div>
        <div class="card-body" id="tags-body"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Policy templates</h3>
          <div><button class="btn btn-primary" data-action="template-add">Add template</button></div>
        </div>
        <div class="card-body" id="templates-body"><div class="empty">Loading…</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Rollouts</h3>
          <div><button class="btn btn-primary" data-action="rollout-add">New rollout</button></div>
        </div>
        <div class="card-body" id="rollouts-body"><div class="empty">Loading…</div></div>
      </div>`;

    // The container (#content) persists across module switches: keep the
    // bound handler so destroy() can remove it, otherwise every visit adds
    // another listener and actions would fire multiple times.
    this._onClick = (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      this.action(btn.dataset.action, btn.dataset)
        .catch((err) => ui.toast(err.message, 'danger'));
    };
    container.addEventListener('click', this._onClick);
    await this.loadAll();
  }

  destroy() {
    if (this.container && this._onClick) {
      this.container.removeEventListener('click', this._onClick);
    }
    this._onClick = null;
    this.container = null;
  }

  async loadAll() {
    await Promise.all([
      this.loadServers(),
      this.loadGroups(),
      this.loadTags(),
      this.loadTemplates(),
      this.loadRollouts(),
    ]);
  }

  async loadServers() {
    this.servers = await this.api.cluster.list();
  }

  async loadGroups() {
    this.groups = await this.api.groups.list();
    this.renderGroups();
  }

  async loadTags() {
    this.tags = await this.api.tags.list();
    this.renderTags();
  }

  async loadTemplates() {
    this.templates = await this.api.templates.list();
    this.renderTemplates();
  }

  async loadRollouts() {
    this.rollouts = await this.api.rollouts.list();
    this.renderRollouts();
  }

  /* ---------- rendering ---------- */

  renderGroups() {
    const el = this.container?.querySelector('#groups-body');
    if (!el) return;
    if (!this.groups.length) {
      el.innerHTML = '<div class="empty">No groups yet.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Description</th><th>Servers</th><th></th></tr></thead>
      <tbody>${this.groups.map((g) => `<tr>
        <td><strong>${esc(g.name)}</strong></td>
        <td>${esc(g.description || '')}</td>
        <td>${esc(g.server_count)}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-action="group-members" data-id="${g.id}">Members</button>
          <button class="btn-ghost-sm" data-action="group-edit" data-id="${g.id}">Edit</button>
          <button class="btn-ghost-sm text-danger" data-action="group-delete" data-id="${g.id}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  renderTags() {
    const el = this.container?.querySelector('#tags-body');
    if (!el) return;
    if (!this.tags.length) {
      el.innerHTML = '<div class="empty">No tags yet.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Color</th><th></th></tr></thead>
      <tbody>${this.tags.map((t) => `<tr>
        <td><strong>${esc(t.name)}</strong></td>
        <td><span class="badge badge-neutral" style="background:${esc(t.color || 'transparent')}">${esc(t.color || '')}</span></td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-action="tag-edit" data-id="${t.id}">Edit</button>
          <button class="btn-ghost-sm text-danger" data-action="tag-delete" data-id="${t.id}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  renderTemplates() {
    const el = this.container?.querySelector('#templates-body');
    if (!el) return;
    if (!this.templates.length) {
      el.innerHTML = '<div class="empty">No policy templates yet.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>Name</th><th>Kind</th><th>Version</th><th>Description</th><th></th></tr></thead>
      <tbody>${this.templates.map((t) => `<tr>
        <td><strong>${esc(t.name)}</strong></td>
        <td>${ui.badge(t.kind, 'neutral')}</td>
        <td>v${esc(t.current_version)}</td>
        <td>${esc(t.description || '')}</td>
        <td class="cluster-actions">
          <button class="btn-ghost-sm" data-action="template-version" data-id="${t.id}">New version</button>
          <button class="btn-ghost-sm" data-action="template-view" data-id="${t.id}">View</button>
          <button class="btn-ghost-sm text-danger" data-action="template-delete" data-id="${t.id}">Delete</button>
        </td>
      </tr>`).join('')}</tbody></table></div>`;
  }

  renderRollouts() {
    const el = this.container?.querySelector('#rollouts-body');
    if (!el) return;
    if (!this.rollouts.length) {
      el.innerHTML = '<div class="empty">No rollouts yet.</div>';
      return;
    }
    el.innerHTML = `<div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Template</th><th>Group</th><th>Canary</th><th>Status</th><th>Applied</th><th>Failed</th><th></th></tr></thead>
      <tbody>${this.rollouts.map((r) => {
        const status = r.status || 'pending';
        const canStart = status === 'pending';
        const canAdvance = ['canary_ok', 'rolling', 'paused'].includes(status);
        const canAbort = !['completed', 'aborted', 'rolled_back'].includes(status);
        return `<tr>
          <td>${esc(r.id)}</td>
          <td>${esc(r.template_name || '-')}</td>
          <td>${esc(r.group_name || 'explicit servers')}</td>
          <td>${esc(r.canary_name || '-')}</td>
          <td>${ui.badge(status, ROLLOUT_BADGE[status] || 'neutral')}</td>
          <td>${esc(r.applied_count)}/${esc(r.target_count)}</td>
          <td>${esc(r.failed_count)}</td>
          <td class="cluster-actions">
            <button class="btn-ghost-sm" data-action="rollout-preview" data-id="${r.id}">Preview</button>
            ${canStart ? `<button class="btn-ghost-sm" data-action="rollout-start" data-id="${r.id}">Start</button>` : ''}
            ${canAdvance ? `<button class="btn-ghost-sm" data-action="rollout-advance" data-id="${r.id}">Advance</button>` : ''}
            ${canAbort ? `<button class="btn-ghost-sm" data-action="rollout-abort" data-id="${r.id}">Abort</button>` : ''}
            <button class="btn-ghost-sm text-danger" data-action="rollout-rollback" data-id="${r.id}">Rollback</button>
          </td>
        </tr>`;
      }).join('')}</tbody></table></div>`;
  }

  /* ---------- actions ---------- */

  async action(name, data) {
    const id = Number(data.id || 0);
    switch (name) {
      case 'group-add': return this.groupForm(null);
      case 'group-edit': return this.groupForm(this.groups.find((g) => Number(g.id) === id));
      case 'group-members': return this.membersForm(id);
      case 'group-delete': return this.deleteGroup(id);
      case 'tag-add': return this.tagForm(null);
      case 'tag-edit': return this.tagForm(this.tags.find((t) => Number(t.id) === id));
      case 'tag-delete': return this.deleteTag(id);
      case 'tag-assign': return this.assignTagsForm();
      case 'template-add': return this.templateForm();
      case 'template-version': return this.versionForm(id);
      case 'template-view': return this.templateView(id);
      case 'template-delete': return this.deleteTemplate(id);
      case 'rollout-add': return this.rolloutForm();
      case 'rollout-preview': return this.previewRollout(id);
      case 'rollout-start': return this.runRolloutAction('start', id, 'Rollout started');
      case 'rollout-advance': return this.runRolloutAction('advance', id, 'Next batch applied');
      case 'rollout-abort': return this.runRolloutAction('abort', id, 'Rollout aborted');
      case 'rollout-rollback': return this.runRolloutAction('rollback', id, 'Rollout rolled back');
      default: return undefined;
    }
  }

  async deleteGroup(id) {
    if (!(await ui.confirmModal('Delete this group? Memberships are removed.'))) return;
    await this.api.groups.remove(id);
    ui.toast('Group deleted', 'success');
    await this.loadGroups();
  }

  async deleteTag(id) {
    if (!(await ui.confirmModal('Delete this tag? It is removed from all servers.'))) return;
    await this.api.tags.remove(id);
    ui.toast('Tag deleted', 'success');
    await this.loadTags();
  }

  async deleteTemplate(id) {
    if (!(await ui.confirmModal('Delete this template and all its versions?'))) return;
    await this.api.templates.remove(id);
    ui.toast('Template deleted', 'success');
    await this.loadTemplates();
  }

  /* ---------- group forms ---------- */

  groupForm(group) {
    const isEdit = Boolean(group);
    const overlay = ui.showModal(ui.modal(
      isEdit ? 'Edit group' : 'Add group',
      `<div class="form-group"><label>Name</label>
         <input id="grp-name" maxlength="63" value="${esc(group?.name || '')}"></div>
       <div class="form-group"><label>Description</label>
         <input id="grp-desc" maxlength="255" value="${esc(group?.description || '')}"></div>`,
      `<button class="btn btn-primary" id="grp-save">${isEdit ? 'Save' : 'Create'}</button>`,
    ));
    overlay.querySelector('#grp-save').onclick = async () => {
      const name = overlay.querySelector('#grp-name').value.trim();
      const description = overlay.querySelector('#grp-desc').value.trim();
      if (!name) return ui.toast('Name required', 'warning');
      try {
        if (isEdit) await this.api.groups.update(group.id, { name, description });
        else await this.api.groups.create({ name, description });
        overlay.remove();
        ui.toast(isEdit ? 'Group updated' : 'Group created', 'success');
        await this.loadGroups();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async membersForm(groupId) {
    const [members, servers] = await Promise.all([
      this.api.groups.servers(groupId),
      this.api.cluster.list(),
    ]);
    const memberIds = new Set(members.map((m) => String(m.id)));
    const body = servers.length
      ? servers.map((s) => `<label style="display:block;margin:4px 0">
          <input type="checkbox" class="grp-member" value="${s.id}" ${memberIds.has(String(s.id)) ? 'checked' : ''}>
          ${esc(s.name)} <span class="code">${esc(s.endpoint)}</span>
          ${ui.badge(s.status || 'offline', s.status === 'online' ? 'success' : 'neutral')}
        </label>`).join('')
      : '<div class="empty">No servers registered.</div>';
    const overlay = ui.showModal(ui.modal(
      'Group members',
      `<div class="form-group">${body}</div>`,
      '<button class="btn btn-primary" id="grp-members-save">Save</button>',
    ));
    overlay.querySelector('#grp-members-save').onclick = async () => {
      try {
        const boxes = [...overlay.querySelectorAll('.grp-member')];
        for (const box of boxes) {
          const sid = Number(box.value);
          const was = memberIds.has(String(sid));
          if (box.checked && !was) await this.api.groups.addServer(groupId, sid);
          if (!box.checked && was) await this.api.groups.removeServer(groupId, sid);
        }
        overlay.remove();
        ui.toast('Members updated', 'success');
        await this.loadGroups();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  /* ---------- tag forms ---------- */

  tagForm(tag) {
    const isEdit = Boolean(tag);
    const overlay = ui.showModal(ui.modal(
      isEdit ? 'Edit tag' : 'Add tag',
      `<div class="form-group"><label>Name</label>
         <input id="tag-name" maxlength="63" value="${esc(tag?.name || '')}"></div>
       <div class="form-group"><label>Color</label>
         <input id="tag-color" maxlength="16" placeholder="#0af" value="${esc(tag?.color || '')}"></div>`,
      `<button class="btn btn-primary" id="tag-save">${isEdit ? 'Save' : 'Create'}</button>`,
    ));
    overlay.querySelector('#tag-save').onclick = async () => {
      const name = overlay.querySelector('#tag-name').value.trim();
      const color = overlay.querySelector('#tag-color').value.trim();
      if (!name) return ui.toast('Name required', 'warning');
      try {
        if (isEdit) await this.api.tags.update(tag.id, { name, color });
        else await this.api.tags.create({ name, color });
        overlay.remove();
        ui.toast(isEdit ? 'Tag updated' : 'Tag created', 'success');
        await this.loadTags();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async assignTagsForm() {
    if (!this.servers.length) return ui.toast('No servers registered', 'warning');
    if (!this.tags.length) return ui.toast('Create a tag first', 'warning');
    const serverOptions = this.servers.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join('');
    const overlay = ui.showModal(ui.modal(
      'Assign tags',
      `<div class="form-group"><label>Server</label>
         <select id="tag-server">${serverOptions}</select></div>
       <div class="form-group" id="tag-checks">Loading…</div>`,
      '<button class="btn btn-primary" id="tag-assign-save">Save</button>',
    ));
    const refresh = async () => {
      const sid = Number(overlay.querySelector('#tag-server').value);
      const current = new Set((await this.api.tags.serverTags(sid)).map((t) => String(t.id)));
      overlay.querySelector('#tag-checks').innerHTML = this.tags.map((t) => `<label style="display:block;margin:4px 0">
        <input type="checkbox" class="tag-check" value="${t.id}" ${current.has(String(t.id)) ? 'checked' : ''}> ${esc(t.name)}</label>`).join('');
    };
    overlay.querySelector('#tag-server').onchange = refresh;
    await refresh();
    overlay.querySelector('#tag-assign-save').onclick = async () => {
      try {
        const sid = Number(overlay.querySelector('#tag-server').value);
        const ids = [...overlay.querySelectorAll('.tag-check:checked')].map((b) => Number(b.value));
        await this.api.tags.setServerTags(sid, ids);
        overlay.remove();
        ui.toast('Tags assigned', 'success');
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  /* ---------- template forms ---------- */

  async templateForm() {
    const overlay = ui.showModal(ui.modal(
      'Add policy template',
      `<div class="form-group"><label>Name</label>
         <input id="tpl-name" maxlength="63"></div>
       <div class="form-group"><label>Kind</label>
         <select id="tpl-kind">
           <option value="firewall_baseline">firewall_baseline (import document + apply)</option>
           <option value="firewall_apply">firewall_apply (apply current node rules)</option>
         </select></div>
       <div class="form-group"><label>Description</label>
         <input id="tpl-desc" maxlength="255"></div>
       <div class="form-group"><label>Firewall document (JSON)</label>
         <textarea id="tpl-payload" rows="12" class="code" placeholder='{"version":2,"tables":[],"replace":true,"apply":true}'></textarea>
         <button class="btn btn-ghost-sm" id="tpl-load-node" style="margin-top:6px">Load from selected node</button></div>`,
      '<button class="btn btn-primary" id="tpl-save">Create</button>',
    ));
    overlay.querySelector('#tpl-load-node').onclick = async () => {
      try {
        const doc = await this.api.get('/firewall/export');
        overlay.querySelector('#tpl-payload').value = JSON.stringify(doc, null, 2);
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
    overlay.querySelector('#tpl-save').onclick = async () => {
      const name = overlay.querySelector('#tpl-name').value.trim();
      const description = overlay.querySelector('#tpl-desc').value.trim();
      try {
        if (!name) throw new Error('Name required');
        const payload = parseJsonField(overlay.querySelector('#tpl-payload').value, 'Payload');
        await this.api.templates.create({ name, kind: overlay.querySelector('#tpl-kind').value, description, payload });
        overlay.remove();
        ui.toast('Template created', 'success');
        await this.loadTemplates();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async versionForm(templateId) {
    const tpl = await this.api.templates.get(templateId);
    const overlay = ui.showModal(ui.modal(
      `New version: ${esc(tpl.name)}`,
      `<div class="form-group"><label>Firewall document (JSON)</label>
         <textarea id="ver-payload" rows="14" class="code">${esc(JSON.stringify(tpl.payload, null, 2))}</textarea></div>`,
      '<button class="btn btn-primary" id="ver-save">Add version</button>',
    ));
    overlay.querySelector('#ver-save').onclick = async () => {
      try {
        const payload = parseJsonField(overlay.querySelector('#ver-payload').value, 'Payload');
        await this.api.templates.addVersion(templateId, payload);
        overlay.remove();
        ui.toast('Version added', 'success');
        await this.loadTemplates();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async templateView(templateId) {
    const tpl = await this.api.templates.get(templateId);
    const versions = await this.api.templates.versions(templateId);
    const rows = versions.map((v) => `<tr><td>v${esc(v.version)}</td><td class="code">${esc(v.checksum)}</td><td>${esc(v.created_at)}</td></tr>`).join('');
    ui.showModal(ui.modal(
      `Template: ${esc(tpl.name)}`,
      `<div class="table-wrap"><table><thead><tr><th>Version</th><th>Checksum</th><th>Created</th></tr></thead><tbody>${rows}</tbody></table></div>
       <h4 style="margin-top:14px">Current payload (v${esc(tpl.current_version)})</h4>
       <pre class="code" style="max-height:320px;overflow:auto">${esc(JSON.stringify(tpl.payload, null, 2))}</pre>`,
      '',
    ));
  }

  /* ---------- rollout forms ---------- */

  async rolloutForm() {
    if (!this.templates.length) return ui.toast('Create a policy template first', 'warning');
    if (!this.groups.length) return ui.toast('Create a server group first', 'warning');
    const templateOptions = this.templates.map((t) => `<option value="${t.id}">${esc(t.name)} (v${esc(t.current_version)})</option>`).join('');
    const groupOptions = this.groups.map((g) => `<option value="${g.id}">${esc(g.name)} (${esc(g.server_count)} servers)</option>`).join('');
    const overlay = ui.showModal(ui.modal(
      'New canary rollout',
      `<div class="form-group"><label>Policy template</label><select id="ro-template">${templateOptions}</select></div>
       <div class="form-group"><label>Target group</label><select id="ro-group">${groupOptions}</select></div>
       <div class="form-group"><label>Canary server</label><select id="ro-canary"></select></div>
       <div class="form-group"><label>Mode</label>
         <select id="ro-mode"><option value="manual">Manual advance</option><option value="auto">Auto after canary</option></select></div>
       <div class="form-group"><label>Batch size (servers per advance)</label>
         <input id="ro-batch" type="number" min="1" max="50" value="1"></div>
       <div class="form-group"><label>Max failures before pause</label>
         <input id="ro-maxfail" type="number" min="0" max="50" value="1"></div>`,
      '<button class="btn btn-primary" id="ro-save">Create rollout</button>',
    ));
    const refreshCanary = async () => {
      const gid = Number(overlay.querySelector('#ro-group').value);
      const servers = await this.api.groups.servers(gid);
      overlay.querySelector('#ro-canary').innerHTML = servers.length
        ? servers.map((s) => `<option value="${s.id}">${esc(s.name)} (${esc(s.status || 'offline')})</option>`).join('')
        : '<option value="0">(empty group)</option>';
    };
    overlay.querySelector('#ro-group').onchange = refreshCanary;
    await refreshCanary();
    overlay.querySelector('#ro-save').onclick = async () => {
      try {
        await this.api.rollouts.create({
          template_id: Number(overlay.querySelector('#ro-template').value),
          group_id: Number(overlay.querySelector('#ro-group').value),
          canary_server_id: Number(overlay.querySelector('#ro-canary').value),
          mode: overlay.querySelector('#ro-mode').value,
          batch_size: Number(overlay.querySelector('#ro-batch').value),
          max_failures: Number(overlay.querySelector('#ro-maxfail').value),
        });
        overlay.remove();
        ui.toast('Rollout created', 'success');
        await this.loadRollouts();
      } catch (e) {
        ui.toast(e.message, 'danger');
      }
    };
  }

  async previewRollout(id) {
    const p = await this.api.rollouts.preview(id);
    const rows = p.targets.map((t) => `<tr>
      <td>${esc(t.name || t.server_id)} ${t.is_canary ? ui.badge('canary', 'warning') : ''}</td>
      <td>${t.reachable ? ui.badge('reachable', 'success') : ui.badge('unreachable', 'danger')}</td>
      <td>${esc(t.error || '')}</td>
      <td>${esc(diffText(t.diff))}</td>
    </tr>`).join('');
    const summary = p.summary;
    ui.showModal(ui.modal(
      `Rollout #${p.rollout_id} preview (template v${p.template_version})`,
      `<div class="table-wrap"><table>
         <thead><tr><th>Server</th><th>State</th><th>Error</th><th>Diff</th></tr></thead>
         <tbody>${rows}</tbody></table></div>
       <p style="margin-top:10px"><strong>Summary:</strong> ${esc(diffText(summary))}</p>`,
      '',
    ));
  }

  async runRolloutAction(action, id, okMessage) {
    const messages = {
      start: 'Apply the policy to the canary server?',
      advance: 'Apply the next batch?',
      abort: 'Abort this rollout? Pending targets are skipped.',
      rollback: 'Restore the previous firewall state on every applied target?',
    };
    if (!(await ui.confirmModal(messages[action]))) return;
    ui.toast('Working…', 'info');
    const result = await this.api.rollouts[action](id);
    ui.toast(`${okMessage} (${result.status})`, 'success');
    await this.loadRollouts();
  }
}
