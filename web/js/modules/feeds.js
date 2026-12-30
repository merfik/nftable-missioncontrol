// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

const FEED_TYPES = ['ipv4_addr', 'ipv6_addr'];
const FEED_KINDS = ['url', 'file', 'resolver'];
const FEED_FAMILIES = ['inet', 'ip', 'ip6', 'arp', 'bridge', 'netdev'];

function fmtTime(value) {
  return value ? esc(String(value).replace('T', ' ').slice(0, 19)) : '-';
}

function freshnessBadge(feed) {
  if (!feed.last_fetch_at) return ui.badge('never', 'neutral');
  const last = Date.parse(String(feed.last_fetch_at).replace(' ', 'T'));
  if (Number.isNaN(last)) return ui.badge('unknown', 'neutral');
  const refresh = (feed.refresh_seconds || 3600) * 1000;
  const age = Date.now() - last;
  if (age > refresh * 2) return ui.badge('stale', 'warning');
  return ui.badge('fresh', 'success');
}

export class FeedsModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Threat-intel feeds</h3>
          <button class="btn btn-primary" id="add-feed">Add Feed</button>
        </div>
        <div class="card-body" id="feeds-list"></div>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Never-block allowlist</h3></div>
        <div class="card-body">
          <div style="display:flex; gap: var(--sp-2); margin-bottom: var(--sp-3);">
            <input id="allowlist-cidr" placeholder="192.0.2.0/24" style="flex:1;">
            <button class="btn btn-primary" id="add-allowlist">Add</button>
          </div>
          <div id="allowlist-list"></div>
        </div>
      </div>
    `;
    document.getElementById('add-feed').onclick = () => this.showFeedModal();
    document.getElementById('add-allowlist').onclick = () => this.addAllowlist();
    await this.loadFeeds();
    await this.loadAllowlists();
  }

  async loadFeeds() {
    const el = document.getElementById('feeds-list');
    if (!el) return;
    try {
      const feeds = await this.api.feeds.list();
      el.innerHTML = ui.createTable(
        ['Name', 'Kind', 'Source', 'Type', 'Trust', 'State', 'Rev', 'Last fetch', 'Last error', 'Actions'],
        feeds,
        f => `<td>${esc(f.name)}</td>
          <td>${esc(f.kind)}</td>
          <td class="code">${esc(f.source)}</td>
          <td>${esc(f.set_type)}</td>
          <td>${ui.badge(f.trust, f.trust === 'domain' ? 'warning' : 'success')}</td>
          <td>${f.enabled === false ? ui.badge('disabled', 'neutral') : freshnessBadge(f)}
              ${f.last_error ? ui.badge('error', 'danger') : ''}</td>
          <td>${esc(f.current_revision ?? 0)}</td>
          <td>${fmtTime(f.last_fetch_at)}</td>
          <td class="text-danger">${esc(f.last_error || '')}</td>
          <td>
            <button class="btn-ghost-sm" data-action="fetch-feed" data-id="${esc(f.id)}">Fetch</button>
            <button class="btn-ghost-sm" data-action="toggle-feed" data-id="${esc(f.id)}" data-enabled="${f.enabled === false ? '0' : '1'}">${f.enabled === false ? 'Enable' : 'Disable'}</button>
            <button class="btn-ghost-sm" data-action="apply-feed" data-id="${esc(f.id)}">Apply</button>
            <button class="btn-ghost-sm" data-action="revisions-feed" data-id="${esc(f.id)}">Revisions</button>
            <button class="btn-ghost-sm" data-action="edit-feed" data-id="${esc(f.id)}">Edit</button>
            <button class="btn-ghost-sm btn-danger" data-action="delete-feed" data-id="${esc(f.id)}">Delete</button>
          </td>`
      );
      el.querySelectorAll('[data-action="fetch-feed"]').forEach(b =>
        b.onclick = () => this.fetchFeed(b.dataset.id));
      el.querySelectorAll('[data-action="toggle-feed"]').forEach(b =>
        b.onclick = () => this.toggleFeed(b.dataset.id, b.dataset.enabled === '1'));
      el.querySelectorAll('[data-action="apply-feed"]').forEach(b =>
        b.onclick = () => this.showApplyModal(b.dataset.id));
      el.querySelectorAll('[data-action="revisions-feed"]').forEach(b =>
        b.onclick = () => this.showRevisionsModal(b.dataset.id));
      el.querySelectorAll('[data-action="edit-feed"]').forEach(b =>
        b.onclick = () => this.showFeedModal(b.dataset.id));
      el.querySelectorAll('[data-action="delete-feed"]').forEach(b =>
        b.onclick = () => this.deleteFeed(b.dataset.id));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async loadAllowlists() {
    const el = document.getElementById('allowlist-list');
    if (!el) return;
    try {
      const rows = await this.api.feeds.allowlists();
      el.innerHTML = ui.createTable(
        ['CIDR', 'Created', 'Actions'],
        rows,
        r => `<td class="code">${esc(r.cidr)}</td>
          <td>${fmtTime(r.created_at)}</td>
          <td><button class="btn-ghost-sm btn-danger" data-action="del-allowlist" data-id="${esc(r.id)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="del-allowlist"]').forEach(b =>
        b.onclick = () => this.removeAllowlist(b.dataset.id));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async addAllowlist() {
    const input = document.getElementById('allowlist-cidr');
    const cidr = input.value.trim();
    if (!cidr) return ui.toast('CIDR required', 'warning');
    try {
      await this.api.feeds.addAllowlist(cidr);
      input.value = '';
      await this.loadAllowlists();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async removeAllowlist(id) {
    if (!(await ui.confirmModal('Delete allowlist entry?'))) return;
    try {
      await this.api.feeds.removeAllowlist(id);
      await this.loadAllowlists();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async fetchFeed(id) {
    try {
      const res = await this.api.feeds.fetch(id);
      if (res.not_modified) ui.toast('Feed not modified', 'info');
      else ui.toast(`Fetched revision ${res.revision}: ${res.elements} elements ` +
        `(${res.allowlisted} allowlisted, ${res.rejected} rejected)`, 'success');
      await this.loadFeeds();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async toggleFeed(id, currentlyEnabled) {
    try {
      await this.api.feeds.update(id, { enabled: !currentlyEnabled });
      await this.loadFeeds();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async deleteFeed(id) {
    if (!(await ui.confirmModal('Delete feed and its revisions?'))) return;
    try {
      await this.api.feeds.delete(id);
      await this.loadFeeds();
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  feedModalHtml(f = {}) {
    const kind = f.kind || 'url';
    return `
      <div class="form-group"><label>Name</label><input id="feed-name" value="${esc(f.name || '')}"></div>
      <div class="form-group"><label>Kind</label>
        <select id="feed-kind">${FEED_KINDS.map(k => `<option value="${k}" ${kind === k ? 'selected' : ''}>${k}</option>`).join('')}</select></div>
      <div class="form-group"><label>Source (URL, path or domains)</label><input id="feed-source" value="${esc(f.source || '')}"></div>
      <div class="form-group"><label>Set type</label>
        <select id="feed-set-type">${FEED_TYPES.map(t => `<option value="${t}" ${(f.set_type || 'ipv4_addr') === t ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      <div class="form-group"><label>Set name (optional)</label><input id="feed-set-name" value="${esc(f.set_name || '')}"></div>
      <div class="form-group"><label>Target family / table</label>
        <div style="display:flex; gap: var(--sp-2);">
          <select id="feed-family">${FEED_FAMILIES.map(x => `<option value="${x}" ${(f.target_family || 'inet') === x ? 'selected' : ''}>${x}</option>`).join('')}</select>
          <input id="feed-table" value="${esc(f.target_table || 'filter')}" style="flex:1;">
        </div></div>
      <div class="form-group"><label>Trust</label>
        <select id="feed-trust"><option value="ip" ${f.trust === 'domain' ? '' : 'selected'}>ip</option><option value="domain" ${f.trust === 'domain' ? 'selected' : ''}>domain</option></select></div>
      <div class="form-group"><label>Enabled</label><input type="checkbox" id="feed-enabled" ${f.enabled === false ? '' : 'checked'}></div>
      <div class="form-group"><label>Refresh / timeout (s)</label>
        <div style="display:flex; gap: var(--sp-2);">
          <input type="number" id="feed-refresh" value="${esc(f.refresh_seconds ?? 3600)}" style="flex:1;">
          <input type="number" id="feed-timeout" value="${esc(f.timeout_seconds ?? 30)}" style="flex:1;">
        </div></div>
      <div class="form-group"><label>Max elements</label><input type="number" id="feed-max" value="${esc(f.max_elements ?? 65536)}"></div>
      <div class="form-group"><label>Auth user / password</label>
        <div style="display:flex; gap: var(--sp-2);">
          <input id="feed-auth-user" value="${esc(f.auth_username || '')}" style="flex:1;">
          <input id="feed-auth-pass" type="password" placeholder="${f.id ? 'unchanged' : ''}" style="flex:1;">
        </div></div>
      <div class="form-group"><label>Auth header</label>
        <select id="feed-auth-header"><option value="" ${!f.auth_header ? 'selected' : ''}>none</option><option value="Auth-Key" ${f.auth_header === 'Auth-Key' ? 'selected' : ''}>Auth-Key</option></select></div>
    `;
  }

  showFeedModal(id) {
    const load = id ? this.api.feeds.get(id) : Promise.resolve(null);
    load.then(f => {
      const html = this.feedModalHtml(f || {});
      const modal = ui.showModal(ui.modal(id ? 'Edit Feed' : 'Add Feed', html,
        `<button class="btn btn-primary" id="save-feed">${id ? 'Save' : 'Create'}</button>`));
      modal.querySelector('#save-feed').onclick = async () => {
        const data = {
          name: modal.querySelector('#feed-name').value.trim(),
          kind: modal.querySelector('#feed-kind').value,
          source: modal.querySelector('#feed-source').value.trim(),
          set_type: modal.querySelector('#feed-set-type').value,
          set_name: modal.querySelector('#feed-set-name').value.trim(),
          target_family: modal.querySelector('#feed-family').value,
          target_table: modal.querySelector('#feed-table').value.trim(),
          trust: modal.querySelector('#feed-trust').value,
          enabled: modal.querySelector('#feed-enabled').checked,
          refresh_seconds: parseInt(modal.querySelector('#feed-refresh').value) || 3600,
          timeout_seconds: parseInt(modal.querySelector('#feed-timeout').value) || 30,
          max_elements: parseInt(modal.querySelector('#feed-max').value) || 65536,
          auth_username: modal.querySelector('#feed-auth-user').value,
          auth_header: modal.querySelector('#feed-auth-header').value || null,
        };
        const pass = modal.querySelector('#feed-auth-pass').value;
        if (pass) data.auth_password = pass;
        if (!data.name || !data.source) return ui.toast('Name and source required', 'warning');
        try {
          if (id) await this.api.feeds.update(id, data);
          else await this.api.feeds.create(data);
          modal.remove();
          await this.loadFeeds();
        } catch (e) { ui.toast(e.message, 'danger'); }
      };
    }).catch(e => ui.toast(e.message, 'danger'));
  }

  async showApplyModal(id) {
    let groups = [];
    try { groups = await this.api.groups.list(); } catch (e) { /* empty */ }
    const html = `
      <div class="form-group"><label>Server group</label>
        <select id="apply-group">${groups.map(g => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join('')}</select></div>
      <div class="form-group"><label>Mode</label>
        <select id="apply-mode"><option value="manual">manual</option><option value="auto">auto</option></select></div>
      <p class="term-hint">Creates a pending canary rollout; start it from the Policies page.</p>
    `;
    const modal = ui.showModal(ui.modal('Apply feed', html,
      '<button class="btn btn-primary" id="do-apply">Create rollout</button>'));
    modal.querySelector('#do-apply').onclick = async () => {
      const group_id = parseInt(modal.querySelector('#apply-group').value);
      if (!group_id) return ui.toast('Group required', 'warning');
      try {
        const res = await this.api.feeds.apply(id, {
          group_id,
          mode: modal.querySelector('#apply-mode').value,
        });
        modal.remove();
        ui.toast(`Rollout ${res.rollout_id} created (template v${res.template_version})`, 'success');
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  async showRevisionsModal(id) {
    const modal = ui.showModal(ui.modal('Revisions',
      '<div id="rev-body"><div class="empty">Loading…</div></div>',
      '<button class="btn btn-ghost-sm" id="close-rev">Close</button>'));
    modal.querySelector('#close-rev').onclick = () => modal.remove();
    const body = modal.querySelector('#rev-body');
    try {
      const revs = await this.api.feeds.revisions(id);
      body.innerHTML = ui.createTable(
        ['Rev', 'Status', 'Elements', 'Δ', 'Checksum', 'Error', 'Created', 'Actions'],
        revs,
        (r, idx) => {
          const older = revs[idx + 1];
          let delta = '-';
          if (older && r.status === 'ok' && older.status === 'ok') {
            const d = r.element_count - older.element_count;
            delta = d > 0 ? `+${d}` : `${d}`;
          }
          return `<td>${esc(r.revision)}</td>
          <td>${ui.badge(r.status, r.status === 'ok' ? 'success' : 'danger')}</td>
          <td>${esc(r.element_count)}</td>
          <td>${esc(delta)}</td>
          <td class="code">${esc((r.checksum || '').slice(0, 12))}</td>
          <td class="text-danger">${esc(r.error || '')}</td>
          <td>${fmtTime(r.created_at)}</td>
          <td>
            <button class="btn-ghost-sm" data-action="view-rev" data-rev="${esc(r.revision)}">View</button>
            ${r.status === 'ok' ? `<button class="btn-ghost-sm" data-action="rollback-rev" data-rev="${esc(r.revision)}">Rollback</button>` : ''}
          </td>`;
        }
      );
      body.querySelectorAll('[data-action="view-rev"]').forEach(b =>
        b.onclick = () => this.viewRevision(id, b.dataset.rev));
      body.querySelectorAll('[data-action="rollback-rev"]').forEach(b =>
        b.onclick = async () => {
          if (!(await ui.confirmModal(`Pin current revision to ${b.dataset.rev}?`))) return;
          try {
            await this.api.feeds.rollback(id, parseInt(b.dataset.rev));
            ui.toast('Revision pinned', 'success');
            modal.remove();
            await this.loadFeeds();
          } catch (e) { ui.toast(e.message, 'danger'); }
        });
    } catch (e) { body.innerHTML = `<p class="text-danger">${esc(e.message)}</p>`; }
  }

  async viewRevision(id, rev) {
    try {
      const r = await this.api.feeds.revision(id, rev);
      const snap = r.snapshot == null ? 'null' : JSON.stringify(r.snapshot, null, 2);
      ui.showModal(ui.modal(`Revision ${rev}`,
        `<p>Status: ${esc(r.status)} · Elements: ${esc(r.element_count)} · ` +
        `Checksum: <span class="code">${esc(r.checksum || '-')}</span></p>` +
        `<pre class="code" style="max-height:50vh; overflow:auto;">${esc(snap)}</pre>`));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  destroy() {}
}
