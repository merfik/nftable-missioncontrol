// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

function parseElementLines(text) {
  const elements = [];
  for (const rawLine of String(text || '').split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    const element = { value: parts[0] };
    if (parts.length > 1) {
      let timeoutRaw = null;
      if (parts.length === 2 && parts[1].startsWith('timeout=')) timeoutRaw = parts[1].slice(8);
      else if (parts.length === 3 && parts[1] === 'timeout') timeoutRaw = parts[2];
      if (timeoutRaw === null) return { elements, error: `Invalid element line: ${line}` };
      timeoutRaw = timeoutRaw.replace(/s$/, '');
      if (!/^\d+$/.test(timeoutRaw)) return { elements, error: `Invalid timeout in line: ${line}` };
      element.timeout = parseInt(timeoutRaw, 10);
    }
    elements.push(element);
  }
  return { elements, error: null };
}

function exprPreview(expr) {
  if (expr === null || expr === undefined) return '-';
  let text = typeof expr === 'string' ? expr : JSON.stringify(expr);
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object') text = JSON.stringify(parsed);
  } catch { /* keep raw text */ }
  return text.length > 120 ? text.slice(0, 117) + '…' : text;
}

export class FirewallModule {
  constructor(api) { this.api = api; this.selectedTable = null; this.selectedChain = null; }
  
  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Tables</h3>
          <button class="btn btn-primary" id="add-table">Add Table</button>
        </div>
        <div class="card-body" id="tables-list"></div>
      </div>
      <div id="chains-container" class="hidden">
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Chains <span id="table-name"></span></h3>
            <button class="btn btn-primary" id="add-chain">Add Chain</button>
          </div>
          <div class="card-body" id="chains-list"></div>
        </div>
        <div id="sets-container" class="hidden">
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Named Sets <span id="sets-table-name"></span></h3>
              <button class="btn btn-primary" id="add-set">Add Set</button>
            </div>
            <div class="card-body" id="sets-list"></div>
          </div>
        </div>
        <div id="rules-container" class="hidden">
          <div class="card">
            <div class="card-header">
              <h3 class="card-title">Rules <span id="chain-name"></span></h3>
              <button class="btn btn-primary" id="add-rule">Add Rule</button>
            </div>
            <div class="card-body" id="rules-list"></div>
          </div>
        </div>
      </div>
      <div class="card" style="margin-top: var(--sp-4);">
        <div class="card-header"><h3 class="card-title">Actions</h3></div>
        <div class="card-body" style="display: flex; gap: var(--sp-3);">
          <button class="btn btn-primary" id="dry-run">Dry Run</button>
          <button class="btn btn-primary" id="apply-btn">Apply</button>
          <button class="btn btn-ghost-sm" id="backup-btn">Backup</button>
          <button class="btn btn-ghost-sm" id="restore-btn">Restore</button>
        </div>
      </div>
    `;
    this.bindEvents();
    await this.loadTables();
  }
  
  bindEvents() {
    document.getElementById('add-table').onclick = () => this.showTableModal();
    document.getElementById('add-chain').onclick = () => this.showChainModal();
    document.getElementById('add-rule').onclick = () => this.showRuleModal();
    document.getElementById('add-set').onclick = () => this.showSetModal();
    document.getElementById('dry-run').onclick = () => this.apply(true);
    document.getElementById('apply-btn').onclick = () => this.apply(false);
    document.getElementById('backup-btn').onclick = () => this.backup();
    document.getElementById('restore-btn').onclick = () => this.restore();
  }
  
  async loadTables() {
    try {
      const tables = await this.api.tables.list();
      const el = document.getElementById('tables-list');
      el.innerHTML = ui.createTable(
        ['Family', 'Name', 'Actions'],
        tables,
        t => `<td>${esc(t.family)}</td><td>${esc(t.name)}</td>
          <td><button class="btn-ghost-sm" data-action="view-chains" data-id="${esc(t.id)}">Chains</button>
              <button class="btn-ghost-sm btn-danger" data-action="delete-table" data-id="${esc(t.id)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="view-chains"]').forEach(b => 
        b.onclick = () => this.loadChains(b.dataset.id));
      el.querySelectorAll('[data-action="delete-table"]').forEach(b => 
        b.onclick = () => this.deleteTable(b.dataset.id));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }
  
  async loadChains(tableId) {
    this.selectedTable = tableId;
    this.selectedChain = null;
    document.getElementById('rules-container').classList.add('hidden');
    try {
      const table = await this.api.tables.get(tableId);
      document.getElementById('table-name').textContent = ` / ${table.family} ${table.name}`;
      document.getElementById('sets-table-name').textContent = ` / ${table.family} ${table.name}`;
      document.getElementById('chains-container').classList.remove('hidden');
      document.getElementById('sets-container').classList.remove('hidden');
      await this.loadSets(tableId);
      const chains = await this.api.chains.list(tableId);
      const el = document.getElementById('chains-list');
      el.innerHTML = ui.createTable(
        ['Name', 'Type', 'Hook', 'Priority', 'Policy', 'Actions'],
        chains,
        c => `<td>${esc(c.name)}</td><td>${esc(c.type)}</td><td>${esc(c.hook || '-')}</td>
          <td>${esc(c.priority ?? 0)}</td><td>${ui.badge(c.policy)}</td>
          <td><button class="btn-ghost-sm" data-action="view-rules" data-id="${esc(c.id)}">Rules</button>
              <button class="btn-ghost-sm btn-danger" data-action="delete-chain" data-id="${esc(c.id)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="view-rules"]').forEach(b => 
        b.onclick = () => this.loadRules(b.dataset.id));
      el.querySelectorAll('[data-action="delete-chain"]').forEach(b => 
        b.onclick = () => this.deleteChain(b.dataset.id));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }
  
  async loadSets(tableId) {
    const el = document.getElementById('sets-list');
    if (!el) return;
    try {
      const sets = await this.api.sets.list(tableId);
      el.innerHTML = ui.createTable(
        ['Name', 'Type', 'Flags', 'Timeout', 'Elements', 'Rev', 'Actions'],
        sets,
        s => `<td>${esc(s.name)}${s.render_error ? ` ${ui.badge('render error', 'danger')}` : ''}</td>
          <td><code>${esc(s.type)}</code></td>
          <td>${esc(s.flags || '-')}</td>
          <td>${s.timeout ? `${esc(s.timeout)}s` : '-'}</td>
          <td>${esc(s.element_count ?? 0)}</td>
          <td>${esc(s.revision ?? 1)}</td>
          <td><button class="btn-ghost-sm" data-action="view-elements" data-id="${esc(s.id)}">Elements</button>
              <button class="btn-ghost-sm" data-action="edit-set" data-id="${esc(s.id)}">Edit</button>
              <button class="btn-ghost-sm btn-danger" data-action="delete-set" data-id="${esc(s.id)}" data-name="${esc(s.name)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="view-elements"]').forEach(b =>
        b.onclick = () => this.openElementsModal(b.dataset.id));
      el.querySelectorAll('[data-action="edit-set"]').forEach(b =>
        b.onclick = () => this.showSetModal(b.dataset.id));
      el.querySelectorAll('[data-action="delete-set"]').forEach(b =>
        b.onclick = () => this.deleteSet(b.dataset.id, b.dataset.name));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async deleteSet(id, name) {
    if (!(await ui.confirmModal(`Delete set ${name || id}?`))) return;
    try {
      await this.api.sets.delete(id);
      await this.loadSets(this.selectedTable);
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async showSetModal(existing = null) {
    if (!this.selectedTable) return ui.toast('Select a table first', 'warning');
    let set = existing;
    if (typeof set === 'number' || typeof set === 'string') {
      try { set = await this.api.sets.get(set); }
      catch (e) { return ui.toast(e.message, 'danger'); }
    }
    const isEdit = !!set;
    const flags = String(set?.flags || '').split(',').filter(Boolean);
    const types = ['ipv4_addr', 'ipv6_addr', 'inet_service', 'inet_proto', 'ether_addr'];
    const html = `
      <div class="form-group"><label>Name</label><input id="set-name-input" value="${esc(set?.name || '')}" placeholder="blocked4"></div>
      <div class="form-group"><label>Type</label>
        <select id="set-type-input">${types.map(t => `<option value="${t}" ${set?.type === t ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
      <div class="form-group"><label>Flags</label>
        <label style="display:flex; gap: var(--sp-2); align-items:center;"><input type="checkbox" id="set-flag-interval" style="width:auto;" ${flags.includes('interval') ? 'checked' : ''}> interval</label>
        <label style="display:flex; gap: var(--sp-2); align-items:center;"><input type="checkbox" id="set-flag-timeout" style="width:auto;" ${flags.includes('timeout') ? 'checked' : ''}> timeout</label>
      </div>
      <div class="form-group"><label>Default timeout (seconds)</label><input type="number" min="1" id="set-timeout-input" value="${set?.timeout ?? ''}" placeholder="optional"></div>
      ${isEdit ? '<p class="term-hint">Elements are managed from the Elements button.</p>' : `
      <div class="form-group"><label>Elements (one per line, optional timeout)</label>
        <textarea id="set-elements-input" placeholder="10.0.0.1&#10;10.0.0.2 timeout=300"></textarea>
        <p class="term-hint">Syntax: value or "value timeout=SECONDS". Ranges/CIDRs need the interval flag.</p>
      </div>`}
    `;
    const modal = ui.showModal(ui.modal(isEdit ? 'Edit Set' : 'Add Set', html,
      `<button class="btn btn-primary" id="save-set">${isEdit ? 'Save' : 'Create'}</button>`));
    modal.querySelector('#save-set').onclick = async () => {
      const name = modal.querySelector('#set-name-input').value.trim();
      const type = modal.querySelector('#set-type-input').value;
      const flagList = [];
      if (modal.querySelector('#set-flag-interval').checked) flagList.push('interval');
      if (modal.querySelector('#set-flag-timeout').checked) flagList.push('timeout');
      const timeoutRaw = modal.querySelector('#set-timeout-input').value.trim();
      let timeout = null;
      if (timeoutRaw !== '') {
        const t = Number(timeoutRaw);
        if (!Number.isInteger(t)) return ui.toast('Timeout must be a whole number of seconds', 'warning');
        timeout = t;
      }
      if (!name) return ui.toast('Name required', 'warning');
      const data = { name, type, flags: flagList, timeout };
      if (!isEdit) {
        const parsed = parseElementLines(modal.querySelector('#set-elements-input').value);
        if (parsed.error) return ui.toast(parsed.error, 'warning');
        data.elements = parsed.elements;
      }
      try {
        if (isEdit) await this.api.sets.update(set.id, data);
        else await this.api.sets.create(this.selectedTable, data);
        modal.remove();
        await this.loadSets(this.selectedTable);
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  openElementsModal(setId) {
    const modal = ui.showModal(ui.modal('Set Elements',
      '<div id="set-elements-body"><div class="empty">Loading…</div></div>',
      '<button class="btn btn-ghost-sm" id="close-elements-modal">Close</button>'));
    modal.querySelector('#close-elements-modal').onclick = () => modal.remove();
    this.refreshElementsModal(modal, setId);
  }

  async refreshElementsModal(modal, setId) {
    const body = modal.querySelector('#set-elements-body');
    if (!body) return;
    let set;
    try { set = await this.api.sets.get(setId); }
    catch (e) { body.innerHTML = `<p class="text-danger">${esc(e.message)}</p>`; return; }
    const hasTimeoutFlag = String(set.flags || '').split(',').includes('timeout');
    const elements = set.elements || [];
    const tableHtml = ui.createTable(
      ['Value', 'Timeout', 'Actions'],
      elements,
      e => `<td class="code">${esc(e.value)}</td>
        <td>${e.timeout ? `${esc(e.timeout)}s` : (set.timeout ? `default (${esc(set.timeout)}s)` : '-')}</td>
        <td><button class="btn-ghost-sm" data-action="edit-element" data-id="${esc(e.id)}">Edit</button>
            <button class="btn-ghost-sm btn-danger" data-action="delete-element" data-id="${esc(e.id)}">Delete</button></td>`
    );
    body.innerHTML = `
      <p class="term-hint">
        Type <code>${esc(set.type)}</code> · Flags <code>${esc(set.flags || 'none')}</code> ·
        Default timeout <code>${set.timeout ? `${esc(set.timeout)}s` : 'none'}</code> · Revision <code>${esc(set.revision)}</code>
      </p>
      ${set.render_error ? `<p class="text-danger">Render error: ${esc(set.render_error)}</p>` : ''}
      <div class="form-group">
        <label>Add elements (one per line)</label>
        <textarea id="elements-add-input" rows="3" placeholder="10.0.0.1&#10;10.0.0.2 timeout=300"></textarea>
      </div>
      <button class="btn btn-primary" id="add-elements-btn">Add Elements</button>
      <div style="margin-top: var(--sp-4);">${tableHtml}</div>
    `;
    const modalTitle = modal.querySelector('.modal-title');
    if (modalTitle) modalTitle.textContent = `Set: ${set.name}`;
    body.querySelector('#add-elements-btn').onclick = async () => {
      const parsed = parseElementLines(body.querySelector('#elements-add-input').value);
      if (parsed.error) return ui.toast(parsed.error, 'warning');
      if (!parsed.elements.length) return ui.toast('Enter at least one element', 'warning');
      try {
        const res = await this.api.sets.addElements(setId, parsed.elements);
        ui.toast(`Added ${res.added ?? parsed.elements.length} element(s)`, 'success');
        await this.refreshElementsModal(modal, setId);
        await this.loadSets(this.selectedTable);
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
    body.querySelectorAll('[data-action="edit-element"]').forEach(b => {
      b.onclick = () => {
        const elem = elements.find(e => String(e.id) === String(b.dataset.id));
        if (elem) this.showElementModal(set, elem, modal);
      };
    });
    body.querySelectorAll('[data-action="delete-element"]').forEach(b => {
      b.onclick = async () => {
        if (!(await ui.confirmModal('Delete element?'))) return;
        try {
          await this.api.sets.removeElement(setId, b.dataset.id);
          await this.refreshElementsModal(modal, setId);
          await this.loadSets(this.selectedTable);
        } catch (e) { ui.toast(e.message, 'danger'); }
      };
    });
  }

  showElementModal(set, elem, parentModal) {
    const hasTimeoutFlag = String(set.flags || '').split(',').includes('timeout');
    const html = `
      <div class="form-group"><label>Value</label><input id="element-value-input" value="${esc(elem.value)}"></div>
      ${hasTimeoutFlag ? `<div class="form-group"><label>Element timeout (seconds)</label>
        <input type="number" min="1" id="element-timeout-input" value="${elem.timeout ?? ''}" placeholder="${set.timeout ? `default (${esc(set.timeout)}s)` : 'none'}"></div>` : ''}
    `;
    const modal = ui.showModal(ui.modal('Edit Element', html,
      '<button class="btn btn-primary" id="save-element">Save</button>'));
    modal.querySelector('#save-element').onclick = async () => {
      const value = modal.querySelector('#element-value-input').value.trim();
      if (!value) return ui.toast('Value required', 'warning');
      const data = { value };
      if (hasTimeoutFlag) {
        const raw = modal.querySelector('#element-timeout-input').value.trim();
        if (raw === '') data.timeout = null;
        else {
          const t = Number(raw);
          if (!Number.isInteger(t)) return ui.toast('Timeout must be a whole number of seconds', 'warning');
          data.timeout = t;
        }
      }
      try {
        await this.api.sets.updateElement(set.id, elem.id, data);
        modal.remove();
        await this.refreshElementsModal(parentModal, set.id);
        await this.loadSets(this.selectedTable);
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }

  async loadRules(chainId) {
    this.selectedChain = chainId;
    try {
      const chain = await this.api.chains.get(chainId);
      document.getElementById('chain-name').textContent = ` / ${chain.name}`;
      document.getElementById('rules-container').classList.remove('hidden');
      const rules = await this.api.rules.list(chainId);
      const el = document.getElementById('rules-list');
      el.innerHTML = ui.createTable(
        ['Index', 'Expression', 'Comment', 'Actions'],
        rules,
        r => `<td>${esc(r.index_in_chain)}</td>
          <td class="code">${esc(r.expr_raw ? `[raw] ${r.expr_raw}` : exprPreview(r.expr))}</td>
          <td>${esc(r.comment || '-')}</td>
          <td><button class="btn-ghost-sm" data-action="render-rule" data-id="${esc(r.id)}">Preview</button>
              <button class="btn-ghost-sm btn-danger" data-action="delete-rule" data-id="${esc(r.id)}">Delete</button></td>`
      );
      el.querySelectorAll('[data-action="render-rule"]').forEach(b => 
        b.onclick = () => this.previewRule(b.dataset.id));
      el.querySelectorAll('[data-action="delete-rule"]').forEach(b => 
        b.onclick = () => this.deleteRule(b.dataset.id));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }
  
  showTableModal() {
    const html = `
      <div class="form-group"><label>Family</label>
        <select id="table-family"><option value="inet">inet</option><option value="ip">ip</option><option value="ip6">ip6</option></select></div>
      <div class="form-group"><label>Name</label><input id="table-name-input" placeholder="filter"></div>
    `;
    const modal = ui.showModal(ui.modal('Add Table', html, '<button class="btn btn-primary" id="save-table">Create</button>'));
    modal.querySelector('#save-table').onclick = async () => {
      const family = modal.querySelector('#table-family').value;
      const name = modal.querySelector('#table-name-input').value;
      if (!name) return ui.toast('Name required', 'warning');
      try { await this.api.tables.create({ family, name }); modal.remove(); await this.loadTables(); }
      catch (e) { ui.toast(e.message, 'danger'); }
    };
  }
  
  showChainModal() {
    const html = `
      <div class="form-group"><label>Name</label><input id="chain-name-input" placeholder="input"></div>
      <div class="form-group"><label>Type</label>
        <select id="chain-type"><option value="filter">filter</option><option value="nat">nat</option><option value="route">route</option></select></div>
      <div class="form-group"><label>Hook</label>
        <select id="chain-hook"><option value="">None</option><option value="ingress">ingress</option><option value="prerouting">prerouting</option><option value="input">input</option><option value="forward">forward</option><option value="output">output</option><option value="postrouting">postrouting</option></select></div>
      <div class="form-group"><label>Priority</label><input type="number" id="chain-priority" value="0"></div>
      <div class="form-group"><label>Policy</label>
        <select id="chain-policy"><option value="accept">accept</option><option value="drop">drop</option></select></div>
    `;
    const modal = ui.showModal(ui.modal('Add Chain', html, '<button class="btn btn-primary" id="save-chain">Create</button>'));
    modal.querySelector('#save-chain').onclick = async () => {
      const data = {
        name: modal.querySelector('#chain-name-input').value,
        type: modal.querySelector('#chain-type').value,
        hook: modal.querySelector('#chain-hook').value || null,
        priority: parseInt(modal.querySelector('#chain-priority').value) || 0,
        policy: modal.querySelector('#chain-policy').value,
      };
      if (!data.name) return ui.toast('Name required', 'warning');
      try { await this.api.chains.create(this.selectedTable, data); modal.remove(); await this.loadChains(this.selectedTable); }
      catch (e) { ui.toast(e.message, 'danger'); }
    };
  }
  
  stmtTypes() {
    return ['match', 'accept', 'drop', 'reject', 'log', 'counter', 'jump', 'goto',
            'return', 'dnat', 'snat', 'masquerade', 'redirect', 'tproxy', 'dup', 'fwd'];
  }

  stmtFieldsHtml(type) {
    const field = (name, label, placeholder = '') =>
      `<label class="stmt-label">${label}<input data-field="${name}" placeholder="${placeholder}"></label>`;
    switch (type) {
      case 'match':
        return field('left', 'left', 'tcp dport') +
          `<label class="stmt-label">op<select data-field="op">
             <option>==</option><option>!=</option><option>in</option>
             <option>&lt;</option><option>&lt;=</option><option>&gt;</option><option>&gt;=</option>
           </select></label>` +
          field('right', 'right', '22 or 22,80,443');
      case 'reject':
        return `<label class="stmt-label">with<select data-field="with">
                  <option value="">-</option><option>icmp</option><option>icmpv6</option><option>tcp</option>
                </select></label>` +
          field('reject_type', 'type', 'port-unreachable');
      case 'log': return field('prefix', 'prefix', 'dropped ');
      case 'jump': case 'goto': return field('target', 'target', 'chain_name');
      case 'dnat': case 'snat': case 'redirect': case 'tproxy': case 'dup': case 'fwd':
        return field('to', 'to', '10.0.0.1:80');
      default: return '';
    }
  }

  createStmtRow(type = 'match') {
    const row = document.createElement('div');
    row.className = 'stmt-row';
    row.dataset.type = type;
    row.innerHTML = `
      <select class="stmt-type">${this.stmtTypes().map(t => `<option value="${t}">${t}</option>`).join('')}</select>
      <span class="stmt-fields"></span>
      <button class="btn-ghost-sm stmt-remove" type="button" title="Remove">×</button>`;
    const typeSelect = row.querySelector('.stmt-type');
    typeSelect.value = type;
    const renderFields = () => { row.querySelector('.stmt-fields').innerHTML = this.stmtFieldsHtml(row.dataset.type); };
    typeSelect.onchange = () => { row.dataset.type = typeSelect.value; renderFields(); };
    row.querySelector('.stmt-remove').onclick = () => row.remove();
    renderFields();
    return row;
  }

  collectStmts(modal) {
    const out = [];
    for (const row of modal.querySelectorAll('.stmt-row')) {
      const type = row.dataset.type;
      const get = name => row.querySelector(`[data-field="${name}"]`)?.value.trim() || '';
      const stmt = { type };
      if (type === 'match') {
        const left = get('left');
        const right = get('right');
        if (!left || !right) continue;
        stmt.left = left;
        stmt.op = get('op') || '==';
        stmt.right = (stmt.op === 'in' && right.includes(','))
          ? right.split(',').map(s => s.trim()).filter(Boolean)
          : right;
      } else if (type === 'reject') {
        if (get('with')) stmt.with = get('with');
        if (get('reject_type')) stmt.reject_type = get('reject_type');
      } else if (type === 'log') {
        if (get('prefix')) stmt.prefix = get('prefix');
      } else if (type === 'jump' || type === 'goto') {
        stmt.target = get('target');
        if (!stmt.target) continue;
      } else if (['dnat', 'snat', 'redirect', 'tproxy', 'dup', 'fwd'].includes(type)) {
        if (get('to')) stmt.to = get('to');
      }
      out.push(stmt);
    }
    return out;
  }

  showRuleModal() {
    if (!this.selectedChain) return ui.toast('Select a chain first', 'warning');
    const html = `
      <div class="form-group"><label>Index</label><input type="number" id="rule-index" placeholder="Append to end"></div>
      <div class="form-group"><label>Mode</label>
        <select id="rule-mode">
          <option value="builder">Visual builder</option>
          <option value="json">JSON AST (advanced)</option>
          <option value="raw">Raw nft (advanced)</option>
        </select>
      </div>
      <div id="rule-builder-pane">
        <div id="stmt-rows"></div>
        <button class="btn btn-ghost-sm" id="add-stmt" type="button">+ Add statement</button>
      </div>
      <div id="rule-json-pane" class="hidden">
        <div class="form-group"><label>Expression (JSON AST)</label>
          <textarea id="rule-expr" placeholder='{"statements":[{"type":"match","left":"tcp dport","op":"==","right":22},{"type":"accept"}]}'></textarea>
        </div>
      </div>
      <div id="rule-raw-pane" class="hidden">
        <div class="form-group"><label>Raw override</label>
          <textarea id="rule-expr-raw" placeholder="tcp dport 443 accept"></textarea>
        </div>
      </div>
      <div class="form-group"><label>Comment</label><input id="rule-comment" placeholder="Optional"></div>
    `;
    const modal = ui.showModal(ui.modal('Add Rule', html, '<button class="btn btn-primary" id="save-rule">Create</button>'));
    const rows = modal.querySelector('#stmt-rows');
    rows.appendChild(this.createStmtRow('match'));
    rows.appendChild(this.createStmtRow('accept'));
    modal.querySelector('#add-stmt').onclick = () => rows.appendChild(this.createStmtRow('match'));
    modal.querySelector('#rule-mode').onchange = e => {
      const mode = e.target.value;
      modal.querySelector('#rule-builder-pane').classList.toggle('hidden', mode !== 'builder');
      modal.querySelector('#rule-json-pane').classList.toggle('hidden', mode !== 'json');
      modal.querySelector('#rule-raw-pane').classList.toggle('hidden', mode !== 'raw');
    };
    modal.querySelector('#save-rule').onclick = async () => {
      const index = parseInt(modal.querySelector('#rule-index').value);
      const mode = modal.querySelector('#rule-mode').value;
      const comment = modal.querySelector('#rule-comment').value;
      const data = { index: Number.isNaN(index) ? -1 : index, comment };
      if (mode === 'raw') {
        const raw = modal.querySelector('#rule-expr-raw').value.trim();
        if (!raw) return ui.toast('Raw rule required', 'warning');
        data.expr_raw = raw;
      } else if (mode === 'json') {
        const text = modal.querySelector('#rule-expr').value.trim();
        try { data.expr = JSON.parse(text); }
        catch { return ui.toast('Expression must be valid JSON', 'danger'); }
      } else {
        const stmts = this.collectStmts(modal);
        if (!stmts.length) return ui.toast('Add at least one statement', 'warning');
        data.expr = { statements: stmts };
      }
      try {
        await this.api.rules.create(this.selectedChain, data);
        modal.remove();
        await this.loadRules(this.selectedChain);
      } catch (e) { ui.toast(e.message, 'danger'); }
    };
  }
  
  async previewRule(id) {
    try {
      const result = await this.api.rules.render(id);
      const body = result.success
        ? `<pre class="code">${esc(result.nft)}</pre>`
        : `<p class="text-danger">${esc(result.error || 'Render failed')}</p>`;
      ui.showModal(ui.modal(`Rule ${esc(id)} preview`, body));
    } catch (e) { ui.toast(e.message, 'danger'); }
  }

  async deleteTable(id) { if (await ui.confirmModal('Delete table?')) { try { await this.api.tables.delete(id); await this.loadTables(); } catch (e) { ui.toast(e.message, 'danger'); } } }
  async deleteChain(id) { if (await ui.confirmModal('Delete chain?')) { try { await this.api.chains.delete(id); await this.loadChains(this.selectedTable); } catch (e) { ui.toast(e.message, 'danger'); } } }
  async deleteRule(id) { if (await ui.confirmModal('Delete rule?')) { try { await this.api.rules.delete(id); await this.loadRules(this.selectedChain); } catch (e) { ui.toast(e.message, 'danger'); } } }
  
  applySummaryText(result) {
    if (!result) return 'Preview unavailable.';
    const parts = [];
    const s = result.summary || {};
    if (typeof s.set_changes === 'number')
      parts.push(`${s.set_changes} named set change${s.set_changes === 1 ? '' : 's'}`);
    if (typeof s.script_lines === 'number')
      parts.push(`${s.script_lines} rendered script line${s.script_lines === 1 ? '' : 's'}`);
    if (!parts.length) {
      const diffs = result.set_diffs || [];
      if (diffs.length) parts.push(`${diffs.length} named set change${diffs.length === 1 ? '' : 's'}`);
      const script = result.script || '';
      if (script) parts.push(`${script.split('\n').filter(l => l.trim()).length} rendered script line(s)`);
    }
    return parts.length ? parts.join('; ') : 'No changes.';
  }

  async apply(dryRun) {
    try {
      let result;
      if (!dryRun) {
        // Preview first so the confirmation can show a summary, then apply.
        result = await this.api.firewall.apply(true);
        const summary = this.applySummaryText(result);
        if (!(await ui.confirmModal(`Apply the current ruleset? This will flush and reload managed tables.\n\n${summary}`))) return;
        result = await this.api.firewall.apply(false);
      } else {
        result = await this.api.firewall.apply(true);
      }
      if (dryRun) {
        const diffs = result.set_diffs || [];
        const summary = this.applySummaryText(result);
        const body = `<p class="confirm-msg">Summary: ${esc(summary)}</p>` +
          (diffs.length
            ? `<h4>Named set changes</h4><pre class="code" style="max-height: 30vh; overflow: auto;">${esc(JSON.stringify(diffs, null, 2))}</pre>`
            : '') +
          `<h4>Rendered script</h4><pre class="code" style="max-height: 50vh; overflow: auto;">${esc(result.script || '')}</pre>`;
        ui.showModal(ui.modal('Dry Run', body));
      } else {
        const n = (result.set_diffs || []).length;
        ui.toast(n ? `Applied (${n} set change${n === 1 ? '' : 's'})` : 'Applied', 'success');
      }
    } catch (e) { ui.toast(e.message, 'danger'); }
  }
  async backup() { try { await this.api.firewall.backup('/var/lib/nftmc/backup.nft'); ui.toast('Backup saved', 'success'); } catch (e) { ui.toast(e.message, 'danger'); } }
  async restore() { if (await ui.confirmModal('Restore from backup?')) { try { await this.api.firewall.restore('/var/lib/nftmc/backup.nft'); ui.toast('Restored', 'success'); } catch (e) { ui.toast(e.message, 'danger'); } } }
  
  destroy() {}
}
