// SPDX-License-Identifier: MIT
function escapeHtml(value) {
  if (value === null || value === undefined) return '';
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export const ui = {
  escapeHtml,

  initTheme() {
    const saved = localStorage.getItem('theme') || 'dark';
    document.documentElement.dataset.theme = saved;
    this.updateThemeIcon(saved);
  },
  toggleTheme() {
    const current = document.documentElement.dataset.theme;
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    localStorage.setItem('theme', next);
    this.updateThemeIcon(next);
  },
  updateThemeIcon(theme) {
    const btn = document.getElementById('theme-toggle');
    if (btn) btn.textContent = theme === 'dark' ? '☀' : '🌙';
  },
  
  createCard(title, actions = '') {
    return `<div class="card"><div class="card-header"><h3 class="card-title">${escapeHtml(title)}</h3><div>${actions}</div></div><div class="card-body"></div></div>`;
  },
  
  createTable(headers, rows, renderRow) {
    if (!rows || rows.length === 0) return '<div class="empty">No data</div>';
    let html = '<div class="table-wrap"><table><thead><tr>';
    headers.forEach(h => html += `<th>${escapeHtml(h)}</th>`);
    html += '</tr></thead><tbody>';
    rows.forEach((r, i) => html += `<tr>${renderRow(r, i)}</tr>`);
    html += '</tbody></table></div>';
    return html;
  },
  
  badge(text, type = 'neutral') {
    return `<span class="badge badge-${escapeHtml(type)}">${escapeHtml(text)}</span>`;
  },
  
  modal(title, body, footer = '') {
    return `<div class="modal-overlay"><div class="modal"><div class="modal-header"><h3 class="modal-title">${escapeHtml(title)}</h3><button class="modal-close">&times;</button></div><div class="modal-body">${body}</div><div class="modal-footer">${footer}</div></div></div>`;
  },
  
  showModal(html) {
    document.body.insertAdjacentHTML('beforeend', html);
    const overlay = document.body.lastElementChild;
    overlay.querySelector('.modal-close').onclick = () => overlay.remove();
    overlay.onclick = e => { if (e.target === overlay) overlay.remove(); };
    return overlay;
  },
  
  toast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = message;
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3000);
  },

  confirmModal(message, { confirmLabel = 'Confirm', danger = true } = {}) {
    return new Promise(resolve => {
      let settled = false;
      let modal;
      const finish = ok => {
        if (settled) return;
        settled = true;
        if (modal) modal.remove();
        resolve(ok);
      };
      const html = `
        <div class="form-group"><p class="confirm-msg">${escapeHtml(message)}</p></div>
        <div class="modal-footer">
          <button class="btn btn-ghost" data-confirm="cancel">Cancel</button>
          <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-confirm="ok">${escapeHtml(confirmLabel)}</button>
        </div>`;
      modal = ui.showModal(ui.modal('Confirm', html, ''));
      const closeBtn = modal.querySelector('.modal-close');
      if (closeBtn) closeBtn.onclick = () => finish(false);
      modal.onclick = e => { if (e.target === modal) finish(false); };
      modal.querySelector('[data-confirm="cancel"]').onclick = () => finish(false);
      modal.querySelector('[data-confirm="ok"]').onclick = () => finish(true);
    });
  },
};
