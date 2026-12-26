// SPDX-License-Identifier: MIT
import { api } from '../lib/api.js';
import { ui } from '../lib/ui.js';

const esc = ui.escapeHtml;

export class DiagnosticsModule {
  constructor(api) { this.api = api; }

  async render(container) {
    container.innerHTML = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Ping</h3></div>
        <div class="card-body">
          <div style="display:flex; gap: var(--sp-2); margin-bottom: var(--sp-2);">
            <input id="ping-host" placeholder="10.0.0.1 or example.com" style="max-width: 320px;">
            <button class="btn btn-primary" id="ping-btn">Ping</button>
          </div>
          <pre id="ping-out" class="terminal diag-out">Enter a host and press Ping.</pre>
        </div>
      </div>
      ${this.commandCard('sockets', 'Listening sockets (ss -tuna)')}
      ${this.commandCard('neighbors', 'ARP / neighbour table')}
      ${this.commandCard('conntrack', 'Connection tracking')}
    `;
    document.getElementById('ping-btn').onclick = () => this.runPing();
    document.getElementById('ping-host').addEventListener('keydown', e => { if (e.key === 'Enter') this.runPing(); });
    for (const name of ['sockets', 'neighbors', 'conntrack']) {
      document.getElementById(`refresh-${name}`).onclick = () => this.runCommand(name);
      await this.runCommand(name);
    }
  }

  commandCard(name, title) {
    return `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">${esc(title)}</h3>
          <button class="btn btn-ghost-sm" id="refresh-${name}">Refresh</button>
        </div>
        <div class="card-body"><pre id="${name}-out" class="terminal diag-out">Loading…</pre></div>
      </div>`;
  }

  async runPing() {
    const host = document.getElementById('ping-host').value.trim();
    const out = document.getElementById('ping-out');
    if (!host) return ui.toast('Host required', 'warning');
    out.textContent = `Pinging ${host}…`;
    try {
      const res = await this.api.diagnostics.ping(host);
      out.textContent = res.output || '(no output)';
    } catch (e) {
      out.textContent = e.message;
    }
  }

  async runCommand(name) {
    const out = document.getElementById(`${name}-out`);
    if (!out) return;
    out.textContent = 'Loading…';
    try {
      const res = await this.api.diagnostics[name]();
      out.textContent = res.output ? res.output : '(no output)';
    } catch (e) {
      out.textContent = e.message;
    }
  }

  destroy() {}
}
