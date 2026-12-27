// SPDX-License-Identifier: MIT
import { api, getToken, getServer } from '../lib/api.js';
import { ui } from '../lib/ui.js';

/* Minimal terminal screen: line buffer with cursor, handles common CSI codes. */
class Screen {
  constructor(cols = 80) {
    this.cols = cols;
    this.lines = [[]];
    this.row = 0;
    this.col = 0;
  }

  ensureRow(r) {
    while (this.lines.length <= r) this.lines.push([]);
  }

  trimScrollback(max = 2000) {
    if (this.lines.length <= max) return;
    const drop = this.lines.length - max;
    this.lines.splice(0, drop);
    this.row = Math.max(0, this.row - drop);
  }

  writeChar(ch) {
    this.ensureRow(this.row);
    const line = this.lines[this.row];
    while (line.length < this.col) line.push(' ');
    line[this.col] = ch;
    this.col++;
    if (this.col >= this.cols) {
      this.col = 0;
      this.row++;
      this.ensureRow(this.row);
    }
  }

  newline() {
    this.row++;
    this.ensureRow(this.row);
    this.trimScrollback();
  }

  carriageReturn() { this.col = 0; }

  backspace() {
    if (this.col > 0) this.col--;
    else if (this.row > 0) { this.row--; this.col = this.lines[this.row].length; }
  }

  eraseLine(mode) {
    const line = this.lines[this.row] || [];
    if (mode === 2) this.lines[this.row] = [];
    else if (mode === 1) { for (let i = 0; i <= this.col; i++) line[i] = ' '; }
    else line.length = Math.min(line.length, this.col);
  }

  eraseDisplay(mode) {
    if (mode === 2) {
      this.lines = [[]];
      this.row = 0;
      this.col = 0;
    } else if (mode === 0) {
      this.eraseLine(0);
      this.lines.length = this.row + 1;
    }
  }

  moveTo(row, col) {
    this.row = Math.max(0, row);
    this.col = Math.max(0, col);
    this.ensureRow(this.row);
  }

  toString() {
    return this.lines
      .map(l => l.join('').replace(/\s+$/, ''))
      .join('\n')
      .replace(/\n+$/, '');
  }
}

class TerminalView {
  constructor(el) {
    this.el = el;
    this.screen = new Screen();
    this.state = 'text';
    this.csi = null; /* null = not inside a CSI sequence */
    this.osc = false;
  }

  feed(text) {
    for (const ch of text) this.feedChar(ch);
    this.render();
  }

  feedChar(ch) {
    const code = ch.charCodeAt(0);

    if (this.osc) {
      if (code === 7 || ch === '\\') this.osc = false;
      return;
    }
    if (this.csi !== null) {
      if (code >= 0x40 && code <= 0x7e) {
        this.handleCsi(this.csi, ch);
        this.csi = null;
      } else {
        this.csi += ch;
      }
      return;
    }
    if (this.state === 'esc') {
      this.state = 'text';
      if (ch === '[') { this.csi = ''; return; }
      if (ch === ']' || ch === 'P' || ch === '^' || ch === '_') { this.osc = true; return; }
      return;
    }
    if (ch === '\x1b') { this.state = 'esc'; return; }
    if (ch === '\r') { this.screen.carriageReturn(); return; }
    if (ch === '\n') { this.screen.newline(); return; }
    if (ch === '\b') { this.screen.backspace(); return; }
    if (ch === '\t') {
      const next = (Math.floor(this.screen.col / 8) + 1) * 8;
      while (this.screen.col < next) this.screen.writeChar(' ');
      return;
    }
    if (code === 7 || code === 0) return;
    if (code < 32) return;
    this.screen.writeChar(ch);
  }

  handleCsi(params, final) {
    const nums = params.replace(/^[?>!]/, '').split(';').map(x => parseInt(x, 10));
    const p0 = Number.isNaN(nums[0]) ? 0 : nums[0];
    const p1 = Number.isNaN(nums[1]) ? 0 : nums[1];
    switch (final) {
      case 'K': this.screen.eraseLine(p0); break;
      case 'J': this.screen.eraseDisplay(p0); break;
      case 'H': case 'f': this.screen.moveTo((nums[0] || 1) - 1, (p1 || 1) - 1); break;
      case 'A': this.screen.moveTo(this.screen.row - (p0 || 1), this.screen.col); break;
      case 'B': this.screen.moveTo(this.screen.row + (p0 || 1), this.screen.col); break;
      case 'C': this.screen.moveTo(this.screen.row, this.screen.col + (p0 || 1)); break;
      case 'D': this.screen.moveTo(this.screen.row, this.screen.col - (p0 || 1)); break;
      case 'G': this.screen.moveTo(this.screen.row, (p0 || 1) - 1); break;
      default: break; /* SGR colors and modes are ignored (plain text) */
    }
  }

  render() {
    this.el.textContent = this.screen.toString();
    this.el.scrollTop = this.el.scrollHeight;
  }
}

export class TerminalModule {
  constructor(api) {
    this.api = api;
    this.ws = null;
    this.decoder = null;
    this.resizeHandler = null;
    this.resizeObserver = null;
    this.resizeDebounce = null;
    this.reconnectTimer = null;
    this.reconnectAttempt = 0;
    this.closed = false;
  }

  async render(container) {
    this.closed = false;
    this.reconnectAttempt = 0;
    const server = getServer();
    this.remote = server !== 'local';
    this.serverId = server;
    const label = this.remote ? `Remote node #${ui.escapeHtml(server)}` : 'Local (this server)';
    container.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Terminal <span id="term-status" class="badge badge-neutral">connecting</span></h3>
          <div class="term-server">${label}</div>
          <button class="btn btn-ghost-sm" id="term-reconnect">Reconnect</button>
        </div>
        <div class="card-body">
          <pre id="terminal" class="terminal" tabindex="0" aria-label="terminal"></pre>
          <div class="term-hint">Shell runs as the unprivileged <code>nftmc</code> user. Click the terminal and type. Paste uses bracketed paste (safe multi-line input).</div>
        </div>
      </div>
    `;
    this.el = document.getElementById('terminal');
    this.view = new TerminalView(this.el);
    this.el.addEventListener('keydown', e => this.onKey(e));
    this.el.addEventListener('paste', e => this.onPaste(e));
    this.el.addEventListener('click', () => this.el.focus());
    document.getElementById('term-reconnect').onclick = () => {
      this.reconnectAttempt = 0;
      this.connect();
    };
    this.connect();
  }

  setStatus(text, type) {
    const el = document.getElementById('term-status');
    if (el) { el.textContent = text; el.className = `badge badge-${type}`; }
  }

  terminalUrl(cols, rows) {
    const base = this.remote
      ? `/api/v1/cluster/servers/${encodeURIComponent(this.serverId)}/terminal`
      : '/api/v1/terminal';
    return `${base}?cols=${cols}&rows=${rows}`;
  }

  connect() {
    if (this.closed) return;
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.ws) { try { this.ws.close(); } catch { /* ignore */ } this.ws = null; }
    this.setStatus('connecting', 'neutral');

    const cols = Math.max(20, Math.floor(this.el.clientWidth / 7.8) || 80);
    const rows = Math.max(5, Math.floor(this.el.clientHeight / 18) || 24);
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${location.host}${this.terminalUrl(cols, rows)}`;
    const token = getToken();
    const ws = token ? new WebSocket(url, [`bearer.${token}`]) : new WebSocket(url);
    ws.binaryType = 'arraybuffer';
    this.decoder = new TextDecoder();

    ws.onopen = () => {
      this.reconnectAttempt = 0;
      this.setStatus('connected', 'success');
      this.el.focus();
      this.sendResize();
      /* Enable bracketed paste so multi-line pastes are delivered as one
         literal block to readline instead of executing line by line. */
      this.send({ type: 'input', data: '\x1b[?2004h' });
    };
    ws.onmessage = ev => {
      if (typeof ev.data === 'string') this.view.feed(ev.data);
      else this.view.feed(this.decoder.decode(new Uint8Array(ev.data), { stream: true }));
    };
    ws.onclose = ev => {
      if (this.ws !== ws || this.closed) return;
      this.ws = null;
      if (ev.code === 1000 || ev.code === 1001) {
        this.setStatus('disconnected', 'danger');
        return;
      }
      this.setStatus(this.remote ? 'node offline' : 'disconnected', 'danger');
      this.scheduleReconnect();
    };
    ws.onerror = () => {
      if (this.ws === ws) this.setStatus(this.remote ? 'node error' : 'error', 'danger');
    };
    this.ws = ws;

    if (this.resizeHandler) window.removeEventListener('resize', this.resizeHandler);
    if (this.resizeObserver) { this.resizeObserver.disconnect(); this.resizeObserver = null; }
    this.resizeHandler = () => this.scheduleResize();
    window.addEventListener('resize', this.resizeHandler);
    /* Container size can change without a window resize (tabs, sidebars). */
    if (typeof ResizeObserver !== 'undefined') {
      this.resizeObserver = new ResizeObserver(() => this.scheduleResize());
      this.resizeObserver.observe(this.el);
    }
  }

  scheduleResize() {
    if (this.resizeDebounce) clearTimeout(this.resizeDebounce);
    this.resizeDebounce = setTimeout(() => {
      this.resizeDebounce = null;
      this.sendResize();
    }, 100);
  }

  scheduleReconnect() {
    if (this.closed || this.reconnectTimer) return;
    this.reconnectAttempt++;
    const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(this.reconnectAttempt - 1, 4)));
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }

  send(obj) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(obj));
  }

  sendResize() {
    if (!this.el) return;
    const cols = Math.max(20, Math.floor(this.el.clientWidth / 7.8) || 80);
    const rows = Math.max(5, Math.floor(this.el.clientHeight / 18) || 24);
    this.send({ type: 'resize', cols, rows });
  }

  onPaste(e) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const text = e.clipboardData ? e.clipboardData.getData('text') : '';
    if (!text) return;
    e.preventDefault();
    /* Bracketed paste markers (enabled on open) keep multi-line pastes safe. */
    this.send({ type: 'input', data: `\x1b[200~${text}\x1b[201~` });
  }

  onKey(e) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    const key = e.key;
    let seq = null;
    if (key === 'Enter') seq = '\r';
    else if (key === 'Backspace') seq = '\x7f';
    else if (key === 'Tab') seq = '\t';
    else if (key === 'Escape') seq = '\x1b';
    else if (key === 'ArrowUp') seq = '\x1b[A';
    else if (key === 'ArrowDown') seq = '\x1b[B';
    else if (key === 'ArrowRight') seq = '\x1b[C';
    else if (key === 'ArrowLeft') seq = '\x1b[D';
    else if (key === 'Home') seq = '\x1b[H';
    else if (key === 'End') seq = '\x1b[F';
    else if (key === 'Delete') seq = '\x1b[3~';
    else if (e.ctrlKey && key.length === 1) {
      const c = key.toUpperCase().charCodeAt(0);
      if (c >= 64 && c <= 95) seq = String.fromCharCode(c - 64);
    } else if (!e.ctrlKey && !e.altKey && !e.metaKey && key.length === 1) {
      seq = key;
    }
    if (seq !== null) {
      e.preventDefault();
      this.send({ type: 'input', data: seq });
    }
  }

  destroy() {
    this.closed = true;
    if (this.reconnectTimer) { clearTimeout(this.reconnectTimer); this.reconnectTimer = null; }
    if (this.resizeDebounce) { clearTimeout(this.resizeDebounce); this.resizeDebounce = null; }
    if (this.ws) { try { this.ws.close(1000); } catch { /* ignore */ } this.ws = null; }
    if (this.resizeHandler) window.removeEventListener('resize', this.resizeHandler);
    this.resizeHandler = null;
    if (this.resizeObserver) { this.resizeObserver.disconnect(); this.resizeObserver = null; }
  }
}
