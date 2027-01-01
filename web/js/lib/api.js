// SPDX-License-Identifier: MIT
const API_BASE = '/api/v1';
const TOKEN_KEY = 'nftmc_token';
const SERVER_KEY = 'nftmc_server';

export function getToken() { return localStorage.getItem(TOKEN_KEY); }
export function setToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export function getServer() {
  return localStorage.getItem(SERVER_KEY) || 'local';
}

export function setServer(id) {
  const value = String(id || 'local');
  if (value === 'local') localStorage.removeItem(SERVER_KEY);
  else localStorage.setItem(SERVER_KEY, value);
}

/* Cluster management, policy objects, approvals and auth target this panel. */
function isLocalPath(path) {
  return path.startsWith('/auth') || path.startsWith('/cluster') ||
    path.startsWith('/groups') || path.startsWith('/tags') ||
    path.startsWith('/policy-templates') || path.startsWith('/rollouts') ||
    path.startsWith('/approvals') || path.startsWith('/approval-policies') ||
    path.startsWith('/alerts') || path.startsWith('/alert-channels') ||
    path.startsWith('/alert-rules') || path.startsWith('/replication') ||
    path.startsWith('/feeds') || path.startsWith('/dpi') ||
    /^\/users\/\d+\/bindings/.test(path);
}

export function apiPath(path) {
  const server = getServer();
  if (server === 'local' || isLocalPath(path)) return API_BASE + path;
  return `${API_BASE}/cluster/servers/${encodeURIComponent(server)}/proxy${path}`;
}

async function request(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(apiPath(path), { ...options, headers });
  if (res.status === 401) {
    setToken(null);
    window.dispatchEvent(new CustomEvent('nftmc:unauthorized'));
    throw new Error('Unauthorized');
  }
  if (!res.ok) {
    const text = await res.text();
    let err = {};
    try { err = JSON.parse(text); } catch { err = { message: text }; }
    if (!err || typeof err !== 'object') err = { message: String(err) };
    const error = new Error(err.message || err.error || text || res.statusText || `HTTP ${res.status}`);
    if (err.approval_id !== undefined) error.approvalId = err.approval_id;
    throw error;
  }
  return res.status === 204 ? null : res.json();
}

export const api = {
  get: (path) => request(path),
  post: (path, body) => request(path, { method: 'POST', body: JSON.stringify(body) }),
  put: (path, body) => request(path, { method: 'PUT', body: JSON.stringify(body) }),
  delete: (path) => request(path, { method: 'DELETE' }),

  auth: {
    login: (username, password, code = '') => request('/auth/login', {
      method: 'POST',
      body: JSON.stringify(code ? { username, password, code } : { username, password }),
    }),
    logout: () => request('/auth/logout', { method: 'POST' }),
    logoutAll: () => request('/auth/logout-all', { method: 'POST' }),
    me: () => request('/auth/me'),
    sessions: () => request('/auth/sessions'),
    revokeSession: (id) => request(`/auth/sessions/${id}`, { method: 'DELETE' }),
    mfaStatus: () => request('/auth/mfa'),
    /* Step-up: the API requires the current password (and a valid code when
       MFA is already active) before re-enrolling. */
    mfaSetup: (password, code = '') => request('/auth/mfa/setup', {
      method: 'POST',
      body: JSON.stringify(code ? { password, code } : { password }),
    }),
    mfaActivate: (code) => request('/auth/mfa/activate', { method: 'POST', body: JSON.stringify({ code }) }),
    mfaDisable: (password) => request('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password }) }),
  },

  // Firewall
  tables: {
    list: () => api.get('/firewall/tables'),
    create: (data) => api.post('/firewall/tables', data),
    get: (id) => api.get(`/firewall/tables/${id}`),
    delete: (id) => api.delete(`/firewall/tables/${id}`),
  },
  chains: {
    list: (tableId) => api.get(`/firewall/tables/${tableId}/chains`),
    create: (tableId, data) => api.post(`/firewall/tables/${tableId}/chains`, data),
    get: (id) => api.get(`/firewall/chains/${id}`),
    delete: (id) => api.delete(`/firewall/chains/${id}`),
  },
  rules: {
    list: (chainId) => api.get(`/firewall/chains/${chainId}/rules`),
    create: (chainId, data) => api.post(`/firewall/chains/${chainId}/rules`, data),
    get: (id) => api.get(`/firewall/rules/${id}`),
    update: (id, data) => api.put(`/firewall/rules/${id}`, data),
    delete: (id) => api.delete(`/firewall/rules/${id}`),
    render: (id) => api.get(`/firewall/rules/${id}/render`),
  },
  sets: {
    list: (tableId) => api.get(`/firewall/tables/${tableId}/sets`),
    create: (tableId, data) => api.post(`/firewall/tables/${tableId}/sets`, data),
    get: (id) => api.get(`/firewall/sets/${id}`),
    update: (id, data) => api.put(`/firewall/sets/${id}`, data),
    delete: (id) => api.delete(`/firewall/sets/${id}`),
    addElements: (setId, elements) => api.post(`/firewall/sets/${setId}/elements`, { elements }),
    updateElement: (setId, elementId, data) => api.put(`/firewall/sets/${setId}/elements/${elementId}`, data),
    removeElement: (setId, elementId) => api.delete(`/firewall/sets/${setId}/elements/${elementId}`),
  },
  firewall: {
    apply: (dryRun = false) => api.post('/firewall/apply', { dry_run: dryRun }),
    backup: (file) => api.post('/firewall/backup', { file }),
    restore: (file) => api.post('/firewall/restore', { file }),
  },
  network: {
    interfaces: () => api.get('/network/interfaces'),
    routes: () => api.get('/network/routes'),
  },
  diagnostics: {
    ping: (host) => api.get(`/diagnostics/ping?host=${encodeURIComponent(host)}`),
    sockets: () => api.get('/diagnostics/sockets'),
    neighbors: () => api.get('/diagnostics/neighbors'),
    conntrack: () => api.get('/diagnostics/conntrack'),
  },
  system: {
    services: () => api.get('/system/services'),
    logs: () => api.get('/system/logs'),
  },
  users: {
    list: () => api.get('/users'),
    create: (data) => api.post('/users', data),
    get: (id) => api.get(`/users/${id}`),
    update: (id, data) => api.put(`/users/${id}`, data),
    delete: (id) => api.delete(`/users/${id}`),
    bindings: (id) => api.get(`/users/${id}/bindings`),
    addBinding: (id, data) => api.post(`/users/${id}/bindings`, data),
    removeBinding: (id, bindingId) => api.delete(`/users/${id}/bindings/${bindingId}`),
  },

  approvals: {
    list: (status = '') => api.get(`/approvals${status ? `?status=${encodeURIComponent(status)}` : ''}`),
    get: (id) => api.get(`/approvals/${id}`),
    approve: (id, comment = '') => api.post(`/approvals/${id}/approve`, { comment }),
    reject: (id, comment = '') => api.post(`/approvals/${id}/reject`, { comment }),
    policies: () => api.get('/approval-policies'),
    createPolicy: (data) => api.post('/approval-policies', data),
    updatePolicy: (id, data) => api.put(`/approval-policies/${id}`, data),
    removePolicy: (id) => api.delete(`/approval-policies/${id}`),
  },

  alerts: {
    events: (state = '') => api.get(`/alerts/events${state ? `?state=${encodeURIComponent(state)}` : ''}`),
    event: (id) => api.get(`/alerts/events/${id}`),
    ack: (id) => api.post(`/alerts/events/${id}/ack`),
    resolve: (id) => api.post(`/alerts/events/${id}/resolve`),
    summary: () => api.get('/alerts/summary'),
    setBaseline: (serverId) => api.post(`/alerts/servers/${serverId}/baseline`),
    channels: () => api.get('/alert-channels'),
    createChannel: (data) => api.post('/alert-channels', data),
    updateChannel: (id, data) => api.put(`/alert-channels/${id}`, data),
    removeChannel: (id) => api.delete(`/alert-channels/${id}`),
    testChannel: (id) => api.post(`/alert-channels/${id}/test`),
    rules: () => api.get('/alert-rules'),
    createRule: (data) => api.post('/alert-rules', data),
    updateRule: (id, data) => api.put(`/alert-rules/${id}`, data),
    removeRule: (id) => api.delete(`/alert-rules/${id}`),
  },

  replication: {
    status: () => api.get('/replication/status'),
  },

  // Threat-intel feeds (panel-local)
  feeds: {
    list: () => api.get('/feeds'),
    create: (data) => api.post('/feeds', data),
    get: (id) => api.get(`/feeds/${id}`),
    update: (id, data) => api.put(`/feeds/${id}`, data),
    delete: (id) => api.delete(`/feeds/${id}`),
    fetch: (id) => api.post(`/feeds/${id}/fetch`, {}),
    apply: (id, data) => api.post(`/feeds/${id}/apply`, data),
    revisions: (id) => api.get(`/feeds/${id}/revisions`),
    revision: (id, rev) => api.get(`/feeds/${id}/revisions/${rev}`),
    rollback: (id, rev) => api.post(`/feeds/${id}/rollback`, { revision: rev }),
    allowlists: () => api.get('/feeds/allowlists'),
    addAllowlist: (cidr) => api.post('/feeds/allowlists', { cidr }),
    removeAllowlist: (id) => api.delete(`/feeds/allowlists/${id}`),
  },
  audit: {
    list: (limit = 100) => api.get(`/audit?limit=${limit}`),
  },

  // DPI application detection & app-profile policy (M3).
  dpi: {
    apps: () => api.get('/dpi/apps'),
    appFlows: (appProto) => api.get(`/dpi/apps/${encodeURIComponent(appProto)}/flows`),
    appProfiles: {
      list: () => api.get('/dpi/app-profiles'),
      create: (data) => api.post('/dpi/app-profiles', data),
      get: (id) => api.get(`/dpi/app-profiles/${id}`),
      update: (id, data) => api.put(`/dpi/app-profiles/${id}`, data),
      delete: (id) => api.delete(`/dpi/app-profiles/${id}`),
    },
    // Proxy DPI operations to managed nodes over mTLS channel (M4b).
    proxy: {
      servers: () => api.get('/cluster/servers'),
      dpi: (serverId, path) => api.get(`/cluster/servers/${encodeURIComponent(serverId)}/proxy/dpi/${encodeURIComponent(path)}`),
    },
  },

  // DPI application detection & app-profile policy (M3).

  cluster: {
    list: () => api.get('/cluster/servers'),
    create: (data) => api.post('/cluster/servers', data),
    get: (id) => api.get(`/cluster/servers/${id}`),
    update: (id, data) => api.put(`/cluster/servers/${id}`, data),
    remove: (id) => api.delete(`/cluster/servers/${id}`),
    test: (id) => api.post(`/cluster/servers/${id}/test`),
    promote: (id) => api.post(`/cluster/servers/${id}/promote`),
  },

  groups: {
    list: () => api.get('/groups'),
    create: (data) => api.post('/groups', data),
    get: (id) => api.get(`/groups/${id}`),
    update: (id, data) => api.put(`/groups/${id}`, data),
    remove: (id) => api.delete(`/groups/${id}`),
    servers: (id) => api.get(`/groups/${id}/servers`),
    addServer: (id, serverId) => api.post(`/groups/${id}/servers`, { server_id: serverId }),
    removeServer: (id, serverId) => api.delete(`/groups/${id}/servers/${serverId}`),
  },

  tags: {
    list: () => api.get('/tags'),
    create: (data) => api.post('/tags', data),
    update: (id, data) => api.put(`/tags/${id}`, data),
    remove: (id) => api.delete(`/tags/${id}`),
    serverTags: (serverId) => api.get(`/cluster/servers/${serverId}/tags`),
    setServerTags: (serverId, tagIds) =>
      api.put(`/cluster/servers/${serverId}/tags`, { tag_ids: tagIds }),
  },

  templates: {
    list: () => api.get('/policy-templates'),
    create: (data) => api.post('/policy-templates', data),
    get: (id) => api.get(`/policy-templates/${id}`),
    update: (id, data) => api.put(`/policy-templates/${id}`, data),
    remove: (id) => api.delete(`/policy-templates/${id}`),
    versions: (id) => api.get(`/policy-templates/${id}/versions`),
    addVersion: (id, payload) => api.post(`/policy-templates/${id}/versions`, { payload }),
  },

  rollouts: {
    list: () => api.get('/rollouts'),
    create: (data) => api.post('/rollouts', data),
    get: (id) => api.get(`/rollouts/${id}`),
    preview: (id) => api.get(`/rollouts/${id}/preview`),
    start: (id) => api.post(`/rollouts/${id}/start`),
    advance: (id) => api.post(`/rollouts/${id}/advance`),
    abort: (id) => api.post(`/rollouts/${id}/abort`),
    rollback: (id) => api.post(`/rollouts/${id}/rollback`),
  },
};
