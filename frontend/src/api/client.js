const BASE = ''

export function getToken() { return localStorage.getItem('sentinel_token') || '' }
export function setToken(t) { t ? localStorage.setItem('sentinel_token', t) : localStorage.removeItem('sentinel_token') }
export function getUser() {
  try { return JSON.parse(localStorage.getItem('sentinel_user') || 'null') } catch { return null }
}
export function setUser(u) { u ? localStorage.setItem('sentinel_user', JSON.stringify(u)) : localStorage.removeItem('sentinel_user') }

async function req(path, options = {}) {
  const headers = { 'Content-Type': 'application/json' }
  const token = getToken()
  if (token) headers['Authorization'] = `Bearer ${token}`
  const res = await fetch(`${BASE}/api${path}`, { headers, ...options })
  if (res.status === 401 && !path.startsWith('/auth/login')) {
    setToken(''); setUser(null)
    window.dispatchEvent(new Event('sentinel:logout'))
    throw new Error('unauthorized')
  }
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`)
  return res.json()
}

export const api = {
  login: (username, password) =>
    req('/auth/login', { method: 'POST', body: JSON.stringify({ username, password }) }),
  register: (username, password) =>
    req('/auth/register', { method: 'POST', body: JSON.stringify({ username, password }) }),
  me: () => req('/auth/me'),
  logout: () => { setToken(''); setUser(null) },
  health: () => req('/health'),
  stats: () => req('/stats'),
  timeseries: (minutes = 30) => req(`/stats/timeseries?minutes=${minutes}`),
  alertMetrics: () => req('/metrics/alerts'),
  audit: (limit = 200) => req(`/audit?limit=${limit}`),
  mitre: () => req('/mitre'),
  events: (suspiciousOnly = false, limit = 300) =>
    req(`/events?suspicious_only=${suspiciousOnly}&limit=${limit}`),
  incidents: (status) => req(`/incidents${status ? `?status=${status}` : ''}`),
  incident: (id) => req(`/incidents/${id}`),
  approve: (id, analyst, notes = '', modifiedActions) =>
    req(`/incidents/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ analyst, notes, modified_actions: modifiedActions }),
    }),
  reject: (id, analyst, notes = '') =>
    req(`/incidents/${id}/reject`, { method: 'POST', body: JSON.stringify({ analyst, notes }) }),
  chat: (id, message, history = []) =>
    req(`/incidents/${id}/chat`, { method: 'POST', body: JSON.stringify({ message, history }) }),
  rollback: (id, analyst, reason = '') =>
    req(`/incidents/${id}/rollback`, { method: 'POST', body: JSON.stringify({ analyst, reason }) }),
  ingest: (count = 5, attackRate = 0.15) =>
    req('/ingest', { method: 'POST', body: JSON.stringify({ count, attack_rate: attackRate }) }),
  ingestStart: () => req('/ingest/start', { method: 'POST' }),
  ingestStop: () => req('/ingest/stop', { method: 'POST' }),
  replay: (scenario) => req('/replay', { method: 'POST', body: JSON.stringify({ scenario }) }),
  llmStatus: () => req('/llm/status'),
}
