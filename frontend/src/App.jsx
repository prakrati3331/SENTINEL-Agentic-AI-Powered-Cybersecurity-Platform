import React, { useEffect, useState, useCallback } from 'react'
import { api, getUser, setUser } from './api/client.js'
import Login from './components/Login.jsx'
import StatCard from './components/StatCard.jsx'
import EventFeed from './components/EventFeed.jsx'
import IncidentList from './components/IncidentList.jsx'
import IncidentDetail from './components/IncidentDetail.jsx'
import MiniBarChart from './components/MiniBarChart.jsx'
import { ActivityLine, StatusDoughnut, TypeBar } from './components/Charts.jsx'
import MitreHeatmap from './components/MitreHeatmap.jsx'

export default function App() {
  const [user, setUserState] = useState(getUser())
  const [stats, setStats] = useState(null)
  const [events, setEvents] = useState([])
  const [incidents, setIncidents] = useState([])
  const [selected, setSelected] = useState(null)
  const [ingesting, setIngesting] = useState(false)
  const [llm, setLlm] = useState(null)
  const [filter, setFilter] = useState('all')
  const [tab, setTab] = useState('dashboard')
  const [series, setSeries] = useState(null)
  const [metrics, setMetrics] = useState(null)
  const [audit, setAudit] = useState([])
  const [replayScenario, setReplayScenario] = useState('brute_force_login')
  const [mitre, setMitre] = useState(null)

  const refresh = useCallback(async () => {
    try {
      const [s, e, i, ts, m, a, mt] = await Promise.all([
        api.stats(),
        api.events(false, 200),
        api.incidents(),
        api.timeseries(30),
        api.alertMetrics(),
        api.audit(200),
        api.mitre(),
      ])
      setStats(s); setEvents(e); setIncidents(i); setSeries(ts); setMetrics(m); setAudit(a); setMitre(mt)
    } catch (err) { console.error(err) }
  }, [])

  useEffect(() => {
    const onLogout = () => setUserState(null)
    window.addEventListener('sentinel:logout', onLogout)
    return () => window.removeEventListener('sentinel:logout', onLogout)
  }, [])

  useEffect(() => {
    if (!user) return
    refresh()
    api.llmStatus().then(setLlm).catch(() => {})
    const t = setInterval(refresh, 4000)
    return () => clearInterval(t)
  }, [refresh, user])

  if (!user) {
    return <Login onLogin={(res) => { setUser({ username: res.username, role: res.role }); setUserState(getUser()) }} />
  }

  const toggleIngest = async () => {
    try {
      if (ingesting) { await api.ingestStop(); setIngesting(false) }
      else { await api.ingestStart(); setIngesting(true) }
    } catch (e) { console.error(e) }
  }

  const manualIngest = async () => {
    try { await api.ingest(8, 0.3); setTimeout(refresh, 1500) } catch (e) { console.error(e) }
  }

  const replay = async () => {
    try { await api.replay(replayScenario); setTimeout(refresh, 1500) } catch (e) { console.error(e) }
  }

  const filteredIncidents = incidents.filter((i) =>
    filter === 'all' ? true : filter === 'pending' ? ['open', 'awaiting_approval'].includes(i.status) : i.status === filter)

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="logo">◈</span> SENTINEL
          <span className="tag">Agentic Security Operations</span>
        </div>
        <div className="controls">
          <span className={`llm-badge ${llm?.configured ? 'on' : 'off'}`}>
            LLM: {llm?.configured ? llm.model : 'offline (rules only)'}
          </span>
          <button className={ingesting ? 'btn danger' : 'btn primary'} onClick={toggleIngest}>
            {ingesting ? '■ Stop feed' : '▶ Start feed'}
          </button>
          <button className="btn" onClick={manualIngest}>Inject batch</button>
          <select value={replayScenario} onChange={(e) => setReplayScenario(e.target.value)}
            style={{ background: 'var(--panel)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 6, padding: '6px 8px', fontSize: 12 }}>
            <option value="brute_force_login">brute force</option>
            <option value="port_scan">port scan</option>
            <option value="data_exfiltration">data exfiltration</option>
            <option value="suspicious_download">malware download</option>
            <option value="lateral_movement">lateral movement</option>
          </select>
          <button className="btn" onClick={replay} title="Replay a scripted attack scenario">↻ Replay</button>
          <span className="badge approved" title="role">{user.username} · {user.role}</span>
          <button className="btn" onClick={() => { api.logout(); setUserState(null) }}>Logout</button>
        </div>
      </header>

      <nav className="tabs">
        {[['dashboard', 'Dashboard'], ['incidents', 'Incidents'], ['approvals', 'Approvals'], ['audit', 'Audit Log'], ['events', 'Event Stream']].map(([k, label]) => (
          <button key={k} className={tab === k ? 'tab active' : 'tab'} onClick={() => setTab(k)}>{label}</button>
        ))}
      </nav>

      {tab === 'dashboard' && stats && (
        <main className="grid">
          <div className="hero">
            <div>
              <h1>Security Operations Center</h1>
              <p>Real-time multi-agent threat detection &amp; incident response</p>
            </div>
            <div className="hero-status">
              <span className={`pulse ${ingesting ? 'on' : ''}`} />
              {ingesting ? 'LIVE FEED' : 'IDLE'}
            </div>
          </div>
          <div className="cards">
            <StatCard label="Events ingested" value={stats.total_events} icon="≡" />
            <StatCard label="Suspicious events" value={stats.suspicious_events} accent="warn" icon="⚠" />
            <StatCard label="Incidents" value={stats.total_incidents} icon="◈" />
            <StatCard label="Pending approval" value={stats.open_incidents} accent="warn" icon="✓" />
            <StatCard label="Critical" value={stats.critical_incidents} accent="crit" icon="✖" />
          </div>
          <section className="panel chart-panel">
            <h3>Event activity — last 30 min</h3>
            {series ? <ActivityLine data={series} /> : <div className="empty">Loading…</div>}
          </section>
          {metrics && (
            <section className="panel">
              <h3>Detection quality — analyst feedback vs ground truth</h3>
              <div className="cards" style={{ marginBottom: 12 }}>
                <StatCard label="Precision" value={metrics.precision != null ? `${(metrics.precision * 100).toFixed(0)}%` : '—'} />
                <StatCard label="Recall" value={metrics.recall != null ? `${(metrics.recall * 100).toFixed(0)}%` : '—'} />
                <StatCard label="F1" value={metrics.f1 != null ? metrics.f1.toFixed(2) : '—'} />
                <StatCard label="False positive rate" value={metrics.false_positive_rate != null ? `${(metrics.false_positive_rate * 100).toFixed(0)}%` : '—'} accent="warn" />
              </div>
              <table>
                <thead><tr><th>Confusion matrix</th><th>Count</th></tr></thead>
                <tbody>
                  <tr><td>True positives (attack, approved)</td><td>{metrics.confusion.tp}</td></tr>
                  <tr><td>False positives (benign, approved)</td><td>{metrics.confusion.fp}</td></tr>
                  <tr><td>False negatives (attack, rejected)</td><td>{metrics.confusion.fn}</td></tr>
                  <tr><td>True negatives (benign, rejected)</td><td>{metrics.confusion.tn}</td></tr>
                </tbody>
              </table>
              <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>
                Labeled incidents: {metrics.labeled_incidents} · pending review: {metrics.pending_review} · unlabeled (real logs): {metrics.unlabeled}
                {Object.keys(metrics.critic_verdicts || {}).length > 0 &&
                  ` · critic: ${Object.entries(metrics.critic_verdicts).map(([k, v]) => `${k}=${v}`).join(', ')}`}
              </p>
            </section>
          )}
          <div className="row">
            <section className="panel chart-panel">
              <h3>Incidents by status</h3>
              {series ? <StatusDoughnut data={series.incidents_by_status} /> : <div className="empty">Loading…</div>}
            </section>
            <section className="panel chart-panel">
              <h3>Threat types</h3>
              {series ? <TypeBar data={series.incidents_by_type} /> : <div className="empty">Loading…</div>}
            </section>
            <section className="panel">
              <h3>Events by source</h3>
              <MiniBarChart data={stats.events_by_source} />
            </section>
          </div>
          <section className="panel chart-panel">
            <h3>MITRE ATT&amp;CK heatmap</h3>
            {mitre ? <MitreHeatmap techniques={mitre.techniques} /> : <div className="empty">Loading…</div>}
          </section>
          <section className="panel">
            <h3>Latest events</h3>
            <EventFeed events={stats.recent_events.slice(0, 10)} compact />
          </section>
        </main>
      )}

      {tab === 'incidents' && (
        <main className="split">
          <IncidentList incidents={filteredIncidents} selected={selected} onSelect={async (id) => {
            const full = await api.incident(id); setSelected(full)
          }} filter={filter} setFilter={setFilter} />
          <div className="detail-pane">
            {selected ? <IncidentDetail incident={selected} onAction={refresh} />
              : <div className="empty">Select an incident to inspect the investigation report.</div>}
          </div>
        </main>
      )}

      {tab === 'approvals' && (
        <main className="split">
          <IncidentList incidents={filteredIncidents} selected={selected} onSelect={async (id) => {
            const full = await api.incident(id); setSelected(full)
          }} filter="pending" setFilter={() => {}} />
          <div className="detail-pane">
            {selected ? <IncidentDetail incident={selected} onAction={refresh} />
              : <div className="empty">No incident selected. Pending approvals appear here.</div>}
          </div>
        </main>
      )}

      {tab === 'audit' && (
        <main>
          <section className="panel">
            <h3>Immutable audit trail — analyst decisions &amp; agent actions</h3>
            <table>
              <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Incident</th><th>Detail</th></tr></thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="mono muted">{a.timestamp ? new Date(a.timestamp).toLocaleString() : ''}</td>
                    <td>{a.actor}</td>
                    <td><span className={`badge ${a.action === 'rejected' ? 'rejected' : a.action === 'rolled_back' ? 'rolled_back' : 'approved'}`}>{a.action}</span></td>
                    <td className="mono">{a.incident_id || '—'}</td>
                    <td className="mono muted">{JSON.stringify(a.detail).slice(0, 120)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {audit.length === 0 && <div className="empty">No audit entries yet.</div>}
          </section>
        </main>
      )}

      {tab === 'events' && (
        <main>
          <section className="panel">
            <EventFeed events={events} />
          </section>
        </main>
      )}
    </div>
  )
}
