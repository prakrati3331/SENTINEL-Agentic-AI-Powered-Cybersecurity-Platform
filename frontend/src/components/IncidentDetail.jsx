import { useState } from 'react'
import { api } from '../api/client.js'
import ChatPanel from './ChatPanel.jsx'

export default function IncidentDetail({ incident, onAction }) {
  const [notes, setNotes] = useState('')
  const [busy, setBusy] = useState(false)
  const report = incident.report || {}
  const pending = ['open', 'awaiting_approval'].includes(incident.status)

  const decide = async (action) => {
    setBusy(true)
    try {
      if (action === 'approve') await api.approve(incident.id, 'soc-analyst', notes)
      else await api.reject(incident.id, 'soc-analyst', notes)
      setNotes('')
      onAction && onAction()
      const fresh = await api.incident(incident.id)
      // parent will refresh via onAction; also update local through parent re-fetch
      if (fresh) onAction && onAction()
    } catch (e) { alert(e.message) } finally { setBusy(false) }
  }

  return (
    <div className="detail">
      <h2>{incident.title}</h2>
      <div className="meta" style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
        <span className="mono muted">{incident.id}</span>
        <span className={`badge ${incident.risk_level}`}>risk {incident.risk_score?.toFixed(0)}</span>
        <span className="badge">{incident.threat_type}</span>
        <span className={`badge ${incident.status}`}>{incident.status}</span>
        {incident.mitre_techniques?.map((t) => <span key={t} className="badge">{t}</span>)}
      </div>

      {pending && (
        <div className="section panel" style={{ background: 'var(--panel2)' }}>
          <h4>Human-in-the-loop decision</h4>
          <textarea
            placeholder="Analyst notes (optional)"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={2}
            style={{ width: '100%', background: 'var(--panel)', color: 'var(--text)', border: '1px solid var(--border)', borderRadius: 6, padding: 8 }}
          />
          <div className="action-row">
            <button className="btn primary" disabled={busy} onClick={() => decide('approve')}>Approve & execute response</button>
            <button className="btn danger" disabled={busy} onClick={() => decide('reject')}>Reject</button>
          </div>
        </div>
      )}

      <div className="section">
        <h4>Risk assessment</h4>
        {report.risk ? (
          <>
            <p>{report.risk.explanation}</p>
            <table>
              <thead><tr><th>Factor</th><th>Weight</th><th>Detail</th></tr></thead>
              <tbody>
                {(report.risk.factors || []).map((f, i) => (
                  <tr key={i}><td>{f.factor}</td><td>+{f.weight}</td><td>{f.detail}</td></tr>
                ))}
              </tbody>
            </table>
          </>
        ) : <p className="muted">No risk assessment.</p>}
      </div>

      <div className="section">
        <h4>Recommended actions {pending ? '(awaiting approval)' : ''}</h4>
        <table>
          <thead><tr><th>Action</th><th>Target</th><th>Rationale</th></tr></thead>
          <tbody>
            {(report.recommended_actions || []).map((a, i) => (
              <tr key={i}><td className="mono">{a.action}</td><td className="mono">{a.target}</td><td>{a.rationale}</td></tr>
            ))}
          </tbody>
        </table>
      </div>

      {incident.actions_executed?.length > 0 && (
        <div className="section">
          <h4>Executed actions</h4>
          <table>
            <thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Time</th></tr></thead>
            <tbody>
              {incident.actions_executed.map((a, i) => (
                <tr key={i}><td className="mono">{a.action}</td><td className="mono">{a.target}</td>
                  <td>{a.status}</td><td className="mono muted">{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : ''}</td></tr>
              ))}
            </tbody>
          </table>
          {incident.verification && (
            <p style={{ color: incident.verification.success ? 'var(--ok)' : 'var(--crit)' }}>
              Verification: {incident.verification.summary}
            </p>
          )}
        </div>
      )}

      <div className="section">
        <h4>Incident report (Markdown)
          <a className="btn" style={{ marginLeft: 10, fontSize: 11, padding: '3px 10px', textDecoration: 'none' }}
            href={`/api/incidents/${incident.id}/report`} download>⬇ Export .md</a>
        </h4>
        <pre className="report">{report.markdown || 'No report generated.'}</pre>
      </div>

      {['executed', 'verified', 'approved'].includes(incident.status) && (
        <div className="section panel" style={{ background: 'var(--panel2)' }}>
          <h4>Response rollback</h4>
          <p className="muted" style={{ fontSize: 12 }}>Undo this incident's response actions (removes blocked IPs/accounts/hosts).</p>
          <div className="action-row">
            <button className="btn" disabled={busy} onClick={async () => {
              setBusy(true)
              try { await api.rollback(incident.id, 'soc-analyst', notes); onAction && onAction() }
              catch (e) { alert(e.message) } finally { setBusy(false) }
            }}>↩ Roll back response</button>
          </div>
        </div>
      )}

      <ChatPanel incident={incident} />

      {incident.event_ids?.length > 0 && (
        <div className="section">
          <h4>Correlated events ({incident.event_ids.length})</h4>
          <p className="mono muted">{incident.event_ids.join(', ')}</p>
        </div>
      )}
    </div>
  )
}
