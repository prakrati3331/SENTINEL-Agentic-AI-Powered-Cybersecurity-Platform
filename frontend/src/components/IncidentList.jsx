const STATUSES = ['all', 'pending', 'awaiting_approval', 'approved', 'executed', 'verified', 'rejected']

export default function IncidentList({ incidents, selected, onSelect, filter, setFilter }) {
  return (
    <div>
      {setFilter && (
        <div className="filters">
          {STATUSES.map((s) => (
            <button key={s} className={filter === s ? 'active' : ''} onClick={() => setFilter(s)}>
              {s === 'pending' ? 'pending' : s}
            </button>
          ))}
        </div>
      )}
      {incidents.length === 0 && <div className="empty">No incidents match this filter.</div>}
      {incidents.map((i) => (
        <div key={i.id}
          className={`incident-item ${selected?.id === i.id ? 'selected' : ''}`}
          onClick={() => onSelect(i.id)}>
          <div className="title">{i.title}</div>
          <div className="meta">
            <span className="mono">{i.id}</span>
            <span className={`badge ${i.risk_level || 'low'}`}>risk {i.risk_score?.toFixed(0) ?? '—'}</span>
            <span className="badge">{i.threat_type || 'unclassified'}</span>
            <span className={`badge ${i.status}`}>{i.status}</span>
          </div>
        </div>
      ))}
    </div>
  )
}
