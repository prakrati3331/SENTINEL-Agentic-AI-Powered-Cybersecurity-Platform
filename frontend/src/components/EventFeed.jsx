export default function EventFeed({ events, compact }) {
  const rows = compact ? events.slice(0, 10) : events
  if (!rows.length) return <div className="empty">No events yet — start the feed or inject a batch.</div>
  return (
    <div>
      <div className="event-row head">
        <span>Time</span><span>Source</span><span>Event / Actor → Target</span><span>Rules</span>
      </div>
      {rows.map((e) => (
        <div key={e.id} className={`event-row ${e.suspicious ? 'suspicious' : ''}`}>
          <span className="mono muted">{e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : ''}</span>
          <span className="mono">{e.source}</span>
          <span>
            <strong>{e.event_type}</strong>{' '}
            <span className="muted">{e.actor} → {e.target}</span>
            {e.suspicious && <span className="badge high" style={{ marginLeft: 8 }}>suspicious</span>}
          </span>
          <span className="mono muted">{(e.rule_hits || []).join(', ')}</span>
        </div>
      ))}
    </div>
  )
}
