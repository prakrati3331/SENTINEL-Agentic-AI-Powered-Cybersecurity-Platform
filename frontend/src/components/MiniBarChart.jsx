export default function MiniBarChart({ data }) {
  const entries = Object.entries(data || {}).filter(([, v]) => v > 0)
  if (!entries.length) return <div className="empty" style={{ padding: 12 }}>No data yet</div>
  const max = Math.max(...entries.map(([, v]) => v))
  return (
    <div className="bar-chart">
      {entries.map(([k, v]) => (
        <div className="bar-row" key={k}>
          <span className="mono">{k || 'unknown'}</span>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${(v / max) * 100}%` }} /></div>
          <span>{v}</span>
        </div>
      ))}
    </div>
  )
}
