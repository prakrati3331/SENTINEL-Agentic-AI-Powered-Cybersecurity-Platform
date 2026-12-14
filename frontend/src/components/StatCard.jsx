export default function StatCard({ label, value, accent, icon }) {
  return (
    <div className={`card ${accent || ''}`}>
      <div className="card-top">
        <span className="label">{label}</span>
        {icon && <span className="icon">{icon}</span>}
      </div>
      <div className="value">{value ?? '—'}</div>
    </div>
  )
}
