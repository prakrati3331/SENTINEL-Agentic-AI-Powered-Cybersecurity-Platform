const TACTIC_ORDER = [
  'Credential Access', 'Discovery', 'Execution', 'Command and Control',
  'Collection', 'Exfiltration', 'Lateral Movement', 'Defense Evasion',
]

export default function MitreHeatmap({ techniques }) {
  const list = techniques || []
  if (!list.length) return <div className="empty" style={{ padding: 12 }}>No MITRE techniques detected yet</div>
  const max = Math.max(...list.map((t) => t.count))
  const byTactic = {}
  list.forEach((t) => { (byTactic[t.tactic] = byTactic[t.tactic] || []).push(t) })
  const tactics = [...TACTIC_ORDER.filter((t) => byTactic[t]), ...Object.keys(byTactic).filter((t) => !TACTIC_ORDER.includes(t))]

  return (
    <div className="mitre-grid" style={{ gridTemplateColumns: `210px repeat(${tactics.length}, 1fr)` }}>
      <div className="mitre-corner" />
      {tactics.map((t) => <div key={t} className="mitre-col-head">{t}</div>)}
      {list.map((t) => [
        <div key={`${t.id}-label`} className="mitre-tech" title={t.name}>
          <span className="mono">{t.id}</span>
          <span className="mitre-name">{t.name}</span>
        </div>,
        ...tactics.map((tac) => {
          const hit = byTactic[tac]?.find((x) => x.id === t.id)
          const intensity = hit ? hit.count / max : 0
          return (
            <div key={`${t.id}-${tac}`} className="mitre-cell"
              style={hit ? { background: `rgba(56,189,248,${0.15 + intensity * 0.75})` } : {}}
              title={hit ? `${t.id} — ${hit.count} incident(s)` : ''}>
              {hit ? hit.count : ''}
            </div>
          )
        }),
      ])}
    </div>
  )
}
