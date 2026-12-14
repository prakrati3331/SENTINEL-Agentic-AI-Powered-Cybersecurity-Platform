import { useState, useRef, useEffect } from 'react'
import { api } from '../api/client.js'

const SUGGESTIONS = [
  'Why was this scored high risk?',
  'What did the attacker touch first?',
  'What MITRE techniques apply here?',
  'What response actions were taken?',
]

export default function ChatPanel({ incident }) {
  const [messages, setMessages] = useState([])
  const [input, setInput] = useState('')
  const [busy, setBusy] = useState(false)
  const bottomRef = useRef(null)

  useEffect(() => { bottomRef.current?.scrollIntoView({ behavior: 'smooth' }) }, [messages])

  const send = async (text) => {
    const q = (text ?? input).trim()
    if (!q || busy) return
    setInput('')
    const next = [...messages, { role: 'user', content: q }]
    setMessages(next)
    setBusy(true)
    try {
      const res = await api.chat(incident.id, q, next.slice(-10))
      setMessages([...next, { role: 'assistant', content: res.answer, grounded: res.grounded }])
    } catch (e) {
      setMessages([...next, { role: 'assistant', content: `Error: ${e.message}`, grounded: false }])
    } finally { setBusy(false) }
  }

  return (
    <div className="chat-panel">
      <h4>Ask the analyst agent</h4>
      <div className="chat-msgs">
        {messages.length === 0 && (
          <div className="chat-hints">
            <p className="muted">Ask anything about this incident — answers are grounded in its events, risk factors and the security knowledge base.</p>
            {SUGGESTIONS.map((s) => (
              <button key={s} className="hint" onClick={() => send(s)}>{s}</button>
            ))}
          </div>
        )}
        {messages.map((m, i) => (
          <div key={i} className={`msg ${m.role}`}>
            <div className="bubble">
              {m.content}
              {m.role === 'assistant' && m.grounded === false && <div className="grounded-tag">offline fallback</div>}
            </div>
          </div>
        ))}
        {busy && <div className="msg assistant"><div className="bubble typing">thinking…</div></div>}
        <div ref={bottomRef} />
      </div>
      <div className="chat-input">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && send()}
          placeholder="e.g. What should we do about the affected host?"
          disabled={busy}
        />
        <button className="btn primary" onClick={() => send()} disabled={busy || !input.trim()}>Send</button>
      </div>
    </div>
  )
}
