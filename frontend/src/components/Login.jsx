import { useState } from 'react'
import { api, setToken, setUser } from '../api/client.js'

export default function Login({ onLogin }) {
  const [mode, setMode] = useState('login') // login | register
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [info, setInfo] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e) => {
    e.preventDefault()
    setBusy(true); setError(''); setInfo('')
    try {
      if (mode === 'register') {
        const res = await api.register(username, password)
        setInfo(`${res.message} — signing you in…`)
        const login = await api.login(username, password)
        setToken(login.token); setUser({ username: login.username, role: login.role })
        onLogin(login)
      } else {
        const res = await api.login(username, password)
        setToken(res.token); setUser({ username: res.username, role: res.role })
        onLogin(res)
      }
    } catch (err) {
      let msg = err.message
      try { msg = JSON.parse(msg.slice(msg.indexOf('{'))).detail || msg } catch { /* keep raw */ }
      if (msg.includes('401')) msg = 'Invalid credentials'
      setError(msg)
    } finally { setBusy(false) }
  }

  return (
    <div className="login-wrap">
      <form className="login-card" onSubmit={submit}>
        <div className="brand" style={{ justifyContent: 'center', marginBottom: 8 }}>
          <span className="logo">◈</span> SENTINEL
        </div>
        <p className="muted" style={{ textAlign: 'center', fontSize: 13 }}>
          {mode === 'login' ? 'Sign in to the Security Operations Center' : 'Create your analyst account'}
        </p>
        <div className="mode-tabs">
          <button type="button" className={mode === 'login' ? 'active' : ''} onClick={() => { setMode('login'); setError(''); setInfo('') }}>Sign in</button>
          <button type="button" className={mode === 'register' ? 'active' : ''} onClick={() => { setMode('register'); setError(''); setInfo('') }}>Sign up</button>
        </div>
        <input placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} autoFocus />
        <input placeholder={mode === 'register' ? 'Password (min 8 chars)' : 'Password'} type="password"
          value={password} onChange={(e) => setPassword(e.target.value)} />
        {error && <div className="login-error">{error}</div>}
        {info && <div style={{ color: 'var(--ok)', fontSize: 12 }}>{info}</div>}
        <button className="btn primary" style={{ width: '100%' }} disabled={busy || !username || !password}>
          {busy ? 'Please wait…' : mode === 'login' ? 'Sign in' : 'Create account'}
        </button>
        {mode === 'login' && (
          <p className="muted" style={{ fontSize: 11, textAlign: 'center', marginTop: 10 }}>
            Dev accounts: admin / admin123 · analyst / analyst123
          </p>
        )}
      </form>
    </div>
  )
}
