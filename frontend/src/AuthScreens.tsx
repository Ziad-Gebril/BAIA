import { useEffect, useState } from 'react'
import { api } from './api'
import { useAuth } from './AuthProvider'
import type { AuthUser } from './types'

export function LoginPage() {
  const { login, loginError } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    await login(email, password)
    setPassword('')
    setSubmitting(false)
  }
  return <main className="auth-page"><section className="auth-card">
    <div className="auth-brand"><span className="brand-mark">LF</span><span>leadflow<span className="brand-ai">.ai</span></span></div>
    <span className="eyebrow">STAFF ACCESS</span><h1>Welcome back</h1><p>Sign in to your LeadFlow workspace.</p>
    <form onSubmit={submit} className="auth-form">
      <label>Email address<input type="email" autoComplete="username" required maxLength={320} value={email} onChange={(event) => setEmail(event.target.value)} /></label>
      <label>Password<input type="password" autoComplete="current-password" required maxLength={1024} value={password} onChange={(event) => setPassword(event.target.value)} /></label>
      {loginError && <p className="auth-error" role="alert">{loginError}</p>}
      <button className="primary-button" type="submit" disabled={submitting}>{submitting ? 'Signing in…' : 'Sign in'}</button>
    </form>
    <small className="auth-footnote">Access is provided by your installation administrator.</small>
  </section></main>
}

export function ChangePasswordPage({ forced, onDone }: { forced: boolean; onDone: () => void }) {
  const { changePassword, logout } = useAuth()
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setError('')
    if (newPassword !== confirmPassword) { setError('The new passwords do not match.'); return }
    setBusy(true)
    try {
      await changePassword(currentPassword, newPassword)
      onDone()
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : 'Unable to change the password.')
    } finally { setBusy(false) }
  }
  return <main className="auth-page"><section className="auth-card">
    <div className="auth-brand"><span className="brand-mark">LF</span><span>leadflow<span className="brand-ai">.ai</span></span></div>
    <span className="eyebrow">ACCOUNT SECURITY</span><h1>{forced ? 'Set your password' : 'Change password'}</h1>
    <p>{forced ? 'Your administrator provided a temporary password. Choose a private password to continue.' : 'Choose a new password for your account.'}</p>
    <form onSubmit={submit} className="auth-form">
      <label>{forced ? 'Temporary password' : 'Current password'}<input type="password" autoComplete="current-password" required value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} /></label>
      <label>New password<input type="password" autoComplete="new-password" minLength={14} maxLength={1024} required value={newPassword} onChange={(event) => setNewPassword(event.target.value)} /></label>
      <label>Confirm new password<input type="password" autoComplete="new-password" minLength={14} maxLength={1024} required value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} /></label>
      <small>Use at least 14 characters and at least three character types.</small>
      {error && <p className="auth-error" role="alert">{error}</p>}
      <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Updating…' : 'Update password'}</button>
      {!forced && <button className="text-button auth-cancel" type="button" onClick={() => void logout()}>Sign out instead</button>}
    </form>
  </section></main>
}

export function UserManagementPage() {
  const { csrfToken } = useAuth()
  const [users, setUsers] = useState<AuthUser[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [email, setEmail] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [temporaryPassword, setTemporaryPassword] = useState('')
  const [resetFor, setResetFor] = useState<string | null>(null)
  const [resetPassword, setResetPassword] = useState('')
  const [busy, setBusy] = useState(false)

  async function refresh() {
    setLoading(true)
    try { setUsers((await api.users()).users); setError('') }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Unable to load users.') }
    finally { setLoading(false) }
  }
  useEffect(() => { void refresh() }, [])

  async function create(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      await api.createUser(email, displayName, temporaryPassword, csrfToken)
      setEmail(''); setDisplayName(''); setTemporaryPassword('')
      await refresh()
    } catch (caught) { setError(caught instanceof Error ? caught.message : 'Unable to create the account.') }
    finally { setBusy(false) }
  }

  async function toggle(user: AuthUser) {
    setBusy(true); setError('')
    try { await api.setUserActive(user.id, !user.is_active, csrfToken); await refresh() }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Unable to update the account.') }
    finally { setBusy(false) }
  }

  async function reset(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!resetFor) return
    setBusy(true); setError('')
    try { await api.resetUserPassword(resetFor, resetPassword, csrfToken); setResetFor(null); setResetPassword(''); await refresh() }
    catch (caught) { setError(caught instanceof Error ? caught.message : 'Unable to reset the password.') }
    finally { setBusy(false) }
  }

  return <>
    <div className="page-heading"><div><span className="eyebrow">INSTALLATION ACCESS</span><h1>Staff accounts</h1><p>Create and manage access for this installation.</p></div></div>
    {error && <p className="auth-error account-error" role="alert">{error}</p>}
    <section className="panel account-panel"><div className="card-title"><div><span className="eyebrow">NEW STAFF MEMBER</span><h2>Create an account</h2></div></div>
      <p className="account-hint">Set a temporary password and share it securely. The staff member must change it at first sign-in.</p>
      <form onSubmit={create} className="account-create-form">
        <label>Full name<input required maxLength={200} value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label>
        <label>Email<input type="email" required maxLength={320} value={email} onChange={(event) => setEmail(event.target.value)} /></label>
        <label>Temporary password<input type="password" autoComplete="new-password" minLength={14} maxLength={1024} required value={temporaryPassword} onChange={(event) => setTemporaryPassword(event.target.value)} /></label>
        <button className="primary-button" disabled={busy}>Create staff account</button>
      </form>
    </section>
    <section className="panel account-panel"><div className="card-title"><div><span className="eyebrow">AUTHORIZED USERS</span><h2>Accounts</h2></div></div>
      {loading ? <p>Loading accounts…</p> : <div className="account-list">{users.map((user) => <div className="account-row" key={user.id}>
        <div><strong>{user.display_name}</strong><small>{user.email} · {user.role}{user.must_change_password ? ' · password change required' : ''}</small></div>
        <span className={`account-state ${user.is_active ? 'active' : ''}`}>{user.is_active ? 'Active' : 'Disabled'}</span>
        {user.role === 'staff' && <div className="account-actions"><button className="text-button" type="button" disabled={busy} onClick={() => void toggle(user)}>{user.is_active ? 'Disable' : 'Enable'}</button><button className="text-button" type="button" disabled={busy} onClick={() => { setResetFor(user.id); setResetPassword('') }}>Reset password</button></div>}
      </div>)}</div>}
    </section>
    {resetFor && <div className="auth-overlay"><section className="auth-card reset-card"><h2>Set a temporary password</h2><p>The account will be signed out and must change this password at its next sign-in.</p><form className="auth-form" onSubmit={reset}><label>Temporary password<input autoFocus type="password" autoComplete="new-password" minLength={14} maxLength={1024} required value={resetPassword} onChange={(event) => setResetPassword(event.target.value)} /></label><div className="reset-actions"><button type="button" className="text-button" onClick={() => setResetFor(null)}>Cancel</button><button className="primary-button" disabled={busy}>Reset password</button></div></form></section></div>}
  </>
}

