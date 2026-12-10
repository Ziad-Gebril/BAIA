import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { ApiError, api } from './api'
import type { AuthUser } from './types'

type AuthContextValue = {
  user: AuthUser | null
  csrfToken: string
  loading: boolean
  loginError: string
  login: (email: string, password: string) => Promise<boolean>
  logout: () => Promise<void>
  changePassword: (currentPassword: string, newPassword: string) => Promise<void>
  replaceUser: (user: AuthUser) => void
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [csrfToken, setCsrfToken] = useState('')
  const [loading, setLoading] = useState(true)
  const [loginError, setLoginError] = useState('')

  useEffect(() => {
    let active = true
    void api.session().then((session) => {
      if (!active) return
      setUser(session.user)
      setCsrfToken(session.csrf_token)
    }).catch((error: unknown) => {
      if (!active) return
      if (!(error instanceof ApiError && error.status === 401)) {
        setLoginError(error instanceof Error ? error.message : 'Unable to verify the session.')
      }
      setUser(null)
      setCsrfToken('')
    }).finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [])

  useEffect(() => {
    const expire = () => { setUser(null); setCsrfToken('') }
    window.addEventListener('leadflow:unauthorized', expire)
    return () => window.removeEventListener('leadflow:unauthorized', expire)
  }, [])

  useEffect(() => {
    if (!user) return
    let lastPing = Date.now()
    let pingInFlight = false
    const activity = () => {
      if (pingInFlight || Date.now() - lastPing < 5 * 60_000) return
      lastPing = Date.now()
      pingInFlight = true
      void api.recordActivity(csrfToken).catch(() => undefined).finally(() => { pingInFlight = false })
    }
    const events = ['pointerdown', 'keydown', 'touchstart', 'scroll'] as const
    events.forEach((event) => window.addEventListener(event, activity, { passive: true }))
    return () => events.forEach((event) => window.removeEventListener(event, activity))
  }, [user, csrfToken])

  const login = useCallback(async (email: string, password: string) => {
    setLoginError('')
    try {
      const session = await api.login(email, password)
      setUser(session.user)
      setCsrfToken(session.csrf_token)
      return true
    } catch (error) {
      setLoginError(error instanceof Error ? error.message : 'Login failed.')
      return false
    }
  }, [])

  const logout = useCallback(async () => {
    try { await api.logout(csrfToken) } finally {
      setUser(null)
      setCsrfToken('')
    }
  }, [csrfToken])

  const changePassword = useCallback(async (currentPassword: string, newPassword: string) => {
    await api.changePassword(currentPassword, newPassword, csrfToken)
    setUser(null)
    setCsrfToken('')
  }, [csrfToken])

  const replaceUser = useCallback((updated: AuthUser) => setUser(updated), [])
  const value = useMemo(() => ({ user, csrfToken, loading, loginError, login, logout, changePassword, replaceUser }),
    [user, csrfToken, loading, loginError, login, logout, changePassword, replaceUser])
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth() {
  const value = useContext(AuthContext)
  if (!value) throw new Error('useAuth must be used inside AuthProvider')
  return value
}

