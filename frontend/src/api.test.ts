import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'

afterEach(() => vi.unstubAllGlobals())

describe('same-origin authentication API requests', () => {
  it('sends same-origin cookies and the session-bound CSRF header without exposing a session token', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)
    await api.logout('synthetic-csrf-token')
    const [, options] = fetchMock.mock.calls[0]
    expect(options.credentials).toBe('same-origin')
    expect(new Headers(options.headers).get('X-CSRF-Token')).toBe('synthetic-csrf-token')
    expect(JSON.stringify(options)).not.toContain('session-token')
  })

  it('uses same-origin credentials for login while sending no cookie token in JSON', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({
      user: { id: 'synthetic', email: 'staff@example.com', display_name: 'Synthetic', role: 'staff',
        is_active: true, must_change_password: false, created_at: '', updated_at: '', last_login_at: null },
      csrf_token: 'synthetic-csrf', expires_at: '',
    }), { status: 200, headers: { 'Content-Type': 'application/json' } }))
    vi.stubGlobal('fetch', fetchMock)
    await api.login('staff@example.com', 'Synthetic-Password-123!')
    const [, options] = fetchMock.mock.calls[0]
    expect(options.credentials).toBe('same-origin')
    expect(options.method).toBe('POST')
    expect(options.body).toBe(JSON.stringify({ email: 'staff@example.com', password: 'Synthetic-Password-123!' }))
    expect(options.body).not.toContain('csrf_token')
  })
})

