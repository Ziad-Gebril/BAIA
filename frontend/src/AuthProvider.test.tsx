import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'

vi.mock('./api', () => ({
  ApiError: class ApiError extends Error { constructor(message: string, readonly status: number) { super(message) } },
  api: {
    session: vi.fn(), login: vi.fn(), logout: vi.fn(), changePassword: vi.fn(), recordActivity: vi.fn(),
    overview: vi.fn(), leads: vi.fn(), lead: vi.fn(), leadTrends: vi.fn(), crmPerformance: vi.fn(),
    users: vi.fn(), createUser: vi.fn(), setUserActive: vi.fn(), resetUserPassword: vi.fn(),
  },
}))

import App from './App'
import { AuthProvider } from './AuthProvider'
import { ApiError, api } from './api'
import type { AuthSession, AuthUser } from './types'

const user: AuthUser = {
  id: 'synthetic-user-id', email: 'owner@example.com', display_name: 'Synthetic Owner', role: 'admin',
  is_active: true, must_change_password: false, created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z', last_login_at: null,
}
const session: AuthSession = { user, csrf_token: 'synthetic-csrf-token', expires_at: '2026-01-01T12:00:00Z' }

function appTree() { return <AuthProvider><App /></AuthProvider> }

beforeEach(() => {
  localStorage.clear()
  vi.mocked(api.session).mockResolvedValue(session)
  vi.mocked(api.login).mockResolvedValue(session)
  vi.mocked(api.logout).mockResolvedValue(undefined)
  vi.mocked(api.changePassword).mockResolvedValue(undefined)
  vi.mocked(api.recordActivity).mockResolvedValue(undefined)
  vi.mocked(api.overview).mockResolvedValue({ total_leads: 0, human_review_leads: 0, crm_sync: [], workflow_delivery: [], lead_types: [], urgency: [] })
  vi.mocked(api.leads).mockResolvedValue({ items: [], page: 1, page_size: 5, total: 0 })
  vi.mocked(api.users).mockResolvedValue({ users: [user] })
  vi.mocked(api.createUser).mockResolvedValue({ ...user, id: 'new-staff', role: 'staff', must_change_password: true })
  vi.mocked(api.setUserActive).mockResolvedValue(user)
  vi.mocked(api.resetUserPassword).mockResolvedValue(user)
  window.matchMedia = (() => ({ matches: false, media: '', onchange: null, addListener: vi.fn(), removeListener: vi.fn(), addEventListener: vi.fn(), removeEventListener: vi.fn(), dispatchEvent: vi.fn() })) as typeof window.matchMedia
})

afterEach(() => cleanup())

describe('dashboard session UI', () => {
  it('shows login until the server verifies a session', async () => {
    vi.mocked(api.session).mockRejectedValueOnce(new ApiError('Authentication is required.', 401))
    render(appTree())
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
    expect(screen.getByLabelText('Email address')).toBeTruthy()
    expect(screen.getByLabelText('Password')).toBeTruthy()
  })

  it('separates CRM retries and terminal failures from workflow delivery states', async () => {
    vi.mocked(api.overview).mockResolvedValue({
      total_leads: 20, human_review_leads: 2,
      crm_sync: [
        { status: 'synced', count: 8 }, { status: 'retrying', count: 2 },
        { status: 'auth_error', count: 1 }, { status: 'failed_permanent', count: 1 },
        { status: 'retry_exhausted', count: 1 },
      ],
      workflow_delivery: [
        { status: 'pending', count: 3 }, { status: 'retrying', count: 4 },
        { status: 'dispatching', count: 1 }, { status: 'lease_expired', count: 2 },
        { status: 'delivered', count: 7 }, { status: 'not_enqueued', count: 3 },
      ],
      lead_types: [], urgency: [],
    })
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    expect(await screen.findByText('2 retrying · 3 terminal failures')).toBeTruthy()
    expect(screen.getByText('3 queued · 4 retrying · 1 active · 2 expired leases')).toBeTruthy()
    expect(screen.getByText('lease expired')).toBeTruthy()
  })

  it('sends the selected virtual workflow status as the leads filter', async () => {
    const userInput = userEvent.setup()
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    await userInput.click(screen.getByRole('button', { name: /^Leads/ }))
    const workflowFilter = await screen.findByLabelText('Filter by workflow status')
    await userInput.selectOptions(workflowFilter, 'lease_expired')
    await waitFor(() => {
      const calls = vi.mocked(api.leads).mock.calls
      expect(calls.some(([params]) => params.get('workflow_status') === 'lease_expired')).toBe(true)
    })
  })

  it('logs in through the API client and opens the existing dashboard', async () => {
    const userInput = userEvent.setup()
    vi.mocked(api.session).mockRejectedValueOnce(new ApiError('Authentication is required.', 401))
    render(appTree())
    await screen.findByRole('button', { name: 'Sign in' })
    await userInput.type(screen.getByLabelText('Email address'), 'owner@example.com')
    await userInput.type(screen.getByLabelText('Password'), 'Synthetic-Password-123!')
    await userInput.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeTruthy()
    expect(api.login).toHaveBeenCalledWith('owner@example.com', 'Synthetic-Password-123!')
    expect(localStorage.getItem('baia_session')).toBeNull()
  })

  it('shows an unsuccessful login response without entering the dashboard', async () => {
    const userInput = userEvent.setup()
    vi.mocked(api.session).mockRejectedValueOnce(new ApiError('Authentication is required.', 401))
    vi.mocked(api.login).mockRejectedValueOnce(new Error('Invalid email or password.'))
    render(appTree())
    await screen.findByRole('button', { name: 'Sign in' })
    await userInput.type(screen.getByLabelText('Email address'), 'owner@example.com')
    await userInput.type(screen.getByLabelText('Password'), 'Wrong-Password-123!')
    await userInput.click(screen.getByRole('button', { name: 'Sign in' }))
    expect((await screen.findByRole('alert')).textContent).toContain('Invalid email or password.')
  })

  it('signs out and returns to login', async () => {
    const userInput = userEvent.setup()
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    await userInput.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
    expect(api.logout).toHaveBeenCalledWith('synthetic-csrf-token')
  })

  it('returns to login when a protected request reports an expired session', async () => {
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    fireEvent(window, new Event('leadflow:unauthorized'))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
  })

  it('forces a temporary-password change before showing lead data', async () => {
    const userInput = userEvent.setup()
    vi.mocked(api.session).mockResolvedValueOnce({ ...session, user: { ...user, must_change_password: true } })
    render(appTree())
    expect(await screen.findByRole('heading', { name: 'Set your password' })).toBeTruthy()
    expect(screen.queryByRole('heading', { name: 'Overview' })).toBeNull()
    await userInput.type(screen.getByLabelText('Temporary password'), 'Synthetic-Temp-983!')
    await userInput.type(screen.getByLabelText('New password'), 'Longer-Synthetic-Password-939!')
    await userInput.type(screen.getByLabelText('Confirm new password'), 'Longer-Synthetic-Password-939!')
    await userInput.click(screen.getByRole('button', { name: 'Update password' }))
    await waitFor(() => expect(api.changePassword).toHaveBeenCalledWith(
      'Synthetic-Temp-983!', 'Longer-Synthetic-Password-939!', 'synthetic-csrf-token',
    ))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeTruthy()
  })

  it('allows administrators to create staff accounts with forced password change', async () => {
    const userInput = userEvent.setup()
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    await userInput.click(screen.getByRole('button', { name: /Staff accounts/ }))
    expect(await screen.findByRole('heading', { name: 'Accounts' })).toBeTruthy()
    await userInput.type(screen.getByLabelText('Full name'), 'Synthetic Staff')
    await userInput.type(screen.getByLabelText('Email'), 'staff@example.com')
    await userInput.type(screen.getByLabelText('Temporary password'), 'Synthetic-Temp-983!')
    await userInput.click(screen.getByRole('button', { name: 'Create staff account' }))
    await waitFor(() => expect(api.createUser).toHaveBeenCalledWith(
      'staff@example.com', 'Synthetic Staff', 'Synthetic-Temp-983!', 'synthetic-csrf-token',
    ))
  })

  it('hides staff administration for non-admin users', async () => {
    vi.mocked(api.session).mockResolvedValueOnce({ ...session, user: { ...user, role: 'staff' } })
    render(appTree())
    await screen.findByRole('heading', { name: 'Overview' })
    expect(screen.queryByRole('button', { name: /Staff accounts/ })).toBeNull()
  })
})

