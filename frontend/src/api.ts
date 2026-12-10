import type {
  AnalyticsRange,
  AuthSession,
  AuthUser,
  CrmPerformance,
  LeadDetail,
  LeadPage,
  LeadTrends,
  Overview,
  UserList,
} from './types'

type RequestOptions = {
  signal?: AbortSignal
  method?: string
  body?: unknown
  csrfToken?: string
  dispatchUnauthorized?: boolean
}
export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
    this.name = 'ApiError'
  }
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers = new Headers({ Accept: 'application/json' })
  if (options.body !== undefined) headers.set('Content-Type', 'application/json')
  if (options.csrfToken) headers.set('X-CSRF-Token', options.csrfToken)
  const response = await fetch(path, {
    method: options.method ?? 'GET',
    credentials: 'same-origin',
    signal: options.signal,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })
  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const body = await response.json()
      if (typeof body.detail === 'string') message = body.detail
      else if (Array.isArray(body.detail)) message = 'Please check the submitted information.'
    } catch {
      // Keep a concise generic message if the response is not JSON.
    }
    if (response.status === 401 && options.dispatchUnauthorized !== false && !path.startsWith('/auth/')) {
      window.dispatchEvent(new Event('leadflow:unauthorized'))
    }
    throw new ApiError(message, response.status)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export const api = {
  overview: (signal?: AbortSignal) => request<Overview>('/dashboard/overview', { signal }),
  leads: (params: URLSearchParams, signal?: AbortSignal) =>
    request<LeadPage>(`/dashboard/leads?${params.toString()}`, { signal }),
  lead: (id: string, signal?: AbortSignal) =>
    request<LeadDetail>(`/dashboard/leads/${encodeURIComponent(id)}`, { signal }),
  leadTrends: (range: AnalyticsRange, signal?: AbortSignal) =>
    request<LeadTrends>(`/analytics/lead-trends?range=${range}`, { signal }),
  crmPerformance: (signal?: AbortSignal) =>
    request<CrmPerformance>('/analytics/crm-performance', { signal }),
  session: () => request<AuthSession>('/auth/session', { dispatchUnauthorized: false }),
  login: (email: string, password: string) => request<AuthSession>('/auth/login', {
    method: 'POST', body: { email, password }, dispatchUnauthorized: false,
  }),
  logout: (csrfToken: string) => request<void>('/auth/logout', {
    method: 'POST', csrfToken, dispatchUnauthorized: false,
  }),
  recordActivity: (csrfToken: string) => request<void>('/auth/activity', {
    method: 'POST', csrfToken, dispatchUnauthorized: false,
  }),
  changePassword: (currentPassword: string, newPassword: string, csrfToken: string) =>
    request<void>('/auth/password', {
      method: 'POST', body: { current_password: currentPassword, new_password: newPassword }, csrfToken,
    }),
  users: () => request<UserList>('/auth/users'),
  createUser: (email: string, displayName: string, temporaryPassword: string, csrfToken: string) =>
    request<AuthUser>('/auth/users', {
      method: 'POST', body: { email, display_name: displayName, temporary_password: temporaryPassword }, csrfToken,
    }),
  setUserActive: (id: string, isActive: boolean, csrfToken: string) =>
    request<AuthUser>(`/auth/users/${encodeURIComponent(id)}`, {
      method: 'PATCH', body: { is_active: isActive }, csrfToken,
    }),
  resetUserPassword: (id: string, temporaryPassword: string, csrfToken: string) =>
    request<AuthUser>(`/auth/users/${encodeURIComponent(id)}/reset-password`, {
      method: 'POST', body: { temporary_password: temporaryPassword }, csrfToken,
    }),
}
