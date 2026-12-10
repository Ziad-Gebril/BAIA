import type { AnalyticsRange, CrmPerformance, LeadDetail, LeadPage, LeadTrends, Overview } from './types'

async function request<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, headers: { Accept: 'application/json' } })
  if (!response.ok) {
    let message = `Request failed (${response.status})`
    try {
      const body = await response.json()
      if (typeof body.detail === 'string') message = body.detail
    } catch {
      // Keep a concise generic message if the server response is not JSON.
    }
    throw new Error(message)
  }
  return response.json() as Promise<T>
}

export const api = {
  overview: (signal?: AbortSignal) => request<Overview>('/dashboard/overview', signal),
  leads: (params: URLSearchParams, signal?: AbortSignal) =>
    request<LeadPage>(`/dashboard/leads?${params.toString()}`, signal),
  lead: (id: string, signal?: AbortSignal) =>
    request<LeadDetail>(`/dashboard/leads/${encodeURIComponent(id)}`, signal),
  leadTrends: (range: AnalyticsRange, signal?: AbortSignal) =>
    request<LeadTrends>(`/analytics/lead-trends?range=${range}`, signal),
  crmPerformance: (signal?: AbortSignal) =>
    request<CrmPerformance>('/analytics/crm-performance', signal),
}
