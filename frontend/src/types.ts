export type Count = { status: string; count: number }

export type Overview = {
  total_leads: number
  human_review_leads: number
  crm_sync: Count[]
  workflow_delivery: Count[]
  lead_types: Count[]
  urgency: Count[]
}
export type WorkflowStatus =
  | 'pending'
  | 'retrying'
  | 'dispatching'
  | 'lease_expired'
  | 'delivered'
  | 'not_enqueued'

export type AnalyticsRange = '7d' | '30d' | '90d' | 'all'
export type AuthUser = {
  id: string
  email: string
  display_name: string
  role: 'admin' | 'staff'
  is_active: boolean
  must_change_password: boolean
  created_at: string
  updated_at: string
  last_login_at: string | null
}
export type AuthSession = { user: AuthUser; csrf_token: string; expires_at: string }
export type UserList = { users: AuthUser[] }
export type LeadTrend = {
  bucket_start: string
  total: number
  lead_types: Record<string, number>
  urgency: Record<string, number>
}
export type LeadTrends = {
  range: AnalyticsRange
  granularity: 'day' | 'week' | 'month'
  timezone: 'UTC'
  current_start: string | null
  current_end_exclusive: string | null
  current_leads: number
  previous_leads: number
  lead_count_change: number
  percentage_change: number | null
  series: LeadTrend[]
}
export type CrmPerformance = {
  metric_scope: 'current_state'
  snapshot_at: string
  status_distribution: { status: string; count: number }[]
  synced_leads: number
  attempted_eligible_leads: number
  success_rate_percent: number | null
  total_attempts: number
  average_attempts_per_attempted_lead: number | null
  maximum_attempts_for_a_lead: number
  most_recent_attempt_at: string | null
}

export type LeadRow = {
  id: string
  full_name: string
  email: string
  company: string | null
  created_at: string
  lead_type: string
  urgency: string
  requires_human_review: boolean
  crm_status: string
  workflow_status: WorkflowStatus
}

export type LeadPage = { items: LeadRow[]; page: number; page_size: number; total: number }

export type LeadDetail = {
  id: string
  full_name: string
  email: string
  company: string | null
  phone: string | null
  message: string | null
  original_submission: Record<string, unknown>
  created_at: string
  classification: {
    lead_type: string
    urgency: string
    intent: string
    summary: string
    requires_human_review: boolean
    confidence: number
    source: string
    model: string
    created_at: string | null
  }
  crm_sync: {
    sync_status: string
    hubspot_contact_id: string | null
    attempt_count: number
    last_attempt_at: string | null
    next_retry_at: string | null
    error_code: string | null
    created_at: string
    updated_at: string
  }
  workflow_delivery: {
    status: WorkflowStatus
    attempts: number
    last_attempt_at: string | null
    next_attempt_at: string | null
    last_error: string | null
    lease_expires_at: string | null
    delivered_at: string | null
  }
  follow_up_actions: {
    id: string
    workflow_key: string
    status: string
    notification_mode: string
    notification_label: string
    created_at: string
  }[]
}
