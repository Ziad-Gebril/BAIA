import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { api } from './api'
import type { Count, LeadDetail, LeadPage, LeadRow, Overview, WorkflowStatus } from './types'
import { usePolling } from './usePolling'
import AnalyticsPage from './AnalyticsPage'
import { useAuth } from './AuthProvider'
import { ChangePasswordPage, LoginPage, UserManagementPage } from './AuthScreens'

type Section = 'overview' | 'leads' | 'analytics' | 'users'
type Theme = 'light' | 'dark'
const workflowStatuses: { value: WorkflowStatus; label: string }[] = [
  { value: 'pending', label: 'Queued' },
  { value: 'retrying', label: 'Retrying after failure' },
  { value: 'dispatching', label: 'Active lease' },
  { value: 'lease_expired', label: 'Expired lease' },
  { value: 'delivered', label: 'Delivered' },
  { value: 'not_enqueued', label: 'Not enqueued' },
]

function Icon({ name, size = 19 }: { name: string; size?: number }) {
  const paths: Record<string, ReactNode> = {
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></>,
    users: <><path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="10" cy="7" r="4"/><path d="M20 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/></>,
    search: <><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></>,
    sun: <><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></>,
    moon: <path d="M20.9 13A9 9 0 0 1 11 3.1 9 9 0 1 0 20.9 13Z"/>,
    refresh: <><path d="M20 7v5h-5"/><path d="M4 17v-5h5"/><path d="M5.6 9a7 7 0 0 1 11.6-2L20 12M4 12l2.8 5a7 7 0 0 0 11.6-2"/></>,
    arrow: <><path d="M19 12H5"/><path d="m12 19-7-7 7-7"/></>,
    chevron: <path d="m9 18 6-6-6-6"/>,
    check: <path d="m5 12 4 4L19 6"/>,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    spark: <><path d="m12 3 1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3Z"/><path d="m19 14 1 2.5 2.5 1-2.5 1L19 21l-1-2.5-2.5-1 2.5-1 1-2.5Z"/></>,
    cloud: <><path d="M20 16.2A4.5 4.5 0 0 0 18 7.5a6 6 0 0 0-11.6 1.8A4 4 0 0 0 7 17h12"/></>,
    chart: <><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-5 5"/></>,
  }
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">{paths[name] ?? paths.spark}</svg>
}

function formatDate(value: string | null | undefined, withTime = false) {
  if (!value) return 'Not recorded'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Not recorded'
  return new Intl.DateTimeFormat(undefined, withTime
    ? { dateStyle: 'medium', timeStyle: 'short' }
    : { dateStyle: 'medium' }).format(date)
}

function Status({ value, tone }: { value: string; tone?: string }) {
  const key = (tone ?? value).toLowerCase()
  return <span className={`status status-${key.replaceAll('_', '-')}`}><i />{value.replaceAll('_', ' ')}</span>
}

function CardTitle({ eyebrow, title, detail }: { eyebrow?: string; title: string; detail?: string }) {
  return <div className="card-title"><div>{eyebrow && <span className="eyebrow">{eyebrow}</span>}<h2>{title}</h2></div>{detail && <span className="muted small">{detail}</span>}</div>
}

function Breakdown({ title, rows, palette = 'blue' }: { title: string; rows: Count[]; palette?: string }) {
  const maximum = Math.max(1, ...rows.map((row) => row.count))
  return <section className="panel breakdown"><CardTitle title={title} detail="All leads" />
    <div className="breakdown-list">{rows.map((row, index) => <div className="breakdown-row" key={row.status}>
      <div className="breakdown-label"><span>{row.status.replaceAll('_', ' ')}</span><strong>{row.count}</strong></div>
      <div className="bar-track"><span className={`bar-fill bar-${palette}-${index % 5}`} style={{ width: `${Math.max(row.count ? 5 : 0, row.count / maximum * 100)}%` }} /></div>
    </div>)}</div>
  </section>
}

function Updated({ value }: { value: Date | null }) {
  return <span className="updated"><span className="live-dot" />Updated {value ? value.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—'}</span>
}

function Notice({ error, loading, empty }: { error: string; loading: boolean; empty?: boolean }) {
  if (loading) return <div className="state-box"><span className="spinner" />Loading dashboard data…</div>
  if (error) return <div className="state-box error-state"><strong>We couldn’t load this data.</strong><span>{error}</span><span className="muted">The dashboard will retry automatically.</span></div>
  if (empty) return <div className="state-box"><span className="empty-icon"><Icon name="search" size={22}/></span><strong>No leads found</strong><span className="muted">Try changing your search or filters.</span></div>
  return null
}

function OverviewPage({ onOpenLead }: { onOpenLead: (id: string) => void }) {
  const load = useCallback((signal: AbortSignal) => api.overview(signal), [])
  const overview = usePolling<Overview>(load, 'overview')
  const leadsLoad = useCallback((signal: AbortSignal) => api.leads(new URLSearchParams({ page: '1', page_size: '5' }), signal), [])
  const recent = usePolling<LeadPage>(leadsLoad, 'overview-recent')
  const data = overview.data
  if (!data && overview.loading) return <Notice loading error="" />
  if (!data && overview.error) return <Notice loading={false} error={overview.error} />
  const synced = data?.crm_sync.find((item) => item.status === 'synced')?.count ?? 0
  const pending = data?.workflow_delivery.find((item) => item.status === 'pending')?.count ?? 0
  const workflowRetrying = data?.workflow_delivery.find((item) => item.status === 'retrying')?.count ?? 0
  const workflowDispatching = data?.workflow_delivery.find((item) => item.status === 'dispatching')?.count ?? 0
  const expiredLeases = data?.workflow_delivery.find((item) => item.status === 'lease_expired')?.count ?? 0
  const delivered = data?.workflow_delivery.find((item) => item.status === 'delivered')?.count ?? 0
  const crmRetrying = data?.crm_sync.find((item) => item.status === 'retrying')?.count ?? 0
  const crmTerminalFailures = data?.crm_sync
    .filter((item) => ['auth_error', 'failed_permanent', 'retry_exhausted'].includes(item.status))
    .reduce((sum, item) => sum + item.count, 0) ?? 0
  return <>
    <div className="page-heading"><div><span className="eyebrow">OPERATIONS SNAPSHOT</span><h1>Overview</h1><p>A live view of lead intake and the systems behind it.</p></div><div className="heading-meta"><Updated value={overview.updatedAt}/></div></div>
    <Notice loading={false} error={overview.error || recent.error} />
    <div className="metric-grid">
      <article className="metric-card"><div className="metric-top"><span className="metric-icon blue"><Icon name="users"/></span><span className="metric-label">Total leads</span></div><strong className="metric-value">{data?.total_leads.toLocaleString() ?? '—'}</strong><span className="metric-foot">Captured across all intake channels</span></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-icon amber"><Icon name="clock"/></span><span className="metric-label">Human review</span></div><strong className="metric-value">{data?.human_review_leads.toLocaleString() ?? '—'}</strong><span className="metric-foot">Held for a closer look</span></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-icon violet"><Icon name="cloud"/></span><span className="metric-label">CRM synced</span></div><strong className="metric-value">{synced.toLocaleString()}</strong><span className="metric-foot">{crmRetrying} retrying · {crmTerminalFailures} terminal failures</span></article>
      <article className="metric-card"><div className="metric-top"><span className="metric-icon green"><Icon name="check"/></span><span className="metric-label">Workflow delivered</span></div><strong className="metric-value">{delivered.toLocaleString()}</strong><span className="metric-foot metric-foot-wrap">{pending} queued · {workflowRetrying} retrying · {workflowDispatching} active · {expiredLeases} expired leases</span></article>
    </div>
    <div className="chart-grid">
      <Breakdown title="CRM synchronization" rows={data?.crm_sync ?? []} palette="blue" />
      <Breakdown title="Workflow delivery" rows={data?.workflow_delivery ?? []} palette="green" />
      <Breakdown title="Lead type" rows={data?.lead_types ?? []} palette="violet" />
      <Breakdown title="Urgency" rows={data?.urgency ?? []} palette="amber" />
    </div>
    <section className="panel recent-panel"><div className="card-title"><div><span className="eyebrow">LATEST ACTIVITY</span><h2>Recent leads</h2></div><button className="text-button" onClick={() => onOpenLead('')}>View all leads <Icon name="chevron" size={16}/></button></div>
      {recent.data?.items.length ? <LeadTable rows={recent.data.items} onOpenLead={onOpenLead} compact /> : <Notice loading={recent.loading} error={recent.error} empty={recent.data?.items.length === 0}/>}</section>
  </>
}

type Filters = { leadType: string; urgency: string; review: string; crm: string; workflow: string }
const defaultFilters: Filters = { leadType: '', urgency: '', review: '', crm: '', workflow: '' }

function LeadsPage({ onOpenLead }: { onOpenLead: (id: string) => void }) {
  const [search, setSearch] = useState('')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const [filters, setFilters] = useState(defaultFilters)
  useEffect(() => { const timer = window.setTimeout(() => { setQuery(search.trim()); setPage(1) }, 250); return () => window.clearTimeout(timer) }, [search])
  const params = useMemo(() => {
    const value = new URLSearchParams({ page: String(page), page_size: '10' })
    if (query) value.set('q', query)
    if (filters.leadType) value.set('lead_type', filters.leadType)
    if (filters.urgency) value.set('urgency', filters.urgency)
    if (filters.review) value.set('requires_human_review', filters.review)
    if (filters.crm) value.set('crm_status', filters.crm)
    if (filters.workflow) value.set('workflow_status', filters.workflow)
    return value
  }, [page, query, filters])
  const load = useCallback((signal: AbortSignal) => api.leads(params, signal), [params])
  const result = usePolling<LeadPage>(load, params.toString())
  const pageCount = Math.max(1, Math.ceil((result.data?.total ?? 0) / 10))
  const setFilter = (key: keyof Filters, value: string) => { setFilters((old) => ({ ...old, [key]: value })); setPage(1) }
  return <>
    <div className="page-heading"><div><span className="eyebrow">LEAD DIRECTORY</span><h1>Leads</h1><p>Search and review every lead captured by LeadFlow.</p></div><div className="heading-meta"><Updated value={result.updatedAt}/><button className="icon-button" aria-label="Refresh leads" onClick={result.refresh}><Icon name="refresh"/></button></div></div>
    {result.error && <Notice loading={false} error={result.error}/>}
    <section className="panel leads-panel">
      <div className="toolbar"><label className="search-box"><Icon name="search"/><input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search name, email, company…" aria-label="Search leads"/>{search && <button className="clear-search" onClick={() => setSearch('')} aria-label="Clear search">×</button>}</label>
        <div className="filter-row">
          <select aria-label="Filter by lead type" value={filters.leadType} onChange={(event) => setFilter('leadType', event.target.value)}><option value="">All lead types</option>{['repair','installation','replacement','maintenance','quote','other','unknown'].map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <select aria-label="Filter by urgency" value={filters.urgency} onChange={(event) => setFilter('urgency', event.target.value)}><option value="">All urgency</option>{['low','medium','high','unknown'].map((item) => <option key={item} value={item}>{item}</option>)}</select>
          <select aria-label="Filter by human review" value={filters.review} onChange={(event) => setFilter('review', event.target.value)}><option value="">All review states</option><option value="true">Needs review</option><option value="false">No review needed</option></select>
          <select aria-label="Filter by CRM status" value={filters.crm} onChange={(event) => setFilter('crm', event.target.value)}><option value="">All CRM statuses</option>{['eligible','held_for_review','synced','retrying','auth_error','failed_permanent','retry_exhausted'].map((item) => <option key={item} value={item}>{item.replaceAll('_', ' ')}</option>)}</select>
          <select aria-label="Filter by workflow status" value={filters.workflow} onChange={(event) => setFilter('workflow', event.target.value)}><option value="">All workflow statuses</option>{workflowStatuses.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}</select>
        </div>
      </div>
      {result.data && result.data.items.length > 0 ? <LeadTable rows={result.data.items} onOpenLead={onOpenLead} /> : <Notice loading={result.loading && !result.data} error="" empty={result.data?.items.length === 0}/>}
      <div className="pagination"><span>Showing <strong>{result.data?.total ? (page - 1) * 10 + 1 : 0}–{Math.min(page * 10, result.data?.total ?? 0)}</strong> of <strong>{result.data?.total ?? 0}</strong> leads</span><div><button className="page-button" disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))}>Previous</button><span className="page-number">{page} <span>of</span> {pageCount}</span><button className="page-button" disabled={page >= pageCount} onClick={() => setPage((value) => Math.min(pageCount, value + 1))}>Next <Icon name="chevron" size={14}/></button></div></div>
    </section>
  </>
}

function LeadTable({ rows, onOpenLead, compact = false }: { rows: LeadRow[]; onOpenLead: (id: string) => void; compact?: boolean }) {
  return <div className="table-scroll"><table><thead><tr><th>Lead</th><th>Type / urgency</th><th>Review</th><th>CRM sync</th><th>Workflow</th><th>Created</th><th><span className="sr-only">Open</span></th></tr></thead><tbody>
    {rows.map((lead) => <tr key={lead.id} tabIndex={0} onClick={() => onOpenLead(lead.id)} onKeyDown={(event) => { if (event.key === 'Enter') onOpenLead(lead.id) }}>
      <td><div className="lead-cell"><span className="avatar">{lead.full_name.trim().split(/\s+/).slice(0, 2).map((part) => part[0]).join('').toUpperCase()}</span><span><strong>{lead.full_name}</strong><small>{lead.email}</small></span></div></td>
      <td><div className="type-cell"><strong>{lead.lead_type}</strong><small>{lead.urgency} urgency</small></div></td>
      <td>{lead.requires_human_review ? <Status value="Needs review" tone="review"/> : <Status value="Clear" tone="success"/>}</td>
      <td><Status value={lead.crm_status}/></td><td><Status value={lead.workflow_status}/></td><td className="date-cell">{formatDate(lead.created_at)}</td><td><button className="row-open" tabIndex={-1} aria-label={`Open ${lead.full_name}`}><Icon name="chevron" size={17}/></button></td>
    </tr>)}
  </tbody></table>{compact && <div className="compact-hint">Select a lead to see its complete record</div>}</div>
}

function DetailPage({ id, onBack }: { id: string; onBack: () => void }) {
  const load = useCallback((signal: AbortSignal) => api.lead(id, signal), [id])
  const result = usePolling<LeadDetail>(load, id)
  const lead = result.data
  if (!lead && result.loading) return <><button className="back-button" onClick={onBack}><Icon name="arrow" size={17}/> Back to leads</button><Notice loading error=""/></>
  if (!lead) return <><button className="back-button" onClick={onBack}><Icon name="arrow" size={17}/> Back to leads</button><Notice loading={false} error={result.error || 'Lead was not found.'}/></>
  const original = Object.entries(lead.original_submission)
  return <>
    <button className="back-button" onClick={onBack}><Icon name="arrow" size={17}/> Back to leads</button>
    <div className="detail-heading"><div><span className="eyebrow">LEAD RECORD</span><h1>{lead.full_name}</h1><p>Created {formatDate(lead.created_at, true)} <span className="detail-divider">·</span> <Updated value={result.updatedAt}/></p></div><Status value={lead.classification.requires_human_review ? 'Needs review' : 'No review needed'} tone={lead.classification.requires_human_review ? 'review' : 'success'}/></div>
    {result.error && <Notice loading={false} error={result.error}/>}
    <div className="detail-grid">
      <section className="panel detail-card contact-card"><CardTitle eyebrow="CONTACT" title="Contact information"/><div className="contact-list"><Info label="Full name" value={lead.full_name}/><Info label="Email" value={lead.email}/><Info label="Company" value={lead.company}/><Info label="Phone" value={lead.phone}/></div></section>
      <section className="panel detail-card classification-card"><CardTitle eyebrow="AI CLASSIFICATION" title="Lead assessment"/><div className="classification-tags"><Status value={lead.classification.lead_type}/><Status value={`${lead.classification.urgency} urgency`} tone={lead.classification.urgency}/></div><p className="summary-text">“{lead.classification.summary || 'No summary provided.'}”</p><div className="confidence"><div><span>Confidence</span><strong>{Math.round(lead.classification.confidence * 100)}%</strong></div><div className="bar-track"><span className="bar-fill bar-blue-0" style={{ width: `${Math.round(lead.classification.confidence * 100)}%` }}/></div></div><div className="detail-meta"><Info label="Intent" value={lead.classification.intent}/><Info label="Provider" value={lead.classification.source}/><Info label="Model" value={lead.classification.model}/></div></section>
      <section className="panel detail-card"><CardTitle eyebrow="ORIGINAL SUBMISSION" title="What was submitted"/><div className="submission-message">{lead.message ? <><span className="field-label">Customer message</span><p>{lead.message}</p></> : <p className="muted">No customer message was included.</p>}</div><div className="original-fields">{original.map(([key, value]) => <Info key={key} label={key.replaceAll('_', ' ')} value={value == null ? null : typeof value === 'string' ? value : JSON.stringify(value)}/>)}</div></section>
      <section className="panel detail-card"><CardTitle eyebrow="HUBSPOT" title="CRM synchronization"/><div className="status-line"><Status value={lead.crm_sync.sync_status}/><span className="muted small">Updated {formatDate(lead.crm_sync.updated_at, true)}</span></div><div className="detail-meta"><Info label="HubSpot contact ID" value={lead.crm_sync.hubspot_contact_id}/><Info label="Attempts" value={String(lead.crm_sync.attempt_count)}/><Info label="Last attempt" value={formatDate(lead.crm_sync.last_attempt_at, true)}/><Info label="Next retry" value={formatDate(lead.crm_sync.next_retry_at, true)}/><Info label="Last safe error" value={lead.crm_sync.error_code}/></div><p className="history-note">Attempt count and latest timestamps are shown. Individual attempt records are not stored.</p></section>
      <section className="panel detail-card"><CardTitle eyebrow="N8N WORKFLOW" title="Workflow delivery"/><div className="status-line"><Status value={lead.workflow_delivery.status}/><span className="muted small">{lead.workflow_delivery.attempts} attempt{lead.workflow_delivery.attempts === 1 ? '' : 's'}</span></div><div className="detail-meta"><Info label="Last attempt" value={formatDate(lead.workflow_delivery.last_attempt_at, true)}/><Info label="Next retry" value={formatDate(lead.workflow_delivery.next_attempt_at, true)}/><Info label="Lease expires" value={formatDate(lead.workflow_delivery.lease_expires_at, true)}/><Info label="Delivered" value={formatDate(lead.workflow_delivery.delivered_at, true)}/><Info label="Last safe error" value={lead.workflow_delivery.last_error}/></div><p className="history-note">The database does not retain a separate workflow attempt timestamp or timeline. Failed attempts remain queued for retry.</p></section>
      <section className="panel detail-card"><CardTitle eyebrow="FOLLOW-UP" title="Recorded actions" detail={`${lead.follow_up_actions.length} action${lead.follow_up_actions.length === 1 ? '' : 's'}`}/>{lead.follow_up_actions.length ? <div className="followup-list">{lead.follow_up_actions.map((action) => <div className="followup-item" key={action.id}><span className="follow-icon"><Icon name="check" size={16}/></span><div><strong>{action.workflow_key.replaceAll('_', ' ')}</strong><small>{action.notification_label.replaceAll('_', ' ')} · {action.notification_mode}</small></div><time>{formatDate(action.created_at, true)}</time></div>)}</div> : <div className="empty-followup"><span className="follow-icon"><Icon name="clock" size={16}/></span><span>No follow-up action has been recorded yet.</span></div>}</section>
    </div>
  </>
}

function Info({ label, value }: { label: string; value: string | null | undefined }) {
  return <div className="info-item"><span>{label}</span><strong>{value || '—'}</strong></div>
}

function App() {
  const auth = useAuth()
  const [theme, setTheme] = useState<Theme>(() => {
    const saved = localStorage.getItem('leadflow-theme')
    if (saved === 'light' || saved === 'dark') return saved
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
  })
  const [section, setSection] = useState<Section>('overview')
  const [selectedLead, setSelectedLead] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('leadflow-theme', theme)
  }, [theme])
  if (auth.loading) return <main className="auth-page"><div className="auth-loading"><span className="spinner"/>Checking your session…</div></main>
  if (!auth.user) return <LoginPage />
  if (auth.user.must_change_password) return <ChangePasswordPage forced onDone={() => undefined} />
  const openLead = (id: string) => {
    if (!id) { setSelectedLead(''); setSection('leads'); return }
    setSelectedLead(id)
  }
  const backToLeads = () => { setSelectedLead(''); setSection('leads') }
  return <div className="app-shell">
    <aside className="sidebar"><div className="brand"><span className="brand-mark"><Icon name="spark" size={21}/></span><span>leadflow<span className="brand-ai">.ai</span></span></div>
      <div className="workspace-label">WORKSPACE</div><nav aria-label="Main navigation"><button className={`nav-item ${section === 'overview' && !selectedLead ? 'active' : ''}`} onClick={() => { setSection('overview'); setSelectedLead('') }}><Icon name="grid"/>Overview</button><button className={`nav-item ${section === 'leads' || selectedLead ? 'active' : ''}`} onClick={() => { setSection('leads'); setSelectedLead('') }}><Icon name="users"/>Leads<span className="nav-arrow"><Icon name="chevron" size={15}/></span></button><button className={`nav-item ${section === 'analytics' && !selectedLead ? 'active' : ''}`} onClick={() => { setSection('analytics'); setSelectedLead('') }}><Icon name="chart"/>Analytics</button>{auth.user.role === 'admin' && <button className={`nav-item ${section === 'users' && !selectedLead ? 'active' : ''}`} onClick={() => { setSection('users'); setSelectedLead('') }}><Icon name="users"/>Staff accounts</button>}</nav>
      <div className="sidebar-bottom"><div className="system-card"><span className="system-indicator"><i/></span><div><strong>Local workspace</strong><small>FastAPI data source</small></div></div><button className="theme-toggle" onClick={() => setTheme((value) => value === 'light' ? 'dark' : 'light')} aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} mode`}><span className="theme-toggle-icon"><Icon name={theme === 'light' ? 'moon' : 'sun'} size={17}/></span><span>{theme === 'light' ? 'Dark mode' : 'Light mode'}</span><span className={`toggle-track ${theme === 'dark' ? 'on' : ''}`}><i/></span></button><div className="sidebar-foot">LEADFLOW AI <span>·</span> LOCAL</div></div>
    </aside>
    <main className="main-area"><header className="topbar"><div className="breadcrumb">Workspace <Icon name="chevron" size={14}/><strong>{showPassword ? 'Change password' : selectedLead ? 'Lead details' : section === 'overview' ? 'Overview' : section === 'analytics' ? 'Analytics' : section === 'users' ? 'Staff accounts' : 'Leads'}</strong></div><div className="topbar-right"><span className="user-label">{auth.user.display_name}</span><button className="text-button topbar-action" onClick={() => { setShowPassword(false); void auth.logout() }}>Sign out</button><button className="text-button topbar-action" onClick={() => { setSelectedLead(''); setShowPassword(true) }}>Password</button></div></header>
      <div className="content-area">{showPassword ? <ChangePasswordPage forced={false} onDone={() => setShowPassword(false)}/> : selectedLead ? <DetailPage id={selectedLead} onBack={backToLeads}/> : section === 'overview' ? <OverviewPage onOpenLead={openLead}/> : section === 'analytics' ? <AnalyticsPage/> : section === 'users' && auth.user.role === 'admin' ? <UserManagementPage/> : <LeadsPage onOpenLead={openLead}/>}</div>
    </main>
  </div>
}

export default App
