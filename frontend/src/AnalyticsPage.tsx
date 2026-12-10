import { useCallback, useState } from 'react'
import type { MouseEvent } from 'react'
import { api } from './api'
import { usePolling } from './usePolling'
import type { AnalyticsRange, CrmPerformance, LeadTrend, LeadTrends } from './types'

type PlotSeries = { key: string; label: string; color: string; emphasis?: boolean }
type ChartKind = 'line' | 'stacked-area'
const TYPE_SERIES: PlotSeries[] = [
  { key: 'repair', label: 'Repair', color: 'var(--chart-repair)' },
  { key: 'installation', label: 'Installation', color: 'var(--chart-installation)' },
  { key: 'replacement', label: 'Replacement', color: 'var(--chart-replacement)' },
  { key: 'maintenance', label: 'Maintenance', color: 'var(--chart-maintenance)' },
  { key: 'quote', label: 'Quote', color: 'var(--chart-quote)' },
  { key: 'other', label: 'Other', color: 'var(--chart-other)' },
  { key: 'unknown', label: 'Unknown', color: 'var(--chart-unknown)' },
]
const URGENCY_SERIES: PlotSeries[] = [
  { key: 'low', label: 'Low', color: 'var(--chart-low)' },
  { key: 'medium', label: 'Medium', color: 'var(--chart-medium)' },
  { key: 'high', label: 'High', color: 'var(--chart-high)', emphasis: true },
  { key: 'unknown', label: 'Unknown', color: 'var(--chart-unknown)' },
]
const CHART = { width: 900, height: 300, left: 48, right: 18, top: 18, bottom: 39 }
const plotWidth = CHART.width - CHART.left - CHART.right
const plotHeight = CHART.height - CHART.top - CHART.bottom

function dateLabel(value: string, granularity: LeadTrends['granularity'], compact = false) {
  const [year, month, day] = value.split('-').map(Number)
  const date = new Date(Date.UTC(year, month - 1, day))
  if (granularity === 'month') return new Intl.DateTimeFormat(undefined, { month: 'short', year: compact ? undefined : '2-digit', timeZone: 'UTC' }).format(date)
  return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' }).format(date)
}

function formatPeriod(start: string | null, endExclusive: string | null) {
  if (!start || !endExclusive) return 'No leads recorded yet'
  const end = new Date(`${endExclusive}T00:00:00Z`)
  end.setUTCDate(end.getUTCDate() - 1)
  const lastDay = end.toISOString().slice(0, 10)
  return `${start} – ${lastDay} UTC`
}

function Icon({ name }: { name: 'up' | 'down' | 'flat' | 'clock' | 'spark' }) {
  const paths = {
    up: <path d="m5 15 6-6 4 4 5-7M14 6h6v6" />,
    down: <path d="m5 9 6 6 4-4 5 7m-6 0h6v-6" />,
    flat: <path d="M4 12h16" />,
    clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
    spark: <><path d="m12 3 1.8 5.7L20 11l-6.2 2.3L12 19l-1.8-5.7L4 11l6.2-2.3L12 3Z"/><path d="m19 14 1 2.5 2.5 1-2.5 1L19 21l-1-2.5-2.5-1 2.5-1 1-2.5Z"/></>,
  }
  return <svg aria-hidden="true" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">{paths[name]}</svg>
}

function Updated({ value }: { value: Date | null }) {
  return <span className="updated"><span className="live-dot" />Updated {value ? value.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—'}</span>
}

function StateMessage({ loading, error }: { loading: boolean; error: string }) {
  if (loading) return <div className="analytics-state"><span className="spinner"/>Loading analytics…</div>
  if (error) return <div className="analytics-state analytics-error"><strong>Analytics couldn’t be refreshed.</strong><span>{error}</span><small>We’ll retry automatically.</small></div>
  return null
}

function TimeSeriesChart({
  title,
  description,
  data,
  series,
  granularity,
  kind = 'line',
}: {
  title: string
  description: string
  data: LeadTrend[]
  series: PlotSeries[]
  granularity: LeadTrends['granularity']
  kind?: ChartKind
}) {
  const [visible, setVisible] = useState<string[]>(series.map((item) => item.key))
  const [activeIndex, setActiveIndex] = useState<number | null>(null)
  const shown = series.filter((item) => visible.includes(item.key))
  const values = data.map((point) => shown.map((line) => pointValue(point, line.key)))
  const maximum = Math.max(1, ...values.map((row) => kind === 'stacked-area' ? row.reduce((a, b) => a + b, 0) : Math.max(...row, 0)))
  const step = niceStep(maximum)
  const yMaximum = step * 4
  const xAt = (index: number) => CHART.left + (data.length <= 1 ? plotWidth / 2 : index / (data.length - 1) * plotWidth)
  const yAt = (value: number) => CHART.top + plotHeight - value / yMaximum * plotHeight
  const tooltipPosition = activeIndex === null ? undefined : `${Math.max(9, Math.min(91, (xAt(activeIndex) / CHART.width) * 100))}%`

  function mouseMove(event: MouseEvent<HTMLDivElement>) {
    if (!data.length) return
    const box = event.currentTarget.getBoundingClientRect()
    const svgX = ((event.clientX - box.left) / box.width) * CHART.width
    const raw = Math.round(((svgX - CHART.left) / plotWidth) * Math.max(0, data.length - 1))
    setActiveIndex(Math.max(0, Math.min(data.length - 1, raw)))
  }

  function areaPath(seriesIndex: number) {
    if (!data.length) return ''
    const lower = data.map((_, index) => values[index].slice(0, seriesIndex).reduce((sum, value) => sum + value, 0))
    const upper = data.map((_, index) => lower[index] + values[index][seriesIndex])
    const topPath = upper.map((value, index) => `${index === 0 ? 'M' : 'L'} ${xAt(index)} ${yAt(value)}`).join(' ')
    const bottomPath = lower.map((_, index) => `L ${xAt(data.length - 1 - index)} ${yAt(lower[data.length - 1 - index])}`).join(' ')
    return `${topPath} ${bottomPath} Z`
  }

  function linePath(key: string) {
    if (!data.length) return ''
    return data.map((point, index) => `${index === 0 ? 'M' : 'L'} ${xAt(index)} ${yAt(pointValue(point, key))}`).join(' ')
  }

  const labelIndices = uniqueIndices(data.length, 6)
  const active = activeIndex === null ? null : data[activeIndex]
  const activeTotal = active ? shown.reduce((sum, line) => sum + pointValue(active, line.key), 0) : 0

  return <section className="panel analytics-chart-card">
    <div className="analytics-card-heading"><div><h2>{title}</h2><p>{description}</p></div>{active && <span className="chart-focus-date">{dateLabel(active.bucket_start, granularity)}</span>}</div>
    <div className="chart-scroll"><div className="chart-stage" onMouseMove={mouseMove} onMouseLeave={() => setActiveIndex(null)}>
      <svg className="trend-svg" viewBox={`0 0 ${CHART.width} ${CHART.height}`} role="group" aria-label={`${title} chart`}>
        {[0, 1, 2, 3, 4].map((tick) => {
          const y = CHART.top + (plotHeight / 4) * tick
          return <g key={tick}><line className="chart-grid-line" x1={CHART.left} x2={CHART.width - CHART.right} y1={y} y2={y}/><text className="chart-axis-text" x={CHART.left - 10} y={y + 4} textAnchor="end">{(yMaximum - step * tick).toLocaleString()}</text></g>
        })}
        {kind === 'stacked-area' ? shown.map((line, index) => <path key={line.key} d={areaPath(index)} fill={line.color} fillOpacity=".3" stroke={line.color} strokeWidth="1.35" strokeLinejoin="round"/>) : shown.map((line) => <g key={line.key}>
          <path d={linePath(line.key)} fill="none" stroke={line.color} strokeWidth={line.emphasis ? 3.4 : 2.5} strokeLinejoin="round" strokeLinecap="round"/>
          {data.map((point, index) => <circle key={point.bucket_start} cx={xAt(index)} cy={yAt(pointValue(point, line.key))} r={line.emphasis ? 3.8 : 3} fill="var(--surface)" stroke={line.color} strokeWidth={line.emphasis ? 2.6 : 2} onMouseEnter={() => setActiveIndex(index)} tabIndex={0} role="button" aria-label={`${line.label}: ${pointValue(point, line.key)} on ${dateLabel(point.bucket_start, granularity)}`} onFocus={() => setActiveIndex(index)} onKeyDown={(event) => {
            if (event.key === 'ArrowLeft') setActiveIndex(Math.max(0, index - 1))
            if (event.key === 'ArrowRight') setActiveIndex(Math.min(data.length - 1, index + 1))
          }}/>) }
        </g>)}
        {kind === 'stacked-area' && data.map((point, index) => <rect key={`hit-${point.bucket_start}`} x={xAt(index) - Math.max(18, plotWidth / Math.max(data.length, 2) / 2)} y={CHART.top} width={Math.max(36, plotWidth / Math.max(data.length, 2))} height={plotHeight} fill="transparent" tabIndex={0} role="button" aria-label={`${dateLabel(point.bucket_start, granularity)}: ${point.total} total leads`} onMouseEnter={() => setActiveIndex(index)} onFocus={() => setActiveIndex(index)} onKeyDown={(event) => {
          if (event.key === 'ArrowLeft') setActiveIndex(Math.max(0, index - 1))
          if (event.key === 'ArrowRight') setActiveIndex(Math.min(data.length - 1, index + 1))
        }}/>) }
        {activeIndex !== null && data.length > 1 && <line className="chart-crosshair" x1={xAt(activeIndex)} x2={xAt(activeIndex)} y1={CHART.top} y2={CHART.height - CHART.bottom}/>}
        {labelIndices.map((index) => <text key={index} className="chart-axis-text" x={xAt(index)} y={CHART.height - 12} textAnchor="middle">{dateLabel(data[index].bucket_start, granularity, true)}</text>)}
        {data.length === 0 && <text className="chart-axis-text" x={CHART.width / 2} y={CHART.height / 2} textAnchor="middle">No data for this range</text>}
      </svg>
      {active && <div className="chart-tooltip" style={{ left: tooltipPosition }}>
        <strong>{dateLabel(active.bucket_start, granularity)}</strong>
        {kind === 'stacked-area' && <div className="tooltip-total">{activeTotal.toLocaleString()} total leads</div>}
        {shown.map((line) => <div className="tooltip-row" key={line.key}><i style={{ background: line.color }}/><span>{line.label}</span><strong>{pointValue(active, line.key).toLocaleString()}</strong></div>)}
      </div>}
    </div></div>
    <div className="chart-legend" aria-label={`${title} legend`}>{series.map((line) => <button key={line.key} className={`legend-item ${visible.includes(line.key) ? '' : 'legend-muted'}`} aria-pressed={visible.includes(line.key)} onClick={() => setVisible((old) => old.includes(line.key) ? old.filter((key) => key !== line.key) : [...old, line.key])}><i style={{ background: line.color }}/>{line.label}</button>)}</div>
  </section>
}

function pointValue(point: LeadTrend, key: string) {
  if (key === 'total') return point.total
  if (TYPE_SERIES.some((item) => item.key === key)) return point.lead_types[key] ?? 0
  return point.urgency[key] ?? 0
}

function uniqueIndices(length: number, limit: number) {
  if (!length) return []
  if (length <= limit) return Array.from({ length }, (_, index) => index)
  return Array.from(new Set(Array.from({ length: limit }, (_, index) => Math.round(index * (length - 1) / (limit - 1)))))
}

function niceStep(value: number) {
  const raw = value / 4
  const magnitude = 10 ** Math.floor(Math.log10(Math.max(raw, 1)))
  const normalized = raw / magnitude
  const unit = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 2.5 ? 2.5 : normalized <= 5 ? 5 : 10
  return Math.max(1, unit * magnitude)
}

function Comparison({ trends }: { trends: LeadTrends }) {
  const change = trends.lead_count_change
  const changeLabel = change > 0 ? `+${change}` : String(change)
  const comparisonCopy = trends.previous_leads > 0
    ? `${trends.percentage_change! > 0 ? '+' : ''}${trends.percentage_change}%`
    : trends.current_leads > 0 ? 'New activity' : 'No leads in either period'
  const tone = change > 0 ? 'positive' : change < 0 ? 'negative' : 'neutral'
  return <div className="comparison-strip">
    <article className="comparison-card"><span className="comparison-label">Leads in period</span><strong>{trends.current_leads.toLocaleString()}</strong><small>{formatPeriod(trends.current_start, trends.current_end_exclusive)}</small></article>
    <article className="comparison-card"><span className="comparison-label">Previous equivalent period</span><strong>{trends.previous_leads.toLocaleString()}</strong><small>Immediately before the selected range</small></article>
    <article className={`comparison-card comparison-${tone}`}><span className="comparison-label">Change vs previous period</span><strong className="change-value"><Icon name={change > 0 ? 'up' : change < 0 ? 'down' : 'flat'}/>{changeLabel} leads</strong><small>{comparisonCopy}{trends.previous_leads === 0 && trends.current_leads > 0 ? ' · percentage unavailable with a zero baseline' : ' vs previous period'}</small></article>
  </div>
}

function CrmPerformance({ data, updatedAt }: { data: CrmPerformance; updatedAt: Date | null }) {
  const maxCount = Math.max(1, ...data.status_distribution.map((row) => row.count))
  return <section className="panel crm-analytics-card">
    <div className="analytics-card-heading"><div><span className="analytics-eyebrow">CURRENT STATE · NOT HISTORICAL</span><h2>CRM performance</h2><p>Status distribution and attempts recorded in the current CRM state.</p></div><span className="crm-snapshot"><Icon name="clock"/> Snapshot {updatedAt ? updatedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—'}</span></div>
    <div className="crm-metrics">
      <article className="crm-rate-card"><span className="comparison-label">Current sync success rate</span><strong>{data.success_rate_percent === null ? '—' : `${data.success_rate_percent}%`}</strong><p><b>{data.synced_leads.toLocaleString()}</b> currently synced / <b>{data.attempted_eligible_leads.toLocaleString()}</b> attempted eligible leads</p><small>Definition: currently synced ÷ eligible leads with at least one recorded attempt.</small></article>
      <article className="crm-attempts-card"><div><span className="comparison-label">Total recorded attempts</span><strong>{data.total_attempts.toLocaleString()}</strong></div><div><span className="comparison-label">Average attempts / attempted lead</span><strong>{data.average_attempts_per_attempted_lead === null ? '—' : data.average_attempts_per_attempted_lead.toFixed(2)}</strong></div><div><span className="comparison-label">Most attempts for one lead</span><strong>{data.maximum_attempts_for_a_lead.toLocaleString()}</strong></div><div><span className="comparison-label">Most recent recorded attempt</span><strong className="attempt-date">{data.most_recent_attempt_at ? new Date(data.most_recent_attempt_at).toLocaleString() : 'Not recorded'}</strong></div></article>
    </div>
    <div className="crm-status-heading"><strong>Current status distribution</strong><span>Current-state counts · snapshot {updatedAt ? updatedAt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—'}</span></div>
    <div className="crm-status-list">{data.status_distribution.map((row) => <div className="crm-status-row" key={row.status}><span className={`crm-status-dot status-dot-${row.status.replaceAll('_', '-')}`}/><span className="crm-status-name">{row.status.replaceAll('_', ' ')}</span><div className="bar-track"><span className={`bar-fill crm-bar-${row.status.replaceAll('_', '-')}`} style={{ width: `${row.count ? Math.max(2, row.count / maxCount * 100) : 0}%` }}/></div><strong>{row.count.toLocaleString()}</strong></div>)}</div>
    <p className="crm-history-note">Only each lead’s current status and aggregate attempt count are stored. This page does not infer past status transitions or a historical CRM success rate.</p>
  </section>
}

export default function AnalyticsPage() {
  const [range, setRange] = useState<AnalyticsRange>('30d')
  const trendLoader = useCallback((signal: AbortSignal) => api.leadTrends(range, signal), [range])
  const crmLoader = useCallback((signal: AbortSignal) => api.crmPerformance(signal), [])
  const trends = usePolling<LeadTrends>(trendLoader, range)
  const crm = usePolling<CrmPerformance>(crmLoader, 'crm-current')
  const updates = [trends.updatedAt, crm.updatedAt].filter((item): item is Date => item !== null).sort((a, b) => a.getTime() - b.getTime())
  const updatedAt = updates.at(-1) ?? null
  return <>
    <div className="page-heading analytics-page-heading"><div><span className="eyebrow">HISTORICAL LEAD INSIGHTS</span><h1>Analytics</h1><p>Explore intake patterns and the current CRM sync picture.</p></div><div className="analytics-heading-controls"><Updated value={updatedAt}/><div className="range-switch" role="group" aria-label="Analytics date range">{(['7d', '30d', '90d', 'all'] as const).map((item) => <button key={item} className={range === item ? 'selected' : ''} aria-pressed={range === item} onClick={() => setRange(item)}>{item === 'all' ? 'All time' : item.replace('d', ' days')}</button>)}</div></div></div>
    {(trends.error || crm.error) && <StateMessage loading={false} error={trends.error || crm.error}/>}
    {!trends.data && trends.loading ? <StateMessage loading error=""/> : trends.data && <>
      <Comparison trends={trends.data}/>
      <div className="analytics-section-heading"><div><h2>Lead characteristics over time</h2><p>Stored classifications grouped by the date each lead arrived · UTC</p></div><span className="granularity-pill">Grouped by {trends.data.granularity}</span></div>
      <TimeSeriesChart title="New leads" description="Intake volume per selected time bucket" data={trends.data.series} series={[{ key: 'total', label: 'New leads', color: 'var(--chart-volume)' }]} granularity={trends.data.granularity}/>
      <div className="analytics-chart-grid">
        <TimeSeriesChart title="Lead types" description="Current stored type by lead arrival date" data={trends.data.series} series={TYPE_SERIES} granularity={trends.data.granularity} kind="stacked-area"/>
        <TimeSeriesChart title="Urgency trends" description="High urgency is highlighted for quick review" data={trends.data.series} series={URGENCY_SERIES} granularity={trends.data.granularity}/>
      </div>
      <p className="classification-note"><Icon name="spark"/> Lead type and urgency are the classifications currently stored for leads in each arrival period. The database does not keep a history of classification changes.</p>
    </>}
    {!crm.data && crm.loading ? <StateMessage loading error=""/> : crm.data && <CrmPerformance data={crm.data} updatedAt={crm.updatedAt}/>}
    {trends.data && trends.error && <div className="stale-data-note">Showing the last successfully loaded trend data; refresh will retry.</div>}
    {crm.data && crm.error && <div className="stale-data-note">Showing the last successfully loaded CRM snapshot; refresh will retry.</div>}
  </>
}
