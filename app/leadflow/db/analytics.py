"""Read-only, aggregate analytics queries over existing LeadFlow tables."""

from calendar import monthrange
from datetime import date, datetime, timedelta, timezone
from typing import Any, Literal

import psycopg

from leadflow.db.connection import (
    DatabaseUnavailableError,
    connect,
    is_database_unavailable,
)

AnalyticsRange = Literal["7d", "30d", "90d", "all"]
LEAD_TYPES = ("repair", "installation", "replacement", "maintenance", "quote", "other", "unknown")
URGENCY_LEVELS = ("low", "medium", "high", "unknown")
CRM_STATUSES = (
    "eligible", "held_for_review", "synced", "retrying", "auth_error",
    "failed_permanent", "retry_exhausted",
)


def _run_query(operation):
    try:
        return operation()
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise


def _month_start(value: date) -> date:
    return value.replace(day=1)


def _shift_month(value: date, months: int) -> date:
    month_index = value.year * 12 + value.month - 1 + months
    year, month_zero_based = divmod(month_index, 12)
    month = month_zero_based + 1
    day = min(value.day, monthrange(year, month)[1])
    return date(year, month, day)


def _week_start(value: date) -> date:
    return value - timedelta(days=value.weekday())


def build_trend_window(
    range_name: AnalyticsRange,
    *,
    today_utc: date,
    first_lead_date: date | None = None,
) -> dict[str, Any]:
    """Build half-open current/previous ranges and chart bucket boundaries."""
    if range_name == "all":
        if first_lead_date is None:
            return {
                "granularity": "month", "step": "1 month", "current_start": None,
                "current_end": None, "previous_start": None, "previous_end": None,
                "bucket_start": None, "bucket_end": None,
            }
        current_start = first_lead_date
        current_end = today_utc + timedelta(days=1)
        period_days = (current_end - current_start).days
        previous_start = current_start - timedelta(days=period_days)
        return {
            "granularity": "month", "step": "1 month", "current_start": current_start,
            "current_end": current_end, "previous_start": previous_start,
            "previous_end": current_start, "bucket_start": _month_start(current_start),
            "bucket_end": _month_start(today_utc),
        }

    duration_days = {"7d": 7, "30d": 30, "90d": 90}[range_name]
    current_start = today_utc - timedelta(days=duration_days - 1)
    current_end = today_utc + timedelta(days=1)
    previous_start = current_start - timedelta(days=duration_days)
    previous_end = current_start
    granularity = "week" if range_name == "90d" else "day"
    if granularity == "week":
        bucket_start = _week_start(current_start)
        bucket_end = _week_start(current_end - timedelta(days=1))
        step = "1 week"
    else:
        bucket_start = current_start
        bucket_end = current_end - timedelta(days=1)
        step = "1 day"
    return {
        "granularity": granularity, "step": step, "current_start": current_start,
        "current_end": current_end, "previous_start": previous_start,
        "previous_end": previous_end, "bucket_start": bucket_start,
        "bucket_end": bucket_end,
    }


def _complete_series(
    aggregated: dict[date, dict[str, Any]],
    window: dict[str, Any],
) -> list[dict[str, Any]]:
    """Fill missing aggregate buckets without moving raw lead rows to the app."""
    start = window["bucket_start"]
    end = window["bucket_end"]
    if start is None or end is None:
        return []
    step = window["granularity"]
    result: list[dict[str, Any]] = []
    cursor = start
    while cursor <= end:
        row = aggregated.get(cursor, {})
        result.append({
            "bucket_start": cursor,
            "total": int(row.get("total", 0)),
            "lead_types": {label: int(row.get("lead_types", {}).get(label, 0)) for label in LEAD_TYPES},
            "urgency": {label: int(row.get("urgency", {}).get(label, 0)) for label in URGENCY_LEVELS},
        })
        if step == "day":
            cursor += timedelta(days=1)
        elif step == "week":
            cursor += timedelta(weeks=1)
        else:
            cursor = _shift_month(cursor, 1)
    return result


def _change(current: int, previous: int) -> float | None:
    if previous == 0:
        return None
    return round((current - previous) * 100.0 / previous, 1)


def get_lead_trends(
    range_name: AnalyticsRange,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate lead intake cohorts and their stored classifications by period."""
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    today_utc = current_time.astimezone(timezone.utc).date()

    def query():
        with connect() as connection:
            first_lead_date = None
            if range_name == "all":
                first_lead_date = connection.execute(
                    "SELECT min((created_at AT TIME ZONE 'UTC')::date) FROM leads"
                ).fetchone()[0]
            window = build_trend_window(
                range_name,
                today_utc=today_utc,
                first_lead_date=first_lead_date,
            )
            if window["current_start"] is None:
                return {
                    "range": range_name, "granularity": "month", "timezone": "UTC",
                    "current_start": None, "current_end_exclusive": None,
                    "current_leads": 0, "previous_leads": 0, "lead_count_change": 0,
                    "percentage_change": None, "series": [],
                }

            type_counts = ",\n".join(
                f"count(*) FILTER (WHERE in_current AND lead_type = '{label}') AS type_{label}"
                for label in LEAD_TYPES
            )
            urgency_counts = ",\n".join(
                f"count(*) FILTER (WHERE in_current AND urgency = '{label}') AS urgency_{label}"
                for label in URGENCY_LEVELS
            )
            sql = f"""WITH bounds AS (
                    SELECT %s::date AS previous_start, %s::date AS current_start,
                           %s::date AS current_end
                ), scoped AS (
                    SELECT l.created_at,
                           COALESCE(c.lead_type, 'unknown') AS lead_type,
                           COALESCE(c.urgency, 'unknown') AS urgency,
                           l.created_at >= (b.current_start::timestamp AT TIME ZONE 'UTC')
                             AND l.created_at < (b.current_end::timestamp AT TIME ZONE 'UTC') AS in_current
                    FROM leads l CROSS JOIN bounds b
                    LEFT JOIN lead_classifications c ON c.lead_id = l.id
                    WHERE l.created_at >= (b.previous_start::timestamp AT TIME ZONE 'UTC')
                      AND l.created_at < (b.current_end::timestamp AT TIME ZONE 'UTC')
                ), bucket_counts AS (
                    SELECT date_trunc(%s, created_at AT TIME ZONE 'UTC')::date AS bucket_start,
                           count(*) FILTER (WHERE in_current) AS total,
                           {type_counts},
                           {urgency_counts}
                    FROM scoped
                    GROUP BY 1
                ), totals AS (
                    SELECT count(*) FILTER (WHERE in_current) AS current_leads,
                           count(*) FILTER (WHERE NOT in_current) AS previous_leads
                    FROM scoped
                )
                SELECT bucket_counts.bucket_start, bucket_counts.total,
                       {', '.join(f'bucket_counts.type_{label}' for label in LEAD_TYPES)},
                       {', '.join(f'bucket_counts.urgency_{label}' for label in URGENCY_LEVELS)},
                       totals.current_leads, totals.previous_leads
                FROM totals LEFT JOIN bucket_counts ON TRUE
                ORDER BY bucket_counts.bucket_start"""
            rows = connection.execute(
                sql,
                (
                    window["previous_start"], window["current_start"],
                    window["current_end"], window["granularity"],
                ),
            ).fetchall()

            aggregated: dict[date, dict[str, Any]] = {}
            current_leads = previous_leads = 0
            for row in rows:
                bucket_start = row[0]
                current_leads = int(row[-2] or 0)
                previous_leads = int(row[-1] or 0)
                if bucket_start is None:
                    continue
                aggregated[bucket_start] = {
                    "total": row[1],
                    "lead_types": {label: row[2 + index] for index, label in enumerate(LEAD_TYPES)},
                    "urgency": {
                        label: row[2 + len(LEAD_TYPES) + index]
                        for index, label in enumerate(URGENCY_LEVELS)
                    },
                }
            return {
                "range": range_name,
                "granularity": window["granularity"],
                "timezone": "UTC",
                "current_start": window["current_start"],
                "current_end_exclusive": window["current_end"],
                "current_leads": current_leads,
                "previous_leads": previous_leads,
                "lead_count_change": current_leads - previous_leads,
                "percentage_change": _change(current_leads, previous_leads),
                "series": _complete_series(aggregated, window),
            }

    return _run_query(query)


def get_crm_performance(*, now: datetime | None = None) -> dict[str, Any]:
    """Return a current-state CRM snapshot; no status history is inferred."""
    snapshot_at = now or datetime.now(timezone.utc)
    if snapshot_at.tzinfo is None:
        snapshot_at = snapshot_at.replace(tzinfo=timezone.utc)
    snapshot_at = snapshot_at.astimezone(timezone.utc)

    def query():
        with connect() as connection:
            rows = connection.execute(
                """SELECT sync_status, count(*)
                   FROM lead_crm_sync_state GROUP BY sync_status"""
            ).fetchall()
            metrics = connection.execute(
                """SELECT
                       count(*) FILTER (
                           WHERE attempt_count > 0 AND sync_status <> 'held_for_review'
                       ) AS attempted_eligible_leads,
                       count(*) FILTER (
                           WHERE sync_status = 'synced' AND attempt_count > 0
                       ) AS synced_leads,
                       COALESCE(sum(attempt_count), 0) AS total_attempts,
                       avg(attempt_count) FILTER (
                           WHERE attempt_count > 0 AND sync_status <> 'held_for_review'
                       ) AS average_attempts,
                       COALESCE(max(attempt_count), 0) AS maximum_attempts,
                       max(last_attempt_at) AS most_recent_attempt_at
                   FROM lead_crm_sync_state"""
            ).fetchone()

            distribution = {str(key): int(value) for key, value in rows}
            attempted, synced, total_attempts, average, maximum, most_recent = metrics
            attempted = int(attempted or 0)
            synced = int(synced or 0)
            return {
                "metric_scope": "current_state",
                "snapshot_at": snapshot_at,
                "status_distribution": [
                    {"status": label, "count": distribution.get(label, 0)}
                    for label in CRM_STATUSES
                ],
                "synced_leads": synced,
                "attempted_eligible_leads": attempted,
                "success_rate_percent": round(synced * 100.0 / attempted, 1) if attempted else None,
                "total_attempts": int(total_attempts or 0),
                "average_attempts_per_attempted_lead": round(float(average), 2) if average is not None else None,
                "maximum_attempts_for_a_lead": int(maximum or 0),
                "most_recent_attempt_at": most_recent,
            }

    return _run_query(query)
