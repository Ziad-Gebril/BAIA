"""Read-only dashboard queries over the existing LeadFlow schema."""

from typing import Any
from uuid import UUID

import psycopg

from leadflow.db.connection import (
    DatabaseUnavailableError,
    connect,
    is_database_unavailable,
)

WORKFLOW_STATUS_SQL = """CASE
    WHEN w.id IS NULL THEN 'not_enqueued'
    WHEN w.status = 'pending' AND w.last_error IS NULL THEN 'pending'
    WHEN w.status = 'pending' THEN 'retrying'
    WHEN w.status = 'dispatching' AND w.locked_until > now() THEN 'dispatching'
    WHEN w.status = 'dispatching' THEN 'lease_expired'
    ELSE w.status
END"""

WORKFLOW_STATUS_FILTERS = {
    "pending": "w.status = 'pending' AND w.last_error IS NULL",
    "retrying": "w.status = 'pending' AND w.last_error IS NOT NULL",
    "dispatching": "w.status = 'dispatching' AND w.locked_until > now()",
    # NULL leases are also stale: only a future lock qualifies as active.
    "lease_expired": "w.status = 'dispatching' AND (w.locked_until <= now() OR w.locked_until IS NULL)",
    "delivered": "w.status = 'delivered'",
    "not_enqueued": "w.id IS NULL",
}


def _run_query(operation):
    try:
        return operation()
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise


def _counts(connection, sql: str, labels: tuple[str, ...]) -> list[dict[str, Any]]:
    rows = connection.execute(sql).fetchall()
    found = {str(status): int(count) for status, count in rows}
    return [{"status": label, "count": found.get(label, 0)} for label in labels]


def get_overview() -> dict[str, Any]:
    def query():
        with connect() as connection:
            total, review = connection.execute(
                """SELECT count(*), count(*) FILTER (
                       WHERE COALESCE(c.requires_human_review, TRUE) IS TRUE
                   )
                   FROM leads l LEFT JOIN lead_classifications c ON c.lead_id = l.id"""
            ).fetchone()
            return {
                "total_leads": total,
                "human_review_leads": review,
                "crm_sync": _counts(
                    connection,
                    """SELECT sync_status, count(*) FROM (
                           SELECT COALESCE(s.sync_status, 'held_for_review') AS sync_status
                           FROM leads l LEFT JOIN lead_crm_sync_state s ON s.lead_id = l.id
                       ) crm_states GROUP BY sync_status""",
                    ("eligible", "held_for_review", "synced", "retrying", "auth_error", "failed_permanent", "retry_exhausted"),
                ),
                "workflow_delivery": _counts(
                    connection,
                    f"""SELECT workflow_status, count(*) FROM (
                           SELECT {WORKFLOW_STATUS_SQL} AS workflow_status
                           FROM leads l LEFT JOIN workflow_event_outbox w
                             ON w.lead_id = l.id AND w.event_type = 'lead.created'
                       ) workflow_states GROUP BY workflow_status""",
                    ("pending", "retrying", "dispatching", "lease_expired", "delivered", "not_enqueued"),
                ),
                "lead_types": _counts(
                    connection,
                    "SELECT COALESCE(c.lead_type, 'unknown'), count(*) FROM leads l LEFT JOIN lead_classifications c ON c.lead_id = l.id GROUP BY COALESCE(c.lead_type, 'unknown')",
                    ("repair", "installation", "replacement", "maintenance", "quote", "other", "unknown"),
                ),
                "urgency": _counts(
                    connection,
                    "SELECT COALESCE(c.urgency, 'unknown'), count(*) FROM leads l LEFT JOIN lead_classifications c ON c.lead_id = l.id GROUP BY COALESCE(c.urgency, 'unknown')",
                    ("low", "medium", "high", "unknown"),
                ),
            }

    return _run_query(query)


def list_leads(
    *,
    search: str | None,
    lead_type: str | None,
    urgency: str | None,
    requires_human_review: bool | None,
    crm_status: str | None,
    workflow_status: str | None,
    page: int,
    page_size: int,
) -> dict[str, Any]:
    predicates: list[str] = []
    params: list[Any] = []
    if search:
        predicates.append("(l.full_name ILIKE %s OR l.email ILIKE %s OR COALESCE(l.company, '') ILIKE %s)")
        pattern = f"%{search}%"
        params.extend((pattern, pattern, pattern))
    filter_expressions = (
        ("(c.lead_type = %s OR c.lead_type IS NULL)" if lead_type == "unknown" else "c.lead_type = %s", lead_type),
        ("(c.urgency = %s OR c.urgency IS NULL)" if urgency == "unknown" else "c.urgency = %s", urgency),
        ("COALESCE(c.requires_human_review, TRUE) = %s", requires_human_review),
        ("COALESCE(s.sync_status, 'held_for_review') = %s", crm_status),
    )
    for expression, value in filter_expressions:
        if value is not None:
            predicates.append(expression)
            params.append(value)
    if workflow_status is not None:
        predicates.append(WORKFLOW_STATUS_FILTERS.get(workflow_status, "w.status = %s"))
        if workflow_status not in WORKFLOW_STATUS_FILTERS:
            params.append(workflow_status)
    where = f"WHERE {' AND '.join(predicates)}" if predicates else ""

    def query():
        with connect() as connection:
            total = connection.execute(
                f"""SELECT count(*) FROM leads l
                    LEFT JOIN lead_classifications c ON c.lead_id = l.id
                    LEFT JOIN lead_crm_sync_state s ON s.lead_id = l.id
                    LEFT JOIN workflow_event_outbox w
                      ON w.lead_id = l.id AND w.event_type = 'lead.created'
                    {where}""",
                params,
            ).fetchone()[0]
            rows = connection.execute(
                f"""SELECT l.id, l.full_name, l.email, l.company, l.created_at,
                           COALESCE(c.lead_type, 'unknown'), COALESCE(c.urgency, 'unknown'),
                           COALESCE(c.requires_human_review, TRUE),
                           COALESCE(s.sync_status, 'held_for_review'), {WORKFLOW_STATUS_SQL}
                    FROM leads l
                    LEFT JOIN lead_classifications c ON c.lead_id = l.id
                    LEFT JOIN lead_crm_sync_state s ON s.lead_id = l.id
                    LEFT JOIN workflow_event_outbox w
                      ON w.lead_id = l.id AND w.event_type = 'lead.created'
                    {where}
                    ORDER BY l.created_at DESC, l.id DESC
                    LIMIT %s OFFSET %s""",
                (*params, page_size, (page - 1) * page_size),
            ).fetchall()
            keys = (
                "id", "full_name", "email", "company", "created_at", "lead_type",
                "urgency", "requires_human_review", "crm_status", "workflow_status",
            )
            return {
                "items": [dict(zip(keys, row, strict=True)) for row in rows],
                "page": page,
                "page_size": page_size,
                "total": total,
            }

    return _run_query(query)


def get_lead_detail(lead_id: UUID) -> dict[str, Any] | None:
    def query():
        with connect() as connection:
            row = connection.execute(
                f"""SELECT l.id, l.full_name, l.email, l.company, l.phone, l.message,
                          l.original_submission, l.created_at,
                          COALESCE(c.lead_type, 'unknown'), COALESCE(c.urgency, 'unknown'),
                          COALESCE(c.intent, 'unknown'), COALESCE(c.summary, ''),
                          COALESCE(c.requires_human_review, TRUE), COALESCE(c.confidence, 0),
                          COALESCE(c.source, 'fallback'), COALESCE(c.model, 'unknown'),
                          c.created_at,
                          COALESCE(s.sync_status, 'held_for_review'), s.hubspot_contact_id,
                          COALESCE(s.attempt_count, 0),
                          s.last_attempt_at, s.next_retry_at, s.error_code,
                          COALESCE(s.created_at, l.created_at), COALESCE(s.updated_at, l.created_at),
                          {WORKFLOW_STATUS_SQL}, COALESCE(w.attempts, 0), w.next_attempt_at, w.last_error,
                          w.locked_until, w.delivered_at
                   FROM leads l
                   LEFT JOIN lead_classifications c ON c.lead_id = l.id
                   LEFT JOIN lead_crm_sync_state s ON s.lead_id = l.id
                   LEFT JOIN workflow_event_outbox w
                     ON w.lead_id = l.id AND w.event_type = 'lead.created'
                   WHERE l.id = %s""",
                (lead_id,),
            ).fetchone()
            if row is None:
                return None
            keys = (
                "id", "full_name", "email", "company", "phone", "message",
                "original_submission", "created_at", "lead_type", "urgency", "intent",
                "summary", "requires_human_review", "confidence", "source", "model",
                "classification_created_at", "crm_status", "hubspot_contact_id",
                "crm_attempt_count", "crm_last_attempt_at", "crm_next_retry_at",
                "crm_error_code", "crm_created_at", "crm_updated_at",
                "workflow_status", "workflow_attempts", "workflow_next_attempt_at",
                "workflow_last_error", "workflow_lease_expires_at", "workflow_delivered_at",
            )
            lead = dict(zip(keys, row, strict=True))
            followups = connection.execute(
                """SELECT id, workflow_key, status, notification_mode,
                          notification_label, created_at
                   FROM lead_follow_up_actions WHERE lead_id = %s ORDER BY created_at""",
                (lead_id,),
            ).fetchall()
            lead["classification"] = {
                "lead_type": lead.pop("lead_type"),
                "urgency": lead.pop("urgency"),
                "intent": lead.pop("intent"),
                "summary": lead.pop("summary"),
                "requires_human_review": lead.pop("requires_human_review"),
                "confidence": lead.pop("confidence"),
                "source": lead.pop("source"),
                "model": lead.pop("model"),
                "created_at": lead.pop("classification_created_at"),
            }
            lead["crm_sync"] = {
                "sync_status": lead.pop("crm_status"),
                "hubspot_contact_id": lead.pop("hubspot_contact_id"),
                "attempt_count": lead.pop("crm_attempt_count"),
                "last_attempt_at": lead.pop("crm_last_attempt_at"),
                "next_retry_at": lead.pop("crm_next_retry_at"),
                "error_code": lead.pop("crm_error_code"),
                "created_at": lead.pop("crm_created_at"),
                "updated_at": lead.pop("crm_updated_at"),
            }
            lead["workflow_delivery"] = {
                "status": lead.pop("workflow_status"),
                "attempts": lead.pop("workflow_attempts"),
                # The outbox stores attempts but not the timestamp of the last attempt.
                "last_attempt_at": None,
                "next_attempt_at": None,
                "last_error": lead.pop("workflow_last_error"),
                "lease_expires_at": lead.pop("workflow_lease_expires_at"),
                "delivered_at": lead.pop("workflow_delivered_at"),
            }
            if lead["workflow_delivery"]["status"] in {"pending", "retrying"}:
                lead["workflow_delivery"]["next_attempt_at"] = lead.pop("workflow_next_attempt_at")
            else:
                lead.pop("workflow_next_attempt_at")
            followup_keys = ("id", "workflow_key", "status", "notification_mode", "notification_label", "created_at")
            lead["follow_up_actions"] = [dict(zip(followup_keys, item, strict=True)) for item in followups]
            return lead

    return _run_query(query)
