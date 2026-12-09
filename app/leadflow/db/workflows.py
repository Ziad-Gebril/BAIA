"""Persistence operations for lead workflow delivery and follow-up actions."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Jsonb

from leadflow.db.connection import connect


class LeadNotFoundError(Exception):
    """Raised when a workflow references a lead that does not exist."""


class FollowUpRouteConflictError(Exception):
    """Raised when the requested follow-up status disagrees with lead policy."""


def enqueue_lead_created_event(connection: psycopg.Connection, lead_id: UUID) -> None:
    """Add one durable event to the outbox in the lead creation transaction."""
    event_id = uuid4()
    connection.execute(
        """
        INSERT INTO workflow_event_outbox (id, lead_id, event_type, event_payload)
        VALUES (%s, %s, 'lead.created', %s)
        """,
        (
            event_id,
            lead_id,
            Jsonb(
                {
                    "event_id": str(event_id),
                    "event_type": "lead.created",
                    "lead_id": str(lead_id),
                }
            ),
        ),
    )


def claim_workflow_events(limit: int = 10) -> list[dict[str, Any]]:
    """Lease pending events; expired leases are reclaimed after process crashes."""
    with connect() as connection:
        rows = connection.execute(
            """
            WITH candidates AS (
                SELECT id
                FROM workflow_event_outbox
                WHERE (status = 'pending' AND next_attempt_at <= now())
                   OR (status = 'dispatching' AND locked_until <= now())
                ORDER BY created_at
                LIMIT %s
                FOR UPDATE SKIP LOCKED
            )
            UPDATE workflow_event_outbox AS events
            SET status = 'dispatching',
                attempts = events.attempts + 1,
                locked_until = now() + interval '60 seconds'
            FROM candidates
            WHERE events.id = candidates.id
            RETURNING events.id, events.event_payload, events.attempts
            """,
            (limit,),
        ).fetchall()
    return [
        {"id": row[0], "event_payload": row[1], "attempts": row[2]}
        for row in rows
    ]


def mark_workflow_event_delivered(event_id: UUID) -> None:
    with connect() as connection:
        connection.execute(
            """
            UPDATE workflow_event_outbox
            SET status = 'delivered', delivered_at = now(), locked_until = NULL,
                last_error = NULL
            WHERE id = %s
            """,
            (event_id,),
        )


def mark_workflow_event_failed(event_id: UUID, attempts: int, error_code: str) -> None:
    """Schedule a bounded exponential retry and retain a safe diagnostic code."""
    delay_seconds = min(5 * (2 ** min(max(attempts - 1, 0), 10)), 3600)
    with connect() as connection:
        connection.execute(
            """
            UPDATE workflow_event_outbox
            SET status = 'pending', locked_until = NULL, last_error = %s,
                next_attempt_at = now() + (%s * interval '1 second')
            WHERE id = %s
            """,
            (error_code, delay_seconds, event_id),
        )


def get_workflow_delivery(lead_id: UUID) -> dict[str, Any] | None:
    with connect() as connection:
        row = connection.execute(
            """
            SELECT lead_id, status, attempts, next_attempt_at, last_error, delivered_at
            FROM workflow_event_outbox
            WHERE lead_id = %s AND event_type = 'lead.created'
            """,
            (lead_id,),
        ).fetchone()
    if row is None:
        return None
    return dict(
        zip(
            ("lead_id", "status", "attempts", "next_attempt_at", "last_error", "delivered_at"),
            row,
            strict=True,
        )
    )


def create_follow_up_action(
    lead_id: UUID,
    workflow_key: str,
    status: str,
    notification_mode: str,
    notification_label: str,
) -> dict[str, Any]:
    """Record one idempotent follow-up, enforcing review routing in the API."""
    action_id = uuid4()
    with connect() as connection:
        lead = connection.execute(
            """
            SELECT c.requires_human_review
            FROM leads AS l
            JOIN lead_classifications AS c ON c.lead_id = l.id
            WHERE l.id = %s
            """,
            (lead_id,),
        ).fetchone()
        if lead is None:
            raise LeadNotFoundError

        requires_review = lead[0]
        expected_status = "pending_human_review" if requires_review else "queued"
        expected_label = "human_review" if requires_review else "normal"
        if status != expected_status or notification_label != expected_label:
            raise FollowUpRouteConflictError

        inserted = connection.execute(
            """
            INSERT INTO lead_follow_up_actions (
                id, lead_id, workflow_key, status, notification_mode, notification_label
            )
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (lead_id, workflow_key) DO NOTHING
            RETURNING id, lead_id, workflow_key, status,
                      notification_mode, notification_label, created_at
            """,
            (
                action_id,
                lead_id,
                workflow_key,
                status,
                notification_mode,
                notification_label,
            ),
        ).fetchone()
        created = inserted is not None
        row = inserted or connection.execute(
            """
            SELECT id, lead_id, workflow_key, status,
                   notification_mode, notification_label, created_at
            FROM lead_follow_up_actions
            WHERE lead_id = %s AND workflow_key = %s
            """,
            (lead_id, workflow_key),
        ).fetchone()

    result = dict(
        zip(
            ("id", "lead_id", "workflow_key", "status", "notification_mode", "notification_label", "created_at"),
            row,
            strict=True,
        )
    )
    result["created"] = created
    return result


def get_follow_up_actions(lead_id: UUID) -> list[dict[str, Any]]:
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, lead_id, workflow_key, status,
                   notification_mode, notification_label, created_at
            FROM lead_follow_up_actions
            WHERE lead_id = %s
            ORDER BY created_at
            """,
            (lead_id,),
        ).fetchall()
    keys = ("id", "lead_id", "workflow_key", "status", "notification_mode", "notification_label", "created_at")
    return [dict(zip(keys, row, strict=True)) for row in rows]
