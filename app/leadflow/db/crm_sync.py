"""Persistence for the initial per-lead CRM synchronization state."""

from uuid import UUID
from typing import Any

import psycopg

from leadflow.services.crm_eligibility import initial_crm_sync_status


CRM_SYNC_STATUSES = (
    "eligible",
    "held_for_review",
    "synced",
    "retrying",
    "auth_error",
    "failed_permanent",
    "retry_exhausted",
)


def create_initial_crm_sync_state(
    connection: psycopg.Connection,
    lead_id: UUID,
    classification: object,
) -> str:
    """Record eligibility once in the lead creation transaction.

    The primary key and conflict clause make repeated evaluations idempotent;
    in particular, a held lead cannot be automatically promoted by a retry.
    """
    sync_status = initial_crm_sync_status(classification)
    inserted = connection.execute(
        """
        INSERT INTO lead_crm_sync_state (lead_id, sync_status)
        VALUES (%s, %s)
        ON CONFLICT (lead_id) DO NOTHING
        RETURNING sync_status
        """,
        (lead_id, sync_status),
    ).fetchone()
    if inserted is not None:
        return inserted[0]

    existing = connection.execute(
        "SELECT sync_status FROM lead_crm_sync_state WHERE lead_id = %s",
        (lead_id,),
    ).fetchone()
    if existing is None:
        raise RuntimeError("CRM sync state was not found after an insert conflict")
    return existing[0]


def lock_crm_sync_record(
    connection: psycopg.Connection,
    lead_id: UUID,
) -> dict[str, Any] | None:
    """Load lead, classification, and sync state while serializing sync work."""
    row = connection.execute(
        """
        SELECT s.sync_status, s.hubspot_contact_id, s.attempt_count,
               s.next_retry_at, l.full_name, l.email, l.phone, l.company,
               c.lead_type, c.urgency, c.intent, c.summary,
               c.requires_human_review, c.confidence, c.source, c.model
        FROM lead_crm_sync_state AS s
        JOIN leads AS l ON l.id = s.lead_id
        LEFT JOIN lead_classifications AS c ON c.lead_id = l.id
        WHERE s.lead_id = %s
        FOR UPDATE OF s
        """,
        (lead_id,),
    ).fetchone()
    if row is None:
        return None

    keys = (
        "sync_status", "hubspot_contact_id", "attempt_count", "next_retry_at",
        "full_name", "email", "phone", "company", "lead_type", "urgency",
        "intent", "summary", "requires_human_review", "confidence", "source", "model",
    )
    record = dict(zip(keys, row, strict=True))
    classification_keys = (
        "lead_type", "urgency", "intent", "summary", "requires_human_review",
        "confidence", "source", "model",
    )
    record["classification"] = {
        key: record.pop(key) for key in classification_keys
    }
    return record


def update_crm_sync_state(
    connection: psycopg.Connection,
    *,
    lead_id: UUID,
    sync_status: str,
    hubspot_contact_id: str | None,
    attempt_count: int,
    last_attempt_at: Any,
    next_retry_at: Any,
    error_code: str | None,
    updated_at: Any,
) -> None:
    """Persist one outcome using only a safe, constrained error code."""
    connection.execute(
        """
        UPDATE lead_crm_sync_state
        SET sync_status = %s,
            hubspot_contact_id = %s,
            attempt_count = %s,
            last_attempt_at = %s,
            next_retry_at = %s,
            error_code = %s,
            updated_at = %s
        WHERE lead_id = %s
        """,
        (
            sync_status,
            hubspot_contact_id,
            attempt_count,
            last_attempt_at,
            next_retry_at,
            error_code,
            updated_at,
            lead_id,
        ),
    )


def get_crm_sync_state(connection: psycopg.Connection, lead_id: UUID) -> dict[str, Any] | None:
    """Read one lead's persisted CRM sync state without contacting HubSpot."""
    row = connection.execute(
        """
        SELECT s.lead_id, s.sync_status, s.hubspot_contact_id,
               s.attempt_count, s.last_attempt_at, s.next_retry_at,
               s.error_code, s.created_at, s.updated_at
        FROM lead_crm_sync_state AS s
        JOIN leads AS l ON l.id = s.lead_id
        WHERE s.lead_id = %s
        """,
        (lead_id,),
    ).fetchone()
    if row is None:
        return None
    keys = (
        "lead_id", "sync_status", "hubspot_contact_id", "attempt_count",
        "last_attempt_at", "next_retry_at", "error_code", "created_at", "updated_at",
    )
    return dict(zip(keys, row, strict=True))
