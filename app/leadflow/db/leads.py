"""Persistence operations for leads."""

from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg.types.json import Jsonb

from leadflow.db.connection import (
    DatabaseUnavailableError,
    connect,
    is_database_unavailable,
)
from leadflow.db.crm_sync import create_initial_crm_sync_state
from leadflow.db.workflows import enqueue_lead_created_event


class DuplicateLeadError(Exception):
    """Raised when a lead with the same normalized email already exists."""


def lead_exists_by_email(normalized_email: str) -> bool:
    """Check for an existing normalized email before an expensive AI call."""
    try:
        with connect() as connection:
            row = connection.execute(
                "SELECT EXISTS (SELECT 1 FROM leads WHERE lower(email) = %s)",
                (normalized_email,),
            ).fetchone()
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise
    return bool(row[0])


def create_lead(
    full_name: str,
    email: str,
    company: str | None,
    phone: str | None,
    message: str | None,
    original_submission: dict[str, Any],
    classification: dict[str, Any],
) -> dict[str, Any]:
    """Persist the original submission and classification atomically."""
    columns = (
        "id", "full_name", "email", "company", "phone", "message", "created_at"
    )
    try:
        with connect() as connection:
            row = connection.execute(
                """
                INSERT INTO leads (
                    id, full_name, email, company, phone, message, original_submission
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id, full_name, email, company, phone, message, created_at
                """,
                (
                    uuid4(),
                    full_name,
                    email,
                    company,
                    phone,
                    message,
                    Jsonb(original_submission),
                ),
            ).fetchone()

            connection.execute(
                """
                INSERT INTO lead_classifications (
                    lead_id, lead_type, urgency, intent, summary,
                    requires_human_review, confidence, source, model
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    row[0],
                    classification["lead_type"],
                    classification["urgency"],
                    classification["intent"],
                    classification["summary"],
                    classification["requires_human_review"],
                    classification["confidence"],
                    classification["source"],
                    classification["model"],
                ),
            )
            enqueue_lead_created_event(connection, row[0])
            create_initial_crm_sync_state(connection, row[0], classification)
    except psycopg.errors.UniqueViolation as error:
        if error.diag.constraint_name in {
            "leads_email_unique",
            "leads_email_normalized_unique",
        }:
            raise DuplicateLeadError from error
        raise
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise

    result = dict(zip(columns, row, strict=True))
    result["classification"] = classification
    return result


def get_lead(lead_id: UUID) -> dict[str, Any] | None:
    """Return the stored lead and its separate classification by UUID."""
    try:
        with connect() as connection:
            row = connection.execute(
                """
                SELECT l.id, l.full_name, l.email, l.company, l.phone, l.message,
                       l.created_at, c.lead_type, c.urgency, c.intent, c.summary,
                       c.requires_human_review, c.confidence, c.source, c.model
                FROM leads AS l
                JOIN lead_classifications AS c ON c.lead_id = l.id
                WHERE l.id = %s
                """,
                (lead_id,),
            ).fetchone()
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise

    if row is None:
        return None
    keys = (
        "id", "full_name", "email", "company", "phone", "message", "created_at",
        "lead_type", "urgency", "intent", "summary", "requires_human_review",
        "confidence", "source", "model",
    )
    result = dict(zip(keys, row, strict=True))
    result["classification"] = {
        key: result.pop(key)
        for key in ("lead_type", "urgency", "intent", "summary", "requires_human_review", "confidence", "source", "model")
    }
    return result


def get_workflow_lead(lead_id: UUID) -> dict[str, Any] | None:
    """Return only the identity and classification fields required by Workflow 001."""
    try:
        with connect() as connection:
            row = connection.execute(
                """
                SELECT l.id, c.lead_type, c.urgency, c.intent,
                       c.requires_human_review, c.confidence
                FROM leads AS l
                JOIN lead_classifications AS c ON c.lead_id = l.id
                WHERE l.id = %s
                """,
                (lead_id,),
            ).fetchone()
    except psycopg.Error as error:
        if is_database_unavailable(error):
            raise DatabaseUnavailableError from error
        raise

    if row is None:
        return None
    keys = ("id", "lead_type", "urgency", "intent", "requires_human_review", "confidence")
    return dict(zip(keys, row, strict=True))
