"""Retry-safe, eligibility-gated HubSpot contact synchronization."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from leadflow.db.connection import connect
from leadflow.db.crm_sync import lock_crm_sync_record, update_crm_sync_state
from leadflow.integrations.hubspot import (
    HubSpotClient,
    HubSpotContact,
    HubSpotContactConflict,
    HubSpotContactNotFound,
    HubSpotError,
)
from leadflow.services.crm_eligibility import initial_crm_sync_status

MAX_HUBSPOT_ATTEMPTS = 8
BASE_RETRY_DELAY_SECONDS = 30
MAX_EXPONENTIAL_DELAY_SECONDS = 3600
TERMINAL_STATUSES = {"auth_error", "failed_permanent", "retry_exhausted"}


class CrmSyncStateNotFoundError(Exception):
    """Raised when a lead has no CRM sync state row."""


def map_contact_properties(lead: dict[str, Any]) -> dict[str, str]:
    """Map only non-empty LeadFlow-owned values to standard contact properties."""
    email = _nonempty(lead.get("email"))
    if email is None:
        raise ValueError("A normalized email is required for HubSpot contacts")

    name_parts = _nonempty(lead.get("full_name"))
    words = name_parts.split() if name_parts else []
    properties = {"email": email.lower()}
    if words:
        properties["firstname"] = words[0]
    if len(words) > 1:
        properties["lastname"] = " ".join(words[1:])
    for source, destination in (("phone", "phone"), ("company", "company")):
        value = _nonempty(lead.get(source))
        if value is not None:
            properties[destination] = value
    return properties


def _nonempty(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def _find_update_or_create(
    client: HubSpotClient,
    email: str,
    properties: dict[str, str],
    stored_contact_id: str | None,
) -> HubSpotContact:
    if stored_contact_id:
        try:
            return client.update_contact(stored_contact_id, properties)
        except HubSpotContactNotFound:
            # A stale local ID is reconciled by the unique email identifier.
            pass

    existing = client.find_contact_by_email(email)
    if existing is not None:
        return client.update_contact(existing.id, properties)

    try:
        return client.create_contact(properties)
    except HubSpotContactConflict:
        # Another caller may have created the contact between lookup and create.
        existing = client.find_contact_by_email(email)
        if existing is None:
            raise
        return client.update_contact(existing.id, properties)


def _retry_delay(attempt: int, retry_after_seconds: float | None) -> timedelta:
    exponential = min(
        BASE_RETRY_DELAY_SECONDS * (2 ** min(max(attempt - 1, 0), 10)),
        MAX_EXPONENTIAL_DELAY_SECONDS,
    )
    delay = max(float(exponential), retry_after_seconds or 0.0)
    return timedelta(seconds=delay)


def _result(lead_id: UUID, state: dict[str, Any]) -> dict[str, Any]:
    return {
        "lead_id": lead_id,
        "sync_status": state["sync_status"],
        "hubspot_contact_id": state.get("hubspot_contact_id"),
        "attempt_count": state["attempt_count"],
        "last_attempt_at": state.get("last_attempt_at"),
        "next_retry_at": state.get("next_retry_at"),
        "error_code": state.get("error_code"),
    }


def sync_lead_to_hubspot(
    lead_id: UUID,
    *,
    client: HubSpotClient | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Synchronize one eligible lead, locking its state through the remote call.

    A per-row PostgreSQL lock serializes duplicate and concurrent invocations.
    The HubSpot request is idempotently reconciled by contact ID or normalized
    email, so a successful remote create followed by a failed local commit can
    be safely retried.
    """
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)

    with connect() as connection:
        state = lock_crm_sync_record(connection, lead_id)
        if state is None:
            raise CrmSyncStateNotFoundError

        if state["sync_status"] == "held_for_review":
            return _result(lead_id, state)

        if initial_crm_sync_status(state.get("classification")) != "eligible":
            state.update(
                sync_status="held_for_review",
                error_code="eligibility_changed",
                next_retry_at=None,
            )
            _save_state(connection, lead_id, state, current_time)
            return _result(lead_id, state)

        if state["sync_status"] in TERMINAL_STATUSES:
            return _result(lead_id, state)

        if (
            state["sync_status"] == "retrying"
            and state.get("next_retry_at") is not None
            and state["next_retry_at"] > current_time
        ):
            return _result(lead_id, state)

        if (
            state["sync_status"] == "retrying"
            and state["attempt_count"] >= MAX_HUBSPOT_ATTEMPTS
        ):
            state.update(
                sync_status="retry_exhausted",
                error_code=state.get("error_code") or "retry_limit_exceeded",
                next_retry_at=None,
            )
            _save_state(connection, lead_id, state, current_time)
            return _result(lead_id, state)

        attempt = state["attempt_count"] + 1
        try:
            active_client = client or HubSpotClient()
            properties = map_contact_properties(state)
            contact = _find_update_or_create(
                active_client,
                properties["email"],
                properties,
                state.get("hubspot_contact_id"),
            )
        except ValueError:
            error = HubSpotError("lead_contact_data_invalid", retryable=False)
            status = "failed_permanent"
            next_retry_at = None
            state.update(
                sync_status=status,
                attempt_count=attempt,
                last_attempt_at=current_time,
                next_retry_at=next_retry_at,
                error_code=error.code,
            )
            _save_state(connection, lead_id, state, current_time)
            return _result(lead_id, state)
        except HubSpotError as error:
            if error.retryable and attempt >= MAX_HUBSPOT_ATTEMPTS:
                status = "retry_exhausted"
                next_retry_at = None
            elif error.retryable:
                status = "retrying"
                next_retry_at = current_time + _retry_delay(
                    attempt, error.retry_after_seconds
                )
            elif error.code == "hubspot_auth_error" or error.code == "hubspot_credentials_missing":
                status = "auth_error"
                next_retry_at = None
            else:
                status = "failed_permanent"
                next_retry_at = None
            state.update(
                sync_status=status,
                attempt_count=attempt,
                last_attempt_at=current_time,
                next_retry_at=next_retry_at,
                error_code=error.code,
            )
            _save_state(connection, lead_id, state, current_time)
            return _result(lead_id, state)

        state.update(
            sync_status="synced",
            hubspot_contact_id=contact.id,
            attempt_count=attempt,
            last_attempt_at=current_time,
            next_retry_at=None,
            error_code=None,
        )
        _save_state(connection, lead_id, state, current_time)
        return _result(lead_id, state)


def _save_state(
    connection: Any,
    lead_id: UUID,
    state: dict[str, Any],
    updated_at: datetime,
) -> None:
    update_crm_sync_state(
        connection,
        lead_id=lead_id,
        sync_status=state["sync_status"],
        hubspot_contact_id=state.get("hubspot_contact_id"),
        attempt_count=state["attempt_count"],
        last_attempt_at=state.get("last_attempt_at"),
        next_retry_at=state.get("next_retry_at"),
        error_code=state.get("error_code"),
        updated_at=updated_at,
    )
