"""Lead intake application service."""

from typing import Any

from leadflow.api.schemas import LeadCreate
from leadflow.services.classification import classify_message
from leadflow.db.leads import create_lead as persist_lead


def accept_lead(lead: LeadCreate) -> dict[str, Any]:
    """Classify a validated message and persist both results atomically."""
    classification = classify_message(lead.message)
    return persist_lead(
        full_name=lead.full_name,
        email=lead.normalized_email,
        company=lead.company,
        phone=lead.phone,
        message=lead.message,
        original_submission=lead.model_dump(mode="json", exclude_unset=True),
        classification=classification.model_dump(mode="json"),
    )
