"""Lead intake application service."""

from typing import Any

from leadflow.api.schemas import LeadCreate
from leadflow.services.classification import classify_message
from leadflow.db.leads import (
    DuplicateLeadError,
    create_lead as persist_lead,
    lead_exists_by_email,
)
from leadflow.services.intake_protection import ClassificationGate


classification_gate = ClassificationGate(capacity=3)


def accept_lead(lead: LeadCreate) -> dict[str, Any]:
    """Reject existing emails, classify within capacity, and persist atomically.

    The pre-check avoids most repeat provider charges. The unique database
    constraint remains authoritative for concurrent submissions.
    """
    normalized_email = lead.normalized_email
    if lead_exists_by_email(normalized_email):
        raise DuplicateLeadError

    classification = classification_gate.run(classify_message, lead.message)
    return persist_lead(
        full_name=lead.full_name,
        email=normalized_email,
        company=lead.company,
        phone=lead.phone,
        message=lead.message,
        original_submission=lead.model_dump(mode="json", exclude_unset=True),
        classification=classification.model_dump(mode="json"),
    )
