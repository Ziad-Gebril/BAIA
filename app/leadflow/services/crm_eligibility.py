"""Conservative eligibility policy for automatic CRM synchronization."""

from collections.abc import Mapping
from typing import Literal

from pydantic import ValidationError

from leadflow.services.classification import (
    ALLOWED_LEAD_TYPES,
    ClassificationResult,
    REVIEW_CONFIDENCE_THRESHOLD,
)

CrmSyncStatus = Literal["eligible", "held_for_review"]
CRM_SYNCABLE_LEAD_TYPES = ALLOWED_LEAD_TYPES - {"unknown"}


def initial_crm_sync_status(classification: object) -> CrmSyncStatus:
    """Return a safe initial status; malformed or uncertain data is held.

    This evaluates the already-stored classification. It does not classify leads
    or change the existing classification policy.
    """
    if isinstance(classification, ClassificationResult):
        values = classification.model_dump()
    elif isinstance(classification, Mapping):
        values = classification
    else:
        return "held_for_review"

    confidence = values.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        return "held_for_review"
    if not 0 <= confidence <= 1:
        return "held_for_review"
    if type(values.get("requires_human_review")) is not bool:
        return "held_for_review"

    try:
        result = ClassificationResult.model_validate(values)
    except (TypeError, ValueError, ValidationError):
        return "held_for_review"

    eligible = (
        result.requires_human_review is False
        and result.confidence >= REVIEW_CONFIDENCE_THRESHOLD
        and result.lead_type in CRM_SYNCABLE_LEAD_TYPES
        and result.urgency in {"low", "medium"}
    )
    return "eligible" if eligible else "held_for_review"
