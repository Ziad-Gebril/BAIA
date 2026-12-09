"""Classification policy and uncertainty handling."""

from typing import Literal, get_args

from openai import OpenAIError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from leadflow.integrations.openai_classifier import LeadType, classify_with_openai

REVIEW_CONFIDENCE_THRESHOLD = 0.7
ALLOWED_LEAD_TYPES = frozenset(get_args(LeadType))


class ClassificationResult(BaseModel):
    """Persisted and API-facing classification result."""

    model_config = ConfigDict(extra="forbid")

    lead_type: LeadType
    urgency: Literal["low", "medium", "high", "unknown"]
    intent: Literal[
        "service_request",
        "quote_request",
        "product_inquiry",
        "complaint",
        "information_request",
        "other",
        "unknown",
    ]
    summary: str
    requires_human_review: bool
    confidence: float = Field(ge=0, le=1)
    source: Literal["openai", "fallback"]
    model: str


def _fallback(summary: str) -> ClassificationResult:
    return ClassificationResult(
        lead_type="unknown",
        urgency="unknown",
        intent="unknown",
        summary=summary,
        requires_human_review=True,
        confidence=0.0,
        source="fallback",
        model="not_available",
    )


def classify_message(message: str | None) -> ClassificationResult:
    """Classify a lead message, routing uncertain or unavailable cases to review."""
    if not message or not message.strip():
        return _fallback("No customer message was provided; human review is required.")

    try:
        model_result = classify_with_openai(message)
    except (OpenAIError, ValidationError):
        return _fallback(
            "Automated classification was unavailable; review the original message."
        )

    if model_result is None:
        return _fallback(
            "Automated classification was unavailable; review the original message."
        )

    fields, model = model_result
    if fields.lead_type not in ALLOWED_LEAD_TYPES:
        return _fallback(
            "Automated classification used an unsupported category; human review is required."
        )

    needs_review = (
        fields.requires_human_review
        or fields.confidence < REVIEW_CONFIDENCE_THRESHOLD
        or fields.lead_type == "unknown"
        or fields.urgency in {"high", "unknown"}
        or fields.intent in {"other", "unknown"}
    )
    result = fields.model_dump()
    result["requires_human_review"] = needs_review
    return ClassificationResult(**result, source="openai", model=model)
