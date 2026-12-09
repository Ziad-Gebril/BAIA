"""Request and response models for lead intake."""

from datetime import datetime
from uuid import UUID

from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, TypeAdapter, field_validator

from leadflow.services.classification import ClassificationResult

_email_adapter = TypeAdapter(EmailStr)


class LeadCreate(BaseModel):
    """Validated input accepted by the lead intake endpoint."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=320)
    company: str | None = Field(default=None, max_length=200)
    phone: str | None = Field(default=None, max_length=50)
    message: str | None = Field(default=None, max_length=5000)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("full_name must contain non-whitespace characters")
        return value

    @field_validator("email", mode="before")
    @classmethod
    def validate_email(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        try:
            _email_adapter.validate_python(value.strip())
        except ValueError as error:
            raise ValueError("email must be a valid email address") from error
        return value

    @property
    def normalized_email(self) -> str:
        """Return the canonical email used for deduplication and lookup."""
        return str(_email_adapter.validate_python(self.email.strip())).lower()


class LeadResponse(BaseModel):
    """Lead data returned after successful intake."""

    id: UUID
    full_name: str
    email: EmailStr
    company: str | None
    phone: str | None
    message: str | None
    created_at: datetime
    classification: ClassificationResult


class FollowUpCreate(BaseModel):
    """Workflow result recorded without contacting a real notification service."""

    model_config = ConfigDict(extra="forbid")

    workflow_key: Literal["workflow_001_new_lead_processing"]
    status: Literal["queued", "pending_human_review"]
    notification_mode: Literal["mock"]
    notification_label: Literal["normal", "human_review"]


class FollowUpResponse(BaseModel):
    id: UUID
    lead_id: UUID
    workflow_key: str
    status: Literal["queued", "pending_human_review"]
    notification_mode: Literal["mock"]
    notification_label: Literal["normal", "human_review"]
    created_at: datetime
    created: bool


class WorkflowDeliveryResponse(BaseModel):
    lead_id: UUID
    status: Literal["pending", "dispatching", "delivered"]
    attempts: int
    next_attempt_at: datetime | None
    last_error: str | None
    delivered_at: datetime | None


CrmSyncStatus = Literal[
    "eligible",
    "held_for_review",
    "synced",
    "retrying",
    "auth_error",
    "failed_permanent",
    "retry_exhausted",
]


class CrmSyncResponse(BaseModel):
    """Safe result for an internal CRM sync request."""

    lead_id: UUID
    sync_status: CrmSyncStatus
    hubspot_contact_id: str | None
    attempt_count: int
    next_retry_at: datetime | None
    error_code: str | None


class CrmSyncStatusResponse(CrmSyncResponse):
    """Persisted CRM state, including attempt timestamps."""

    last_attempt_at: datetime | None
    created_at: datetime
    updated_at: datetime
