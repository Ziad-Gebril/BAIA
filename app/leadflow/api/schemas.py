"""Request and response models for lead intake."""

from datetime import date, datetime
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


class WorkflowLeadResponse(BaseModel):
    """Minimal lead routing data returned exclusively to Workflow 001."""

    id: UUID
    lead_type: Literal["repair", "installation", "replacement", "maintenance", "quote", "other", "unknown"]
    urgency: Literal["low", "medium", "high", "unknown"]
    intent: Literal[
        "service_request", "quote_request", "product_inquiry", "complaint",
        "information_request", "other", "unknown",
    ]
    requires_human_review: bool
    confidence: float = Field(ge=0, le=1)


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


class DashboardCount(BaseModel):
    status: str
    count: int


class DashboardOverviewResponse(BaseModel):
    total_leads: int
    human_review_leads: int
    crm_sync: list[DashboardCount]
    workflow_delivery: list[DashboardCount]
    lead_types: list[DashboardCount]
    urgency: list[DashboardCount]


class DashboardLeadRow(BaseModel):
    id: UUID
    full_name: str
    email: EmailStr
    company: str | None
    created_at: datetime
    lead_type: str
    urgency: str
    requires_human_review: bool
    crm_status: CrmSyncStatus
    workflow_status: Literal[
        "pending", "retrying", "dispatching", "lease_expired", "delivered", "not_enqueued"
    ]


class DashboardLeadListResponse(BaseModel):
    items: list[DashboardLeadRow]
    page: int
    page_size: int
    total: int


class DashboardClassification(BaseModel):
    lead_type: str
    urgency: str
    intent: str
    summary: str
    requires_human_review: bool
    confidence: float
    source: str
    model: str
    created_at: datetime | None


class DashboardCrmState(BaseModel):
    sync_status: CrmSyncStatus
    hubspot_contact_id: str | None
    attempt_count: int
    last_attempt_at: datetime | None
    next_retry_at: datetime | None
    error_code: str | None
    created_at: datetime
    updated_at: datetime


class DashboardWorkflowState(BaseModel):
    status: Literal[
        "pending", "retrying", "dispatching", "lease_expired", "delivered", "not_enqueued"
    ]
    attempts: int
    last_attempt_at: datetime | None
    next_attempt_at: datetime | None
    last_error: str | None
    lease_expires_at: datetime | None
    delivered_at: datetime | None


class DashboardFollowUp(BaseModel):
    id: UUID
    workflow_key: str
    status: Literal["queued", "pending_human_review"]
    notification_mode: Literal["mock"]
    notification_label: Literal["normal", "human_review"]
    created_at: datetime


class DashboardLeadDetail(BaseModel):
    id: UUID
    full_name: str
    email: EmailStr
    company: str | None
    phone: str | None
    message: str | None
    original_submission: dict[str, object]
    created_at: datetime
    classification: DashboardClassification
    crm_sync: DashboardCrmState
    workflow_delivery: DashboardWorkflowState
    follow_up_actions: list[DashboardFollowUp]


AnalyticsRange = Literal["7d", "30d", "90d", "all"]
AnalyticsGranularity = Literal["day", "week", "month"]


class AnalyticsLeadBucket(BaseModel):
    bucket_start: date
    total: int
    lead_types: dict[str, int]
    urgency: dict[str, int]


class LeadTrendsResponse(BaseModel):
    range: AnalyticsRange
    granularity: AnalyticsGranularity
    timezone: Literal["UTC"]
    current_start: date | None
    current_end_exclusive: date | None
    current_leads: int
    previous_leads: int
    lead_count_change: int
    percentage_change: float | None
    series: list[AnalyticsLeadBucket]


class CrmAnalyticsStatusCount(BaseModel):
    status: CrmSyncStatus
    count: int


class CrmPerformanceResponse(BaseModel):
    metric_scope: Literal["current_state"]
    snapshot_at: datetime
    status_distribution: list[CrmAnalyticsStatusCount]
    synced_leads: int
    attempted_eligible_leads: int
    success_rate_percent: float | None
    total_attempts: int
    average_attempts_per_attempted_lead: float | None
    maximum_attempts_for_a_lead: int
    most_recent_attempt_at: datetime | None
