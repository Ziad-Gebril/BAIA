"""Read-only API for the locally hosted LeadFlow dashboard."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status

from leadflow.api.schemas import (
    DashboardLeadDetail,
    DashboardLeadListResponse,
    DashboardOverviewResponse,
)
from leadflow.db import dashboard as dashboard_db
from leadflow.db.connection import DatabaseUnavailableError


def require_dashboard_access() -> None:
    """Single access-control boundary for dashboard routes.

    Version 1 relies on the API's loopback-only host binding. Replace this
    dependency with the deployment's authenticated principal check before
    exposing dashboard routes beyond the local development machine.
    """


router = APIRouter(
    prefix="/dashboard",
    tags=["dashboard"],
    dependencies=[Depends(require_dashboard_access)],
)


@router.get("/overview", response_model=DashboardOverviewResponse)
def dashboard_overview() -> DashboardOverviewResponse:
    try:
        return DashboardOverviewResponse(**dashboard_db.get_overview())
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dashboard data is temporarily unavailable.",
        ) from error


@router.get("/leads", response_model=DashboardLeadListResponse)
def dashboard_leads(
    q: str | None = Query(default=None, max_length=200),
    lead_type: str | None = Query(default=None, pattern="^(repair|installation|replacement|maintenance|quote|other|unknown)$"),
    urgency: str | None = Query(default=None, pattern="^(low|medium|high|unknown)$"),
    requires_human_review: bool | None = None,
    crm_status: str | None = Query(default=None, pattern="^(eligible|held_for_review|synced|retrying|auth_error|failed_permanent|retry_exhausted)$"),
    workflow_status: str | None = Query(default=None, pattern="^(pending|dispatching|delivered|not_enqueued)$"),
    page: int = Query(default=1, ge=1, le=1_000_000),
    page_size: int = Query(default=25, ge=1, le=100),
) -> DashboardLeadListResponse:
    try:
        result = dashboard_db.list_leads(
            search=q.strip() if q and q.strip() else None,
            lead_type=lead_type,
            urgency=urgency,
            requires_human_review=requires_human_review,
            crm_status=crm_status,
            workflow_status=workflow_status,
            page=page,
            page_size=page_size,
        )
        return DashboardLeadListResponse(**result)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dashboard data is temporarily unavailable.",
        ) from error


@router.get("/leads/{lead_id}", response_model=DashboardLeadDetail)
def dashboard_lead_detail(lead_id: UUID) -> DashboardLeadDetail:
    try:
        result = dashboard_db.get_lead_detail(lead_id)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Dashboard data is temporarily unavailable.",
        ) from error
    if result is None:
        raise HTTPException(status_code=404, detail="Lead was not found.")
    return DashboardLeadDetail(**result)
