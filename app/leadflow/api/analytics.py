"""Read-only historical lead and current-state CRM analytics API."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status

from leadflow.api.auth_dependencies import require_dashboard_access
from leadflow.api.schemas import CrmPerformanceResponse, LeadTrendsResponse
from leadflow.db import analytics as analytics_db
from leadflow.db.connection import DatabaseUnavailableError

router = APIRouter(
    prefix="/analytics",
    tags=["analytics"],
    dependencies=[Depends(require_dashboard_access)],
)


@router.get("/lead-trends", response_model=LeadTrendsResponse)
def lead_trends(
    range_name: Literal["7d", "30d", "90d", "all"] = Query(default="30d", alias="range"),
) -> LeadTrendsResponse:
    try:
        return LeadTrendsResponse(**analytics_db.get_lead_trends(range_name))
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Analytics data is temporarily unavailable.",
        ) from error


@router.get("/crm-performance", response_model=CrmPerformanceResponse)
def crm_performance() -> CrmPerformanceResponse:
    try:
        return CrmPerformanceResponse(**analytics_db.get_crm_performance())
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Analytics data is temporarily unavailable.",
        ) from error
