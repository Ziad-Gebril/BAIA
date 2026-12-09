"""Authenticated internal API for CRM synchronization and status checks."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from leadflow.api.internal_auth import require_internal_api_key
from leadflow.api.schemas import CrmSyncResponse, CrmSyncStatusResponse
from leadflow.db.connection import DatabaseUnavailableError, connect
from leadflow.db.crm_sync import get_crm_sync_state
from leadflow.services.hubspot_sync import (
    CrmSyncStateNotFoundError,
    sync_lead_to_hubspot,
)

router = APIRouter(
    prefix="/internal/leads/{lead_id}/crm-sync",
    tags=["internal CRM"],
    dependencies=[Depends(require_internal_api_key)],
)


@router.post("", response_model=CrmSyncResponse)
def synchronize_lead_with_crm(lead_id: UUID) -> CrmSyncResponse:
    """Synchronize one eligible lead and return only safe sync metadata."""
    try:
        result = sync_lead_to_hubspot(lead_id)
    except CrmSyncStateNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Lead was not found.",
        ) from error
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error
    return CrmSyncResponse(**result)


@router.get("", response_model=CrmSyncStatusResponse)
def crm_sync_status(lead_id: UUID) -> CrmSyncStatusResponse:
    """Return persisted CRM sync state without making an external request."""
    try:
        with connect() as connection:
            result = get_crm_sync_state(connection, lead_id)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Lead was not found.",
        )
    return CrmSyncStatusResponse(**result)
