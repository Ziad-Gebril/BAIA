"""Narrow internal API used by the new-lead workflow."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status

from leadflow.api.auth_dependencies import require_workflow_api_key
from leadflow.api.schemas import WorkflowLeadResponse
from leadflow.db.connection import DatabaseUnavailableError
from leadflow.db.leads import get_workflow_lead

router = APIRouter(
    prefix="/internal/workflow/leads",
    tags=["internal workflow"],
    dependencies=[Depends(require_workflow_api_key)],
)


@router.get("/{lead_id}", response_model=WorkflowLeadResponse)
def workflow_lead(lead_id: UUID) -> WorkflowLeadResponse:
    """Return only fields needed to route and record a Workflow 001 follow-up."""
    try:
        result = get_workflow_lead(lead_id)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Lead was not found.")
    return WorkflowLeadResponse(**result)
