"""Lead intake endpoint."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

from leadflow.api.auth_dependencies import (
    AuthPrincipal,
    WorkflowPrincipal,
    require_dashboard_access,
    require_user_or_workflow,
    require_user_or_workflow_csrf,
    validate_session_csrf,
)
from leadflow.api.schemas import (
    FollowUpCreate,
    FollowUpResponse,
    LeadCreate,
    LeadResponse,
    WorkflowDeliveryResponse,
)
from leadflow.db.connection import DatabaseUnavailableError
from leadflow.db.leads import DuplicateLeadError
from leadflow.db.leads import get_lead
from leadflow.services.intake_protection import ClassificationCapacityExceeded
from leadflow.db.workflows import (
    FollowUpRouteConflictError,
    LeadNotFoundError,
    create_follow_up_action,
    get_workflow_delivery,
)
from leadflow.services.intake import accept_lead

router = APIRouter(prefix="/leads", tags=["leads"])


@router.post("", response_model=LeadResponse, status_code=status.HTTP_201_CREATED)
def submit_lead(lead: LeadCreate) -> LeadResponse:
    """Validate and store a lead, rejecting repeat normalized email addresses."""
    try:
        return LeadResponse(**accept_lead(lead))
    except DuplicateLeadError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A lead with this email address already exists.",
        ) from error
    except ClassificationCapacityExceeded as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead classification is temporarily at capacity. Please retry shortly.",
            headers={"Retry-After": "2"},
        ) from error
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error


@router.get(
    "/{lead_id}",
    response_model=LeadResponse,
    dependencies=[Depends(require_user_or_workflow)],
)
def retrieve_lead(lead_id: UUID) -> LeadResponse:
    """Fetch stored lead fields and its separate classification by UUID."""
    try:
        lead = get_lead(lead_id)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error
    if lead is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Lead was not found.",
        )
    return LeadResponse(**lead)


@router.post(
    "/{lead_id}/follow-ups",
    response_model=FollowUpResponse,
    status_code=status.HTTP_201_CREATED,
)
def record_follow_up(
    lead_id: UUID,
    follow_up: FollowUpCreate,
    response: Response,
    request: Request,
    principal: AuthPrincipal | WorkflowPrincipal = Depends(require_user_or_workflow_csrf),
) -> FollowUpResponse:
    """Record one mock follow-up and enforce the human-review branch server-side."""
    if isinstance(principal, AuthPrincipal):
        validate_session_csrf(request, principal)
    try:
        result = create_follow_up_action(
            lead_id=lead_id,
            workflow_key=follow_up.workflow_key,
            status=follow_up.status,
            notification_mode=follow_up.notification_mode,
            notification_label=follow_up.notification_label,
        )
    except LeadNotFoundError as error:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Lead was not found.",
        ) from error
    except FollowUpRouteConflictError as error:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Follow-up route does not match the stored review policy.",
        ) from error
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error

    if not result["created"]:
        response.status_code = status.HTTP_200_OK
    return FollowUpResponse(**result)


@router.get(
    "/{lead_id}/workflow-delivery",
    response_model=WorkflowDeliveryResponse,
    dependencies=[Depends(require_dashboard_access)],
)
def workflow_delivery_status(lead_id: UUID) -> WorkflowDeliveryResponse:
    """Expose durable webhook delivery state and a safe error code for operators."""
    try:
        delivery = get_workflow_delivery(lead_id)
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Lead storage is temporarily unavailable.",
        ) from error
    if delivery is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Workflow delivery record was not found.",
        )
    return WorkflowDeliveryResponse(**delivery)
