"""Browser-session and administrator dependencies for protected API routes."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hmac

from fastapi import Depends, Header, HTTPException, Request, status

from leadflow.db import auth as auth_db
from leadflow.services.auth import (
    AuthSettings,
    load_auth_settings,
    session_csrf_token,
    session_token_hash,
)


@dataclass(frozen=True)
class AuthPrincipal:
    user: dict[str, object]
    session_token: str
    auth_kind: str = "session"


@dataclass(frozen=True)
class WorkflowPrincipal:
    auth_kind: str = "workflow"


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication is required.",
        headers={"WWW-Authenticate": "Session"},
    )


def require_session(request: Request) -> AuthPrincipal:
    settings = load_auth_settings()
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise unauthorized()
    now = datetime.now(timezone.utc)
    user = auth_db.get_session(
        session_token_hash(token),
        now=now,
        idle_cutoff=now - timedelta(seconds=settings.idle_seconds),
    )
    if user is None:
        raise unauthorized()
    return AuthPrincipal(user=user, session_token=token)


def require_dashboard_access(
    principal: AuthPrincipal = Depends(require_session),
) -> AuthPrincipal:
    if principal.user["must_change_password"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Change the temporary password before using the dashboard.",
        )
    return principal


def require_admin(
    principal: AuthPrincipal = Depends(require_dashboard_access),
) -> AuthPrincipal:
    if principal.user["role"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator access is required.")
    return principal


def validate_origin(request: Request, settings: AuthSettings | None = None) -> None:
    active_settings = settings or load_auth_settings()
    origin = request.headers.get("origin")
    if origin != active_settings.allowed_origin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Request origin is not allowed.")
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site and fetch_site not in {"same-origin", "none"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Cross-site state changes are not allowed.")


def validate_session_csrf(request: Request, principal: AuthPrincipal) -> None:
    settings = load_auth_settings()
    validate_origin(request, settings)
    supplied = request.headers.get("x-csrf-token", "")
    expected = session_csrf_token(principal.session_token)
    if not supplied or not hmac.compare_digest(expected, supplied):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="A valid CSRF token is required.")


def require_user_or_workflow(
    request: Request,
    workflow_key: str | None = Header(default=None, alias="X-LeadFlow-Workflow-Key"),
) -> AuthPrincipal | WorkflowPrincipal:
    settings = load_auth_settings()
    if workflow_key is not None:
        if hmac.compare_digest(settings.workflow_api_key.encode(), workflow_key.encode()):
            return WorkflowPrincipal()
        raise unauthorized()
    principal = require_session(request)
    if principal.user["must_change_password"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Change the temporary password first.")
    return principal


def require_workflow_api_key(
    workflow_key: str | None = Header(default=None, alias="X-LeadFlow-Workflow-Key"),
) -> WorkflowPrincipal:
    """Authorize only the dedicated workflow credential, never a browser or CRM key."""
    settings = load_auth_settings()
    if workflow_key is None or not hmac.compare_digest(
        settings.workflow_api_key.encode(), workflow_key.encode()
    ):
        raise unauthorized()
    return WorkflowPrincipal()


def require_user_or_workflow_csrf(
    request: Request,
    principal: AuthPrincipal | WorkflowPrincipal = Depends(require_user_or_workflow),
) -> AuthPrincipal | WorkflowPrincipal:
    if isinstance(principal, AuthPrincipal):
        validate_session_csrf(request, principal)
    return principal

