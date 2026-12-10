"""Cookie-based authentication and single-installation account administration."""

from datetime import datetime, timedelta, timezone
import math
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import EmailStr, TypeAdapter
import psycopg

from leadflow.api.auth_dependencies import (
    AuthPrincipal,
    require_admin,
    require_dashboard_access,
    require_session,
    validate_origin,
    validate_session_csrf,
)
from leadflow.api.auth_schemas import (
    AuthSessionResponse,
    AuthUserResponse,
    LoginRequest,
    PasswordChangeRequest,
    UserActiveRequest,
    UserCreateRequest,
    UserListResponse,
    UserPasswordResetRequest,
)
from leadflow.db import auth as auth_db
from leadflow.services.auth import (
    hash_password,
    client_address,
    load_auth_settings,
    new_session_token,
    password_hash_needs_upgrade,
    rate_limit_bucket,
    session_csrf_token,
    session_token_hash,
    validate_password_strength,
    verify_password,
)


router = APIRouter(prefix="/auth", tags=["dashboard authentication"])
_email_adapter = TypeAdapter(EmailStr)


def _safe_user(user: dict[str, Any]) -> AuthUserResponse:
    return AuthUserResponse(
        id=user["id"], email=user["email"], display_name=user["display_name"],
        role=user["role"], is_active=user["is_active"],
        must_change_password=user["must_change_password"],
        created_at=user["created_at"], updated_at=user["updated_at"],
        last_login_at=user["last_login_at"],
    )


def _set_session_cookie(response: Response, token: str) -> None:
    settings = load_auth_settings()
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=settings.absolute_seconds,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    settings = load_auth_settings()
    response.delete_cookie(
        key=settings.cookie_name,
        path="/",
        secure=settings.cookie_secure,
        httponly=True,
        samesite=settings.cookie_samesite,
    )


def _login_buckets(email: str, address: str, key: bytes) -> tuple[str, str]:
    return (
        rate_limit_bucket("email", email, key),
        rate_limit_bucket("address", address, key),
    )


@router.post("/login", response_model=AuthSessionResponse)
def login(payload: LoginRequest, request: Request, response: Response) -> AuthSessionResponse:
    settings = load_auth_settings()
    validate_origin(request, settings)
    normalized_email = str(_email_adapter.validate_python(payload.email.strip())).lower()
    email_bucket, address_bucket = _login_buckets(
        normalized_email,
        client_address(request, settings),
        settings.rate_limit_key,
    )
    now = datetime.now(timezone.utc)
    blocked_until = auth_db.check_login_limits([email_bucket, address_bucket], now)
    if blocked_until is not None:
        retry_after = max(1, math.ceil((blocked_until - now).total_seconds()))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = auth_db.get_user_by_email(normalized_email)
    password = payload.password.get_secret_value()
    verified = verify_password(password, user["password_hash"] if user else None)
    if not verified or user is None or not user["is_active"]:
        auth_db.record_login_failure(email_bucket, now)
        auth_db.record_login_failure(address_bucket, now)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Session"},
        )

    if password_hash_needs_upgrade(user["password_hash"]):
        auth_db.update_password_hash(user["id"], hash_password(password, normalized_email))
    auth_db.clear_account_login_limit(email_bucket)
    auth_db.mark_login(user["id"])

    token = new_session_token()
    expires_at = now + timedelta(seconds=settings.absolute_seconds)
    auth_db.create_session(user["id"], session_token_hash(token), expires_at)
    _set_session_cookie(response, token)
    response.headers["Cache-Control"] = "no-store"
    safe_user = auth_db.get_user_by_id(user["id"])
    if safe_user is None:
        raise HTTPException(status_code=503, detail="Authentication data is unavailable.")
    return AuthSessionResponse(
        user=_safe_user(safe_user),
        csrf_token=session_csrf_token(token),
        expires_at=expires_at,
    )


@router.get("/session", response_model=AuthSessionResponse)
def verify_session(
    response: Response,
    principal: AuthPrincipal = Depends(require_session),
) -> AuthSessionResponse:
    response.headers["Cache-Control"] = "no-store"
    return AuthSessionResponse(
        user=_safe_user(principal.user),
        csrf_token=session_csrf_token(principal.session_token),
        expires_at=principal.user["expires_at"],
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    response: Response,
    principal: AuthPrincipal = Depends(require_session),
) -> Response:
    validate_session_csrf(request, principal)
    auth_db.revoke_session(session_token_hash(principal.session_token))
    _clear_session_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/activity", status_code=status.HTTP_204_NO_CONTENT)
def record_user_activity(
    request: Request,
    response: Response,
    principal: AuthPrincipal = Depends(require_session),
) -> Response:
    """Extend idle expiry only on an explicit, CSRF-checked browser activity ping."""
    validate_session_csrf(request, principal)
    auth_db.touch_session(session_token_hash(principal.session_token), datetime.now(timezone.utc))
    response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    principal: AuthPrincipal = Depends(require_session),
) -> Response:
    validate_session_csrf(request, principal)
    user = auth_db.get_user_by_email(str(principal.user["email"]).lower())
    if user is None or not verify_password(
        payload.current_password.get_secret_value(), user["password_hash"]
    ):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")
    new_password = payload.new_password.get_secret_value()
    try:
        encoded = hash_password(new_password, str(principal.user["email"]).lower())
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    auth_db.change_password(principal.user["id"], encoded)
    _clear_session_cookie(response)
    response.headers["Cache-Control"] = "no-store"
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/users", response_model=UserListResponse)
def users(_: AuthPrincipal = Depends(require_admin)) -> UserListResponse:
    return UserListResponse(users=[_safe_user(user) for user in auth_db.list_users()])


@router.post("/users", response_model=AuthUserResponse, status_code=status.HTTP_201_CREATED)
def create_staff_user(
    payload: UserCreateRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_admin),
) -> AuthUserResponse:
    validate_session_csrf(request, principal)
    normalized_email = str(_email_adapter.validate_python(payload.email.strip())).lower()
    try:
        password_hash = hash_password(payload.temporary_password.get_secret_value(), normalized_email)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    try:
        user = auth_db.create_user(
            email=payload.email.strip(),
            email_normalized=normalized_email,
            display_name=payload.display_name.strip(),
            password_hash=password_hash,
            role="staff",
            must_change_password=True,
        )
    except psycopg.errors.UniqueViolation as error:
        raise HTTPException(status_code=409, detail="A dashboard user with this email already exists.") from error
    return _safe_user(user)


@router.patch("/users/{user_id}", response_model=AuthUserResponse)
def set_staff_active(
    user_id: UUID,
    payload: UserActiveRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_admin),
) -> AuthUserResponse:
    validate_session_csrf(request, principal)
    user = auth_db.get_user_by_id(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User was not found.")
    if user["role"] == "admin":
        raise HTTPException(status_code=409, detail="The bootstrap administrator cannot be changed here.")
    updated = auth_db.set_user_active(user_id, payload.is_active)
    if updated is None:
        raise HTTPException(status_code=404, detail="User was not found.")
    return _safe_user(updated)


@router.post("/users/{user_id}/reset-password", response_model=AuthUserResponse)
def reset_staff_password(
    user_id: UUID,
    payload: UserPasswordResetRequest,
    request: Request,
    principal: AuthPrincipal = Depends(require_admin),
) -> AuthUserResponse:
    validate_session_csrf(request, principal)
    user = auth_db.get_user_by_id(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User was not found.")
    if user["role"] != "staff":
        raise HTTPException(status_code=409, detail="Only staff passwords can be reset here.")
    try:
        encoded = hash_password(payload.temporary_password.get_secret_value(), str(user["email"]).lower())
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    if not auth_db.reset_password(user_id, encoded):
        raise HTTPException(status_code=404, detail="User was not found.")
    updated = auth_db.get_user_by_id(user_id)
    assert updated is not None
    return _safe_user(updated)

