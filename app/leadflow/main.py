"""FastAPI application entry point."""

from contextlib import asynccontextmanager
import asyncio
import logging
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.requests import Request

from leadflow.api.leads import router as leads_router
from leadflow.api.dashboard import router as dashboard_router
from leadflow.api.analytics import router as analytics_router
from leadflow.api.auth import router as auth_router
from leadflow.api.internal_crm import router as internal_crm_router
from leadflow.api.internal_workflow import router as internal_workflow_router
from leadflow.api.intake_middleware import IntakeRequestProtectionMiddleware
from leadflow.db.connection import DatabaseUnavailableError, check_connection
from leadflow.db.migrations import apply_migrations
from leadflow.services.workflow_dispatch import dispatch_pending_workflow_events
from leadflow.services.auth import load_auth_settings

logger = logging.getLogger(__name__)


async def _workflow_event_worker() -> None:
    while True:
        try:
            await asyncio.to_thread(dispatch_pending_workflow_events)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            logger.error("Workflow event dispatcher failed (%s)", type(error).__name__)
        await asyncio.sleep(3)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Validate cookie, origin, proxy, and machine-key configuration before the
    # startup migration runner can make any database changes.
    load_auth_settings()
    apply_migrations()
    worker = asyncio.create_task(_workflow_event_worker())
    try:
        yield
    finally:
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass


app = FastAPI(title="LeadFlow API", version="0.2.0", lifespan=lifespan)
app.include_router(leads_router)
app.include_router(dashboard_router)
app.include_router(analytics_router)
app.include_router(auth_router)
app.include_router(internal_crm_router)
app.include_router(internal_workflow_router)
app.add_middleware(IntakeRequestProtectionMiddleware)


@app.middleware("http")
async def disable_sensitive_response_caching(request: Request, call_next):
    response = await call_next(request)
    path = request.url.path
    if path.startswith(("/auth", "/dashboard", "/analytics", "/leads/")) or path == "/leads":
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def sanitized_validation_error(
    _: Request,
    error: RequestValidationError,
) -> JSONResponse:
    """Return validation locations without echoing submitted values."""
    safe_errors = [
        {
            "loc": list(item.get("loc", ())),
            "msg": item.get("msg", "Invalid value"),
            "type": item.get("type", "value_error"),
        }
        for item in error.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": safe_errors})


@app.exception_handler(DatabaseUnavailableError)
async def sanitized_database_error(_: Request, error: DatabaseUnavailableError) -> JSONResponse:
    """Keep database outages from leaking driver details through new auth routes."""
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"detail": "Authentication or application data is temporarily unavailable."},
    )


@app.get("/health", tags=["operations"])
def health() -> dict[str, str]:
    """Report that the API and its PostgreSQL connection are ready."""
    try:
        check_connection()
    except DatabaseUnavailableError as error:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is temporarily unavailable.",
        ) from error
    return {"status": "ok"}
