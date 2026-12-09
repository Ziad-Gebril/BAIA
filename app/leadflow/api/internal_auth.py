"""Authentication dependency for private LeadFlow-to-LeadFlow API calls."""

import hmac
import os

from fastapi import Header, HTTPException, status


def require_internal_api_key(
    supplied_key: str | None = Header(default=None, alias="X-LeadFlow-Internal-Key"),
) -> None:
    """Fail closed unless the caller supplies the configured internal key."""
    expected_key = os.getenv("LEADFLOW_INTERNAL_API_KEY")
    if not expected_key or not expected_key.strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Internal API authentication is not configured.",
        )
    if supplied_key is None or not hmac.compare_digest(
        expected_key.encode("utf-8"), supplied_key.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid internal API key.",
            headers={"WWW-Authenticate": "Bearer"},
        )
