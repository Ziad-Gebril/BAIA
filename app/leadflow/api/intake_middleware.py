"""ASGI request-size and rate protection for public lead intake."""

from collections import deque
from typing import Any, Awaitable, Callable

from starlette.requests import Request
from starlette.responses import JSONResponse

from leadflow.services.auth import client_address, load_auth_settings
from leadflow.services.intake_protection import IntakeRateLimiter, retry_after_seconds


MAX_LEAD_BODY_BYTES = 64 * 1024
intake_rate_limiter = IntakeRateLimiter()


class IntakeRequestProtectionMiddleware:
    """Limit only POST /leads before FastAPI parses its body or runs handlers."""

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        *,
        max_body_bytes: int = MAX_LEAD_BODY_BYTES,
        limiter: IntakeRateLimiter | None = None,
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.limiter = limiter or intake_rate_limiter

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[..., Awaitable[dict[str, Any]]],
        send: Callable[..., Awaitable[None]],
    ) -> None:
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or scope.get("path") not in {"/leads", "/leads/"}
        ):
            await self.app(scope, receive, send)
            return

        client_key = client_address(Request(scope, receive=receive), load_auth_settings())
        retry_after = self.limiter.consume(client_key)
        if retry_after is not None:
            await JSONResponse(
                status_code=429,
                content={"detail": "Too many lead submissions. Please try again later."},
                headers={"Retry-After": str(retry_after_seconds(retry_after))},
            )(scope, receive, send)
            return

        messages: deque[dict[str, Any]] = deque()
        body_bytes = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                messages.append(message)
                break
            if message.get("type") == "http.request":
                body_bytes += len(message.get("body", b""))
                if body_bytes > self.max_body_bytes:
                    await JSONResponse(
                        status_code=413,
                        content={"detail": "Lead request body exceeds the 64 KiB limit."},
                    )(scope, receive, send)
                    return
            messages.append(message)
            if message.get("type") == "http.request":
                if not message.get("more_body", False):
                    break

        async def replay_receive() -> dict[str, Any]:
            if messages:
                return messages.popleft()
            return await receive()

        await self.app(scope, replay_receive, send)
