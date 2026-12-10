"""Synthetic ASGI helpers for authentication-bound API tests."""

import asyncio
import json
import os
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from leadflow.main import app


TEST_TOKEN = "synthetic-cookie-session-token-only-for-tests"
TEST_WORKFLOW_KEY = "synthetic-workflow-service-key-for-tests-32-bytes"
TEST_INTERNAL_KEY = "synthetic-internal-crm-key-for-tests-32-bytes"
TEST_CSRF = __import__("leadflow.services.auth", fromlist=["session_csrf_token"]).session_csrf_token(TEST_TOKEN)


def auth_environment(**overrides: str) -> dict[str, str]:
    values = {
        "APP_ENV": "development",
        "AUTH_COOKIE_SECURE": "false",
        "AUTH_COOKIE_SAMESITE": "lax",
        "AUTH_ALLOWED_ORIGIN": "http://testserver",
        "TRUSTED_PROXY_CIDRS": "",
        "SESSION_IDLE_SECONDS": "1800",
        "SESSION_ABSOLUTE_SECONDS": "43200",
        "AUTH_RATE_LIMIT_KEY": "synthetic-rate-limit-key-for-tests-32-bytes",
        "LEADFLOW_WORKFLOW_API_KEY": TEST_WORKFLOW_KEY,
        "LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY,
    }
    values.update(overrides)
    return values


def session_record(*, role: str = "admin", must_change_password: bool = False) -> dict[str, object]:
    now = datetime.now(timezone.utc)
    return {
        "id": uuid4(), "email": "owner@example.com", "display_name": "Synthetic Owner",
        "role": role, "is_active": True, "must_change_password": must_change_password,
        "created_at": now - timedelta(days=1), "updated_at": now - timedelta(days=1),
        "last_login_at": now, "expires_at": now + timedelta(hours=12), "last_seen_at": now,
    }


def asgi_request(
    method: str,
    target: str,
    *,
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
    token: str | None = None,
    use_auth_environment: bool = True,
    session: dict[str, object] | None | bool = None,
) -> tuple[int, dict[str, object], dict[str, str]]:
    async def run() -> tuple[int, dict[str, object], dict[str, str]]:
        sent: list[dict[str, object]] = []
        content = json.dumps(body or {}).encode() if body is not None else b""
        consumed = False

        async def receive() -> dict[str, object]:
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": content, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            sent.append(message)

        path, _, query = target.partition("?")
        request_headers = {"host": "testserver", **(headers or {})}
        if body is not None:
            request_headers.setdefault("content-type", "application/json")
        if token is not None:
            request_headers["cookie"] = f"baia_session={token}"
        encoded_headers = [(key.lower().encode(), value.encode()) for key, value in request_headers.items()]
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path,
            "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
            "headers": encoded_headers, "client": ("192.0.2.55", 1234),
            "server": ("testserver", 80),
        }
        with ExitStack() as stack:
            if use_auth_environment:
                stack.enter_context(patch.dict(os.environ, auth_environment()))
            if token is not None:
                session_result = session_record() if session is None else (None if session is False else session)
                stack.enter_context(patch("leadflow.api.auth_dependencies.auth_db.get_session", return_value=session_result))
            await app(scope, receive, send)
        start = next(item for item in sent if item["type"] == "http.response.start")
        response_body = b"".join(
            item.get("body", b"") for item in sent if item["type"] == "http.response.body"
        )
        response_headers = {
            key.decode().lower(): value.decode()
            for key, value in start.get("headers", [])
        }
        return int(start["status"]), json.loads(response_body or b"{}"), response_headers

    return asyncio.run(run())

