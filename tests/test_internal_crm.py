"""ASGI endpoint tests for internal HubSpot synchronization routes."""

import asyncio
import json
import logging
import os
import unittest
from datetime import datetime, timezone
from threading import Lock
from unittest.mock import patch
from uuid import uuid4

from leadflow.api import internal_crm
from leadflow.integrations.hubspot import HubSpotClient, HttpResponse
from leadflow.main import app
from leadflow.services import hubspot_sync

TEST_INTERNAL_KEY = "internal-test-secret"
TEST_HUBSPOT_KEY = "hubspot-test-secret"


def eligible_lead(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "sync_status": "eligible",
        "hubspot_contact_id": None,
        "attempt_count": 0,
        "next_retry_at": None,
        "full_name": "Synthetic HVAC Contact",
        "email": "stage3@example.com",
        "phone": "+1 555 0180",
        "company": "Synthetic Test Company",
        "classification": {
            "lead_type": "repair",
            "urgency": "medium",
            "intent": "service_request",
            "summary": "Synthetic API endpoint test.",
            "requires_human_review": False,
            "confidence": 0.95,
            "source": "fallback",
            "model": "test",
        },
    }
    record.update(overrides)
    return record


class FakeDatabase:
    def __init__(self) -> None:
        self.lock = Lock()

    def __enter__(self):
        self.lock.acquire()
        return self

    def __exit__(self, *_args):
        self.lock.release()


class MockHubSpotTransport:
    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def request(self, method, path, headers, body):
        self.calls.append((method, path, headers, body))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


def response_contact(contact_id: str = "crm-123") -> HttpResponse:
    return HttpResponse(
        200,
        {},
        json.dumps({"id": contact_id, "properties": {"email": "stage3@example.com"}}).encode(),
    )


def asgi_request(method: str, path: str, key: str | None = None) -> tuple[int, dict[str, object]]:
    async def run() -> tuple[int, dict[str, object]]:
        sent: list[dict[str, object]] = []
        consumed = False

        async def receive() -> dict[str, object]:
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            sent.append(message)

        headers = [(b"host", b"testserver")]
        if key is not None:
            headers.append((b"x-leadflow-internal-key", key.encode()))
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "headers": headers,
            "client": ("test-client", 1),
            "server": ("testserver", 80),
        }
        await app(scope, receive, send)
        start = next(item for item in sent if item["type"] == "http.response.start")
        content = b"".join(
            item.get("body", b"")
            for item in sent
            if item["type"] == "http.response.body"
        )
        return int(start["status"]), json.loads(content or b"{}")

    return asyncio.run(run())


class InternalCrmAuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.path = f"/internal/leads/{uuid4()}/crm-sync"

    def test_authentication_success_calls_endpoint_without_echoing_key(self) -> None:
        lead_id = uuid4()
        path = f"/internal/leads/{lead_id}/crm-sync"
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patch.object(
                internal_crm,
                "sync_lead_to_hubspot",
                return_value={
                    "lead_id": lead_id,
                    "sync_status": "held_for_review",
                    "hubspot_contact_id": None,
                    "attempt_count": 0,
                    "next_retry_at": None,
                    "error_code": None,
                },
            ) as sync,
        ):
            status_code, payload = asgi_request("POST", path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 200)
        self.assertEqual(payload["sync_status"], "held_for_review")
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(payload))
        sync.assert_called_once_with(lead_id)

    def test_missing_and_invalid_keys_are_rejected(self) -> None:
        with patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}):
            missing_status, missing_body = asgi_request("POST", self.path)
            invalid_status, invalid_body = asgi_request("POST", self.path, "wrong-key")
        self.assertEqual(missing_status, 401)
        self.assertEqual(invalid_status, 401)
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(missing_body))
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(invalid_body))

    def test_supplied_secret_is_not_written_to_logs(self) -> None:
        class Capture(logging.Handler):
            def __init__(self) -> None:
                super().__init__()
                self.messages: list[str] = []

            def emit(self, record: logging.LogRecord) -> None:
                self.messages.append(self.format(record))

        capture = Capture()
        root = logging.getLogger()
        root.addHandler(capture)
        try:
            with (
                patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
                patch.object(
                    internal_crm,
                    "sync_lead_to_hubspot",
                    side_effect=hubspot_sync.CrmSyncStateNotFoundError,
                ),
            ):
                status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        finally:
            root.removeHandler(capture)
        self.assertEqual(status_code, 404)
        self.assertNotIn(TEST_INTERNAL_KEY, "\n".join(capture.messages))
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(payload))

    def test_missing_server_key_fails_closed(self) -> None:
        with patch.dict(os.environ):
            os.environ.pop("LEADFLOW_INTERNAL_API_KEY", None)
            status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 503)
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(payload))


class InternalCrmEndpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lead_id = uuid4()
        self.path = f"/internal/leads/{self.lead_id}/crm-sync"
        self.database = FakeDatabase()

    def _patch_sync_storage(self, state: dict[str, object]):
        def lock_record(_connection, _lead_id):
            return state

        def update_state(_connection, **values):
            state.update({key: value for key, value in values.items() if key != "lead_id"})

        return (
            patch.object(hubspot_sync, "connect", return_value=self.database),
            patch.object(hubspot_sync, "lock_crm_sync_record", side_effect=lock_record),
            patch.object(hubspot_sync, "update_crm_sync_state", side_effect=update_state),
        )

    def test_missing_lead_returns_404(self) -> None:
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patch.object(internal_crm, "sync_lead_to_hubspot", side_effect=hubspot_sync.CrmSyncStateNotFoundError),
        ):
            status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 404)
        self.assertEqual(payload["detail"], "Lead was not found.")

    def test_eligible_lead_syncs_through_service_with_mocked_hubspot(self) -> None:
        state = eligible_lead()
        transport = MockHubSpotTransport(HttpResponse(404, {}, b""), response_contact())
        mocked_client = HubSpotClient(TEST_HUBSPOT_KEY, transport=transport)
        patches = self._patch_sync_storage(state)
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patches[0],
            patches[1],
            patches[2],
            patch.object(hubspot_sync, "HubSpotClient", return_value=mocked_client),
        ):
            status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 200)
        self.assertEqual(payload["sync_status"], "synced")
        self.assertEqual(payload["hubspot_contact_id"], "crm-123")
        self.assertEqual([call[0] for call in transport.calls], ["GET", "POST"])
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(payload))
        self.assertNotIn(TEST_HUBSPOT_KEY, json.dumps(payload))

    def test_held_lead_never_constructs_hubspot_client(self) -> None:
        state = eligible_lead(
            classification={
                **eligible_lead()["classification"],
                "requires_human_review": True,
            },
        )
        patches = self._patch_sync_storage(state)
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patches[0],
            patches[1],
            patches[2],
            patch.object(hubspot_sync, "HubSpotClient") as client_factory,
        ):
            status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 200)
        self.assertEqual(payload["sync_status"], "held_for_review")
        client_factory.assert_not_called()

    def test_repeated_sync_updates_existing_contact_without_duplicate_create(self) -> None:
        state = eligible_lead()
        transport = MockHubSpotTransport(
            HttpResponse(404, {}, b""),
            response_contact(),
            response_contact(),
        )
        mocked_client = HubSpotClient(TEST_HUBSPOT_KEY, transport=transport)
        patches = self._patch_sync_storage(state)
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patches[0],
            patches[1],
            patches[2],
            patch.object(hubspot_sync, "HubSpotClient", return_value=mocked_client),
        ):
            first_status, first = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
            second_status, second = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(first_status, second_status)
        self.assertEqual(first["hubspot_contact_id"], second["hubspot_contact_id"])
        self.assertEqual([call[0] for call in transport.calls], ["GET", "POST", "PATCH"])

    def test_retryable_and_permanent_errors_are_safe(self) -> None:
        for http_response, expected_status, error_code in (
            (HttpResponse(429, {"retry-after": "30"}, b"raw sensitive body"), "retrying", "hubspot_rate_limited"),
            (HttpResponse(400, {}, b"raw sensitive body"), "failed_permanent", "hubspot_invalid_request"),
        ):
            with self.subTest(expected_status=expected_status):
                state = eligible_lead()
                transport = MockHubSpotTransport(http_response)
                client = HubSpotClient(TEST_HUBSPOT_KEY, transport=transport)
                patches = self._patch_sync_storage(state)
                with (
                    patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
                    patches[0],
                    patches[1],
                    patches[2],
                    patch.object(hubspot_sync, "HubSpotClient", return_value=client),
                ):
                    status_code, payload = asgi_request("POST", self.path, TEST_INTERNAL_KEY)
                self.assertEqual(status_code, 200)
                self.assertEqual(payload["sync_status"], expected_status)
                self.assertEqual(payload["error_code"], error_code)
                self.assertNotIn("raw sensitive body", json.dumps(payload))
                self.assertNotIn(TEST_HUBSPOT_KEY, json.dumps(payload))

    def test_status_endpoint_returns_persisted_safe_fields(self) -> None:
        now = datetime.now(timezone.utc)
        stored = {
            "lead_id": self.lead_id,
            "sync_status": "retrying",
            "hubspot_contact_id": None,
            "attempt_count": 2,
            "last_attempt_at": now,
            "next_retry_at": now,
            "error_code": "hubspot_server_error",
            "created_at": now,
            "updated_at": now,
        }
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patch.object(internal_crm, "connect", return_value=self.database),
            patch.object(internal_crm, "get_crm_sync_state", return_value=stored),
        ):
            status_code, payload = asgi_request("GET", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 200)
        self.assertEqual(payload["sync_status"], "retrying")
        self.assertEqual(payload["attempt_count"], 2)
        self.assertEqual(payload["error_code"], "hubspot_server_error")
        self.assertNotIn(TEST_INTERNAL_KEY, json.dumps(payload))
        self.assertNotIn(TEST_HUBSPOT_KEY, json.dumps(payload))

    def test_status_unknown_lead_returns_404(self) -> None:
        with (
            patch.dict(os.environ, {"LEADFLOW_INTERNAL_API_KEY": TEST_INTERNAL_KEY}),
            patch.object(internal_crm, "connect", return_value=self.database),
            patch.object(internal_crm, "get_crm_sync_state", return_value=None),
        ):
            status_code, payload = asgi_request("GET", self.path, TEST_INTERNAL_KEY)
        self.assertEqual(status_code, 404)
        self.assertEqual(payload["detail"], "Lead was not found.")


if __name__ == "__main__":
    unittest.main()
