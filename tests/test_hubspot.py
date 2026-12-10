"""Mock-only tests for the HubSpot client and synchronization service."""

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from threading import Lock
from unittest.mock import patch
from uuid import uuid4

from leadflow.integrations.hubspot import (
    HUBSPOT_CONTACTS_PATH,
    HubSpotClient,
    HubSpotError,
    HttpResponse,
)
from leadflow.services import hubspot_sync


def contact(contact_id: str = "123", **properties: object) -> HttpResponse:
    return HttpResponse(
        200,
        {},
        json.dumps({"id": contact_id, "properties": properties}).encode(),
    )


class ScriptedTransport:
    def __init__(self, *responses: object) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def request(self, method, path, headers, body):
        self.calls.append((method, path, headers, body))
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class FakeDatabase:
    def __init__(self, record: dict[str, object]) -> None:
        self.record = record
        self.lock = Lock()

    def __enter__(self):
        self.lock.acquire()
        return self

    def __exit__(self, *args):
        self.lock.release()


def lead_record(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "sync_status": "eligible",
        "hubspot_contact_id": None,
        "attempt_count": 0,
        "next_retry_at": None,
        "full_name": "  Ada   van Lovelace ",
        "email": "ada@example.test",
        "phone": " +1 555 0100 ",
        "company": "Analytical Engines",
        "classification": {
            "lead_type": "repair",
            "urgency": "medium",
            "intent": "service_request",
            "summary": "Synthetic test lead.",
            "requires_human_review": False,
            "confidence": 0.9,
            "source": "fallback",
            "model": "test",
        },
    }
    data.update(overrides)
    return data


class HubSpotClientTests(unittest.TestCase):
    def test_lookup_uses_normalized_email_and_bearer_auth(self) -> None:
        transport = ScriptedTransport(contact())
        client = HubSpotClient("test-secret", transport=transport)
        client.find_contact_by_email("ada+hvac@example.test")
        method, path, headers, _ = transport.calls[0]
        self.assertEqual(method, "GET")
        self.assertEqual(
            path,
            f"{HUBSPOT_CONTACTS_PATH}/ada%2Bhvac%40example.test?idProperty=email",
        )
        self.assertEqual(headers["Authorization"], "Bearer test-secret")

    def test_create_and_update_payload_contract(self) -> None:
        transport = ScriptedTransport(contact(), contact("123"))
        client = HubSpotClient("test-secret", transport=transport)
        props = {"email": "ada@example.test", "firstname": "Ada"}
        client.create_contact(props)
        client.update_contact("123", props)
        self.assertEqual([call[0] for call in transport.calls], ["POST", "PATCH"])
        self.assertEqual(transport.calls[0][1], HUBSPOT_CONTACTS_PATH)
        self.assertEqual(transport.calls[1][1], f"{HUBSPOT_CONTACTS_PATH}/123")
        self.assertEqual(json.loads(transport.calls[0][3]), {"properties": props})

    def test_error_mapping_and_retry_after(self) -> None:
        for status, code, retryable in (
            (401, "hubspot_auth_error", False),
            (403, "hubspot_auth_error", False),
            (429, "hubspot_rate_limited", True),
            (503, "hubspot_server_error", True),
            (400, "hubspot_invalid_request", False),
        ):
            transport = ScriptedTransport(HttpResponse(status, {"retry-after": "17"}, b"secret body"))
            client = HubSpotClient("secret-token", transport=transport)
            with self.subTest(status=status), self.assertRaises(HubSpotError) as raised:
                client.create_contact({"email": "ada@example.test"})
            self.assertEqual(raised.exception.code, code)
            self.assertEqual(raised.exception.retryable, retryable)
            self.assertNotIn("secret", str(raised.exception))
            if status == 429:
                self.assertEqual(raised.exception.retry_after_seconds, 17)

    def test_timeout_and_malformed_response_are_safe(self) -> None:
        client = HubSpotClient("hidden", transport=ScriptedTransport(TimeoutError("hidden")))
        with self.assertRaises(HubSpotError) as raised:
            client.find_contact_by_email("ada@example.test")
        self.assertEqual(raised.exception.code, "hubspot_timeout")
        self.assertNotIn("hidden", str(raised.exception))

        malformed = HubSpotClient("hidden", transport=ScriptedTransport(HttpResponse(200, {}, b"not json")))
        with self.assertRaises(HubSpotError) as raised:
            malformed.find_contact_by_email("ada@example.test")
        self.assertEqual(raised.exception.code, "hubspot_invalid_response")

    def test_missing_key_fails_without_request(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(HubSpotError) as raised:
                HubSpotClient()
        self.assertEqual(raised.exception.code, "hubspot_credentials_missing")
        self.assertNotIn("key", str(raised.exception).lower())


class HubSpotMappingTests(unittest.TestCase):
    def test_contact_mapping_splits_full_name_and_omits_empty_optional_fields(self) -> None:
        mapped = hubspot_sync.map_contact_properties(
            {"email": "  Ada@Example.Test ", "full_name": "Ada van Lovelace", "phone": " ", "company": None}
        )
        self.assertEqual(mapped, {"email": "ada@example.test", "firstname": "Ada", "lastname": "van Lovelace"})

    def test_latest_nonempty_values_are_sent_and_empty_values_are_omitted(self) -> None:
        mapped = hubspot_sync.map_contact_properties(
            {"email": "ada@example.test", "full_name": "Ada Byron", "phone": "new phone", "company": "New Co"}
        )
        self.assertEqual(mapped["firstname"], "Ada")
        self.assertEqual(mapped["lastname"], "Byron")
        self.assertEqual(mapped["phone"], "new phone")
        self.assertEqual(mapped["company"], "New Co")


class HubSpotSyncTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lead_id = uuid4()
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def invoke(
        self,
        database: FakeDatabase,
        client: HubSpotClient | None,
        *,
        now: datetime | None = None,
    ):
        def lock(_connection, _lead_id):
            return database.record

        def save(_connection, **values):
            database.record.update({key: value for key, value in values.items() if key != "lead_id"})

        with (
            patch.object(hubspot_sync, "connect", return_value=database),
            patch.object(hubspot_sync, "lock_crm_sync_record", side_effect=lock),
            patch.object(hubspot_sync, "update_crm_sync_state", side_effect=save),
        ):
            return hubspot_sync.sync_lead_to_hubspot(
                self.lead_id, client=client, now=now or self.now
            )

    def test_found_contact_is_updated(self) -> None:
        transport = ScriptedTransport(contact("42"), contact("42"))
        db = FakeDatabase(lead_record())
        result = self.invoke(db, HubSpotClient("test", transport=transport))
        self.assertEqual(result["sync_status"], "synced")
        self.assertEqual(result["hubspot_contact_id"], "42")
        self.assertEqual([c[0] for c in transport.calls], ["GET", "PATCH"])

    def test_not_found_contact_is_created(self) -> None:
        transport = ScriptedTransport(HttpResponse(404, {}, b""), contact("43"))
        result = self.invoke(FakeDatabase(lead_record()), HubSpotClient("test", transport=transport))
        self.assertEqual(result["hubspot_contact_id"], "43")
        self.assertEqual([c[0] for c in transport.calls], ["GET", "POST"])
        sent = json.loads(transport.calls[1][3])["properties"]
        self.assertEqual(sent["firstname"], "Ada")
        self.assertEqual(sent["lastname"], "van Lovelace")
        self.assertEqual(sent["phone"], "+1 555 0100")
        self.assertEqual(sent["company"], "Analytical Engines")

    def test_stored_contact_id_is_reused_without_lookup(self) -> None:
        transport = ScriptedTransport(contact("existing"))
        db = FakeDatabase(lead_record(hubspot_contact_id="existing"))
        self.invoke(db, HubSpotClient("test", transport=transport))
        self.assertEqual(transport.calls[0][0], "PATCH")

    def test_update_omits_empty_optional_values_and_sends_latest_values(self) -> None:
        transport = ScriptedTransport(contact("existing"))
        db = FakeDatabase(
            lead_record(
                hubspot_contact_id="existing",
                full_name="Latest Name",
                phone="",
                company="Latest Company",
            )
        )
        self.invoke(db, HubSpotClient("test", transport=transport))
        properties = json.loads(transport.calls[0][3])["properties"]
        self.assertEqual(properties["firstname"], "Latest")
        self.assertEqual(properties["lastname"], "Name")
        self.assertEqual(properties["company"], "Latest Company")
        self.assertNotIn("phone", properties)

    def test_ineligible_lead_never_reaches_hubspot(self) -> None:
        transport = ScriptedTransport()
        db = FakeDatabase(lead_record(classification={"lead_type": "unknown"}))
        result = self.invoke(db, HubSpotClient("test", transport=transport))
        self.assertEqual(result["sync_status"], "held_for_review")
        self.assertEqual(transport.calls, [])

    def test_timeout_after_remote_create_reconciles_by_email(self) -> None:
        transport = ScriptedTransport(
            HttpResponse(404, {}, b""),
            TimeoutError("simulated response lost after remote create"),
            contact("created-remotely"),
            contact("created-remotely"),
        )
        client = HubSpotClient("test", transport=transport)
        db = FakeDatabase(lead_record())
        first = self.invoke(db, client)
        self.assertEqual(first["sync_status"], "retrying")
        second = self.invoke(db, client, now=self.now + timedelta(seconds=30))
        self.assertEqual(second["sync_status"], "synced")
        self.assertEqual(second["hubspot_contact_id"], "created-remotely")
        self.assertEqual([c[0] for c in transport.calls], ["GET", "POST", "GET", "PATCH"])

    def test_auth_and_retryable_failures_store_safe_codes(self) -> None:
        for response, expected in (
            (HttpResponse(401, {}, b"private"), "auth_error"),
            (HttpResponse(403, {}, b"private"), "auth_error"),
            (HttpResponse(429, {"retry-after": "120"}, b"private"), "retrying"),
            (HttpResponse(503, {}, b"private"), "retrying"),
            (HttpResponse(200, {}, b"malformed"), "failed_permanent"),
        ):
            transport = ScriptedTransport(response)
            db = FakeDatabase(lead_record())
            result = self.invoke(db, HubSpotClient("test", transport=transport))
            with self.subTest(expected=expected):
                self.assertEqual(result["sync_status"], expected)
                self.assertNotIn("private", result["error_code"] or "")
                if response.status_code == 429:
                    self.assertGreaterEqual(result["next_retry_at"], self.now + timedelta(seconds=120))

    def test_missing_credentials_are_safe_without_http_call(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            db = FakeDatabase(lead_record())
            result = self.invoke(db, None)
        self.assertEqual(result["sync_status"], "auth_error")
        self.assertEqual(result["error_code"], "hubspot_credentials_missing")

    def test_concurrent_duplicate_syncs_create_only_once(self) -> None:
        transport = ScriptedTransport(
            HttpResponse(404, {}, b""),
            contact("once-created"),
            contact("once-created"),
        )
        db = FakeDatabase(lead_record())
        client = HubSpotClient("test", transport=transport)
        from concurrent.futures import ThreadPoolExecutor

        # Patch the shared service dependencies once around both workers. Calling
        # self.invoke in each thread patched module globals concurrently, which
        # could briefly restore the real SQL lock function between the patches.
        with (
            patch.object(hubspot_sync, "connect", return_value=db),
            patch.object(hubspot_sync, "lock_crm_sync_record", return_value=db.record),
            patch.object(
                hubspot_sync,
                "update_crm_sync_state",
                side_effect=lambda _connection, **values: db.record.update(
                    {key: value for key, value in values.items() if key != "lead_id"}
                ),
            ),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            results = list(
                pool.map(
                    lambda _: hubspot_sync.sync_lead_to_hubspot(
                        self.lead_id, client=client, now=self.now
                    ),
                    range(2),
                )
            )
        self.assertTrue(all(result["sync_status"] == "synced" for result in results))
        self.assertEqual(sum(call[0] == "POST" for call in transport.calls), 1)

    def test_retry_attempt_limit_is_bounded(self) -> None:
        db = FakeDatabase(lead_record(sync_status="retrying", attempt_count=7))
        result = self.invoke(db, HubSpotClient("test", transport=ScriptedTransport(TimeoutError())))
        self.assertEqual(result["sync_status"], "retry_exhausted")
        self.assertEqual(result["attempt_count"], 8)


if __name__ == "__main__":
    unittest.main()
