"""Abuse-control tests for the public intake endpoint, using synthetic data."""

import asyncio
from datetime import datetime, timezone
import json
import os
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from auth_test_support import auth_environment
from leadflow.db.leads import DuplicateLeadError
from leadflow.main import app
from leadflow.services import intake as intake_service
from leadflow.services.classification import ClassificationResult
from leadflow.services.intake_protection import (
    ClassificationCapacityExceeded,
    ClassificationGate,
    IntakeRateLimiter,
)
from leadflow.api.intake_middleware import intake_rate_limiter


def accepted_lead(email: str = "synthetic@example.com") -> dict[str, object]:
    return {
        "id": str(uuid4()),
        "full_name": "Synthetic HVAC Customer",
        "email": email,
        "company": None,
        "phone": None,
        "message": "Synthetic service request",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "classification": {
            "lead_type": "repair",
            "urgency": "medium",
            "intent": "service_request",
            "summary": "Synthetic HVAC service request.",
            "requires_human_review": False,
            "confidence": 0.9,
            "source": "fallback",
            "model": "synthetic-test",
        },
    }


def payload(email: str = "synthetic@example.com") -> bytes:
    return json.dumps({
        "full_name": "Synthetic HVAC Customer",
        "email": email,
        "message": "Synthetic service request",
    }).encode()


def request(
    chunks: list[bytes],
    *,
    client_ip: str = "198.51.100.10",
    headers: dict[str, str] | None = None,
    set_environment: bool = True,
    environment: dict[str, str] | None = None,
) -> tuple[int, dict[str, object], dict[str, str]]:
    async def run() -> tuple[int, dict[str, object], dict[str, str]]:
        sent: list[dict[str, object]] = []
        index = 0

        async def receive() -> dict[str, object]:
            nonlocal index
            if index < len(chunks):
                part = chunks[index]
                index += 1
                return {
                    "type": "http.request",
                    "body": part,
                    "more_body": index < len(chunks),
                }
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            sent.append(message)

        request_headers = {"host": "testserver", "content-type": "application/json"}
        request_headers.update(headers or {})
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": "POST", "scheme": "http", "path": "/leads",
            "raw_path": b"/leads", "query_string": b"", "root_path": "",
            "headers": [(key.lower().encode(), value.encode()) for key, value in request_headers.items()],
            "client": (client_ip, 32100), "server": ("testserver", 80),
        }
        if set_environment:
            values = auth_environment(**(environment or {}))
            with patch.dict(os.environ, values):
                await app(scope, receive, send)
        else:
            await app(scope, receive, send)
        start = next(message for message in sent if message["type"] == "http.response.start")
        response_body = b"".join(
            message.get("body", b"") for message in sent
            if message["type"] == "http.response.body"
        )
        response_headers = {
            key.decode().lower(): value.decode()
            for key, value in start.get("headers", [])
        }
        return int(start["status"]), json.loads(response_body or b"{}"), response_headers

    return asyncio.run(run())


class IntakeRequestProtectionTests(unittest.TestCase):
    def setUp(self) -> None:
        intake_rate_limiter.clear()
        self.accepted = patch(
            "leadflow.api.leads.accept_lead",
            side_effect=lambda lead: accepted_lead(lead.normalized_email),
        )
        self.accepted_mock = self.accepted.start()
        self.addCleanup(self.accepted.stop)

    def test_body_just_below_64_kib_is_processed(self) -> None:
        document = payload()
        body = b" " * (65_535 - len(document)) + document
        self.assertEqual(len(body), 65_535)
        code, _, _ = request([body], headers={"content-length": str(len(body))})
        self.assertEqual(code, 201)
        self.accepted_mock.assert_called_once()

    def test_body_above_64_kib_is_rejected_before_intake(self) -> None:
        document = payload()
        body = b" " * (65_537 - len(document)) + document
        code, response, _ = request([body])
        self.assertEqual(code, 413)
        self.assertIn("64 KiB", response["detail"])
        self.accepted_mock.assert_not_called()

    def test_chunked_body_above_limit_is_rejected_despite_misleading_length(self) -> None:
        document = payload()
        body = b" " * (65_537 - len(document)) + document
        code, _, _ = request(
            [body[:17_000], body[17_000:]],
            headers={"content-length": "1"},
        )
        self.assertEqual(code, 413)
        self.accepted_mock.assert_not_called()

    def test_rate_limit_returns_429_and_retry_after_without_intake(self) -> None:
        for _ in range(5):
            code, _, _ = request([payload()])
            self.assertEqual(code, 201)
        self.accepted_mock.reset_mock()
        code, response, headers = request([payload()])
        self.assertEqual(code, 429)
        self.assertIn("try again", response["detail"])
        self.assertGreaterEqual(int(headers["retry-after"]), 1)
        self.accepted_mock.assert_not_called()

    def test_rate_limits_are_independent_by_direct_peer_ip(self) -> None:
        for _ in range(5):
            self.assertEqual(request([payload()], client_ip="198.51.100.10")[0], 201)
        self.assertEqual(request([payload()], client_ip="198.51.100.11")[0], 201)

    def test_untrusted_forwarded_header_cannot_rotate_the_rate_limit_ip(self) -> None:
        for index in range(5):
            code, _, _ = request(
                [payload()],
                client_ip="198.51.100.10",
                headers={"x-forwarded-for": f"203.0.113.{index + 1}"},
            )
            self.assertEqual(code, 201)
        code, _, _ = request(
            [payload()], client_ip="198.51.100.10",
            headers={"x-forwarded-for": "203.0.113.99"},
        )
        self.assertEqual(code, 429)

    def test_configured_proxy_chain_uses_forwarded_client_after_direct_peer_check(self) -> None:
        proxy_config = {"TRUSTED_PROXY_CIDRS": "10.20.0.0/16"}
        for _ in range(5):
            code, _, _ = request(
                [payload()], client_ip="10.20.0.12",
                headers={"x-forwarded-for": "198.51.100.25"},
                environment=proxy_config,
            )
            self.assertEqual(code, 201)
        code, _, _ = request(
            [payload()], client_ip="10.20.0.12",
            headers={"x-forwarded-for": "198.51.100.25"},
            environment=proxy_config,
        )
        self.assertEqual(code, 429)
        self.assertEqual(request(
            [payload()], client_ip="10.20.0.12",
            headers={"x-forwarded-for": "198.51.100.26"},
            environment=proxy_config,
        )[0], 201)

    def test_rate_limiter_state_is_expired_and_hard_bounded(self) -> None:
        limiter = IntakeRateLimiter(
            refill_per_second=1, capacity=2, idle_expiry_seconds=10, max_entries=2,
        )
        self.assertIsNone(limiter.consume("peer-a", now=0))
        self.assertIsNone(limiter.consume("peer-b", now=0))
        self.assertIsNone(limiter.consume("peer-c", now=0))
        self.assertEqual(len(limiter._buckets), 2)
        limiter.consume("peer-d", now=20)
        self.assertLessEqual(len(limiter._buckets), 1)


class ClassificationCapacityTests(unittest.TestCase):
    def test_three_slots_are_enforced_and_slot_is_released_after_exception(self) -> None:
        gate = ClassificationGate(capacity=3)
        active = 0
        maximum_active = 0
        state_lock = threading.Lock()
        all_slots_entered = threading.Event()
        release = threading.Event()

        def classify() -> str:
            nonlocal active, maximum_active
            with state_lock:
                active += 1
                maximum_active = max(maximum_active, active)
                if active == 3:
                    all_slots_entered.set()
            release.wait(timeout=2)
            with state_lock:
                active -= 1
            return "classified"

        threads = [threading.Thread(target=gate.run, args=(classify,)) for _ in range(3)]
        for thread in threads:
            thread.start()
        self.assertTrue(all_slots_entered.wait(timeout=1))
        with self.assertRaises(ClassificationCapacityExceeded):
            gate.run(classify)
        release.set()
        for thread in threads:
            thread.join(timeout=2)
        self.assertEqual(maximum_active, 3)

        def failing() -> None:
            raise RuntimeError("synthetic provider failure")

        one_slot = ClassificationGate(capacity=1)
        with self.assertRaisesRegex(RuntimeError, "synthetic provider failure"):
            one_slot.run(failing)
        self.assertEqual(one_slot.run(lambda: "slot released"), "slot released")

    def test_route_returns_503_when_three_classifications_are_active(self) -> None:
        intake_rate_limiter.clear()
        gate = ClassificationGate(capacity=3)
        precheck_barrier = threading.Barrier(4)
        slots_entered = threading.Event()
        release_slots = threading.Event()
        active = 0
        maximum_active = 0
        lock = threading.Lock()
        outcomes: list[tuple[int, dict[str, object], dict[str, str]]] = []
        outcome_lock = threading.Lock()

        def precheck(_: str) -> bool:
            precheck_barrier.wait(timeout=3)
            return False

        def classify(_: str | None) -> ClassificationResult:
            nonlocal active, maximum_active
            with lock:
                active += 1
                maximum_active = max(maximum_active, active)
                if active == 3:
                    slots_entered.set()
            release_slots.wait(timeout=3)
            with lock:
                active -= 1
            return ClassificationResult(
                lead_type="repair", urgency="medium", intent="service_request",
                summary="Synthetic request", requires_human_review=False,
                confidence=0.9, source="fallback", model="synthetic-test",
            )

        def submit(index: int) -> None:
            result = request(
                [payload(f"synthetic{index}@example.com")],
                client_ip=f"198.51.100.{20 + index}",
                set_environment=False,
            )
            with outcome_lock:
                outcomes.append(result)

        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(intake_service, "classification_gate", gate),
            patch.object(intake_service, "lead_exists_by_email", side_effect=precheck),
            patch.object(intake_service, "classify_message", side_effect=classify),
            patch.object(intake_service, "persist_lead", side_effect=lambda **kw: accepted_lead(kw["email"])),
        ):
            threads = [threading.Thread(target=submit, args=(index,)) for index in range(4)]
            for thread in threads:
                thread.start()
            self.assertTrue(slots_entered.wait(timeout=2))
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                with outcome_lock:
                    if any(result[0] == 503 for result in outcomes):
                        break
                time.sleep(0.01)
            release_slots.set()
            for thread in threads:
                thread.join(timeout=4)

        self.assertEqual(sorted(code for code, _, _ in outcomes), [201, 201, 201, 503])
        rejected = next(item for item in outcomes if item[0] == 503)
        self.assertEqual(rejected[2]["retry-after"], "2")
        self.assertEqual(maximum_active, 3)


class DuplicateSubmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        intake_rate_limiter.clear()

    def test_duplicate_email_is_rejected_before_classification(self) -> None:
        with (
            patch.object(intake_service, "lead_exists_by_email", return_value=True),
            patch.object(intake_service, "classify_message") as classify,
            patch.object(intake_service, "persist_lead") as persist,
        ):
            code, response, _ = request([payload("Existing@Example.com")])
        self.assertEqual(code, 409)
        self.assertIn("already exists", response["detail"])
        classify.assert_not_called()
        persist.assert_not_called()

    def test_concurrent_duplicates_keep_unique_conflict_response(self) -> None:
        barrier = threading.Barrier(2)
        persist_lock = threading.Lock()
        inserted: set[str] = set()
        outcomes: list[int] = []
        outcome_lock = threading.Lock()

        def precheck(_: str) -> bool:
            barrier.wait(timeout=3)
            return False

        def persist(**kwargs: object) -> dict[str, object]:
            email = str(kwargs["email"])
            with persist_lock:
                if email in inserted:
                    raise DuplicateLeadError
                inserted.add(email)
            return accepted_lead(email)

        def submit(email: str) -> None:
            code, _, _ = request([payload(email)], set_environment=False)
            with outcome_lock:
                outcomes.append(code)

        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(intake_service, "lead_exists_by_email", side_effect=precheck),
            patch.object(intake_service, "classify_message", return_value=ClassificationResult(
                lead_type="repair", urgency="medium", intent="service_request",
                summary="Synthetic request", requires_human_review=False,
                confidence=0.9, source="fallback", model="synthetic-test",
            )),
            patch.object(intake_service, "persist_lead", side_effect=persist),
        ):
            threads = [
                threading.Thread(target=submit, args=("Same@Example.com",)),
                threading.Thread(target=submit, args=("same@example.com",)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=4)

        self.assertEqual(sorted(outcomes), [201, 409])
        self.assertEqual(len(inserted), 1)


if __name__ == "__main__":
    unittest.main()
