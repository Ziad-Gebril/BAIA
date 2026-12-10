"""Read-only dashboard endpoint tests using synthetic data and mocked storage."""

import asyncio
import json
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from uuid import uuid4

from leadflow.db.connection import DatabaseUnavailableError
from leadflow.main import app


NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
LEAD_ID = uuid4()


def asgi_request(method: str, target: str) -> tuple[int, dict[str, object]]:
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

        path, _, query = target.partition("?")
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": method, "scheme": "http", "path": path,
            "raw_path": path.encode(), "query_string": query.encode(), "root_path": "",
            "headers": [(b"host", b"testserver")], "client": ("test-client", 1),
            "server": ("testserver", 80),
        }
        await app(scope, receive, send)
        start = next(item for item in sent if item["type"] == "http.response.start")
        content = b"".join(
            item.get("body", b"") for item in sent if item["type"] == "http.response.body"
        )
        return int(start["status"]), json.loads(content or b"{}")

    return asyncio.run(run())


def detail_record() -> dict[str, object]:
    return {
        "id": LEAD_ID,
        "full_name": "Synthetic Dashboard Lead",
        "email": "dashboard@example.com",
        "company": "Example HVAC",
        "phone": "+1 555 0100",
        "message": "Synthetic cooling issue.",
        "original_submission": {"full_name": "Synthetic Dashboard Lead", "source": "test"},
        "created_at": NOW,
        "classification": {
            "lead_type": "repair", "urgency": "medium", "intent": "service_request",
            "summary": "Synthetic test summary.", "requires_human_review": False,
            "confidence": 0.92, "source": "fallback", "model": "test-model",
            "created_at": NOW,
        },
        "crm_sync": {
            "sync_status": "eligible", "hubspot_contact_id": None, "attempt_count": 0,
            "last_attempt_at": None, "next_retry_at": None, "error_code": None,
            "created_at": NOW, "updated_at": NOW,
        },
        "workflow_delivery": {
            "status": "pending", "attempts": 1, "last_attempt_at": None,
            "next_attempt_at": NOW, "last_error": "synthetic_error", "delivered_at": None,
        },
        "follow_up_actions": [],
    }


class DashboardApiTests(unittest.TestCase):
    def test_overview_returns_status_breakdowns(self) -> None:
        payload = {
            "total_leads": 3, "human_review_leads": 1,
            "crm_sync": [{"status": "synced", "count": 2}],
            "workflow_delivery": [{"status": "delivered", "count": 3}],
            "lead_types": [{"status": "repair", "count": 2}],
            "urgency": [{"status": "medium", "count": 3}],
        }
        with patch("leadflow.api.dashboard.dashboard_db.get_overview", return_value=payload):
            code, body = asgi_request("GET", "/dashboard/overview")
        self.assertEqual(code, 200)
        self.assertEqual(body["total_leads"], 3)
        self.assertEqual(body["crm_sync"], payload["crm_sync"])

    def test_lead_list_passes_filters_and_returns_pagination(self) -> None:
        payload = {
            "items": [{
                "id": LEAD_ID, "full_name": "Synthetic Dashboard Lead",
                "email": "dashboard@example.com", "company": None, "created_at": NOW,
                "lead_type": "repair", "urgency": "medium",
                "requires_human_review": False, "crm_status": "eligible",
                "workflow_status": "pending",
            }], "page": 2, "page_size": 10, "total": 11,
        }
        with patch("leadflow.api.dashboard.dashboard_db.list_leads", return_value=payload) as query:
            code, body = asgi_request(
                "GET",
                "/dashboard/leads?q=synthetic&lead_type=repair&urgency=medium&requires_human_review=false&crm_status=eligible&workflow_status=pending&page=2&page_size=10",
            )
        self.assertEqual(code, 200)
        self.assertEqual(body["total"], 11)
        self.assertEqual(query.call_args.kwargs["search"], "synthetic")
        self.assertEqual(query.call_args.kwargs["page"], 2)
        self.assertEqual(query.call_args.kwargs["page_size"], 10)

    def test_invalid_filters_and_unbounded_page_size_are_rejected(self) -> None:
        code, _ = asgi_request("GET", "/dashboard/leads?crm_status=unknown")
        self.assertEqual(code, 422)
        code, _ = asgi_request("GET", "/dashboard/leads?page_size=1000")
        self.assertEqual(code, 422)

    def test_lead_detail_includes_snapshot_sync_workflow_and_followups(self) -> None:
        with patch(
            "leadflow.api.dashboard.dashboard_db.get_lead_detail",
            return_value=detail_record(),
        ):
            code, body = asgi_request("GET", f"/dashboard/leads/{LEAD_ID}")
        self.assertEqual(code, 200)
        self.assertEqual(body["original_submission"]["source"], "test")
        self.assertEqual(body["classification"]["model"], "test-model")
        self.assertEqual(body["crm_sync"]["attempt_count"], 0)
        self.assertIsNone(body["workflow_delivery"]["last_attempt_at"])

    def test_missing_lead_and_database_outage_have_safe_responses(self) -> None:
        with patch("leadflow.api.dashboard.dashboard_db.get_lead_detail", return_value=None):
            code, body = asgi_request("GET", f"/dashboard/leads/{LEAD_ID}")
        self.assertEqual(code, 404)
        self.assertEqual(body["detail"], "Lead was not found.")
        with patch(
            "leadflow.api.dashboard.dashboard_db.get_overview",
            side_effect=DatabaseUnavailableError,
        ):
            code, body = asgi_request("GET", "/dashboard/overview")
        self.assertEqual(code, 503)
        self.assertNotIn("password", json.dumps(body).lower())


if __name__ == "__main__":
    unittest.main()
