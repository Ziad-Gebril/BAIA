"""Real-PostgreSQL LeadFlow lifecycle tests with external services simulated."""

import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from auth_test_support import (
    TEST_INTERNAL_KEY,
    TEST_TOKEN,
    TEST_WORKFLOW_KEY,
    asgi_request,
    auth_environment,
)
import support as integration_support
from leadflow.integrations.hubspot import HttpResponse, HUBSPOT_CONTACTS_PATH
from leadflow.integrations.openai_classifier import OpenAIClassification
from leadflow.services import workflow_dispatch

from support import (
    IsolatedPostgresTestCase,
    ScriptedHubSpotTransport,
    SimulatedN8n,
    fetch_one,
    make_crm_retry_due,
    make_outbox_event_due,
)


class TestDatabaseSafetyTests(unittest.TestCase):
    def test_non_test_database_name_is_rejected_before_connect(self) -> None:
        with (
            patch.dict(os.environ, {"DB_NAME": "leadflow"}),
            patch.object(integration_support, "connect") as connect_to_database,
            self.assertRaisesRegex(RuntimeError, "isolated test Compose database"),
        ):
            integration_support.verify_test_database_target()
        connect_to_database.assert_not_called()

    def test_wrong_database_host_is_rejected_before_connect(self) -> None:
        with (
            patch.dict(os.environ, {"DB_HOST": "production-db"}),
            patch.object(integration_support, "connect") as connect_to_database,
            self.assertRaisesRegex(RuntimeError, "isolated test Compose database"),
        ):
            integration_support.verify_test_database_target()
        connect_to_database.assert_not_called()


def eligible_ai_classification() -> OpenAIClassification:
    return OpenAIClassification.model_validate({
        "lead_type": "repair",
        "urgency": "medium",
        "intent": "service_request",
        "summary": "Synthetic HVAC repair request.",
        "requires_human_review": False,
        "confidence": 0.94,
    })


def hubspot_contact(contact_id: str) -> HttpResponse:
    return HttpResponse(
        201,
        {},
        json.dumps({"id": contact_id, "properties": {"email": "synthetic@example.com"}}).encode(),
    )


class LeadLifecycleIntegrationTests(IsolatedPostgresTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.workflow_key = TEST_WORKFLOW_KEY

    def submit_eligible_lead(self, email: str = "synthetic@example.com") -> dict[str, object]:
        fields = eligible_ai_classification()
        with (
            patch.dict(os.environ, {"AI_PROVIDER": "openai"}),
            patch(
                "leadflow.services.classification.classify_with_openai",
                return_value=(fields, "synthetic-classifier"),
            ) as classify,
        ):
            status_code, body, _ = asgi_request(
                "POST",
                "/leads",
                body={
                    "full_name": "Synthetic HVAC Customer",
                    "email": email,
                    "company": "Synthetic Heating and Cooling",
                    "phone": "+1 555 0100",
                    "message": "The air conditioner stopped cooling.",
                },
            )
        self.assertEqual(status_code, 201, body)
        classify.assert_called_once_with("The air conditioner stopped cooling.")
        self.assertEqual(body["classification"]["source"], "openai")
        self.assertEqual(body["classification"]["model"], "synthetic-classifier")
        return body

    def set_dispatcher_to_simulated_n8n(self, consumer: SimulatedN8n) -> None:
        # Settings are synthetic test credentials; the HTTP boundary is fully
        # intercepted and the test network has no external route.
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(workflow_dispatch, "urlopen", side_effect=consumer.receive_new_lead),
        ):
            workflow_dispatch.dispatch_pending_workflow_events()

    def assert_dashboard_state(self, lead_id: str, *, workflow: str, crm: str) -> None:
        code, overview, _ = asgi_request("GET", "/dashboard/overview", token=TEST_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(
            next(item["count"] for item in overview["workflow_delivery"] if item["status"] == workflow),
            1,
        )
        self.assertEqual(
            next(item["count"] for item in overview["crm_sync"] if item["status"] == crm),
            1,
        )

        code, detail, _ = asgi_request(
            "GET", f"/dashboard/leads/{lead_id}", token=TEST_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(detail["workflow_delivery"]["status"], workflow)
        self.assertEqual(detail["crm_sync"]["sync_status"], crm)

    def assert_crm_analytics(self, *, status: str, count: int, attempts: int) -> None:
        code, analytics, _ = asgi_request(
            "GET", "/analytics/crm-performance", token=TEST_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(analytics["metric_scope"], "current_state")
        self.assertEqual(analytics["attempted_eligible_leads"], 1)
        self.assertEqual(analytics["total_attempts"], attempts)
        self.assertEqual(
            next(item["count"] for item in analytics["status_distribution"] if item["status"] == status),
            count,
        )
        code, trends, _ = asgi_request(
            "GET", "/analytics/lead-trends?range=7d", token=TEST_TOKEN,
        )
        self.assertEqual(code, 200)
        self.assertEqual(trends["current_leads"], 1)
        self.assertEqual(sum(point["total"] for point in trends["series"]), 1)

    def assert_lead_and_outbox(
        self, lead_id: str, *, workflow_status: str, crm_status: str, attempts: int,
    ) -> None:
        row = fetch_one(
            """SELECT l.email, c.lead_type, c.source, c.requires_human_review,
                      s.sync_status, w.status, w.attempts, w.last_error, w.delivered_at
               FROM leads l
               JOIN lead_classifications c ON c.lead_id = l.id
               JOIN lead_crm_sync_state s ON s.lead_id = l.id
               JOIN workflow_event_outbox w ON w.lead_id = l.id
               WHERE l.id = %s""",
            (lead_id,),
        )
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "synthetic@example.com")
        self.assertEqual(row[1:4], ("repair", "openai", False))
        self.assertEqual(row[4], crm_status)
        self.assertEqual(row[5], workflow_status)
        self.assertEqual(row[6], attempts)

    def run_successful_workflow(self, *, responses: tuple[HttpResponse | BaseException, ...]):
        transport = ScriptedHubSpotTransport(*responses)
        return SimulatedN8n(transport), transport

    def test_successful_lead_lifecycle_persists_and_surfaces_all_states(self) -> None:
        body = self.submit_eligible_lead()
        lead_id = str(body["id"])
        consumer, transport = self.run_successful_workflow(
            responses=(HttpResponse(404, {}, b""), hubspot_contact("synthetic-contact-001")),
        )

        self.set_dispatcher_to_simulated_n8n(consumer)

        self.assertEqual(len(consumer.events), 1)
        self.assertEqual(consumer.routing_data[0]["id"], lead_id)
        self.assertTrue(consumer.followups[0]["created"])
        self.assertEqual(consumer.followups[0]["status"], "queued")
        self.assertTrue(consumer.crm_webhook_calls[0]["authenticated"])
        self.assertEqual(consumer.crm_results[0]["sync_status"], "synced")
        self.assertEqual([call[0] for call in transport.calls], ["GET", "POST"])
        self.assertTrue(all(call[1].startswith(HUBSPOT_CONTACTS_PATH) for call in transport.calls))

        self.assert_lead_and_outbox(
            lead_id, workflow_status="delivered", crm_status="synced", attempts=1,
        )
        self.assertEqual(
            fetch_one("SELECT hubspot_contact_id FROM lead_crm_sync_state WHERE lead_id = %s", (lead_id,))[0],
            "synthetic-contact-001",
        )
        self.assert_dashboard_state(lead_id, workflow="delivered", crm="synced")
        self.assert_crm_analytics(status="synced", count=1, attempts=1)

    def test_n8n_delivery_failure_is_persisted_then_retry_recovers(self) -> None:
        body = self.submit_eligible_lead()
        lead_id = str(body["id"])
        event_id = fetch_one(
            "SELECT id FROM workflow_event_outbox WHERE lead_id = %s", (lead_id,),
        )[0]
        consumer, _ = self.run_successful_workflow(
            responses=(HttpResponse(404, {}, b""), hubspot_contact("synthetic-contact-002")),
        )
        failure = HTTPError("http://n8n.invalid/webhook", 503, "unavailable", {}, None)

        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(workflow_dispatch, "urlopen", side_effect=failure),
        ):
            workflow_dispatch.dispatch_pending_workflow_events()

        outbox = fetch_one(
            "SELECT status, attempts, last_error, next_attempt_at FROM workflow_event_outbox WHERE id = %s",
            (event_id,),
        )
        self.assertEqual(outbox[0:3], ("pending", 1, "webhook_http_503"))
        self.assertGreater(outbox[3], fetch_one("SELECT now()")[0])
        self.assert_dashboard_state(lead_id, workflow="retrying", crm="eligible")

        make_outbox_event_due(str(event_id))
        self.set_dispatcher_to_simulated_n8n(consumer)

        self.assertEqual(len(consumer.events), 1)
        self.assertEqual(consumer.crm_results[0]["sync_status"], "synced")
        self.assert_lead_and_outbox(
            lead_id, workflow_status="delivered", crm_status="synced", attempts=2,
        )
        self.assert_dashboard_state(lead_id, workflow="delivered", crm="synced")

    def test_hubspot_failure_is_retrying_then_recovers_without_new_workflow_event(self) -> None:
        body = self.submit_eligible_lead()
        lead_id = str(body["id"])
        consumer, transport = self.run_successful_workflow(
            responses=(
                HttpResponse(404, {}, b""),
                HttpResponse(503, {}, b"synthetic remote failure body"),
                HttpResponse(404, {}, b""),
                hubspot_contact("synthetic-contact-003"),
            ),
        )

        self.set_dispatcher_to_simulated_n8n(consumer)

        self.assertEqual(len(consumer.events), 1)
        self.assertEqual(consumer.crm_results[0]["sync_status"], "retrying")
        self.assertEqual(consumer.crm_results[0]["error_code"], "hubspot_server_error")
        crm_state = fetch_one(
            "SELECT sync_status, attempt_count, next_retry_at, error_code FROM lead_crm_sync_state WHERE lead_id = %s",
            (lead_id,),
        )
        self.assertEqual(crm_state[0:2], ("retrying", 1))
        self.assertIsNotNone(crm_state[2])
        self.assertEqual(crm_state[3], "hubspot_server_error")
        self.assert_dashboard_state(lead_id, workflow="delivered", crm="retrying")
        self.assert_crm_analytics(status="retrying", count=1, attempts=1)

        make_crm_retry_due(lead_id)
        result = consumer.retry_crm_sync(lead_id)

        self.assertEqual(result["sync_status"], "synced")
        self.assertEqual(result["attempt_count"], 2)
        self.assertEqual(len(consumer.events), 1)
        self.assertEqual(len(transport.calls), 4)
        self.assert_dashboard_state(lead_id, workflow="delivered", crm="synced")
        self.assert_crm_analytics(status="synced", count=1, attempts=2)


