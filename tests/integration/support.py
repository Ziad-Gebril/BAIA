"""Safety checks and deterministic helpers for PostgreSQL integration tests."""

import json
import os
from pathlib import Path
import unittest
from urllib.request import Request

from auth_test_support import TEST_INTERNAL_KEY, TEST_WORKFLOW_KEY, asgi_request
from leadflow.api.intake_middleware import intake_rate_limiter
from leadflow.db.connection import connect
from leadflow.db.migrations import MIGRATIONS_DIR, apply_migrations
from leadflow.integrations.hubspot import HttpResponse


TEST_DATABASE = "leadflow_test"
TEST_DATABASE_USER = "leadflow_test"
TEST_DATABASE_PASSWORD = "leadflow-test-only-password"
TEST_DATABASE_HOST = "postgres"
TEST_CLUSTER = "baia_isolated_integration_test"


def _verify_database_identity(connection) -> None:
    identity = connection.execute(
        "SELECT current_database(), current_user, current_setting('cluster_name')"
    ).fetchone()
    expected = (TEST_DATABASE, TEST_DATABASE_USER, TEST_CLUSTER)
    if identity != expected:
        raise RuntimeError(
            "Integration test database identity check failed; refusing database changes."
        )


def verify_test_database_target() -> None:
    """Fail closed unless the exact ephemeral integration database is selected."""
    expected_environment = {
        "DB_HOST": TEST_DATABASE_HOST,
        "DB_PORT": "5432",
        "DB_NAME": TEST_DATABASE,
        "DB_USER": TEST_DATABASE_USER,
        "DB_PASSWORD": TEST_DATABASE_PASSWORD,
    }
    if any(os.environ.get(key) != value for key, value in expected_environment.items()):
        raise RuntimeError(
            "Integration tests require the isolated test Compose database configuration."
        )
    try:
        with connect() as connection:
            _verify_database_identity(connection)
    except Exception:
        # Do not include connection details or environment values in failures.
        raise RuntimeError(
            "Could not verify the isolated integration database; refusing to continue."
        ) from None


def initialize_test_database() -> None:
    verify_test_database_target()
    apply_migrations()
    expected_versions = {path.name for path in Path(MIGRATIONS_DIR).glob("*.sql")}
    with connect() as connection:
        _verify_database_identity(connection)
        applied_versions = {
            row[0]
            for row in connection.execute("SELECT version FROM schema_migrations").fetchall()
        }
    if applied_versions != expected_versions:
        raise RuntimeError("Integration database does not have every repository migration applied.")


def reset_test_lead_data() -> None:
    """Reset lead-owned data only after verifying the isolated cluster identity."""
    verify_test_database_target()
    with connect() as connection:
        _verify_database_identity(connection)
        connection.execute("TRUNCATE TABLE leads CASCADE")


def fetch_one(query: str, params: tuple[object, ...] = ()):
    verify_test_database_target()
    with connect() as connection:
        _verify_database_identity(connection)
        return connection.execute(query, params).fetchone()


def make_outbox_event_due(event_id: str) -> None:
    verify_test_database_target()
    with connect() as connection:
        _verify_database_identity(connection)
        connection.execute(
            "UPDATE workflow_event_outbox SET next_attempt_at = now() - interval '1 second' WHERE id = %s",
            (event_id,),
        )


def make_crm_retry_due(lead_id: str) -> None:
    verify_test_database_target()
    with connect() as connection:
        _verify_database_identity(connection)
        connection.execute(
            "UPDATE lead_crm_sync_state SET next_retry_at = now() - interval '1 second' WHERE lead_id = %s",
            (lead_id,),
        )


class IsolatedPostgresTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        initialize_test_database()

    def setUp(self) -> None:
        verify_test_database_target()
        reset_test_lead_data()
        intake_rate_limiter.clear()

    def tearDown(self) -> None:
        reset_test_lead_data()
        super().tearDown()


class WebhookAccepted:
    status = 202

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class ScriptedHubSpotTransport:
    """Local fake for all HubSpot HTTP traffic; never opens a socket."""

    def __init__(self, *responses: HttpResponse | BaseException) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def request(self, method, path, headers, body):
        self.calls.append((method, path, headers, body))
        if not self.responses:
            raise AssertionError("Unexpected HubSpot transport request.")
        response = self.responses.pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


class SimulatedN8n:
    """Runs the API calls made by the workflows without starting n8n."""

    def __init__(self, crm_transport: ScriptedHubSpotTransport) -> None:
        self.crm_transport = crm_transport
        self.events: list[dict[str, object]] = []
        self.routing_data: list[dict[str, object]] = []
        self.followups: list[dict[str, object]] = []
        self.crm_results: list[dict[str, object]] = []
        self.crm_webhook_calls: list[dict[str, object]] = []

    def receive_new_lead(self, request: Request, *, timeout: float):
        if timeout != 10:
            raise AssertionError("The dispatcher timeout contract changed.")
        if request.full_url != "http://gateway:8080/webhook/leadflow-new-lead":
            raise AssertionError("The dispatcher did not target the authenticated gateway webhook.")
        if request.get_header("X-leadflow-workflow-key") != TEST_WORKFLOW_KEY:
            raise AssertionError("The simulated n8n webhook received no valid workflow credential.")
        event = json.loads(request.data or b"{}")
        if set(event) != {"event_id", "event_type", "lead_id"}:
            raise AssertionError("The dispatcher payload was not the minimal lead event.")
        if event["event_type"] != "lead.created":
            raise AssertionError("Unexpected workflow event type.")
        self.events.append(event)
        self._run_workflow_001(event)
        return WebhookAccepted()

    def _run_workflow_001(self, event: dict[str, object]) -> None:
        lead_id = str(event["lead_id"])
        status_code, routing, _ = asgi_request(
            "GET",
            f"/internal/workflow/leads/{lead_id}",
            headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
        )
        if status_code != 200:
            raise AssertionError("Simulated Workflow 001 could not fetch routing data.")
        if set(routing) != {
            "id", "lead_type", "urgency", "intent", "requires_human_review", "confidence",
        }:
            raise AssertionError("Workflow routing endpoint returned unexpected fields.")
        self.routing_data.append(routing)

        review = routing["requires_human_review"]
        followup_status = "pending_human_review" if review else "queued"
        notification_label = "human_review" if review else "normal"
        status_code, followup, _ = asgi_request(
            "POST",
            f"/leads/{lead_id}/follow-ups",
            body={
                "workflow_key": "workflow_001_new_lead_processing",
                "status": followup_status,
                "notification_mode": "mock",
                "notification_label": notification_label,
            },
            headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
        )
        if status_code not in {200, 201}:
            raise AssertionError("Simulated Workflow 001 could not record its follow-up.")
        self.followups.append(followup)

        # Workflow 001 only queues the CRM workflow for the normal route.
        if followup_status == "queued":
            self._run_workflow_002(lead_id)

    def _run_workflow_002(self, lead_id: str) -> None:
        if not self._webhook_credential_is_valid():
            raise AssertionError("Simulated Workflow 002 received no valid webhook credential.")
        self.crm_webhook_calls.append({"lead_id": lead_id, "authenticated": True})
        result = self._call_internal_crm_api(lead_id)
        self.crm_results.append(result)

    @staticmethod
    def _webhook_credential_is_valid() -> bool:
        # The simulated second workflow uses the same stored n8n credential;
        # retain only the verification result, not the credential value.
        return TEST_WORKFLOW_KEY == os.environ.get("LEADFLOW_WORKFLOW_API_KEY")

    def retry_crm_sync(self, lead_id: str) -> dict[str, object]:
        """Simulate Workflow 002 polling again after its persisted wait expires."""
        return self._call_internal_crm_api(lead_id)

    def _call_internal_crm_api(self, lead_id: str) -> dict[str, object]:
        result_client = self.crm_transport
        # The app service creates its client normally, but this factory always
        # returns the local transport-backed client during the simulated run.
        from leadflow.integrations.hubspot import HubSpotClient
        from leadflow.services import hubspot_sync
        from unittest.mock import patch

        fake_client = HubSpotClient("synthetic-hubspot-test-key", transport=result_client)
        with patch.object(hubspot_sync, "HubSpotClient", return_value=fake_client):
            status_code, body, _ = asgi_request(
                "POST",
                f"/internal/leads/{lead_id}/crm-sync",
                headers={"X-LeadFlow-Internal-Key": TEST_INTERNAL_KEY},
            )
        if status_code != 200:
            raise AssertionError("Simulated Workflow 002 could not call the internal CRM API.")
        return body
