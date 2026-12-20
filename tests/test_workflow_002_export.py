"""Static safety and wiring checks for the Workflow 002 exports."""

import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
W1_PATH = ROOT / "workflows/n8n/workflow_001_new_lead_processing.json"
W2_PATH = ROOT / "workflows/n8n/workflow_002_hubspot_crm_synchronization.json"


def load_workflow(path: Path) -> dict[str, object]:
    return json.loads(path.read_text(encoding="utf-8"))


def nodes_by_name(workflow: dict[str, object]) -> dict[str, dict[str, object]]:
    return {node["name"]: node for node in workflow["nodes"]}


class Workflow002ExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w1 = load_workflow(W1_PATH)
        self.w2 = load_workflow(W2_PATH)
        self.w1_nodes = nodes_by_name(self.w1)
        self.w2_nodes = nodes_by_name(self.w2)

    def test_exports_are_inactive_and_have_no_secret_or_credential_binding(self) -> None:
        self.assertFalse(self.w1["active"])
        self.assertFalse(self.w2["active"])
        serialized = json.dumps((self.w1, self.w2))
        for secret_marker in (
            "LEADFLOW_INTERNAL_API_KEY",
            "LEADFLOW_WORKFLOW_API_KEY",
            "HUBSPOT_SERVICE_KEY",
            "synthetic-workflow-key-that-must-not-be-logged",
        ):
            self.assertNotIn(secret_marker, serialized)
        for workflow in (self.w1, self.w2):
            for node in workflow["nodes"]:
                self.assertNotIn("credentials", node)
        self.assertNotIn("X-LeadFlow-Internal-Key", serialized)
        call = self.w2_nodes["Call FastAPI CRM Sync"]
        self.assertEqual(call["parameters"]["genericAuthType"], "httpHeaderAuth")

    def test_gateway_authenticates_both_webhooks_without_n8n_auth_persistence(self) -> None:
        w1_webhook = self.w1_nodes["New Lead Webhook"]
        self.assertEqual(w1_webhook["parameters"]["path"], "leadflow-new-lead")
        self.assertEqual(w1_webhook["parameters"]["authentication"], "none")
        self.assertEqual(w1_webhook["parameters"]["responseMode"], "responseNode")

        w2_webhook = self.w2_nodes["CRM Sync Webhook"]
        self.assertEqual(w2_webhook["parameters"]["path"], "leadflow-crm-sync")
        self.assertEqual(w2_webhook["parameters"]["authentication"], "none")
        self.assertEqual(w2_webhook["parameters"]["responseMode"], "onReceived")

    def test_w1_internal_w2_request_uses_generic_header_auth(self) -> None:
        request = self.w1_nodes["Queue Workflow 002 CRM Sync"]
        self.assertEqual(request["parameters"]["authentication"], "genericCredentialType")
        self.assertEqual(request["parameters"]["genericAuthType"], "httpHeaderAuth")
        self.assertEqual(
            request["parameters"]["url"],
            "http://api:8000/webhook/leadflow-crm-sync",
        )
        self.assertEqual(request["parameters"]["method"], "POST")

    def test_all_export_connections_reference_existing_nodes(self) -> None:
        for workflow in (self.w1, self.w2):
            names = {node["name"] for node in workflow["nodes"]}
            ids = [node["id"] for node in workflow["nodes"]]
            self.assertEqual(len(ids), len(set(ids)))
            for outputs in workflow["connections"].values():
                for branches in outputs.values():
                    for branch in branches:
                        for destination in branch:
                            self.assertIn(destination["node"], names)

    def test_w1_triggers_w2_only_after_the_normal_follow_up(self) -> None:
        connections = self.w1["connections"]
        self.assertEqual(
            connections["Mock Human Review Notification"]["main"][0][0]["node"],
            "Record Idempotent Follow-up",
        )
        self.assertEqual(
            connections["Mock Normal Notification"]["main"][0][0]["node"],
            "Record Idempotent Follow-up",
        )
        self.assertEqual(
            connections["Record Idempotent Follow-up"]["main"][0][0]["node"],
            "Normal Follow-up Is Queued",
        )
        self.assertEqual(
            connections["Normal Follow-up Is Queued"]["main"][0][0]["node"],
            "Queue Workflow 002 CRM Sync",
        )
        self.assertEqual(
            connections["Normal Follow-up Is Queued"]["main"][1][0]["node"],
            "Return Processed Result",
        )
        self.assertEqual(
            self.w1_nodes["Normal Follow-up Is Queued"]["parameters"]["conditions"]["conditions"][0]["rightValue"],
            "queued",
        )
        self.assertEqual(
            self.w1_nodes["New Lead Webhook"]["parameters"]["path"],
            "leadflow-new-lead",
        )

    def test_w1_workflow_api_calls_use_credential_reference_without_embedded_secret(self) -> None:
        for node_name in ("Fetch Workflow Routing Data", "Record Idempotent Follow-up"):
            node = self.w1_nodes[node_name]
            self.assertEqual(node["parameters"]["authentication"], "genericCredentialType")
            self.assertEqual(node["parameters"]["genericAuthType"], "httpHeaderAuth")
            self.assertNotIn("credentials", node)
        serialized = json.dumps(self.w1)
        self.assertNotIn("LEADFLOW_WORKFLOW_API_KEY", serialized)
        self.assertNotIn("X-LeadFlow-Workflow-Key", serialized)

    def test_w1_uses_minimal_workflow_endpoint_without_changing_credentials_or_routing(self) -> None:
        fetch = self.w1_nodes["Fetch Workflow Routing Data"]
        self.assertEqual(
            fetch["parameters"]["url"],
            "={{ 'http://api:8000/internal/workflow/leads/' + $json.lead_id }}",
        )
        self.assertEqual(fetch["parameters"]["genericAuthType"], "httpHeaderAuth")
        validator = self.w1_nodes["Validate Workflow Routing Data"]["parameters"]["jsCode"]
        for field in ("lead_type", "urgency", "intent", "requires_human_review", "confidence"):
            self.assertIn(f"lead.{field}", validator)
        for private_field in ("full_name", "email", "phone", "company", "message", "summary"):
            self.assertNotIn(f"lead.{private_field}", validator)
        self.assertFalse(self.w1["settings"]["saveExecutionProgress"])
        self.assertEqual(
            self.w1["connections"]["Validate Workflow Routing Data"]["main"][0][0]["node"],
            "Lead Is Complete",
        )
        self.assertEqual(
            self.w1["connections"]["Normal Follow-up Is Queued"]["main"][0][0]["node"],
            "Queue Workflow 002 CRM Sync",
        )
        follow_up = self.w1_nodes["Record Idempotent Follow-up"]
        self.assertEqual(
            follow_up["parameters"]["url"],
            "={{ 'http://api:8000/leads/' + $json.lead_id + '/follow-ups' }}",
        )

    def test_w2_calls_internal_endpoint_with_uuid_only_and_retries_boundedly(self) -> None:
        webhook = self.w2_nodes["CRM Sync Webhook"]
        self.assertEqual(webhook["parameters"]["path"], "leadflow-crm-sync")
        self.assertEqual(webhook["parameters"]["authentication"], "none")
        self.assertEqual(webhook["parameters"]["responseMode"], "onReceived")
        call = self.w2_nodes["Call FastAPI CRM Sync"]
        self.assertEqual(
            call["parameters"]["url"],
            "={{ 'http://api:8000/internal/leads/' + $json.lead_id + '/crm-sync' }}",
        )
        self.assertEqual(call["maxTries"], 3)
        self.assertTrue(call["retryOnFail"])

        validator = self.w2_nodes["Validate CRM Sync Event"]["parameters"]["jsCode"]
        self.assertIn("body.lead_id", validator)
        self.assertNotIn("body.email", validator)
        result_code = self.w2_nodes["Normalize CRM Sync Result"]["parameters"]["jsCode"]
        for state in (
            "synced",
            "held_for_review",
            "retrying",
            "auth_error",
            "failed_permanent",
            "retry_exhausted",
        ):
            self.assertIn(state, result_code)
        self.assertIn("attemptCount >= 8", result_code)
        self.assertEqual(
            self.w2["connections"]["Wait Until FastAPI Retry Time"]["main"][0][0]["node"],
            "Call FastAPI CRM Sync",
        )
        self.assertEqual(
            self.w2_nodes["Wait Until FastAPI Retry Time"]["parameters"]["resume"],
            "specificTime",
        )

    def test_w1_preserves_follow_up_response_and_failure_outbox_path(self) -> None:
        response = self.w1_nodes["Return Processed Result"]["parameters"]["responseBody"]
        self.assertEqual(
            response,
            "={{ $items('Record Idempotent Follow-up')[0].json }}",
        )
        self.assertEqual(
            self.w1["connections"]["Queue Workflow 002 CRM Sync"]["main"][1][0]["node"],
            "Return Retryable Failure",
        )
        self.assertEqual(
            self.w1["connections"]["Return Retryable Failure"]["main"][0][0]["node"],
            "Mark Execution Failed",
        )


if __name__ == "__main__":
    unittest.main()
