"""Security and response-shape tests for Workflow 001's narrow lead endpoint."""

import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from auth_test_support import TEST_INTERNAL_KEY, TEST_WORKFLOW_KEY, asgi_request, auth_environment


class WorkflowMinimalApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lead_id = uuid4()
        self.routing_data = {
            "id": self.lead_id,
            "lead_type": "repair",
            "urgency": "medium",
            "intent": "service_request",
            "requires_human_review": False,
            "confidence": 0.91,
        }
        self.path = f"/internal/workflow/leads/{self.lead_id}"

    def test_requires_the_dedicated_workflow_key(self) -> None:
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.internal_workflow.get_workflow_lead", return_value=self.routing_data,
        ) as get_lead:
            missing, _, _ = asgi_request("GET", self.path)
            invalid, _, _ = asgi_request(
                "GET", self.path, headers={"X-LeadFlow-Workflow-Key": "invalid-key"},
            )
            crm_key, _, _ = asgi_request(
                "GET", self.path, headers={"X-LeadFlow-Workflow-Key": TEST_INTERNAL_KEY},
            )
            self.assertEqual((missing, invalid, crm_key), (401, 401, 401))
            get_lead.assert_not_called()

    def test_workflow_key_returns_only_approved_non_pii_fields(self) -> None:
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.internal_workflow.get_workflow_lead", return_value=self.routing_data,
        ):
            code, body, _ = asgi_request(
                "GET", self.path,
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(code, 200)
        self.assertEqual(set(body), {
            "id", "lead_type", "urgency", "intent", "requires_human_review", "confidence",
        })
        serialized = str(body).casefold()
        for sensitive_field in (
            "full_name", "email", "phone", "company", "original_submission", "message",
            "summary", "source", "model",
        ):
            self.assertNotIn(sensitive_field, serialized)

    def test_missing_lead_returns_not_found(self) -> None:
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.internal_workflow.get_workflow_lead", return_value=None,
        ):
            code, _, _ = asgi_request(
                "GET", self.path,
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(code, 404)


if __name__ == "__main__":
    unittest.main()
