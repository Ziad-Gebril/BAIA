"""Authentication and retry behavior for the n8n outbox dispatcher."""

import http.client
import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from urllib.error import HTTPError

from leadflow.services import workflow_dispatch


class _Response:
    status = 202

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class WorkflowDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "synthetic-workflow-key-that-must-not-be-logged"
        self.event = {
            "event_id": "synthetic-event-id",
            "event_type": "lead.created",
            "lead_id": "synthetic-lead-id",
        }

    def test_default_dispatch_url_targets_authenticated_gateway(self) -> None:
        event = {"id": "outbox-row-id", "event_payload": self.event, "attempts": 1}
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("N8N_NEW_LEAD_WEBHOOK_URL", None)
            with (
                patch.object(
                    workflow_dispatch,
                    "load_auth_settings",
                    return_value=SimpleNamespace(workflow_api_key=self.secret),
                ),
                patch.object(workflow_dispatch, "claim_workflow_events", return_value=[event]),
                patch.object(workflow_dispatch, "urlopen", return_value=_Response()) as urlopen,
                patch.object(workflow_dispatch, "mark_workflow_event_delivered"),
                patch.object(workflow_dispatch, "mark_workflow_event_failed"),
            ):
                workflow_dispatch.dispatch_pending_workflow_events()
        request = urlopen.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "http://gateway:8080/webhook/leadflow-new-lead",
        )

    def test_dispatch_sends_workflow_key_and_marks_successful_delivery(self) -> None:
        event = {"id": "outbox-row-id", "event_payload": self.event, "attempts": 1}
        with patch.dict(os.environ, {"N8N_NEW_LEAD_WEBHOOK_URL": "http://gateway:8080/custom"}), \
             patch.object(workflow_dispatch, "load_auth_settings", return_value=SimpleNamespace(
                 workflow_api_key=self.secret,
             )) as load_settings, \
             patch.object(workflow_dispatch, "claim_workflow_events", return_value=[event]), \
             patch.object(workflow_dispatch, "urlopen", return_value=_Response()) as urlopen, \
             patch.object(workflow_dispatch, "mark_workflow_event_delivered") as delivered, \
             patch.object(workflow_dispatch, "mark_workflow_event_failed") as failed:
            workflow_dispatch.dispatch_pending_workflow_events()

        load_settings.assert_called_once_with()
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("X-leadflow-workflow-key"), self.secret)
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertEqual(json.loads(request.data), self.event)
        self.assertEqual(urlopen.call_args.kwargs["timeout"], 10)
        delivered.assert_called_once_with("outbox-row-id")
        failed.assert_not_called()

    def test_dispatch_retries_failure_without_logging_secret(self) -> None:
        event = {"id": "outbox-row-id", "event_payload": self.event, "attempts": 2}
        with patch.dict(os.environ, {"N8N_NEW_LEAD_WEBHOOK_URL": "http://gateway:8080/custom"}), \
             patch.object(workflow_dispatch, "load_auth_settings", return_value=SimpleNamespace(
                 workflow_api_key=self.secret,
             )), \
             patch.object(workflow_dispatch, "claim_workflow_events", return_value=[event]), \
             patch.object(workflow_dispatch, "_post_event", return_value="webhook_unavailable"), \
             patch.object(workflow_dispatch, "mark_workflow_event_delivered") as delivered, \
             patch.object(workflow_dispatch, "mark_workflow_event_failed") as failed, \
             self.assertLogs(workflow_dispatch.logger, level="WARNING") as captured:
            workflow_dispatch.dispatch_pending_workflow_events()

        delivered.assert_not_called()
        failed.assert_called_once_with("outbox-row-id", 2, "webhook_unavailable")
        self.assertIn("webhook_unavailable", captured.output[0])
        self.assertNotIn(self.secret, "\n".join(captured.output))

    def test_http_failure_and_timeout_return_event_to_retry_queue(self) -> None:
        failures = (
            (HTTPError("http://n8n/webhook", 503, "unavailable", {}, None), "webhook_http_503"),
            (TimeoutError("synthetic timeout"), "webhook_unavailable"),
            (http.client.BadStatusLine("synthetic malformed response"), "webhook_network_error"),
        )
        for exception, error_code in failures:
            with self.subTest(error_code=error_code):
                event = {
                    "id": "outbox-row-id",
                    "event_payload": self.event,
                    "attempts": 3,
                }
                with (
                    patch.dict(os.environ, {"N8N_NEW_LEAD_WEBHOOK_URL": "http://gateway:8080/custom"}),
                    patch.object(
                        workflow_dispatch,
                        "load_auth_settings",
                        return_value=SimpleNamespace(workflow_api_key=self.secret),
                    ),
                    patch.object(workflow_dispatch, "claim_workflow_events", return_value=[event]),
                    patch.object(workflow_dispatch, "urlopen", side_effect=exception),
                    patch.object(workflow_dispatch, "mark_workflow_event_delivered") as delivered,
                    patch.object(workflow_dispatch, "mark_workflow_event_failed") as failed,
                ):
                    workflow_dispatch.dispatch_pending_workflow_events()

                delivered.assert_not_called()
                failed.assert_called_once_with("outbox-row-id", 3, error_code)

    def test_protocol_failure_is_safely_converted_by_post_helper(self) -> None:
        with patch.object(
            workflow_dispatch,
            "urlopen",
            side_effect=http.client.IncompleteRead(b"partial response"),
        ):
            result = workflow_dispatch._post_event(
                "http://gateway:8080/webhook/leadflow-new-lead",
                self.event,
                self.secret,
            )
        self.assertEqual(result, "webhook_network_error")

    def test_empty_webhook_url_preserves_safe_failure_state(self) -> None:
        event = {"id": "outbox-row-id", "event_payload": self.event, "attempts": 1}
        with patch.dict(os.environ, {"N8N_NEW_LEAD_WEBHOOK_URL": ""}), \
             patch.object(workflow_dispatch, "load_auth_settings", return_value=SimpleNamespace(
                 workflow_api_key=self.secret,
             )), \
             patch.object(workflow_dispatch, "claim_workflow_events", return_value=[event]), \
             patch.object(workflow_dispatch, "_post_event") as post_event, \
             patch.object(workflow_dispatch, "mark_workflow_event_failed") as failed, \
             patch.object(workflow_dispatch, "logger"):
            workflow_dispatch.dispatch_pending_workflow_events()

        post_event.assert_not_called()
        failed.assert_called_once_with("outbox-row-id", 1, "webhook_url_not_configured")


if __name__ == "__main__":
    unittest.main()
