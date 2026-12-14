"""Durable workflow outbox event creation and recovery contracts."""

import unittest
from uuid import uuid4
from unittest.mock import patch

from leadflow.db import workflows


class _Cursor:
    def __init__(self, rows=()):
        self._rows = list(rows)

    def fetchall(self):
        return self._rows


class _Connection:
    def __init__(self, rows=()):
        self.rows = rows
        self.calls: list[tuple[str, tuple[object, ...] | None]] = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, query, params=None):
        self.calls.append((query, params))
        return _Cursor(self.rows)


class WorkflowOutboxTests(unittest.TestCase):
    def test_lead_creation_enqueues_a_minimal_durable_event(self) -> None:
        lead_id = uuid4()
        connection = _Connection()

        workflows.enqueue_lead_created_event(connection, lead_id)

        query, params = connection.calls[0]
        self.assertIn("INSERT INTO workflow_event_outbox", query)
        self.assertEqual(params[1], lead_id)
        payload = params[2].obj
        self.assertEqual(payload["event_type"], "lead.created")
        self.assertEqual(payload["lead_id"], str(lead_id))
        self.assertEqual(payload["event_id"], str(params[0]))
        self.assertEqual(set(payload), {"event_id", "event_type", "lead_id"})

    def test_claim_includes_pending_and_expired_dispatching_events(self) -> None:
        event_id = uuid4()
        payload = {"event_id": str(event_id), "event_type": "lead.created"}
        connection = _Connection([(event_id, payload, 2)])

        with patch.object(workflows, "connect", return_value=connection):
            events = workflows.claim_workflow_events(limit=4)

        query, params = connection.calls[0]
        self.assertIn("status = 'pending' AND next_attempt_at <= now()", query)
        self.assertIn("status = 'dispatching' AND locked_until <= now()", query)
        self.assertIn("FOR UPDATE SKIP LOCKED", query)
        self.assertEqual(params, (4,))
        self.assertEqual(events, [{"id": event_id, "event_payload": payload, "attempts": 2}])

    def test_failed_delivery_is_requeued_with_lock_cleared_and_backoff(self) -> None:
        event_id = uuid4()
        connection = _Connection()

        with patch.object(workflows, "connect", return_value=connection):
            workflows.mark_workflow_event_failed(event_id, attempts=3, error_code="webhook_unavailable")

        query, params = connection.calls[0]
        self.assertIn("SET status = 'pending'", query)
        self.assertIn("locked_until = NULL", query)
        self.assertIn("next_attempt_at = now()", query)
        self.assertEqual(params, ("webhook_unavailable", 20, event_id))


if __name__ == "__main__":
    unittest.main()
