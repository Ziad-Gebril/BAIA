"""Focused SQL mapping tests for live dashboard reliability states."""

import unittest
from unittest.mock import patch

from leadflow.db import dashboard


class Result:
    def __init__(self, *, one=None, all_rows=()):
        self.one = one
        self.all_rows = list(all_rows)

    def fetchone(self):
        return self.one

    def fetchall(self):
        return self.all_rows


class FakeConnection:
    def __init__(self, results):
        self.results = list(results)
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def execute(self, sql, params=()):
        self.queries.append((sql, params))
        return self.results.pop(0)


class DashboardQueryTests(unittest.TestCase):
    def test_overview_groups_workflow_events_into_exclusive_recovery_states(self):
        connection = FakeConnection([
            Result(one=(6, 1)),
            Result(all_rows=[]),
            Result(all_rows=[
                ("pending", 1), ("retrying", 1), ("dispatching", 1),
                ("lease_expired", 1), ("delivered", 1), ("not_enqueued", 1),
            ]),
            Result(all_rows=[]),
            Result(all_rows=[]),
        ])

        with patch("leadflow.db.dashboard.connect", return_value=connection):
            overview = dashboard.get_overview()

        statuses = overview["workflow_delivery"]
        self.assertEqual([item["status"] for item in statuses], [
            "pending", "retrying", "dispatching", "lease_expired", "delivered", "not_enqueued",
        ])
        self.assertEqual(sum(item["count"] for item in statuses), 6)
        sql = connection.queries[2][0]
        self.assertIn("w.status = 'pending' AND w.last_error IS NULL", sql)
        self.assertIn("WHEN w.status = 'pending' THEN 'retrying'", sql)
        self.assertIn("w.locked_until > now() THEN 'dispatching'", sql)
        self.assertIn("WHEN w.status = 'dispatching' THEN 'lease_expired'", sql)

    def test_workflow_filters_use_virtual_states_and_expired_null_leases(self):
        cases = {
            "retrying": "w.status = 'pending' AND w.last_error IS NOT NULL",
            "dispatching": "w.status = 'dispatching' AND w.locked_until > now()",
            "lease_expired": "w.status = 'dispatching' AND (w.locked_until <= now() OR w.locked_until IS NULL)",
        }
        for workflow_status, expected_sql in cases.items():
            with self.subTest(workflow_status=workflow_status):
                connection = FakeConnection([Result(one=(0,)), Result(all_rows=[])])
                with patch("leadflow.db.dashboard.connect", return_value=connection):
                    result = dashboard.list_leads(
                        search=None, lead_type=None, urgency=None,
                        requires_human_review=None, crm_status=None,
                        workflow_status=workflow_status, page=1, page_size=25,
                    )
                self.assertEqual(result["total"], 0)
                self.assertIn(expected_sql, connection.queries[0][0])
                self.assertIn(expected_sql, connection.queries[1][0])


if __name__ == "__main__":
    unittest.main()
