"""Analytics API and aggregation tests using synthetic rows only."""

import asyncio
import json
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch

from leadflow.db import analytics as analytics_db
from leadflow.db.connection import DatabaseUnavailableError
from leadflow.main import app


AS_OF = datetime(2026, 12, 10, 15, 30, tzinfo=timezone.utc)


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


def trend_row(
    bucket: date | None,
    total: int | None,
    *,
    repair: int = 0,
    low: int = 0,
    medium: int = 0,
    high: int = 0,
    current: int = 0,
    previous: int = 0,
) -> tuple[object, ...]:
    types = [repair, 0, 0, 0, 0, 0, 0]
    urgency = [low, medium, high, 0]
    return (bucket, total, *types, *urgency, current, previous)


class FakeCursor:
    def __init__(self, *, rows=(), one=None):
        self.rows = rows
        self.one = one

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.one


class FakeConnection:
    def __init__(self, results):
        self.results = list(results)
        self.calls: list[tuple[str, object]] = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        result = self.results.pop(0)
        return result


class TrendWindowTests(unittest.TestCase):
    def test_day_windows_are_adjacent_half_open_periods(self) -> None:
        window = analytics_db.build_trend_window("7d", today_utc=date(2026, 12, 10))
        self.assertEqual(window["current_start"], date(2026, 12, 4))
        self.assertEqual(window["current_end"], date(2026, 12, 11))
        self.assertEqual(window["previous_start"], date(2026, 11, 27))
        self.assertEqual(window["previous_end"], window["current_start"])
        self.assertEqual(window["bucket_start"], date(2026, 12, 4))
        self.assertEqual(window["bucket_end"], date(2026, 12, 10))

    def test_90_day_range_uses_week_buckets_without_changing_exact_range(self) -> None:
        window = analytics_db.build_trend_window("90d", today_utc=date(2026, 12, 10))
        self.assertEqual(window["granularity"], "week")
        self.assertEqual(window["current_start"], date(2026, 9, 12))
        self.assertEqual(window["current_end"], date(2026, 12, 11))
        self.assertEqual(window["previous_start"], date(2026, 6, 14))
        self.assertEqual(window["bucket_start"], date(2026, 9, 7))
        self.assertEqual(window["bucket_end"], date(2026, 12, 7))

    def test_all_time_uses_month_buckets_and_equal_previous_span(self) -> None:
        window = analytics_db.build_trend_window(
            "all", today_utc=date(2026, 12, 10), first_lead_date=date(2025, 2, 18)
        )
        self.assertEqual(window["granularity"], "month")
        self.assertEqual(window["current_start"], date(2025, 2, 18))
        self.assertEqual(window["current_end"], date(2026, 12, 11))
        self.assertEqual(window["previous_end"], date(2025, 2, 18))
        self.assertEqual(window["bucket_start"], date(2025, 2, 1))
        self.assertEqual(window["bucket_end"], date(2026, 12, 1))
        self.assertEqual(
            (window["current_end"] - window["current_start"]).days,
            (window["previous_end"] - window["previous_start"]).days,
        )

    def test_empty_range_is_zero_filled_for_every_day(self) -> None:
        window = analytics_db.build_trend_window("7d", today_utc=date(2026, 12, 10))
        series = analytics_db._complete_series({}, window)
        self.assertEqual(len(series), 7)
        self.assertEqual([point["bucket_start"] for point in series][0], date(2026, 12, 4))
        self.assertTrue(all(point["total"] == 0 for point in series))
        self.assertTrue(all(set(point["lead_types"].values()) == {0} for point in series))
        self.assertTrue(all(set(point["urgency"].values()) == {0} for point in series))

    def test_empty_all_time_has_no_fabricated_buckets(self) -> None:
        window = analytics_db.build_trend_window("all", today_utc=date(2026, 12, 10))
        self.assertIsNone(window["current_start"])
        self.assertEqual(analytics_db._complete_series({}, window), [])


class TrendQueryTests(unittest.TestCase):
    def test_empty_all_time_returns_empty_series_without_range_query(self) -> None:
        connection = FakeConnection([FakeCursor(one=(None,))])
        with patch.object(analytics_db, "connect", return_value=connection):
            result = analytics_db.get_lead_trends("all", now=AS_OF)
        self.assertEqual(result["current_leads"], 0)
        self.assertEqual(result["previous_leads"], 0)
        self.assertEqual(result["series"], [])
        self.assertEqual(len(connection.calls), 1)

    def test_empty_current_and_previous_periods_have_zero_series_and_null_percent(self) -> None:
        connection = FakeConnection([FakeCursor(one=(None,)), FakeCursor(rows=[trend_row(None, None)])])
        with patch.object(analytics_db, "connect", return_value=connection):
            result = analytics_db.get_lead_trends("7d", now=AS_OF)
        self.assertEqual(result["current_leads"], 0)
        self.assertEqual(result["previous_leads"], 0)
        self.assertEqual(result["lead_count_change"], 0)
        self.assertIsNone(result["percentage_change"])
        self.assertEqual(len(result["series"]), 7)
        self.assertTrue(all(point["total"] == 0 for point in result["series"]))

    def test_zero_previous_leads_reports_new_activity_without_division(self) -> None:
        connection = FakeConnection([FakeCursor(rows=[trend_row(
            date(2026, 12, 10), 2, repair=2, low=1, high=1, current=2, previous=0
        )])])
        with patch.object(analytics_db, "connect", return_value=connection):
            result = analytics_db.get_lead_trends("7d", now=AS_OF)
        self.assertEqual(result["current_leads"], 2)
        self.assertEqual(result["previous_leads"], 0)
        self.assertEqual(result["lead_count_change"], 2)
        self.assertIsNone(result["percentage_change"])

    def test_query_uses_utc_half_open_boundaries_and_parameterized_dates(self) -> None:
        connection = FakeConnection([FakeCursor(rows=[trend_row(None, None)])])
        with patch.object(analytics_db, "connect", return_value=connection):
            analytics_db.get_lead_trends("7d", now=AS_OF)
        sql, params = connection.calls[0]
        self.assertIn("created_at >= (b.previous_start::timestamp AT TIME ZONE 'UTC')", sql)
        self.assertIn("created_at < (b.current_end::timestamp AT TIME ZONE 'UTC')", sql)
        self.assertEqual(params[:3], (date(2026, 11, 27), date(2026, 12, 4), date(2026, 12, 11)))


class CrmPerformanceTests(unittest.TestCase):
    def test_rate_uses_currently_synced_over_attempted_eligible_leads(self) -> None:
        connection = FakeConnection([
            FakeCursor(rows=[("synced", 2), ("retrying", 1), ("eligible", 1), ("held_for_review", 2)]),
            FakeCursor(one=(3, 2, 5, 5 / 3, 3, AS_OF)),
        ])
        with patch.object(analytics_db, "connect", return_value=connection):
            result = analytics_db.get_crm_performance(now=AS_OF)
        self.assertEqual(result["metric_scope"], "current_state")
        self.assertEqual(result["synced_leads"], 2)
        self.assertEqual(result["attempted_eligible_leads"], 3)
        self.assertEqual(result["success_rate_percent"], 66.7)
        self.assertEqual(result["total_attempts"], 5)
        self.assertEqual(result["average_attempts_per_attempted_lead"], 1.67)
        self.assertIn("attempt_count > 0 AND sync_status <> 'held_for_review'", connection.calls[1][0])

    def test_zero_attempted_leads_has_no_success_rate(self) -> None:
        connection = FakeConnection([
            FakeCursor(rows=[]), FakeCursor(one=(0, 0, 0, None, 0, None)),
        ])
        with patch.object(analytics_db, "connect", return_value=connection):
            result = analytics_db.get_crm_performance(now=AS_OF)
        self.assertIsNone(result["success_rate_percent"])
        self.assertEqual(result["attempted_eligible_leads"], 0)
        self.assertEqual(result["status_distribution"][0]["count"], 0)


class AnalyticsEndpointTests(unittest.TestCase):
    def test_trend_endpoint_returns_comparison_and_rejects_unknown_range(self) -> None:
        response = {
            "range": "30d", "granularity": "day", "timezone": "UTC",
            "current_start": date(2026, 11, 11), "current_end_exclusive": date(2026, 12, 11),
            "current_leads": 4, "previous_leads": 2, "lead_count_change": 2,
            "percentage_change": 100.0, "series": [],
        }
        with patch.object(analytics_db, "get_lead_trends", return_value=response):
            code, body = asgi_request("GET", "/analytics/lead-trends?range=30d")
        self.assertEqual(code, 200)
        self.assertEqual(body["percentage_change"], 100.0)
        self.assertEqual(body["lead_count_change"], 2)
        code, _ = asgi_request("GET", "/analytics/lead-trends?range=2d")
        self.assertEqual(code, 422)

    def test_crm_endpoint_exposes_rate_numerator_and_denominator(self) -> None:
        response = {
            "metric_scope": "current_state", "snapshot_at": AS_OF,
            "status_distribution": [{"status": "synced", "count": 2}],
            "synced_leads": 2, "attempted_eligible_leads": 3,
            "success_rate_percent": 66.7, "total_attempts": 5,
            "average_attempts_per_attempted_lead": 1.67,
            "maximum_attempts_for_a_lead": 3, "most_recent_attempt_at": AS_OF,
        }
        with patch.object(analytics_db, "get_crm_performance", return_value=response):
            code, body = asgi_request("GET", "/analytics/crm-performance")
        self.assertEqual(code, 200)
        self.assertEqual(body["metric_scope"], "current_state")
        self.assertEqual(body["synced_leads"], 2)
        self.assertEqual(body["attempted_eligible_leads"], 3)

    def test_database_outage_returns_safe_service_unavailable(self) -> None:
        with patch.object(analytics_db, "get_lead_trends", side_effect=DatabaseUnavailableError):
            code, body = asgi_request("GET", "/analytics/lead-trends")
        self.assertEqual(code, 503)
        self.assertEqual(body["detail"], "Analytics data is temporarily unavailable.")


if __name__ == "__main__":
    unittest.main()
