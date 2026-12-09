"""Unit tests for the Stage 1 CRM synchronization gate."""

import math
import unittest
from uuid import uuid4

from leadflow.db.crm_sync import create_initial_crm_sync_state
from leadflow.services.crm_eligibility import initial_crm_sync_status


def valid_classification(**overrides: object) -> dict[str, object]:
    values: dict[str, object] = {
        "lead_type": "repair",
        "urgency": "medium",
        "intent": "service_request",
        "summary": "Synthetic classified lead.",
        "requires_human_review": False,
        "confidence": 0.9,
        "source": "fallback",
        "model": "synthetic-test",
    }
    values.update(overrides)
    return values


class CrmEligibilityTests(unittest.TestCase):
    def test_eligible_lead_passes_gate(self) -> None:
        self.assertEqual(initial_crm_sync_status(valid_classification()), "eligible")

    def test_exact_confidence_threshold_is_eligible(self) -> None:
        self.assertEqual(
            initial_crm_sync_status(valid_classification(confidence=0.7)),
            "eligible",
        )

    def test_each_review_condition_independently_holds_sync(self) -> None:
        cases = (
            {"requires_human_review": True},
            {"confidence": 0.69},
            {"lead_type": "unknown"},
            {"urgency": "high"},
            {"urgency": "unknown"},
        )
        for overrides in cases:
            with self.subTest(overrides=overrides):
                self.assertEqual(
                    initial_crm_sync_status(valid_classification(**overrides)),
                    "held_for_review",
                )

    def test_all_known_categories_except_unknown_are_eligible(self) -> None:
        for lead_type in (
            "repair",
            "installation",
            "replacement",
            "maintenance",
            "quote",
            "other",
        ):
            with self.subTest(lead_type=lead_type):
                self.assertEqual(
                    initial_crm_sync_status(valid_classification(lead_type=lead_type)),
                    "eligible",
                )

    def test_missing_or_malformed_classification_is_held(self) -> None:
        cases: tuple[object, ...] = (
            None,
            {},
            valid_classification(confidence="0.9"),
            valid_classification(confidence=True),
            valid_classification(confidence=1.1),
            valid_classification(confidence=math.nan),
            valid_classification(lead_type="hvac repair"),
            valid_classification(urgency="critical"),
            valid_classification(requires_human_review=0),
        )
        for classification in cases:
            with self.subTest(classification=classification):
                self.assertEqual(
                    initial_crm_sync_status(classification), "held_for_review"
                )

    def test_repeated_evaluation_uses_one_idempotent_record(self) -> None:
        class FakeConnection:
            def __init__(self) -> None:
                self.records: dict[object, str] = {}
                self.statements: list[str] = []

            def execute(self, statement: str, parameters: tuple[object, ...]):
                self.statements.append(statement)
                if statement.lstrip().startswith("INSERT"):
                    lead_id, status = parameters
                    if lead_id in self.records:
                        return FakeCursor(None)
                    self.records[lead_id] = status
                    return FakeCursor((status,))
                (lead_id,) = parameters
                return FakeCursor((self.records.get(lead_id),))

        class FakeCursor:
            def __init__(self, row: tuple[object, ...] | None) -> None:
                self.row = row

            def fetchone(self) -> tuple[object, ...] | None:
                return self.row

        connection = FakeConnection()
        lead_id = uuid4()
        first = create_initial_crm_sync_state(
            connection, lead_id, valid_classification(requires_human_review=True)
        )
        second = create_initial_crm_sync_state(
            connection, lead_id, valid_classification()
        )

        self.assertEqual(first, "held_for_review")
        self.assertEqual(second, "held_for_review")
        self.assertEqual(connection.records, {lead_id: "held_for_review"})
        self.assertEqual(len(connection.statements), 3)
        self.assertIn("ON CONFLICT (lead_id) DO NOTHING", connection.statements[0])


if __name__ == "__main__":
    unittest.main()
