"""Mocked tests for the LeadFlow 0.2 classification policy."""

import asyncio
import os
import unittest
from unittest.mock import patch

from openai import APITimeoutError, OpenAIError
from pydantic import ValidationError
from fastapi.exceptions import RequestValidationError
from starlette.requests import Request

from leadflow.api.schemas import LeadCreate
from leadflow.integrations.openai_classifier import (
    DEFAULT_GROQ_MODEL,
    OpenAIClassification,
    _groq_json_schema,
    classify_with_groq,
    classify_with_openai,
)
from leadflow.services.classification import classify_message
from leadflow.services.intake import accept_lead
from leadflow.main import sanitized_validation_error


def classification(**overrides: object) -> OpenAIClassification:
    values: dict[str, object] = {
        "lead_type": "repair",
        "urgency": "medium",
        "intent": "service_request",
        "summary": "Customer reports an air conditioning problem.",
        "requires_human_review": False,
        "confidence": 0.91,
    }
    values.update(overrides)
    return OpenAIClassification.model_validate(values)


class ClassificationTests(unittest.TestCase):
    @patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-test-key"}, clear=True)
    @patch("leadflow.integrations.openai_classifier._client")
    def test_openai_adapter_sends_only_message_and_uses_default_model(
        self, client: object
    ) -> None:
        parsed = classification()
        client.return_value.responses.parse.return_value.output_parsed = parsed  # type: ignore[attr-defined]
        result = classify_with_openai("Only this customer message")
        self.assertEqual(result, (parsed, "gpt-6-luna"))
        call = client.return_value.responses.parse.call_args  # type: ignore[attr-defined]
        self.assertEqual(call.kwargs["input"], "Only this customer message")
        self.assertEqual(call.kwargs["model"], "gpt-6-luna")
        self.assertEqual(call.kwargs["text_format"], OpenAIClassification)
        self.assertNotIn("email", call.kwargs)
        self.assertNotIn("full_name", call.kwargs)

    @patch.dict(
        os.environ,
        {"OPENAI_API_KEY": "synthetic-test-key", "OPENAI_MODEL": "configured-model"},
        clear=True,
    )
    @patch("leadflow.integrations.openai_classifier._client")
    def test_openai_model_is_configurable(self, client: object) -> None:
        client.return_value.responses.parse.return_value.output_parsed = classification()  # type: ignore[attr-defined]
        result = classify_with_openai("Only this customer message")
        self.assertEqual(result[1], "configured-model")
        self.assertEqual(
            client.return_value.responses.parse.call_args.kwargs["model"],  # type: ignore[attr-defined]
            "configured-model",
        )

    def test_lead_schema_rejects_missing_required_fields(self) -> None:
        with self.assertRaises(ValidationError):
            LeadCreate(email="lead@example.com")  # type: ignore[call-arg]

    def test_lead_schema_rejects_invalid_email(self) -> None:
        with self.assertRaises(ValidationError):
            LeadCreate(full_name="Synthetic Person", email="not-an-email")

    def test_email_whitespace_and_case_normalize_for_deduplication(self) -> None:
        lead = LeadCreate(
            full_name="Synthetic Person", email="  TEST@Example.COM  "
        )
        self.assertEqual(lead.normalized_email, "test@example.com")
        self.assertEqual(lead.email, "  TEST@Example.COM  ")

    @patch("leadflow.services.classification.classify_with_openai")
    def test_valid_classification_is_accepted(self, provider: object) -> None:
        provider.return_value = (classification(), "gpt-6-luna")  # type: ignore[attr-defined]
        result = classify_message("The AC stopped working.")
        self.assertEqual(result.lead_type, "repair")
        self.assertEqual(result.source, "openai")
        self.assertFalse(result.requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_every_allowed_lead_type_is_accepted(self, provider: object) -> None:
        allowed = (
            "repair",
            "installation",
            "replacement",
            "maintenance",
            "quote",
            "other",
            "unknown",
        )
        for lead_type in allowed:
            with self.subTest(lead_type=lead_type):
                provider.return_value = (  # type: ignore[attr-defined]
                    classification(lead_type=lead_type),
                    "gpt-6-luna",
                )
                result = classify_message("Synthetic HVAC request")
                self.assertEqual(result.lead_type, lead_type)
                self.assertEqual(
                    result.requires_human_review, lead_type == "unknown"
                )

    def test_invalid_structured_output_is_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            classification(confidence=1.1)

    def test_unknown_labels_are_rejected(self) -> None:
        with self.assertRaises(ValidationError):
            classification(urgency="critical")
        with self.assertRaises(ValidationError):
            classification(intent="sales")
        with self.assertRaises(ValidationError):
            classification(lead_type="hvac repair")

    @patch("leadflow.services.classification.classify_with_openai")
    def test_policy_routes_invalid_lead_type_to_review(self, provider: object) -> None:
        invalid = OpenAIClassification.model_construct(lead_type="unapproved")
        provider.return_value = (invalid, "gpt-6-luna")  # type: ignore[attr-defined]
        result = classify_message("Synthetic HVAC request")
        self.assertEqual(result.lead_type, "unknown")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_provider_validation_error_uses_review_fallback(self, provider: object) -> None:
        error = ValidationError.from_exception_data("OpenAIClassification", [])
        provider.side_effect = error  # type: ignore[attr-defined]
        result = classify_message("Some message")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_low_confidence_requires_review(self, provider: object) -> None:
        provider.return_value = (classification(confidence=0.69), "gpt-6-luna")  # type: ignore[attr-defined]
        self.assertTrue(classify_message("Request").requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_unknown_category_requires_review(self, provider: object) -> None:
        provider.return_value = (
            classification(lead_type="unknown"),
            "gpt-6-luna",
        )  # type: ignore[attr-defined]
        self.assertTrue(classify_message("Request").requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_high_urgency_requires_review(self, provider: object) -> None:
        provider.return_value = (
            classification(urgency="high"),
            "gpt-6-luna",
        )  # type: ignore[attr-defined]
        self.assertTrue(classify_message("Urgent request").requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_missing_message_uses_fallback_without_provider_call(
        self, provider: object
    ) -> None:
        for message in (None, "", "  \n"):
            result = classify_message(message)
            self.assertEqual(result.urgency, "unknown")
            self.assertTrue(result.requires_human_review)
        provider.assert_not_called()  # type: ignore[attr-defined]

    @patch.dict(os.environ, {"OPENAI_API_KEY": ""})
    def test_missing_api_key_does_not_create_client(self) -> None:
        with patch("leadflow.integrations.openai_classifier._client") as client:
            self.assertIsNone(classify_with_openai("Message"))
            client.assert_not_called()
        result = classify_message("Message")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_openai_timeout_uses_fallback(self, provider: object) -> None:
        provider.side_effect = APITimeoutError(  # type: ignore[attr-defined]
            request=type("RequestStub", (), {"headers": {}})()
        )
        result = classify_message("Message")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)

    @patch("leadflow.services.classification.classify_with_openai")
    def test_openai_api_error_uses_fallback(self, provider: object) -> None:
        provider.side_effect = OpenAIError("synthetic API error")  # type: ignore[attr-defined]
        result = classify_message("Message")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)

    @patch("leadflow.services.intake.persist_lead")
    @patch("leadflow.services.classification.classify_with_openai")
    def test_intake_continues_after_classification_failure(
        self, provider: object, persist: object
    ) -> None:
        provider.side_effect = OpenAIError("synthetic provider outage")  # type: ignore[attr-defined]
        persist.return_value = {"id": "synthetic"}  # type: ignore[attr-defined]
        lead = LeadCreate(full_name="Synthetic Person", email="TEST@example.com", message="Original text")
        with patch("leadflow.services.intake.lead_exists_by_email", return_value=False):
            self.assertEqual(accept_lead(lead), {"id": "synthetic"})
        stored = persist.call_args.kwargs  # type: ignore[attr-defined]
        self.assertEqual(stored["original_submission"]["email"], "TEST@example.com")
        self.assertEqual(stored["original_submission"]["message"], "Original text")
        self.assertEqual(stored["classification"]["source"], "fallback")

    def test_original_submission_snapshot_preserves_raw_fields(self) -> None:
        lead = LeadCreate(
            full_name=" Synthetic Person ",
            email="  TEST@Example.COM  ",
            message="Original customer text",
        )
        with (
            patch("leadflow.services.intake.lead_exists_by_email", return_value=False),
            patch("leadflow.services.intake.classify_message") as classify,
            patch("leadflow.services.intake.persist_lead", return_value={"id": "synthetic"}) as persist,
        ):
            classify.return_value = classification()
            accept_lead(lead)
        snapshot = persist.call_args.kwargs["original_submission"]
        self.assertEqual(
            snapshot,
            {
                "full_name": " Synthetic Person ",
                "email": "  TEST@Example.COM  ",
                "message": "Original customer text",
            },
        )
        self.assertEqual(snapshot["full_name"], " Synthetic Person ")
        self.assertEqual(snapshot["email"], "  TEST@Example.COM  ")
        self.assertEqual(snapshot["message"], "Original customer text")
        self.assertEqual(persist.call_args.kwargs["email"], "test@example.com")

    def test_validation_error_does_not_echo_submitted_value(self) -> None:
        validation = RequestValidationError(
            [
                {
                    "loc": ("body", "email"),
                    "msg": "Invalid value",
                    "type": "value_error",
                    "input": "synthetic-sensitive-value",
                }
            ]
        )
        request = Request({"type": "http", "method": "POST", "path": "/leads"})
        response = asyncio.run(sanitized_validation_error(request, validation))
        self.assertNotIn(b"synthetic-sensitive-value", response.body)
        self.assertIn(b"Invalid value", response.body)


class GroqClassificationTests(unittest.TestCase):
    @patch.dict(os.environ, {"GROQ_API_KEY": "synthetic-groq-key"}, clear=True)
    @patch("leadflow.integrations.openai_classifier.OpenAI")
    def test_groq_client_uses_openai_sdk_and_groq_base_url(
        self, sdk_client: object
    ) -> None:
        from leadflow.integrations.openai_classifier import _groq_client

        _groq_client.cache_clear()
        try:
            _groq_client("synthetic-groq-key")
            sdk_client.assert_called_once_with(  # type: ignore[attr-defined]
                api_key="synthetic-groq-key",
                base_url="https://api.groq.com/openai/v1",
                timeout=20.0,
                max_retries=1,
            )
        finally:
            _groq_client.cache_clear()

    @patch.dict(
        os.environ,
        {"GROQ_API_KEY": "synthetic-groq-key"},
        clear=True,
    )
    @patch("leadflow.integrations.openai_classifier._groq_client")
    def test_groq_uses_strict_schema_and_sends_only_message(
        self, client: object
    ) -> None:
        parsed = classification()
        client.return_value.chat.completions.create.return_value.choices = [  # type: ignore[attr-defined]
            type(
                "Choice",
                (),
                {"message": type("Message", (), {"content": parsed.model_dump_json()})()},
            )()
        ]
        result = classify_with_groq("Only this customer message")
        self.assertEqual(result, (parsed, DEFAULT_GROQ_MODEL))
        call = client.return_value.chat.completions.create.call_args  # type: ignore[attr-defined]
        self.assertEqual(call.kwargs["model"], DEFAULT_GROQ_MODEL)
        self.assertEqual(call.kwargs["messages"][1]["content"], "Only this customer message")
        self.assertEqual(call.kwargs["response_format"]["type"], "json_schema")
        strict_schema = call.kwargs["response_format"]["json_schema"]
        self.assertTrue(strict_schema["strict"])
        self.assertEqual(strict_schema["schema"], _groq_json_schema())
        self.assertNotIn("email", str(call.kwargs["messages"]))
        self.assertNotIn("full_name", str(call.kwargs["messages"]))

    def test_groq_schema_keeps_all_properties_required_and_validation_limits(self) -> None:
        schema = _groq_json_schema()
        self.assertEqual(set(schema["required"]), set(schema["properties"]))
        self.assertIs(schema["additionalProperties"], False)
        self.assertEqual(
            schema["properties"]["lead_type"]["enum"],
            ["repair", "installation", "replacement", "maintenance", "quote", "other", "unknown"],
        )
        self.assertEqual(schema["properties"]["confidence"]["minimum"], 0)
        self.assertEqual(schema["properties"]["confidence"]["maximum"], 1)

    @patch.dict(os.environ, {"GROQ_API_KEY": "synthetic-groq-key"}, clear=True)
    @patch("leadflow.integrations.openai_classifier._groq_client")
    def test_groq_malformed_and_invalid_output_fail_pydantic_validation(
        self, client: object
    ) -> None:
        for content in (
            "not-json",
            '{"lead_type":"unsupported"}',
            '{"lead_type":"repair","urgency":"medium","intent":"service_request","summary":"x","requires_human_review":false,"confidence":2}',
        ):
            client.return_value.chat.completions.create.return_value.choices = [  # type: ignore[attr-defined]
                type("Choice", (), {"message": type("Message", (), {"content": content})()})()
            ]
            with self.subTest(content=content), self.assertRaises((ValueError, ValidationError)):
                classify_with_groq("Synthetic request")

    @patch.dict(os.environ, {"GROQ_API_KEY": "synthetic-groq-key"}, clear=True)
    @patch("leadflow.integrations.openai_classifier._groq_client")
    def test_groq_missing_content_returns_none(self, client: object) -> None:
        client.return_value.chat.completions.create.return_value.choices = [  # type: ignore[attr-defined]
            type("Choice", (), {"message": type("Message", (), {"content": None})()})()
        ]
        self.assertIsNone(classify_with_groq("Synthetic request"))

    @patch.dict(os.environ, {"GROQ_API_KEY": ""}, clear=True)
    @patch("leadflow.integrations.openai_classifier._groq_client")
    def test_groq_missing_key_never_creates_client(self, client: object) -> None:
        self.assertIsNone(classify_with_groq("Synthetic request"))
        client.assert_not_called()  # type: ignore[attr-defined]

    @patch.dict(os.environ, {"GROQ_API_KEY": "synthetic-groq-key"}, clear=True)
    @patch("leadflow.integrations.openai_classifier._groq_client")
    def test_groq_timeout_and_api_errors_use_safe_fallback(self, client: object) -> None:
        for error in (
            APITimeoutError(request=type("RequestStub", (), {"headers": {}})()),
            OpenAIError("synthetic provider error"),
        ):
            client.return_value.chat.completions.create.side_effect = error  # type: ignore[attr-defined]
            with patch.dict(os.environ, {"AI_PROVIDER": "groq"}, clear=False):
                result = classify_message("Synthetic request")
            self.assertEqual(result.source, "fallback")
            self.assertTrue(result.requires_human_review)

    @patch.dict(
        os.environ,
        {"AI_PROVIDER": "groq", "GROQ_API_KEY": "synthetic-groq-key"},
        clear=True,
    )
    @patch("leadflow.services.classification.classify_with_groq")
    def test_groq_classification_uses_existing_policy(self, provider: object) -> None:
        provider.return_value = (classification(urgency="high"), "openai/gpt-oss-20b")  # type: ignore[attr-defined]
        result = classify_message("Synthetic urgent request")
        self.assertEqual(result.source, "groq")
        self.assertTrue(result.requires_human_review)

    @patch.dict(
        os.environ,
        {"AI_PROVIDER": "groq", "GROQ_API_KEY": "", "OPENAI_API_KEY": "synthetic-openai-key"},
        clear=True,
    )
    @patch("leadflow.services.classification.classify_with_openai")
    @patch("leadflow.services.classification.classify_with_groq")
    def test_groq_key_absence_does_not_fallback_to_openai(
        self, groq_provider: object, openai_provider: object
    ) -> None:
        groq_provider.return_value = None  # type: ignore[attr-defined]
        result = classify_message("Synthetic request")
        self.assertEqual(result.source, "fallback")
        openai_provider.assert_not_called()  # type: ignore[attr-defined]

    @patch.dict(
        os.environ,
        {"AI_PROVIDER": "openai", "OPENAI_API_KEY": "synthetic-openai-key"},
        clear=True,
    )
    @patch("leadflow.services.classification.classify_with_groq")
    @patch("leadflow.services.classification.classify_with_openai")
    def test_openai_provider_selection_remains_unchanged(
        self, openai_provider: object, groq_provider: object
    ) -> None:
        openai_provider.return_value = (classification(), "gpt-6-luna")  # type: ignore[attr-defined]
        result = classify_message("Synthetic request")
        self.assertEqual(result.source, "openai")
        openai_provider.assert_called_once_with("Synthetic request")  # type: ignore[attr-defined]
        groq_provider.assert_not_called()  # type: ignore[attr-defined]

    @patch.dict(os.environ, {"AI_PROVIDER": "invalid-provider"}, clear=True)
    def test_invalid_provider_configuration_fails_safely(self) -> None:
        result = classify_message("Synthetic request")
        self.assertEqual(result.source, "fallback")
        self.assertTrue(result.requires_human_review)


if __name__ == "__main__":
    unittest.main()
