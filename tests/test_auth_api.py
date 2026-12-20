"""Authentication, authorization, CSRF, and compatibility tests with synthetic identities."""

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from auth_test_support import (
    TEST_CSRF,
    TEST_INTERNAL_KEY,
    TEST_TOKEN,
    TEST_WORKFLOW_KEY,
    asgi_request,
    auth_environment,
    session_record,
)
from leadflow.api import auth as auth_api
from leadflow.db import auth as auth_db
from leadflow.main import app
from leadflow.services.auth import (
    hash_password,
    load_auth_settings,
    session_csrf_token,
    session_token_hash,
    validate_password_strength,
    verify_password,
)


NOW = datetime.now(timezone.utc)
USER_ID = uuid4()
TEST_HASH = "$argon2id$synthetic-hash-not-used-by-verifier"
SAFE_USER = {
    "id": USER_ID,
    "email": "staff@example.com",
    "display_name": "Synthetic Staff",
    "role": "staff",
    "is_active": True,
    "must_change_password": True,
    "created_at": NOW,
    "updated_at": NOW,
    "last_login_at": None,
}


def saved_user(*, active: bool = True, role: str = "admin") -> dict[str, object]:
    return {
        **session_record(role=role),
        "email_normalized": "owner@example.com",
        "password_hash": TEST_HASH,
        "is_active": active,
        "must_change_password": False,
    }


class PasswordAndConfigurationTests(unittest.TestCase):
    def test_passwords_are_argon2id_hashed_and_never_reversible(self) -> None:
        password = "Luminous-River-93!"
        encoded = hash_password(password, "staff@example.com")
        self.assertTrue(encoded.startswith("$argon2id$"))
        self.assertTrue(verify_password(password, encoded))
        self.assertFalse(verify_password("wrong-password-93!", encoded))
        self.assertNotIn(password, encoded)

    def test_password_strength_rejects_short_common_and_email_based_values(self) -> None:
        for password, email in (
            ("Short1!", "user@example.com"),
            ("passwordpassword", "user@example.com"),
            ("staff@example.com", "staff@example.com"),
        ):
            with self.subTest(password=password), self.assertRaises(ValueError):
                validate_password_strength(password, email)

    def test_production_settings_fail_closed_without_https_origin_or_trusted_proxy(self) -> None:
        with patch.dict(os.environ, auth_environment(APP_ENV="production", AUTH_COOKIE_SECURE="false")):
            with self.assertRaisesRegex(RuntimeError, "AUTH_COOKIE_SECURE=true"):
                load_auth_settings()
        with patch.dict(os.environ, auth_environment(
            APP_ENV="production", AUTH_COOKIE_SECURE="true",
            AUTH_ALLOWED_ORIGIN="https://dashboard.example.com", TRUSTED_PROXY_CIDRS="",
        )):
            with self.assertRaisesRegex(RuntimeError, "TRUSTED_PROXY_CIDRS"):
                load_auth_settings()

    def test_workflow_and_crm_credentials_must_be_distinct(self) -> None:
        shared = "synthetic-shared-machine-key-for-isolation-tests-123456"
        with patch.dict(os.environ, auth_environment(
            LEADFLOW_WORKFLOW_API_KEY=shared,
            LEADFLOW_INTERNAL_API_KEY=shared,
        )):
            with self.assertRaisesRegex(RuntimeError, "must be distinct"):
                load_auth_settings()

    def test_session_and_csrf_tokens_are_one_way_and_bound_together(self) -> None:
        self.assertNotEqual(TEST_TOKEN, session_token_hash(TEST_TOKEN))
        self.assertEqual(TEST_CSRF, session_csrf_token(TEST_TOKEN))
        self.assertNotEqual(TEST_CSRF, session_csrf_token(TEST_TOKEN + "-other"))


class AuthenticationRouteTests(unittest.TestCase):
    def test_login_sets_http_only_same_site_cookie_and_returns_safe_user(self) -> None:
        user = saved_user()
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "check_login_limits", return_value=None),
            patch.object(auth_db, "get_user_by_email", return_value=user),
            patch("leadflow.api.auth.verify_password", return_value=True),
            patch("leadflow.api.auth.password_hash_needs_upgrade", return_value=False),
            patch.object(auth_db, "clear_account_login_limit"),
            patch.object(auth_db, "mark_login"),
            patch.object(auth_db, "create_session") as create_session,
            patch.object(auth_db, "get_user_by_id", return_value=session_record()),
        ):
            code, body, headers = asgi_request(
                "POST", "/auth/login",
                body={"email": "Owner@example.com", "password": "Not-Returned-123!"},
                headers={"Origin": "http://testserver"},
            )
        self.assertEqual(code, 200)
        self.assertIn("httponly", headers["set-cookie"].lower())
        self.assertIn("samesite=lax", headers["set-cookie"].lower())
        self.assertIn("path=/", headers["set-cookie"].lower())
        self.assertNotIn("secure", headers["set-cookie"].lower())
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(body["user"]["role"], "admin")
        self.assertIn("csrf_token", body)
        self.assertNotIn("password_hash", json.dumps(body))
        self.assertNotIn("Not-Returned-123!", json.dumps(body))
        create_session.assert_called_once()

    def test_production_login_sets_secure_host_cookie(self) -> None:
        user = saved_user()
        production_env = auth_environment(
            APP_ENV="production", AUTH_COOKIE_SECURE="true",
            AUTH_ALLOWED_ORIGIN="https://dashboard.example.com",
            TRUSTED_PROXY_CIDRS="10.20.0.0/16",
        )
        with (
            patch.dict(os.environ, production_env),
            patch.object(auth_db, "check_login_limits", return_value=None),
            patch.object(auth_db, "get_user_by_email", return_value=user),
            patch("leadflow.api.auth.verify_password", return_value=True),
            patch("leadflow.api.auth.password_hash_needs_upgrade", return_value=False),
            patch.object(auth_db, "clear_account_login_limit"),
            patch.object(auth_db, "mark_login"),
            patch.object(auth_db, "create_session"),
            patch.object(auth_db, "get_user_by_id", return_value=session_record()),
        ):
            code, _, headers = asgi_request(
                "POST", "/auth/login", use_auth_environment=False,
                body={"email": "owner@example.com", "password": "Not-Returned-123!"},
                headers={"Origin": "https://dashboard.example.com"},
            )
        self.assertEqual(code, 200)
        cookie = headers["set-cookie"].lower()
        self.assertIn("__host-baia_session=", cookie)
        self.assertIn("; secure", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)
        self.assertNotIn("domain=", cookie)

    def test_login_rejects_wrong_origin_before_password_verification(self) -> None:
        with (
            patch.dict(os.environ, auth_environment()),
            patch("leadflow.api.auth.verify_password") as verify,
        ):
            code, _, _ = asgi_request(
                "POST", "/auth/login", body={"email": "owner@example.com", "password": "X"},
                headers={"Origin": "https://evil.example"},
            )
        self.assertEqual(code, 403)
        verify.assert_not_called()

    def test_unknown_and_wrong_password_have_same_response_and_record_failures(self) -> None:
        outcomes = []
        for user in (None, saved_user()):
            with (
                patch.dict(os.environ, auth_environment()),
                patch.object(auth_db, "check_login_limits", return_value=None),
                patch.object(auth_db, "get_user_by_email", return_value=user),
                patch("leadflow.api.auth.verify_password", return_value=False),
                patch.object(auth_db, "record_login_failure") as record_failure,
            ):
                code, body, _ = asgi_request(
                    "POST", "/auth/login",
                    body={"email": "unknown@example.com", "password": "Wrong-Password-123!"},
                    headers={"Origin": "http://testserver"},
                )
            outcomes.append((code, body["detail"]))
            self.assertEqual(record_failure.call_count, 2)
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertEqual(outcomes[0][0], 401)

    def test_login_throttle_returns_429_and_retry_after(self) -> None:
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "check_login_limits", return_value=NOW + timedelta(minutes=1)),
            patch.object(auth_db, "get_user_by_email") as lookup,
        ):
            code, body, headers = asgi_request(
                "POST", "/auth/login",
                body={"email": "owner@example.com", "password": "Wrong-Password-123!"},
                headers={"Origin": "http://testserver"},
            )
        self.assertEqual(code, 429)
        self.assertEqual(body["detail"], "Too many login attempts. Try again later.")
        self.assertGreater(int(headers["retry-after"]), 0)
        lookup.assert_not_called()

    def test_session_verification_and_expired_session(self) -> None:
        code, body, headers = asgi_request("GET", "/auth/session", token=TEST_TOKEN)
        self.assertEqual(code, 200)
        self.assertEqual(body["user"]["email"], "owner@example.com")
        self.assertNotIn("password_hash", json.dumps(body))
        self.assertEqual(headers["cache-control"], "no-store")
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.auth_dependencies.auth_db.get_session", return_value=None,
        ):
            code, _, _ = asgi_request("GET", "/auth/session", token=TEST_TOKEN, session=False)
        self.assertEqual(code, 401)

    def test_logout_requires_session_origin_and_session_bound_csrf_then_revokes(self) -> None:
        with (
            patch.dict(os.environ, auth_environment()),
            patch("leadflow.api.auth_dependencies.auth_db.revoke_session") as revoke,
        ):
            missing, _, _ = asgi_request("POST", "/auth/logout", token=TEST_TOKEN)
            cross_origin, _, _ = asgi_request(
                "POST", "/auth/logout", token=TEST_TOKEN,
                headers={"Origin": "https://evil.example", "X-CSRF-Token": TEST_CSRF},
            )
            wrong_csrf, _, _ = asgi_request(
                "POST", "/auth/logout", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": "wrong"},
            )
            valid, _, headers = asgi_request(
                "POST", "/auth/logout", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
            )
        self.assertEqual(missing, 403)
        self.assertEqual(cross_origin, 403)
        self.assertEqual(wrong_csrf, 403)
        self.assertEqual(valid, 204)
        self.assertIn("max-age=0", headers["set-cookie"].lower())
        revoke.assert_called_once_with(session_token_hash(TEST_TOKEN))

    def test_activity_ping_is_csrf_checked_and_only_path_that_touches_idle_time(self) -> None:
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "touch_session") as touch,
        ):
            bad, _, _ = asgi_request("POST", "/auth/activity", token=TEST_TOKEN)
            good, _, _ = asgi_request(
                "POST", "/auth/activity", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
            )
        self.assertEqual(bad, 403)
        self.assertEqual(good, 204)
        touch.assert_called_once()


class ProtectedRouteTests(unittest.TestCase):
    def test_protected_routes_return_401_without_cookie_or_workflow_credential(self) -> None:
        lead_id = uuid4()
        cases = [
            ("GET", "/dashboard/overview", None),
            ("GET", "/dashboard/leads", None),
            ("GET", "/analytics/lead-trends?range=7d", None),
            ("GET", "/analytics/crm-performance", None),
            ("GET", f"/leads/{lead_id}", None),
            ("GET", f"/leads/{lead_id}/workflow-delivery", None),
            ("POST", f"/leads/{lead_id}/follow-ups", {
                "workflow_key": "workflow_001_new_lead_processing", "status": "queued",
                "notification_mode": "mock", "notification_label": "normal",
            }),
        ]
        with patch.dict(os.environ, auth_environment()):
            for method, path, body in cases:
                with self.subTest(method=method, path=path):
                    code, _, _ = asgi_request(method, path, body=body)
                    self.assertEqual(code, 401)

    def test_dashboard_session_grants_dashboard_access_but_workflow_key_does_not(self) -> None:
        payload = {"total_leads": 0, "human_review_leads": 0, "crm_sync": [],
                   "workflow_delivery": [], "lead_types": [], "urgency": []}
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.dashboard.dashboard_db.get_overview", return_value=payload,
        ):
            staff_code, _, _ = asgi_request("GET", "/dashboard/overview", token=TEST_TOKEN)
            workflow_code, _, _ = asgi_request(
                "GET", "/dashboard/overview", headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(staff_code, 200)
        self.assertEqual(workflow_code, 401)

    def test_workflow_key_cannot_read_full_lead_but_staff_session_can(self) -> None:
        lead_id = uuid4()
        lead = {
            "id": lead_id, "full_name": "Synthetic Lead", "email": "lead@example.com",
            "company": None, "phone": None, "message": "Synthetic message", "created_at": NOW,
            "classification": {"lead_type": "repair", "urgency": "medium", "intent": "service_request",
                "summary": "Synthetic", "requires_human_review": False, "confidence": .9,
                "source": "fallback", "model": "test"},
        }
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.leads.get_lead", return_value=lead,
        ) as get_lead:
            valid_workflow_key, _, _ = asgi_request(
                "GET", f"/leads/{lead_id}", headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
            missing_key, _, _ = asgi_request("GET", f"/leads/{lead_id}")
            wrong_workflow_key, _, _ = asgi_request(
                "GET", f"/leads/{lead_id}", headers={"X-LeadFlow-Workflow-Key": "wrong-key"},
            )
            staff_code, body, _ = asgi_request(
                "GET", f"/leads/{lead_id}", token=TEST_TOKEN,
            )
            denied_detail, _, _ = asgi_request(
                "GET", f"/leads/{lead_id}/workflow-delivery",
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(valid_workflow_key, 401)
        self.assertEqual(missing_key, 401)
        self.assertEqual(wrong_workflow_key, 401)
        self.assertEqual(staff_code, 200)
        self.assertEqual(body["id"], str(lead_id))
        self.assertEqual(
            set(body),
            {"id", "full_name", "email", "company", "phone", "message", "created_at", "classification"},
        )
        get_lead.assert_called_once_with(lead_id)
        self.assertEqual(denied_detail, 401)

        followup = {"id": uuid4(), "lead_id": lead_id,
                    "workflow_key": "workflow_001_new_lead_processing", "status": "queued",
                    "notification_mode": "mock", "notification_label": "normal",
                    "created_at": NOW, "created": True}
        request_body = {key: followup[key] for key in (
            "workflow_key", "status", "notification_mode", "notification_label")}
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.leads.create_follow_up_action", return_value=followup,
        ):
            allowed_followup, _, _ = asgi_request(
                "POST", f"/leads/{lead_id}/follow-ups", body=request_body,
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(allowed_followup, 201)

    def test_cookie_followup_requires_strict_origin_and_csrf(self) -> None:
        lead_id = uuid4()
        result = {"id": uuid4(), "lead_id": lead_id,
                  "workflow_key": "workflow_001_new_lead_processing", "status": "queued",
                  "notification_mode": "mock", "notification_label": "normal",
                  "created_at": NOW, "created": True}
        body = {key: result[key] for key in ("workflow_key", "status", "notification_mode", "notification_label")}
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.leads.create_follow_up_action", return_value=result,
        ) as create:
            wrong_origin, _, _ = asgi_request(
                "POST", f"/leads/{lead_id}/follow-ups", token=TEST_TOKEN, body=body,
                headers={"Origin": "https://evil.example", "X-CSRF-Token": TEST_CSRF},
            )
            good, _, _ = asgi_request(
                "POST", f"/leads/{lead_id}/follow-ups", token=TEST_TOKEN, body=body,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
            )
        self.assertEqual(wrong_origin, 403)
        self.assertEqual(good, 201)
        create.assert_called_once()

    def test_workflow_key_does_not_authorize_internal_crm_or_admin_routes(self) -> None:
        lead_id = uuid4()
        with patch.dict(os.environ, auth_environment()):
            crm_code, _, _ = asgi_request(
                "POST", f"/internal/leads/{lead_id}/crm-sync",
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
            admin_code, _, _ = asgi_request(
                "GET", "/auth/users", headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
        self.assertEqual(crm_code, 401)
        self.assertEqual(admin_code, 401)

    def test_crm_key_remains_independent_from_dashboard_session(self) -> None:
        lead_id = uuid4()
        with patch.dict(os.environ, auth_environment()):
            wrong, _, _ = asgi_request(
                "GET", f"/internal/leads/{lead_id}/crm-sync",
                headers={"X-LeadFlow-Workflow-Key": TEST_WORKFLOW_KEY},
            )
            no_key, _, _ = asgi_request(
                "GET", f"/internal/leads/{lead_id}/crm-sync", token=TEST_TOKEN,
            )
        self.assertEqual(wrong, 401)
        self.assertEqual(no_key, 401)

    def test_public_intake_and_health_remain_available(self) -> None:
        lead_id = uuid4()
        accepted = {
            "id": lead_id, "full_name": "Synthetic Public Lead", "email": "public@example.com",
            "company": None, "phone": None, "message": "Synthetic request", "created_at": NOW,
            "classification": {"lead_type": "repair", "urgency": "low", "intent": "service_request",
                "summary": "Synthetic", "requires_human_review": False, "confidence": .9,
                "source": "fallback", "model": "test"},
        }
        with patch.dict(os.environ, auth_environment()), patch(
            "leadflow.api.leads.accept_lead", return_value=accepted,
        ):
            intake, _, _ = asgi_request("POST", "/leads", body={
                "full_name": "Synthetic Public Lead", "email": "public@example.com",
                "message": "Synthetic request",
            })
        with patch("leadflow.main.check_connection"):
            health, body, _ = asgi_request("GET", "/health")
        self.assertEqual(intake, 201)
        self.assertEqual(health, 200)
        self.assertEqual(body["status"], "ok")


class AdministratorManagementTests(unittest.TestCase):
    def test_admin_can_create_staff_but_hash_is_never_returned(self) -> None:
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "create_user", return_value=SAFE_USER) as create,
        ):
            code, body, _ = asgi_request(
                "POST", "/auth/users", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
                body={"email": "staff@example.com", "display_name": "Synthetic Staff",
                      "temporary_password": "Synthetic-Temp-983!"},
            )
        self.assertEqual(code, 201)
        self.assertEqual(body["role"], "staff")
        self.assertTrue(body["must_change_password"])
        self.assertNotIn("password_hash", body)
        create.assert_called_once()

    def test_non_admin_cannot_list_or_create_staff_accounts(self) -> None:
        with patch.dict(os.environ, auth_environment()):
            listing, _, _ = asgi_request(
                "GET", "/auth/users", token=TEST_TOKEN, session=session_record(role="staff"),
            )
            creation, _, _ = asgi_request(
                "POST", "/auth/users", token=TEST_TOKEN,
                session=session_record(role="staff"),
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
                body={"email": "new@example.com", "display_name": "New User",
                      "temporary_password": "Synthetic-Temp-983!"},
            )
        self.assertEqual(listing, 403)
        self.assertEqual(creation, 403)

    def test_staff_deactivation_and_password_reset_revoke_sessions(self) -> None:
        staff_id = uuid4()
        staff = {**SAFE_USER, "id": staff_id}
        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "get_user_by_id", return_value=staff),
            patch.object(auth_db, "set_user_active", return_value={**staff, "is_active": False}) as deactivate,
        ):
            code, body, _ = asgi_request(
                "PATCH", f"/auth/users/{staff_id}", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
                body={"is_active": False},
            )
        self.assertEqual(code, 200)
        self.assertFalse(body["is_active"])
        deactivate.assert_called_once_with(staff_id, False)

        with (
            patch.dict(os.environ, auth_environment()),
            patch.object(auth_db, "get_user_by_id", return_value=staff),
            patch("leadflow.api.auth.hash_password", return_value=TEST_HASH),
            patch.object(auth_db, "reset_password", return_value=True) as reset,
            patch.object(auth_db, "get_user_by_id", side_effect=[staff, staff]),
        ):
            code, body, _ = asgi_request(
                "POST", f"/auth/users/{staff_id}/reset-password", token=TEST_TOKEN,
                headers={"Origin": "http://testserver", "X-CSRF-Token": TEST_CSRF},
                body={"temporary_password": "Synthetic-Temp-983!"},
            )
        self.assertEqual(code, 200)
        self.assertNotIn("password_hash", body)
        reset.assert_called_once_with(staff_id, TEST_HASH)

    def test_cli_bootstrap_refuses_existing_admin_before_password_prompt(self) -> None:
        with patch("leadflow.cli.administrator_exists", return_value=True), patch(
            "leadflow.cli.getpass.getpass", side_effect=AssertionError("password prompt must not run"),
        ):
            from leadflow.cli import bootstrap_admin_command
            self.assertEqual(bootstrap_admin_command(), 1)

    def test_cli_bootstrap_uses_hidden_password_prompt_and_hashes_only(self) -> None:
        from leadflow.cli import bootstrap_admin_command
        with (
            patch("leadflow.cli.administrator_exists", return_value=False),
            patch("builtins.input", side_effect=["owner@example.com", "Synthetic Owner"]),
            patch("leadflow.cli.getpass.getpass", side_effect=["Synthetic-Admin-983!", "Synthetic-Admin-983!"]),
            patch("leadflow.cli.hash_password", return_value=TEST_HASH) as hash_password_mock,
            patch("leadflow.cli.bootstrap_admin", return_value={"email": "owner@example.com"}) as bootstrap,
        ):
            self.assertEqual(bootstrap_admin_command(), 0)
        hash_password_mock.assert_called_once_with("Synthetic-Admin-983!", "owner@example.com")
        self.assertNotIn("Synthetic-Admin-983!", str(bootstrap.call_args))

