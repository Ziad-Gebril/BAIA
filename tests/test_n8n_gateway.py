"""Isolated authentication, route, and network-policy checks for n8n ingress."""

import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
AUTH_PATH = ROOT / "docker/n8n-gateway/auth.py"
spec = importlib.util.spec_from_file_location("n8n_gateway_auth", AUTH_PATH)
assert spec and spec.loader
gateway_auth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway_auth)

try:
    import yaml
except ImportError:  # YAML topology check is optional in minimal developer installs.
    yaml = None


class N8nGatewayAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = "synthetic-workflow-gateway-key-with-32-bytes"
        self.headers = [
            ("Host", "gateway"),
            ("X-LeadFlow-Workflow-Key", self.key),
        ]

    def decide(self, headers: list[tuple[str, str]]) -> tuple[bool, str]:
        with patch.object(gateway_auth, "EXPECTED_KEY", self.key):
            return gateway_auth.decide(headers)

    def test_valid_key_uses_constant_time_comparison(self) -> None:
        with (
            patch.object(gateway_auth, "EXPECTED_KEY", self.key),
            patch.object(gateway_auth.hmac, "compare_digest", wraps=gateway_auth.hmac.compare_digest) as compare,
        ):
            self.assertEqual(gateway_auth.decide(self.headers), (True, "ok"))
        compare.assert_called_once()

    def test_missing_wrong_malformed_duplicate_and_case_variant_keys_fail_closed(self) -> None:
        cases = [
            self.headers[:-1],
            [("Host", "gateway"), ("X-LeadFlow-Workflow-Key", "wrong-key")],
            [("Host", "gateway"), ("X-LeadFlow-Workflow-Key", self.key + ",x")],
            [("Host", "gateway"), ("X-LeadFlow-Workflow-Key", " ")],
            self.headers + [("x-leadflow-workflow-key", self.key)],
        ]
        for headers in cases:
            with self.subTest(header_count=len(headers)):
                self.assertFalse(self.decide(headers)[0])

    def test_duplicate_any_header_and_credential_headers_fail_closed(self) -> None:
        self.assertFalse(self.decide(self.headers + [("hOsT", "duplicate")])[0])
        for name in ("Authorization", "Cookie", "Proxy-Authorization"):
            with self.subTest(header=name):
                self.assertFalse(self.decide(self.headers + [(name, "synthetic")])[0])

    def test_unconfigured_short_key_fails_closed(self) -> None:
        with patch.object(gateway_auth, "EXPECTED_KEY", "too-short"):
            self.assertFalse(gateway_auth.decide(self.headers)[0])


class N8nGatewayPolicyTests(unittest.TestCase):
    def test_gateway_has_only_exact_webhook_routes_and_explicit_header_forwarding(self) -> None:
        config = (ROOT / "docker/n8n-gateway/nginx.conf").read_text()
        self.assertIn("location = /webhook/leadflow-new-lead", config)
        self.assertIn("location = /webhook/leadflow-crm-sync", config)
        self.assertIn("location / { return 403; }", config)
        self.assertIn("auth_request /_auth;", config)
        self.assertEqual(config.count("proxy_pass_request_headers off;"), 2)
        self.assertIn('proxy_set_header X-LeadFlow-Workflow-Key "";', config)
        self.assertIn('proxy_set_header Authorization "";', config)
        self.assertIn('proxy_set_header Cookie "";', config)
        self.assertIn('proxy_set_header Proxy-Authorization "";', config)
        self.assertIn('proxy_set_header X-Forwarded-For "";', config)
        self.assertIn("proxy_next_upstream off;", config)
        self.assertIn("proxy_read_timeout 45s;", config)
        self.assertEqual(config.count("limit_except POST { deny all; }"), 2)
        self.assertEqual(config.count("if ($args) { return 403; }"), 2)

    def test_egress_broker_allows_only_narrow_routes_and_w1_to_w2(self) -> None:
        config = (ROOT / "docker/n8n-api-egress/nginx.conf").read_text()
        self.assertIn("location / { return 403; }", config)
        self.assertIn("/internal/workflow/leads/", config)
        self.assertIn("/internal/leads/", config)
        self.assertIn("/leads/", config)
        self.assertIn("location = /webhook/leadflow-crm-sync", config)
        self.assertIn("proxy_pass http://gateway:8080/webhook/leadflow-crm-sync;", config)
        self.assertIn("proxy_pass_request_headers off;", config)
        self.assertIn("proxy_next_upstream off;", config)
        self.assertNotIn("proxy_next_upstream on", config)

    def test_admin_proxy_denies_webhook_bypass_and_is_localhost_published(self) -> None:
        config = (ROOT / "docker/n8n-admin/nginx.conf").read_text()
        compose = (ROOT / "compose.yaml").read_text()
        self.assertIn("^/(webhook|webhook-test|webhook-waiting)(/|$)", config)
        self.assertIn('"127.0.0.1:${N8N_PORT:-5678}:8080"', compose)

    @unittest.skipIf(yaml is None, "PyYAML unavailable; Compose topology covered by config validation")
    def test_compose_networks_isolate_n8n_api_and_public_ingress(self) -> None:
        compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
        services = compose["services"]
        networks = {
            name: set(service.get("networks", {}))
            for name, service in services.items()
        }
        self.assertFalse(services["n8n"].get("ports"))
        self.assertEqual(
            services["api"]["environment"]["N8N_NEW_LEAD_WEBHOOK_URL"],
            "${N8N_NEW_LEAD_WEBHOOK_URL:-http://gateway:8080/webhook/leadflow-new-lead}",
        )
        self.assertTrue(networks["n8n"].isdisjoint(networks["api"]))
        self.assertIn("gateway_n8n", networks["gateway"] & networks["n8n"])
        self.assertIn("n8n_egress", networks["n8n"] & networks["api-egress"])
        self.assertIn("api_gateway", networks["gateway"] & networks["api"])
        self.assertNotIn("gateway_n8n", networks["api-egress"])
        self.assertNotIn("n8n_egress", networks["gateway"])
        self.assertIn("n8n_admin", networks["n8n-admin"] & networks["n8n"])

    def test_dispatch_default_and_integration_simulator_target_gateway(self) -> None:
        dispatch = (ROOT / "app/leadflow/services/workflow_dispatch.py").read_text()
        support = (ROOT / "tests/integration/support.py").read_text()
        self.assertIn('"http://gateway:8080/webhook/leadflow-new-lead"', dispatch)
        self.assertIn('"http://gateway:8080/webhook/leadflow-new-lead"', support)


if __name__ == "__main__":
    unittest.main()
