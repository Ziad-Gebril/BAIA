"""Offline structural checks for safe native wrapper mode sequencing."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).parent
WRAPPER = ROOT / "run_native_host_validation.sh"
README = ROOT / "README.md"


def function_body(source: str, name: str) -> str:
    match = re.search(rf"(?ms)^{re.escape(name)}\(\) \{{\n(.*?)(?=^\}}\n)", source)
    if match is None:
        raise AssertionError(f"function not found: {name}")
    return match.group(1)


class NativeWrapperModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wrapper = WRAPPER.read_text()
        cls.readme = README.read_text()

    def test_baseline_evidence_mode_has_a_single_explicit_flag(self):
        self.assertIn('baseline_evidence_only=false', self.wrapper)
        self.assertIn('[[ "$#" -eq 1 && "$1" == "--baseline-evidence-only" ]]', self.wrapper)
        self.assertIn('--preflight-only | --baseline-evidence-only | --recover RUN_ID', self.wrapper)

    def test_mode_initializes_fresh_state_then_starts_and_attests_baseline_only(self):
        main_mode = self.wrapper.split('if [[ "$baseline_evidence_only" == true ]]; then\n  initialize_run_state\n', 1)[1].split("\nfi\n", 1)[0]
        self.assertEqual(main_mode.strip(), "baseline_evidence_only_run\n  exit 0")

        baseline_mode = function_body(self.wrapper, "baseline_evidence_only_run")
        expected_order = (
            "compose_profile_start baseline",
            "save_project_network",
            "record_resource_attestation baseline",
            "baseline_evidence_complete=1",
        )
        positions = [baseline_mode.index(call) for call in expected_order]
        self.assertEqual(positions, sorted(positions))
        self.assertNotRegex(
            baseline_mode,
            r"exercise_policy|start_full_profile|recreate_network_and_recheck|compose_project_down|cleanup_owned_policy",
        )

        self.assertIn(
            'compose_baseline_up() { compose --profile baseline up -d baseline-n8n baseline-api-egress-probe',
            self.wrapper,
        )
        self.assertIn('network="${project}_n8n_egress"', self.wrapper)
        self.assertIn('capture_project_inventory false "$profile" true', self.wrapper)
        self.assertNotIn("compose_baseline_up() { compose --profile full", self.wrapper)

    def test_baseline_only_cleanup_preserves_run_state_diagnostics_and_resources(self):
        cleanup = function_body(self.wrapper, "cleanup")
        baseline_branch = cleanup.split('if [[ "$baseline_evidence_only" == true ]]; then', 1)[1].split(
            'if [[ "$preflight_only" == true ]]; then', 1
        )[0]
        self.assertIn("baseline_evidence_complete", baseline_branch)
        self.assertIn("state_preserved=true resources_preserved=true diagnostics_preserved=true", baseline_branch)
        self.assertIn("cleanup_authorized=false", baseline_branch)
        self.assertIn("diagnostics_preserved=true cleanup_authorized=false", baseline_branch)
        self.assertIn("diagnostics=%s cleanup_authorized=false", baseline_branch)
        self.assertNotRegex(
            baseline_branch,
            r"\brm\b|compose_project_down|down_project|cleanup_owned_policy|iptables(-save)?\b|ip6tables(-save)?\b",
        )
        self.assertIn("trap cleanup EXIT", self.wrapper)
        for signal in ("INT", "TERM", "HUP"):
            self.assertIn(f"trap 'handle_signal {signal}' {signal}", self.wrapper)
        signal_handler = function_body(self.wrapper, "handle_signal")
        self.assertIn('exit "$code"', signal_handler)

    def test_full_mode_sequence_is_unchanged_and_reachable_without_flag(self):
        self.assertIn("baseline_direct_and_open_flow\nexercise_policy\nstart_full_profile\nrecreate_network_and_recheck", self.wrapper)
        self.assertLess(
            self.wrapper.index('if [[ "$baseline_evidence_only" == true ]]; then\n  initialize_run_state'),
            self.wrapper.index("baseline_direct_and_open_flow\nexercise_policy\nstart_full_profile\nrecreate_network_and_recheck"),
        )

    def test_documentation_states_persistent_footprint_and_legacy_evidence_behavior(self):
        self.assertIn("--baseline-evidence-only", self.readme)
        self.assertIn("fresh schema-2", self.readme)
        self.assertIn("baseline-n8n` and `baseline-api-egress-probe", self.readme)
        self.assertIn("preserve the root-only state", self.readme)
        self.assertIn("cleanup_authorized=false", self.readme)
        self.assertIn("schema-1 evidence is left untouched", self.readme)


if __name__ == "__main__":
    unittest.main()
