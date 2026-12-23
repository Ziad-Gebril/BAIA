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
        self.assertIn('[[ "$#" -eq 2 && "$1" == "--establish-baseline"', self.wrapper)
        self.assertIn('--preflight-only | --baseline-evidence-only | --establish-baseline RUN_ID | --recover RUN_ID', self.wrapper)

    def test_mode_initializes_fresh_state_then_starts_and_attests_baseline_only(self):
        branch = 'if [[ "$baseline_evidence_only" == true ]]; then'
        matches = list(re.finditer(re.escape(branch), self.wrapper))
        self.assertTrue(matches, "Main evidence-only branch not found")
        main_mode = self.wrapper[matches[-1].end():].split("\\nfi\\n", 1)[0]

        init = main_mode.index("initialize_run_state")
        seal = main_mode.index('baseline_guard.py" seal "$recovery_dir"')
        start = main_mode.index("baseline_evidence_only_run", seal)
        finish = main_mode.index("exit 0", start)

        self.assertLess(init, seal)
        self.assertLess(seal, start)
        self.assertLess(start, finish)
        self.assertIn("preserved_baseline_snapshot_creation", main_mode)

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

    def test_establishment_mode_pins_only_after_exact_baseline_attestation_without_cleanup(self):
        self.assertIn('establish_id="$2"', self.wrapper)
        branch_start = self.wrapper.index('if [[ "$establish_baseline" == true ]]; then',
                                           self.wrapper.index('if [[ "$baseline_evidence_only" == true ]]; then'))
        branch_end = self.wrapper.index('\n  fi\n  python3 "$script_dir/baseline_guard.py" seal', branch_start)
        branch = self.wrapper[branch_start:branch_end]
        self.assertLess(branch.index("baseline_evidence_only_run"), branch.index('baseline_guard.py" activate'))
        self.assertIn('resources_preserved=true cleanup_authorized=false', branch)
        self.assertNotRegex(branch, r"compose_project_down|docker system prune|cleanup_owned_policy")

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

    def test_conntrack_diagnostic_distinguishes_observation_failures(self):
        baseline = function_body(self.wrapper, "baseline_direct_and_open_flow")

        for failure in (
            "baseline_conntrack_query_failed",
            "baseline_conntrack_tuple_missing",
            "baseline_conntrack_not_established",
            "baseline_conntrack_not_assured",
        ):
            self.assertIn(f"fail {failure}", baseline)

        self.assertIn("for attempt in {1..20}", baseline)
        self.assertIn("conntrack -L -p tcp", baseline)
        self.assertIn("conntrack-query.stderr", baseline)
        self.assertIn("'[ASSURED]'", baseline)
        self.assertIn("baseline_direct_and_established_flow PASS", baseline)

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
