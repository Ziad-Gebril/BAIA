"""Tests for the late attestation path (stuck run n8n-r7-host-af785aef3ac2).

The late attestation must: only describe resources this run provably created,
record that the validation FAILED, never delete or change anything, and leave
guarded recovery to do its own independent checks.
"""

import calendar
import json
import os
import shlex
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import recovery_state as recovery
from test_native_host_firewall_fix import SCRIPT, function_source, full_profile_inventory, run_bash

RUN_ID = "n8n-r7-host-0123456789ab"
BRIDGE = "r70123456789ab"
SUBNET = "10.253.242.0/24"
T0 = 1_766_282_400_000_000_000  # fixed base time in ns


def rfc3339(ns: int, offset_minutes: int = 0) -> str:
    seconds, fraction = divmod(ns, 1_000_000_000)
    local = time.gmtime(seconds + offset_minutes * 60)
    if offset_minutes == 0:
        zone = "Z"
    else:
        sign = "+" if offset_minutes > 0 else "-"
        zone = f"{sign}{abs(offset_minutes) // 60:02d}:{abs(offset_minutes) % 60:02d}"
    return json.dumps(time.strftime("%Y-%m-%dT%H:%M:%S", local) + f".{fraction:09d}" + zone)


class LateAttestationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        base = Path(self.temporary.name)
        base.chmod(0o700)
        self.root = base / "runs"
        self.run_dir = recovery.create_run_dir(self.root, RUN_ID, require_root=False)
        env = self.run_dir / recovery.ENV_NAME
        env.write_text("R7_TEST_WORKFLOW_KEY=synthetic\n")
        env.chmod(0o600)
        inputs = {}
        for name, text in (("v4", "*filter\n:DOCKER-USER - [0:0]\nCOMMIT\n"), ("v6", "*filter\nCOMMIT\n"),
                           ("containers", "x|y|z\n"), ("networks", "a|b|c|d|\n")):
            inputs[name] = base / name
            inputs[name].write_text(text)
        fields = {
            "run_id": RUN_ID, "project": RUN_ID, "network": f"{RUN_ID}_n8n_egress", "bridge": BRIDGE,
            "chain": "BR7_0123456789AB", "api_ip": "10.253.242.10", "n8n_ip": "10.253.242.20", "subnet": SUBNET,
            "engine_version": "29.1.3", "compose_version": "Docker Compose version 2.40.3+ds1-0ubuntu1",
            "docker_context": "default", "docker_socket_path": "/run/docker.sock", "docker_socket_identity": "8:1",
        }
        recovery.initialize_manifest(self.run_dir, fields, env, inputs["v4"], inputs["v6"],
                                     inputs["containers"], inputs["networks"], require_root=False)
        self.uid = os.geteuid()
        self.operations = {}
        step = 0
        for name in ("compose_baseline_up", "firewall_chain_create", "firewall_rule_1", "firewall_rule_2",
                     "firewall_rule_3", "firewall_rule_4", "firewall_rule_5", "firewall_jump",
                     "compose_down_before_full", "compose_full_up"):
            step += 10_000_000_000
            self.operations[name] = {"phase": "complete", "time_ns": T0 + step}
        self.down_ns = self.operations["compose_down_before_full"]["time_ns"]
        self.up_ns = self.operations["compose_full_up"]["time_ns"]
        self._write_manifest(attestations={"baseline": {"profile": "baseline"}})
        self.containers, self.networks = full_profile_inventory(RUN_ID)

    def _write_manifest(self, attestations=None, operations=None):
        manifest = json.loads((self.run_dir / recovery.MANIFEST_NAME).read_text())
        manifest["operations"] = operations if operations is not None else self.operations
        if attestations is not None:
            manifest["resource_attestations"] = attestations
        recovery.atomic_write(self.run_dir / recovery.MANIFEST_NAME,
                              (json.dumps(manifest, sort_keys=True) + "\n").encode(), 0o600)

    def _created(self, when=None, skip=None, extra=None):
        when = when or {}
        lines = []
        for item in self.containers:
            if item["Id"] != skip:
                lines.append(f"container|{item['Id']}|{rfc3339(when.get(item['Id'], self.down_ns + 1_000_000_000))}")
        for item in self.networks:
            if item["Id"] != skip:
                lines.append(f"network|{item['Id']}|{rfc3339(when.get(item['Id'], self.down_ns + 500_000_000), 120)}")
        lines.extend(extra or [])
        return "\n".join(lines) + "\n"

    def _record(self, created=None, policy="5 true true", check=False):
        function = recovery.plan_late_attestation if check else recovery.record_late_attestation
        return function(self.run_dir, RUN_ID, "full", self.containers, self.networks, BRIDGE, SUBNET,
                        created if created is not None else self._created(), policy, self.uid)

    def _snapshot_files(self):
        return {path.name: path.read_bytes() for path in sorted(self.run_dir.iterdir())}

    # --- the happy path -------------------------------------------------------
    def test_check_mode_passes_and_writes_nothing(self):
        before = self._snapshot_files()
        self._record(check=True)
        self.assertEqual(self._snapshot_files(), before)
        self.assertEqual(recovery.recovery_status(self.run_dir, RUN_ID, self.uid), "blocked:exact_resource_attestation_missing")

    def test_record_writes_failed_outcome_and_unblocks_guarded_recovery(self):
        self.assertEqual(recovery.recovery_status(self.run_dir, RUN_ID, self.uid), "blocked:exact_resource_attestation_missing")
        record = self._record()
        stored = json.loads((self.run_dir / recovery.LATE_ATTESTATION_NAME).read_text())
        self.assertEqual(stored["validation_outcome"], "failed")
        self.assertEqual(stored["failed_check"], "exact_resource_attestation_record")
        self.assertEqual(stored["cleanup_check_failed"], "exact_resource_attestation_mismatch")
        self.assertEqual(stored["attestation_timing"], "late")
        self.assertEqual((stored["container_count"], stored["network_count"]), (7, 6))
        self.assertNotIn("pass", json.dumps(stored).lower().replace("did not pass", ""))
        self.assertEqual(stored, record)
        self.assertEqual(oct((self.run_dir / recovery.LATE_ATTESTATION_NAME).stat().st_mode & 0o777), "0o600")
        self.assertEqual(recovery.recovery_status(self.run_dir, RUN_ID, self.uid), "active")
        # Recovery's own independent check: stored attestation equals the live inventory.
        recovery.verify_resource_attestation(self.run_dir, RUN_ID, "full", self.containers, self.networks, BRIDGE, SUBNET, self.uid)
        manifest = json.loads((self.run_dir / recovery.MANIFEST_NAME).read_text())
        self.assertEqual(recovery._attestation_sha256(manifest["resource_attestations"]["full"]), stored["attestation_sha256"])

    def test_failed_outcome_survives_completion_and_is_reported(self):
        self._record()
        recovery.complete_run(self.run_dir, RUN_ID, self.uid)
        receipt = json.loads((self.run_dir / "completion.json").read_text())
        self.assertEqual(receipt["status"], "cleaned")
        self.assertTrue((self.run_dir / recovery.LATE_ATTESTATION_NAME).exists())
        outcome = subprocess.run(
            ["python3", str(Path(recovery.__file__)), "late-attestation-outcome", str(self.run_dir), RUN_ID],
            capture_output=True, text=True)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        self.assertEqual(outcome.stdout.strip(),
                         "validation_outcome=failed failed_check=exact_resource_attestation_record attestation_timing=late")

    # --- refusals: each must write nothing -------------------------------------
    def _assert_refused(self, message, **kwargs):
        before = self._snapshot_files()
        with self.assertRaisesRegex(ValueError, message):
            self._record(**kwargs)
        self.assertEqual(self._snapshot_files(), before)

    def test_refuses_incomplete_or_extra_owned_policy(self):
        for state in ("4 false true", "5 false true", "0 false false", "5 true true extra"):
            with self.subTest(state=state):
                self._assert_refused("owned policy", policy=state)

    def test_refuses_when_run_kept_mutating_after_full_startup(self):
        for name in ("gateway_auth_stop", "compose_down_before_recreate", "firewall_jump_delete", "firewall_delete_rule_5"):
            with self.subTest(operation=name):
                operations = {**self.operations, name: {"phase": "complete", "time_ns": self.up_ns + 1}}
                self._write_manifest(operations=operations)
                self._assert_refused("mutated resources after full startup")
        self._write_manifest()

    def test_refuses_when_full_startup_is_not_the_last_step(self):
        operations = {**self.operations, "something_else": {"phase": "complete", "time_ns": self.up_ns + 5}}
        self._write_manifest(operations=operations)
        self._assert_refused("not the last recorded lifecycle step")

    def test_refuses_resources_created_outside_the_startup_window(self):
        target = self.containers[0]["Id"]
        for when in (self.down_ns - 1, self.down_ns, self.up_ns + 1):
            with self.subTest(when=when):
                self._assert_refused("startup window", created=self._created(when={target: when}))

    def test_refuses_incomplete_or_extra_creation_records(self):
        self._assert_refused("cover exactly", created=self._created(skip=self.networks[0]["Id"]))
        self._assert_refused("cover exactly",
                             created=self._created(extra=[f"container|{'f' * 64}|{rfc3339(self.down_ns + 5)}"]))

    def test_refuses_to_overwrite_an_existing_full_attestation(self):
        self._write_manifest(attestations={"baseline": {"profile": "baseline"}, "full": {"profile": "full"}})
        self._assert_refused("refusing to overwrite")

    def test_refuses_foreign_or_mismatched_resources(self):
        foreign = json.loads(json.dumps(self.containers))
        foreign[0]["Config"]["Labels"]["com.docker.compose.project"] = "someone-else"
        before = self._snapshot_files()
        with self.assertRaises(ValueError):
            recovery.record_late_attestation(self.run_dir, RUN_ID, "full", foreign, self.networks, BRIDGE, SUBNET,
                                             self._created(), "5 true true", self.uid)
        self.assertEqual(self._snapshot_files(), before)
        wrong_bridge = json.loads(json.dumps(self.networks))
        next(n for n in wrong_bridge if n["Name"].endswith("_n8n_egress"))["Options"]["com.docker.network.bridge.name"] = "r7other"
        with self.assertRaises(ValueError):
            recovery.record_late_attestation(self.run_dir, RUN_ID, "full", self.containers, wrong_bridge, BRIDGE, SUBNET,
                                             self._created(), "5 true true", self.uid)
        self.assertEqual(self._snapshot_files(), before)

    def test_refuses_baseline_profile_and_already_cleaned_runs(self):
        with self.assertRaisesRegex(ValueError, "limited to the full profile"):
            recovery.plan_late_attestation(self.run_dir, RUN_ID, "baseline", self.containers, self.networks,
                                           BRIDGE, SUBNET, self._created(), "5 true true", self.uid)
        (self.run_dir / "completion.json").write_text("{}")
        self._assert_refused("already cleaned")

    def test_resume_only_for_the_identical_attestation(self):
        record = self._record(check=True)[2]
        record["recorded_ns"] = 1
        recovery.atomic_create(self.run_dir / recovery.LATE_ATTESTATION_NAME,
                               (json.dumps(record, sort_keys=True) + "\n").encode(), 0o600)
        self._record()  # interrupted earlier attempt for the same resources: completes
        self.assertEqual(recovery.recovery_status(self.run_dir, RUN_ID, self.uid), "active")

    def test_resume_refused_when_existing_record_describes_other_resources(self):
        record = self._record(check=True)[2]
        record["attestation_sha256"] = "0" * 64
        recovery.atomic_create(self.run_dir / recovery.LATE_ATTESTATION_NAME,
                               (json.dumps(record, sort_keys=True) + "\n").encode(), 0o600)
        manifest_before = (self.run_dir / recovery.MANIFEST_NAME).read_bytes()
        with self.assertRaisesRegex(ValueError, "different resources"):
            self._record()
        self.assertEqual((self.run_dir / recovery.MANIFEST_NAME).read_bytes(), manifest_before)

    def test_docker_timestamp_parsing(self):
        ns = T0 + 123_456_789
        self.assertEqual(recovery.parse_docker_created_ns(rfc3339(ns)), ns)
        self.assertEqual(recovery.parse_docker_created_ns(rfc3339(ns, 120)), ns)
        self.assertEqual(recovery.parse_docker_created_ns(rfc3339(ns, -300)), ns)
        self.assertEqual(recovery.parse_docker_created_ns('"2026-12-21T00:54:01Z"'),
                         calendar.timegm((2026, 12, 21, 0, 54, 1, 0, 0, 0)) * 1_000_000_000)
        for bad in ("2026-12-21 00:54:01 +0000 UTC", "", "2026-12-21T00:54:01", '"2026-13-01T00:00:00Z"x'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                recovery.parse_docker_created_ns(bad)


class LateAttestationWrapperTests(unittest.TestCase):
    def test_wrapper_modes_never_mutate(self):
        body = function_source("late_attest_run")
        for forbidden in ("compose_project_down", "down_project", "run_mutation", "cleanup_owned_policy",
                          "iptables -D", "iptables -X", "iptables -A", "iptables -I", "iptables -N",
                          " rm ", "docker rm", "network rm", " stop", "checkpoint_operation"):
            self.assertNotIn(forbidden, body)

    def test_only_a_run_blocked_for_the_missing_attestation_is_eligible(self):
        gate = SCRIPT[SCRIPT.index('if [[ "$late_attest_mode" == true ]]; then\n    # Only a run'):]
        gate = gate[:gate.index("  else\n")]
        self.assertIn('[[ "$recovery_status" != "blocked:exact_resource_attestation_missing" ]]', gate)
        self.assertIn("LATE_ATTESTATION_REFUSED", gate)
        self.assertIn("exit 1", gate)

    def test_arguments_require_exact_run_id(self):
        self.assertIn('( "$1" == "--attest-late-check" || "$1" == "--attest-late" ) && "$2" =~ ^n8n-r7-host-[a-f0-9]{12}$', SCRIPT)

    def _run_late(self, check_only: bool, policy_state: str = "5 true true", python_late_rc: int = 0):
        root = Path(tempfile.mkdtemp())
        runtime = root / "runtime"
        runtime.mkdir()
        log = root / "log"
        command = f'''set -Eeuo pipefail
runtime_dir={shlex.quote(str(runtime))} recovery_dir=/runs/{RUN_ID} project={RUN_ID} script_dir=/repo
chain=BR7_0123456789AB bridge={BRIDGE} api_ip=10.253.242.10 n8n_ip=10.253.242.20 subnet={SUBNET}
baseline_before=/runs/iptables.before docker_context=default inventory_profile=baseline
late_attest_check_only={"true" if check_only else "false"} late_attestation_recorded=0
log={shlex.quote(str(log))}
note() {{ echo "$*" >>"$log"; }}
fail() {{ note "fail $1"; echo "fail-$1"; exit 42; }}
iptables-save() {{ note iptables-save; echo snapshot; }}
iptables() {{ note "iptables $*"; }}
verify_preserved_baseline() {{ note guard; }}
capture_project_inventory() {{ note "inventory $*"; printf 'c1\\n' >"$runtime_dir/project-container-ids.txt"; printf 'n1\\n' >"$runtime_dir/project-network-names.txt"; }}
verify_resource_attestation() {{ note "verify-attestation $*"; }}
print_recovery_command() {{ echo "RECOVERY_COMMAND sudo ... --recover {RUN_ID}"; }}
docker() {{ note "docker $*"; echo "line"; }}
python3() {{
  note "python3 $2"
  case "$2" in
    profile) echo full ;;
    inspect-policy) cat >/dev/null; echo {shlex.quote(policy_state)} ;;
    late-attest|late-attest-check) return {python_late_rc} ;;
    status) echo active ;;
    *) return 9 ;;
  esac
}}
{function_source("late_attest_run")}
late_attest_run
'''
        result = run_bash(command)
        return result, (log.read_text() if log.exists() else "")

    def test_check_mode_runs_every_check_and_records_nothing(self):
        result, log = self._run_late(check_only=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("CHECK late_attestation_eligible PASS", result.stdout)
        self.assertIn("nothing_written=true nothing_deleted=true", result.stdout)
        self.assertIn("python3 late-attest-check", log)
        self.assertNotIn("python3 late-attest\n", log)
        self.assertNotIn("verify-attestation", log)
        self.assertNotIn("iptables ", log)
        order = [log.index(marker) for marker in ("python3 inspect-policy", "guard", "inventory false full true",
                                                  "docker --context default inspect", "docker --context default network inspect", "python3 late-attest-check")]
        self.assertEqual(order, sorted(order))

    def test_record_mode_reports_failed_outcome_and_reverifies(self):
        result, log = self._run_late(check_only=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("CHECK late_attestation_recorded PASS run_id=n8n-r7-host-0123456789ab validation_outcome=failed "
                      "failed_check=exact_resource_attestation_record attestation_timing=late nothing_deleted=true", result.stdout)
        self.assertIn("RECOVERY_COMMAND", result.stdout)
        self.assertLess(log.index("python3 late-attest\n"), log.index("python3 status"))
        self.assertLess(log.index("python3 status"), log.index("verify-attestation full"))

    def test_incomplete_owned_policy_stops_before_any_inventory_or_write(self):
        result, log = self._run_late(check_only=False, policy_state="4 false true")
        self.assertEqual(result.returncode, 42)
        self.assertIn("fail-late_attestation_owned_policy_incomplete", result.stdout)
        self.assertNotIn("inventory", log)
        self.assertNotIn("late-attest", log)

    def test_python_refusal_stops_without_reverify(self):
        result, log = self._run_late(check_only=False, python_late_rc=1)
        self.assertIn("fail-late_attestation_refused", result.stdout)
        self.assertNotIn("python3 status", log)
        self.assertNotIn("PASS", result.stdout)

    def test_cleanup_branch_for_late_modes_deletes_nothing_on_failure(self):
        cleanup = SCRIPT[SCRIPT.index("cleanup() {"):SCRIPT.index("handle_signal() {")]
        branch = cleanup[cleanup.index('if [[ "${late_attest_mode:-false}" == true ]]; then'):]
        branch = branch[:branch.index('  if [[ "$recovery_mode" == true ]]; then')]
        self.assertIn("LATE_ATTESTATION_NOT_RECORDED", branch)
        self.assertIn("nothing_deleted=true", branch)
        self.assertEqual(branch.count("rm -rf"), 1)
        self.assertIn('"$status" -eq 0 && "${late_attestation_recorded:-0}" == 1', branch)


if __name__ == "__main__":
    unittest.main()
