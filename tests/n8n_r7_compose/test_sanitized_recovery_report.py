import json
import os
from pathlib import Path
import subprocess
import stat
import tempfile
import unittest
from unittest import mock

import sanitized_recovery_report as report


RUN = "n8n-r7-host-123456abcdef"
BASE = report.baseline_guard.BASELINE_RUN_ID
CID = "a" * 64
NID = "b" * 64


def manifest(run_id=RUN, project=None):
    return {"run_id": run_id, "project": project or run_id, "network": f"{run_id}_n8n_egress",
            "bridge": f"r7{run_id.removeprefix('n8n-r7-host-')}",
            "status": "active",
            "docker_context": "default", "docker_socket_path": "/var/run/docker.sock",
            "docker_socket_identity": "8:12345",
            "resource_attestations": {"baseline": {"profile": "baseline", "containers": [], "networks": []}},
            "operations": {"compose_cleanup": {"phase": "complete", "time_ns": 1}}}


def completed_run(root, run_id=RUN):
    report.recovery_state.create_root(root, require_root=False)
    run_dir = report.recovery_state.create_run_dir(root, run_id, require_root=False)
    inventory = {}
    for name, data in ((report.recovery_state.CONTAINERS_NAME, b"before-container|service|project\n"),
                       (report.recovery_state.NETWORKS_NAME, b"before-network|net|project|default|\n")):
        path = run_dir / name
        path.write_bytes(data)
        path.chmod(0o600)
        inventory[name] = {"sha256": report.recovery_state._sha256(path)}
    receipt = {"schema": 1, "run_id": run_id, "status": "cleaned", "completed_ns": 1,
               "engine_version": "29.1.3", "compose_version": "Docker Compose version v2.test",
               "docker_inventory": inventory, "resource_attestations": {"baseline": {"profile": "baseline"}}}
    path = run_dir / "completion.json"
    path.write_text(json.dumps(receipt))
    path.chmod(0o600)
    return run_dir, path


class ReporterTests(unittest.TestCase):
    def setUp(self):
        active_pin = mock.patch.object(report.baseline_guard, "active_baseline_id", return_value=BASE)
        active_pin.start()
        self.addCleanup(active_pin.stop)

    def test_valid_completion_receipt_reports_recovery_completed_without_commands_or_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            run_dir, receipt = completed_run(root)
            evidence = [receipt, run_dir / report.recovery_state.CONTAINERS_NAME,
                        run_dir / report.recovery_state.NETWORKS_NAME]
            before = {path: path.read_bytes() for path in evidence}
            runner = mock.Mock(side_effect=AssertionError("receipt-only report invoked a command"))
            with mock.patch.object(report.recovery_state, "finalize_receipt", side_effect=AssertionError), \
                 mock.patch.object(report.recovery_state, "recovery_status", create=True, side_effect=AssertionError):
                result = report.build_report(RUN, root=root, runner=runner, expected_uid=os.geteuid())
            runner.assert_not_called()
            self.assertEqual(result["status"], "recovery_completed")
            self.assertEqual(result["reason"], "none")
            self.assertEqual(result["cleanup_checkpoint"], "complete")
            self.assertEqual(result["candidate_attestation"], "not_assessed")
            self.assertEqual(result["preserved_baseline_resource_attestation"], "not_assessed")
            self.assertEqual(result["preserved_snapshot"], "not_assessed")
            self.assertEqual(result["full_baseline_integrity"], "not_assessed")
            self.assertFalse(result["test_env_content_read"])
            self.assertEqual({path: path.read_bytes() for path in evidence}, before)
            self.assertFalse((run_dir / report.recovery_state.MANIFEST_NAME).exists())

    def test_remaining_transient_evidence_blocks_receipt_only_completion_without_reading_env(self):
        for name in (report.recovery_state.ENV_NAME, report.recovery_state.V4_NAME,
                     report.recovery_state.V6_NAME):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "runs"
                run_dir, _ = completed_run(root)
                remaining = run_dir / name
                remaining.write_text("synthetic residue\n")
                remaining.chmod(0o600)
                runner = mock.Mock(side_effect=AssertionError("receipt-only report invoked a command"))
                original_open = Path.open
                def guarded_open(path, *args, **kwargs):
                    if path.name == report.recovery_state.ENV_NAME:
                        raise AssertionError("test environment content was opened")
                    return original_open(path, *args, **kwargs)
                with mock.patch.object(Path, "open", guarded_open):
                    result = report.build_report(RUN, root=root, runner=runner, expected_uid=os.geteuid())
                self.assertEqual((result["status"], result["reason"]),
                                 ("blocked", "completion_cleanup_incomplete"))
                runner.assert_not_called()

        for name in (report.recovery_state.ENV_NAME, report.recovery_state.V4_NAME,
                     report.recovery_state.V6_NAME):
            with self.subTest(dangling=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "runs"
                run_dir, _ = completed_run(root)
                (run_dir / name).symlink_to(run_dir / "missing-target")
                result = report.build_report(RUN, root=root, expected_uid=os.geteuid(), runner=mock.Mock())
                self.assertEqual((result["status"], result["reason"]),
                                 ("blocked", "completion_cleanup_incomplete"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            run_dir, _ = completed_run(root)
            (run_dir / report.recovery_state.MANIFEST_NAME).symlink_to(run_dir / "missing-target")
            result = report.build_report(RUN, root=root, expected_uid=os.geteuid(), runner=mock.Mock())
            self.assertEqual((result["status"], result["reason"]),
                             ("blocked", "completion_cleanup_incomplete"))

    def test_invalid_completion_receipt_is_blocked_without_falling_back_to_docker(self):
        for mutate in (
            lambda receipt: receipt.update(status="active"),
            lambda receipt: receipt.update(run_id="n8n-r7-host-000000000000"),
            lambda receipt: receipt["docker_inventory"][report.recovery_state.CONTAINERS_NAME].update(sha256="z" * 64),
            lambda receipt: receipt["docker_inventory"][report.recovery_state.CONTAINERS_NAME].update(sha256="0" * 64),
            lambda receipt: receipt.update(unexpected="extra-field"),
        ):
            with self.subTest(mutate=mutate), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "runs"
                run_dir, receipt_path = completed_run(root)
                receipt = json.loads(receipt_path.read_text())
                mutate(receipt)
                receipt_path.write_text(json.dumps(receipt))
                receipt_path.chmod(0o600)
                runner = mock.Mock(side_effect=AssertionError("invalid receipt invoked a command"))
                result = report.build_report(RUN, root=root, runner=runner, expected_uid=os.geteuid())
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["reason"], "completion_receipt_invalid")
                runner.assert_not_called()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            _, receipt_path = completed_run(root)
            receipt_path.write_text("{malformed-json")
            receipt_path.chmod(0o600)
            result = report.build_report(RUN, root=root, expected_uid=os.geteuid(), runner=mock.Mock())
            self.assertEqual((result["status"], result["reason"]), ("blocked", "completion_receipt_invalid"))

    def test_missing_inventory_evidence_and_unsafe_receipt_permissions_are_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            run_dir, receipt = completed_run(root)
            (run_dir / report.recovery_state.NETWORKS_NAME).unlink()
            result = report.build_report(RUN, root=root, expected_uid=os.geteuid())
            self.assertEqual((result["status"], result["reason"]), ("blocked", "completion_receipt_invalid"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            run_dir, receipt = completed_run(root)
            receipt.chmod(0o644)
            result = report.build_report(RUN, root=root, expected_uid=os.geteuid())
            self.assertEqual((result["status"], result["reason"]), ("blocked", "completion_receipt_invalid"))

    def test_completion_receipt_wrong_requested_run_id_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            completed_run(root)
            result = report.build_report("n8n-r7-host-000000000000", root=root,
                                         expected_uid=os.geteuid(), runner=mock.Mock())
            self.assertEqual((result["status"], result["reason"]), ("blocked", "local_evidence_unavailable"))

    def test_cli_returns_success_for_recovery_completed(self):
        with mock.patch.object(report, "build_report", return_value={"status": "recovery_completed"}), \
             mock.patch("builtins.print") as printer:
            result = report.main(["--run-id", RUN])
        self.assertEqual(result, 0)
        printer.assert_called_once()

    def test_run_id_and_project_identity_before_docker(self):
        runner = mock.Mock()
        self.assertEqual(report.build_report("../" + RUN, runner=runner)["reason"], "run_id_invalid")
        self.assertFalse(runner.called)
        with mock.patch.object(report.recovery_state, "load_manifest", return_value=manifest(project="wrong")):
            result = report.build_report(RUN, runner=runner)
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(runner.called)

    def test_exact_filters_and_inspect_types(self):
        calls = []
        def runner(argv):
            calls.append(argv)
            if argv[1:4] == ["--context", "default", "ps"]:
                return CID + "\n"
            if argv[1:5] == ["--context", "default", "network", "ls"]:
                return NID + "\n"
            if argv[1:4] == ["--context", "default", "inspect"]:
                return f"{CID}|/x|{RUN}|baseline-n8n|{{}}"
            if argv[1:5] == ["--context", "default", "network", "inspect"]:
                return f'{NID}|{RUN}_n8n_egress|{RUN}|n8n_egress|bridge|true|false|r7|[]|{{}}'
            raise AssertionError("unexpected command")
        cs, ns = report._inventory(RUN, runner)
        self.assertEqual((len(cs), len(ns)), (1, 1))
        self.assertEqual(calls[0][-1], f"label=com.docker.compose.project={RUN}")
        self.assertEqual(calls[1][-1], f"name={RUN}-")
        self.assertEqual(calls[2][-1], f"label=com.docker.compose.project={RUN}")
        self.assertEqual(calls[3][-1], f"name={RUN}_")
        self.assertTrue(all(c[1:3] == ["--context", "default"] for c in calls))
        container_inspects = [c for c in calls if c[3] == "inspect"]
        network_inspects = [c for c in calls if c[3:5] == ["network", "inspect"]]
        self.assertTrue(container_inspects)
        self.assertTrue(all(c[c.index("--type") + 1] == "container" and "--format" in c for c in container_inspects))
        self.assertTrue(network_inspects)
        self.assertTrue(all("--type" not in c and "--format" in c for c in network_inspects))
        self.assertFalse(any("ls" in c and "--filter" not in c for c in calls))

    def test_scope_mismatch_blocks_without_inspecting_unreturned_ids(self):
        calls = []
        outputs = iter([CID + "\n", "c" * 64 + "\n", "", ""])
        with self.assertRaises(report.ReportBlocked):
            report._inventory(RUN, lambda argv: (calls.append(argv), next(outputs))[1])
        self.assertEqual(len(calls), 4)

    def test_empty_and_partial_inventory_are_counted(self):
        with mock.patch.object(report, "_validate_daemon", return_value="default"), \
             mock.patch.object(report, "_inventory", side_effect=[([], []), ([{"x": 1}], [])]), \
             mock.patch.object(report.recovery_state, "load_manifest", side_effect=[manifest(), manifest(BASE)]), \
             mock.patch.object(report, "_snapshot_matches", return_value=True):
            empty = report.build_report(RUN)
        self.assertEqual((empty["candidate_container_count"], empty["candidate_network_count"]), (0, 0))
        self.assertEqual(empty["candidate_attestation"], "mismatch")
        self.assertEqual(empty["preserved_baseline_resource_attestation"], "mismatch")
        self.assertEqual(empty["manifest_status"], "active")
        self.assertEqual(empty["compose_baseline_up_checkpoint"], "absent")

    def test_expected_candidate_attestation_and_identity_drift(self):
        value = manifest()
        net_name = value["network"]
        containers = []
        attested_containers = []
        endpoints = {}
        for index, service in enumerate(sorted(["baseline-n8n", "baseline-api-egress-probe"])):
            ident = ("a" if index == 0 else "c") * 64
            endpoint = {"EndpointID": f"endpoint-{index}", "IPAddress": f"172.30.240.{10 + index}"}
            name = f"/{RUN}-{service}-1"
            containers.append({"id": ident, "name": name, "project": RUN, "service": service,
                               "networks": {net_name: endpoint}})
            attested_containers.append({"id": ident, "name": name.lstrip("/"), "service": service,
                                        "attachments": {"n8n_egress": {"endpoint_id": endpoint["EndpointID"],
                                                                           "ipv4": endpoint["IPAddress"]}}})
            endpoints[ident] = {"EndpointID": endpoint["EndpointID"], "IPv4Address": endpoint["IPAddress"] + "/24"}
        networks = [{"id": "b" * 64, "name": net_name, "project": RUN, "logical": "n8n_egress",
                     "driver": "bridge", "internal": "true", "ipv6": "false", "bridge": value["bridge"],
                     "ipam": [{"Subnet": "172.30.240.0/24"}], "endpoints": endpoints}]
        value["resource_attestations"]["baseline"] = {"profile": "baseline", "containers": attested_containers,
            "networks": [{"id": "b" * 64, "name": net_name, "logical": "n8n_egress", "project_label": RUN,
                          "logical_label": "n8n_egress", "bridge_name": value["bridge"],
                          "subnets": ["172.30.240.0/24"], "ipv6_enabled": False,
                          "endpoints": sorted([{"container_id": c["id"], "name": c["name"].lstrip("/"),
                                                 "ipv4": c["networks"][net_name]["IPAddress"]}
                                                for c in containers], key=lambda x: x["container_id"])}]}
        self.assertTrue(report._attestation_matches(value, containers, networks))
        containers[0]["project"] = "different"
        self.assertFalse(report._attestation_matches(value, containers, networks))

    def test_preserved_snapshot_match_and_mismatch(self):
        baseline = manifest(BASE)
        attestation = {"containers": [{"id": "a" * 64}, {"id": "c" * 64}],
                       "networks": [{"id": "b" * 64}]}
        baseline["resource_attestations"]["baseline"] = attestation
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / RUN
            run_dir.mkdir()
            snapshot = run_dir / report.baseline_guard.SNAPSHOT_NAME
            snapshot.write_text(json.dumps(report.baseline_guard._snapshot(attestation, BASE)))
            snapshot.chmod(0o600)
            self.assertTrue(report._snapshot_matches(run_dir, baseline, os.geteuid()))
            snapshot.write_text("{}")
            self.assertFalse(report._snapshot_matches(run_dir, baseline, os.geteuid()))

    def test_snapshot_missing_and_symlink_are_rejected(self):
        baseline = manifest(BASE)
        baseline["resource_attestations"]["baseline"] = {"containers": [], "networks": []}
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / RUN
            run_dir.mkdir()
            with self.assertRaises(report.ReportBlocked):
                report._snapshot_matches(run_dir, baseline, os.geteuid())
            target = run_dir / "target"
            target.write_text("{}")
            target.chmod(0o600)
            (run_dir / report.baseline_guard.SNAPSHOT_NAME).symlink_to(target)
            with self.assertRaises(report.ReportBlocked):
                report._snapshot_matches(run_dir, baseline, os.geteuid())

    def test_daemon_identity_mismatches_stop_before_scoped_inventory(self):
        value = manifest()
        stat_result = type("SockStat", (), {"st_mode": stat.S_IFSOCK, "st_dev": 8, "st_ino": 12345})()
        for endpoint, stat_fn, changed in [
            ("unix:///wrong.sock", lambda path: stat_result, False),
            ("unix:///var/run/docker.sock", lambda path: type("Other", (), {"st_mode": stat.S_IFSOCK,
                                                                              "st_dev": 8, "st_ino": 9})(), False),
            ("unix:///var/run/docker.sock", lambda path: stat_result, True),
        ]:
            calls = []
            with mock.patch.object(report.recovery_state, "load_manifest", side_effect=[manifest(), manifest(BASE)]), \
                 mock.patch.object(report, "_snapshot_matches", return_value=False):
                result = report.build_report(RUN, runner=lambda argv: (calls.append(argv), endpoint)[1],
                    stat_fn=stat_fn, environ={"DOCKER_HOST": "ignored"} if changed else {})
            self.assertEqual(result["reason"], "daemon_identity_mismatch")
            self.assertEqual(len(calls), 0 if changed else 1)
            self.assertFalse(any("--filter" in argv for argv in calls))

    def test_context_metadata_mismatch_stops_before_any_docker_query(self):
        bad = manifest()
        bad["docker_context"] = "other"
        calls = []
        with mock.patch.object(report.recovery_state, "load_manifest", side_effect=[bad, manifest(BASE)]):
            result = report.build_report(RUN, runner=lambda argv: (calls.append(argv), "")[1])
        self.assertEqual(result["reason"], "daemon_identity_mismatch")
        self.assertEqual(calls, [])

    def test_failed_inventory_counts_are_unknown_and_later_failure_keeps_known_counts(self):
        with mock.patch.object(report.recovery_state, "load_manifest", side_effect=[manifest(), manifest(BASE)]), \
             mock.patch.object(report, "_validate_daemon", return_value="default"), \
             mock.patch.object(report, "_inventory", side_effect=report.ReportBlocked("inventory_malformed")):
            failed = report.build_report(RUN)
        self.assertIsNone(failed["candidate_container_count"])
        self.assertIsNone(failed["candidate_network_count"])
        with mock.patch.object(report.recovery_state, "load_manifest", side_effect=[manifest(), manifest(BASE)]), \
             mock.patch.object(report, "_validate_daemon", return_value="default"), \
             mock.patch.object(report, "_snapshot_matches", return_value=True), \
             mock.patch.object(report, "_inventory", side_effect=[([{}], []), report.ReportBlocked("inventory_malformed")]):
            later = report.build_report(RUN)
        self.assertEqual(later["candidate_container_count"], 1)
        self.assertEqual(later["candidate_network_count"], 0)

    def test_checkpoint_phase_allowlist(self):
        self.assertEqual(report._checkpoint({"operations": {}}), "absent")
        self.assertEqual(report._checkpoint({"operations": {"compose_cleanup": {"phase": "intent"}}}), "intent")
        self.assertEqual(report._checkpoint({"operations": {"compose_cleanup": {"phase": "complete"}}}), "complete")
        self.assertEqual(report._checkpoint({"operations": {"compose_cleanup": {"phase": "bogus"}}}), "unknown")
        self.assertEqual(report._checkpoint({"operations": {"compose_baseline_up": {"phase": "intent"}}},
                                            "compose_baseline_up"), "intent")
        result = report._report("blocked", "internal")
        self.assertEqual(result["manifest_status"], "unknown")
        self.assertEqual(result["compose_baseline_up_checkpoint"], "unknown")

    def test_no_test_env_content_read_completion_receipt_untouched_and_no_recovery_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / RUN
            run_dir.mkdir()
            completion = run_dir / "completion.json"
            completion.write_text('{"sentinel":"keep"}')
            original = completion.read_bytes()
            original_open = Path.open
            def guarded_open(path, *args, **kwargs):
                if path.name == "test.env":
                    raise AssertionError("test.env opened")
                return original_open(path, *args, **kwargs)
            def fake_load(path, run_id, expected_uid, verify_env=True):
                self.assertFalse(verify_env)
                return manifest(run_id)
            with mock.patch.object(Path, "open", guarded_open), \
                 mock.patch.object(report.recovery_state, "load_manifest", side_effect=fake_load), \
                 mock.patch.object(report, "_validate_daemon", return_value="default"), \
                 mock.patch.object(report, "_inventory", return_value=([], [])), \
                 mock.patch.object(report, "_snapshot_matches", return_value=False), \
                 mock.patch.object(report.recovery_state, "recovery_status", create=True, side_effect=AssertionError), \
                 mock.patch.object(report.recovery_state, "finalize_receipt", side_effect=AssertionError):
                result = report.build_report(RUN, root=Path(tmp))
            self.assertFalse(result["test_env_content_read"])
            self.assertEqual(result["test_env_content_integrity"], "unchecked")
            self.assertEqual(completion.read_bytes(), original)

    def test_load_manifest_verify_false_does_not_open_or_hash_test_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "runs"
            run_id = RUN
            run_dir = report.recovery_state.create_run_dir(root, run_id, require_root=False)
            env = run_dir / "test.env"
            env.write_text("synthetic-private-value\n")
            env.chmod(0o600)
            v4, v6 = Path(tmp) / "v4", Path(tmp) / "v6"
            ci, ni = Path(tmp) / "containers", Path(tmp) / "networks"
            v4.write_text("v4\n")
            v6.write_text("v6\n")
            ci.write_text("outside|unrelated|other-project\n")
            ni.write_text("outside-net|other_net|other-project|default|\n")
            fields = {"run_id": run_id, "project": run_id, "network": f"{run_id}_n8n_egress",
                      "bridge": "r7123456abcdef", "chain": "BR7_123456ABCDEF", "api_ip": "172.30.240.10",
                      "n8n_ip": "172.30.240.20", "subnet": "172.30.240.0/24", "engine_version": "29.1.3",
                      "compose_version": "Docker Compose version v2.test", "docker_context": "default",
                      "docker_socket_path": "/run/docker.sock", "docker_socket_identity": "8:12345"}
            report.recovery_state.initialize_manifest(run_dir, fields, env, v4, v6, ci, ni, require_root=False)
            original_open, original_hash = Path.open, report.recovery_state._sha256
            def guarded_open(path, *args, **kwargs):
                if path.name == "test.env":
                    raise AssertionError("test.env opened")
                return original_open(path, *args, **kwargs)
            def guarded_hash(path):
                if path.name == "test.env":
                    raise AssertionError("test.env hashed")
                return original_hash(path)
            with mock.patch.object(Path, "open", guarded_open), \
                 mock.patch.object(report.recovery_state, "_sha256", guarded_hash):
                loaded = report.recovery_state.load_manifest(run_dir, run_id, os.geteuid(), verify_env=False)
            self.assertEqual(loaded["run_id"], run_id)

    def test_cleanup_checkpoint_does_not_claim_success_or_recovery_eligibility(self):
        result = report._report("complete", "none", cleanup_checkpoint="recorded")
        self.assertEqual(result["cleanup_checkpoint"], "recorded")
        self.assertFalse(result["cleanup_succeeded"])
        self.assertEqual(result["recovery_preflight"], "not_assessed")
        self.assertFalse(result["recovery_authorized"])
        self.assertFalse(result["recovery_invoked"])

    def test_command_errors_are_fixed_and_redacted(self):
        for error, expected in [(subprocess.TimeoutExpired(["docker"], 10), "command_timeout"),
                                (subprocess.CalledProcessError(3, "SECRET-CMD", output="10.0.0.9 pid=456 token=abc"), "command_failed"),
                                (OSError("/root/secret host id 999"), "local_evidence_unavailable")]:
            with mock.patch.object(report.recovery_state, "load_manifest", side_effect=error):
                result = report.build_report(RUN)
            encoded = json.dumps(result)
            self.assertEqual(result["reason"], expected)
            for secret in ("SECRET-CMD", "10.0.0.9", "456", "token=abc", "/root/secret"):
                self.assertNotIn(secret, encoded)

    def test_fixed_report_contains_no_dynamic_values(self):
        result = report._report("blocked", "internal")
        self.assertNotIn(CID, json.dumps(result))
        self.assertNotIn(NID, json.dumps(result))
        self.assertFalse(result["cleanup_authorized"])
        self.assertEqual(result["full_baseline_integrity"], "not_assessed")
        self.assertEqual(result["preserved_baseline_resource_attestation"], "unknown")

    def test_preserved_baseline_attestation_states_are_explicit(self):
        self.assertEqual(report._report("complete", "none", baseline="match")
                         ["preserved_baseline_resource_attestation"], "match")
        self.assertEqual(report._report("complete", "none", baseline="mismatch")
                         ["preserved_baseline_resource_attestation"], "mismatch")
        self.assertEqual(report._report("blocked", "internal")["full_baseline_integrity"], "not_assessed")


if __name__ == "__main__":
    unittest.main()
