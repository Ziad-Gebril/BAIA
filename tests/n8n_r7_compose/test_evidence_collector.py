"""Offline tests for safe R7 evidence-candidate validation."""

import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import io
from types import SimpleNamespace
from unittest.mock import patch, Mock

import evidence_collector as collector


class EvidenceCollectorTests(unittest.TestCase):
    run_id = "n8n-r7-host-a1b2c3d4e5f6"

    @staticmethod
    def synthetic_owner(name, offset, pid=None):
        generated = os.getpid() + 100_000 + offset
        owner_pid = generated if pid is None else pid
        return f'("{name}",pid={owner_pid},fd={generated + 1})'

    def run_unexpected_boundary(self, boundary, sentinel):
        stdout = io.StringIO()
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        listeners = "synthetic listener fixture"

        class ExplodingManifest(dict):
            def __getitem__(self, key):
                if key == "docker_socket_identity":
                    raise RuntimeError(sentinel)
                return super().__getitem__(key)

        class ExplodingResources:
            def __getitem__(self, key):
                raise RuntimeError(sentinel)

        def docker_read(command):
            if command == ["docker", "context", "show"]:
                return "default"
            if command[:3] == ["docker", "context", "inspect"]:
                return "unix:///var/run/docker.sock"
            if boundary == "docker_compose_versions" and command[:2] == ["docker", "version"]:
                raise RuntimeError(sentinel)
            if command[:2] == ["docker", "version"]:
                return "29.1.3"
            if command[:3] == ["docker", "compose", "version"]:
                return "Docker Compose version fixture"
            if boundary == "security_options" and command[:2] == ["docker", "info"]:
                raise RuntimeError(sentinel)
            return "[]"

        def socket_command(*_args, **_kwargs):
            if boundary == "owner_command":
                raise RuntimeError(sentinel)
            return SimpleNamespace(stdout=listeners)

        def validate_socket(*_args, **_kwargs):
            if boundary == "owner_field":
                raise RuntimeError(sentinel)

        def root_evidence(*_args, **_kwargs):
            if boundary == "root_evidence":
                raise RuntimeError(sentinel)
            if boundary == "socket_identity":
                return ExplodingManifest(self.manifest())
            return self.manifest()

        def resource_inspection(*_args, **_kwargs):
            if boundary == "resource_inspection_attestation":
                raise RuntimeError(sentinel)
            if boundary == "report_construction":
                return ExplodingResources()
            return {"container_ids": [], "network_id": "n"}

        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary)
            real_atomic_report = collector.atomic_report
            with ExitStack() as stack:
                stack.enter_context(patch.dict(os.environ, {}, clear=True))
                stack.enter_context(patch.object(collector.os, "getuid", return_value=1000))
                stack.enter_context(patch.object(collector.os, "geteuid", return_value=1000))
                stack.enter_context(patch.object(collector, "_run_readonly", side_effect=docker_read))
                stack.enter_context(patch.object(collector.os, "stat", return_value=sock))
                stack.enter_context(patch.object(collector.subprocess, "run", side_effect=socket_command))
                stack.enter_context(patch.object(
                    collector.host_firewall_checks, "validate_current_docker_socket", side_effect=validate_socket
                ))
                stack.enter_context(patch.object(collector, "validate_root_evidence", side_effect=root_evidence))
                stack.enter_context(patch.object(
                    collector, "collect_validated_resources", side_effect=resource_inspection
                ))
                if boundary == "report_write":
                    stack.enter_context(patch.object(collector, "_emit_report", side_effect=OSError(sentinel)))
                else:
                    stack.enter_context(patch.object(
                        collector, "atomic_report",
                        side_effect=lambda report: real_atomic_report(report, output_dir),
                    ))
                stack.enter_context(patch("sys.stdout", stdout))
                result = collector.main([self.run_id])

            files = list(output_dir.glob("*.json"))
            report_text = files[0].read_text() if files else ""
            report = json.loads(report_text) if report_text else None
            return result, stdout.getvalue(), report_text, report

    def manifest(self, topology=("172.30.240.10", "172.30.240.20", "172.30.240.0/24")):
        run_id = self.run_id
        suffix = run_id.removeprefix("n8n-r7-host-")
        digest = "0" * 64
        api_ip, n8n_ip, subnet = topology
        return {
            "schema": 2, "run_id": run_id, "project": run_id,
            "network": f"{run_id}_n8n_egress", "bridge": f"r7{suffix}",
            "chain": f"BR7_{suffix.upper()}", "api_ip": api_ip,
            "n8n_ip": n8n_ip, "subnet": subnet,
            "engine_version": "29.1.3", "compose_version": "Docker Compose version fixture",
            "docker_context": "default", "docker_socket_path": "/var/run/docker.sock",
            "docker_socket_identity": "42:123", "backend": "iptables",
            "policy_rules": collector.host_firewall_checks.expected_policy_rules(
                f"BR7_{suffix.upper()}", f"r7{suffix}", api_ip, n8n_ip
            ),
            "status": "active", "env": {"path": "test.env", "sha256": digest},
            "snapshots": {"iptables.before": {"sha256": digest}, "ip6tables.before": {"sha256": digest}},
            "docker_inventory": {"containers.before": {"sha256": digest}, "networks.before": {"sha256": digest}},
            "resource_attestations": {"baseline": {"profile": "baseline", "containers": [], "networks": []}},
            "operations": {"compose_baseline_up": {"phase": "complete", "time_ns": 1}},
        }

    def test_identity_fails_closed_before_inventory_for_root_override_or_remote_context(self):
        for uid, euid, env, context, endpoint, reason in (
            (0, 0, {}, "default", "unix:///var/run/docker.sock", "invoking_user_identity"),
            (1000, 0, {}, "default", "unix:///var/run/docker.sock", "invoking_user_identity"),
            (1000, 1000, {"DOCKER_HOST": "tcp://example"}, "default", "unix:///var/run/docker.sock", "docker_environment_override"),
            (1000, 1000, {"DOCKER_TRACE": "1"}, "default", "unix:///var/run/docker.sock", "docker_environment_override"),
            (1000, 1000, {}, "remote", "unix:///var/run/docker.sock", "docker_context_not_expected_local_socket"),
            (1000, 1000, {}, "default", "tcp://example", "docker_context_not_expected_local_socket"),
        ):
            with self.subTest(reason=reason), self.assertRaises(collector.Blocked) as caught:
                collector.validate_identity(uid, euid, env, context, endpoint)
            self.assertEqual(str(caught.exception), reason)

    def test_manifest_requires_exact_run_schema_and_completed_baseline(self):
        valid = collector.validate_manifest(self.manifest(), self.run_id)
        self.assertEqual(valid["project"], self.run_id)
        alternate = collector.validate_manifest(
            self.manifest(("10.253.240.10", "10.253.240.20", "10.253.240.0/24")), self.run_id
        )
        self.assertEqual(alternate["subnet"], "10.253.240.0/24")
        invalid = copy.deepcopy(valid)
        invalid["project"] = "other"
        with self.assertRaises(collector.Blocked):
            collector.validate_manifest(invalid, self.run_id)
        invalid = copy.deepcopy(valid)
        invalid["operations"]["compose_baseline_up"]["phase"] = "intent"
        with self.assertRaises(collector.Blocked):
            collector.validate_manifest(invalid, self.run_id)
        mixed = self.manifest(("10.253.240.10", "172.30.240.20", "10.253.240.0/24"))
        with self.assertRaises(collector.Blocked):
            collector.validate_manifest(mixed, self.run_id)

    def fixture_resources(self, topology=("172.30.240.10", "172.30.240.20", "172.30.240.0/24")):
        api_ip, n8n_ip, subnet = topology
        services = ["baseline-n8n", "baseline-api-egress-probe"]
        containers = []
        for index, service in enumerate(services, 1):
            containers.append({
                "id": f"{index:064x}", "name": f"/{self.run_id}-{service}-1",
                "labels": {"com.docker.compose.project": self.run_id, "com.docker.compose.service": service},
                "network_names": [f"{self.run_id}_n8n_egress"], "privileged": False,
                "cap_add": [], "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
                "port_bindings": {}, "pid_mode": "", "ipc_mode": "", "userns_mode": "",
                "network_mode": f"{self.run_id}_n8n_egress", "state": "running",
                "readonly_rootfs": True, "user": "65534:65534",
                "network_ips": {f"{self.run_id}_n8n_egress": n8n_ip if service == "baseline-n8n" else api_ip},
                "network_details": {f"{self.run_id}_n8n_egress": {
                    "EndpointID": f"endpoint-{index}",
                    "IPAddress": n8n_ip if service == "baseline-n8n" else api_ip,
                }},
                "image_tag": "python:3.12-slim",
                "mounts": [{"type": "bind", "source": "/fixture", "target": "/app/file.py", "rw": False}],
                "expected_mounts": [{"type": "bind", "source": "/fixture", "target": "/app/file.py", "rw": False}],
                "image_id": "sha256:" + f"{index:064x}",
            })
        network = {
            "id": "a" * 64, "name": f"{self.run_id}_n8n_egress", "project": self.run_id,
            "logical": "n8n_egress", "driver": "bridge", "internal": True, "ipv6": False,
            "bridge": "r7a1b2c3d4e5f6", "subnets": [subnet],
            "endpoint_container_ids": [item["id"] for item in containers],
            "endpoints": {
                item["id"]: {
                    "Name": item["name"].lstrip("/"),
                    "EndpointID": item["network_details"][f"{self.run_id}_n8n_egress"]["EndpointID"],
                    "IPv4Address": item["network_details"][f"{self.run_id}_n8n_egress"]["IPAddress"] + "/24",
                }
                for item in containers
            },
        }
        return containers, [network]

    def test_baseline_resources_require_exact_services_network_and_restricted_hosts(self):
        containers, networks = self.fixture_resources()
        topology = collector.recovery_state.validate_pinned_topology("172.30.240.10", "172.30.240.20", "172.30.240.0/24")
        self.assertEqual(len(collector.validate_baseline_resources(containers, networks, self.run_id, topology)), 2)
        collector.validate_network_endpoints(networks[0], containers, self.run_id)
        drifted_network = copy.deepcopy(networks[0])
        first_id = next(iter(drifted_network["endpoints"]))
        for field, value in (("IPv4Address", "172.30.240.99/24"), ("Name", "unexpected-service")):
            changed = copy.deepcopy(drifted_network)
            changed["endpoints"][first_id][field] = value
            with self.subTest(field=field), self.assertRaises(collector.Blocked):
                collector.validate_network_endpoints(changed, containers, self.run_id)
        bad = copy.deepcopy(containers)
        bad[0]["labels"]["com.docker.compose.service"] = "gateway"
        with self.assertRaises(collector.Blocked):
                collector.validate_baseline_resources(bad, networks, self.run_id, topology)
        bad = copy.deepcopy(containers)
        bad[0]["port_bindings"] = {"5678/tcp": [{"HostPort": "5678"}]}
        with self.assertRaises(collector.Blocked):
            collector.validate_baseline_resources(bad, networks, self.run_id, topology)
        bad_networks = copy.deepcopy(networks)
        bad_networks[0]["endpoint_container_ids"].append("foreign")
        with self.assertRaises(collector.Blocked):
            collector.validate_baseline_resources(containers, bad_networks, self.run_id, topology)

    def test_baseline_resources_accept_new_pinned_tuple_and_reject_ip_drift(self):
        values = ("10.253.240.10", "10.253.240.20", "10.253.240.0/24")
        containers, networks = self.fixture_resources(values)
        topology = collector.recovery_state.validate_pinned_topology(*values)
        self.assertEqual(len(collector.validate_baseline_resources(containers, networks, self.run_id, topology)), 2)
        containers[0]["network_ips"][f"{self.run_id}_n8n_egress"] = "10.253.240.21"
        with self.assertRaises(collector.Blocked):
            collector.validate_baseline_resources(containers, networks, self.run_id, topology)

    def test_root_evidence_digest_and_modes_checked_without_opening_test_env(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "runs"
            run_dir = root / self.run_id
            run_dir.mkdir(parents=True)
            manifest = self.manifest()
            records = {
                "iptables.before": b"v4", "ip6tables.before": b"v6",
                "containers.before": b"", "networks.before": b"",
            }
            manifest["snapshots"] = {name: {"sha256": hashlib.sha256(records[name]).hexdigest()} for name in ("iptables.before", "ip6tables.before")}
            manifest["docker_inventory"] = {name: {"sha256": hashlib.sha256(records[name]).hexdigest()} for name in ("containers.before", "networks.before")}
            (run_dir / "manifest.json").write_text(json.dumps(manifest))
            for name, data in records.items():
                (run_dir / name).write_bytes(data)
            (run_dir / "test.env").write_text("this content must never be opened")
            os.chmod(run_dir, 0o700)
            for path in run_dir.iterdir():
                os.chmod(path, 0o600)
            read_names = []
            def read_fixed(path):
                read_names.append(path.name)
                return path.read_bytes()
            def root_stat(path):
                metadata = path.stat(follow_symlinks=False)
                return SimpleNamespace(st_mode=metadata.st_mode, st_uid=0, st_ino=metadata.st_ino)
            with patch.object(collector, "ROOT", root):
                collector.validate_root_evidence(run_dir, self.run_id, read_fixed,
                                                 root_stat, lambda path: manifest["env"]["sha256"])
            self.assertNotIn("test.env", read_names)

    def test_inventory_candidate_count_failure_stops_before_any_inspect(self):
        calls = []
        def runner(command):
            calls.append(command)
            return "a" * 64 + "\n"
        with self.assertRaises(collector.Blocked) as caught:
            collector.collect_validated_resources(self.run_id, self.manifest(), runner)
        self.assertEqual(str(caught.exception), "baseline_container_candidates")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][1:4], ["ps", "-aq", "--no-trunc"])
        self.assertEqual(calls[1][1:4], ["ps", "-aq", "--no-trunc"])

    def test_full_ids_are_required_and_docker_queries_disable_truncation(self):
        full = "d" * 64
        self.assertEqual(collector._candidate_id_set(full + "\n", "candidate_ids"), {full})
        with self.assertRaises(collector.Blocked):
            collector._candidate_id_set("d" * 12 + "\n", "candidate_ids")
        source = Path(collector.__file__).read_text()
        self.assertIn('"--no-trunc", "--filter", f"label=com.docker.compose.project={project}"', source)
        self.assertIn('"--no-trunc", "--filter", f"name={project}-"', source)
        self.assertIn('"--no-trunc", "--filter", f"name={project}_"', source)

    def test_name_only_and_unexpected_label_candidates_block_without_identifier_output(self):
        first, second, extra = "a" * 64, "b" * 64, "c" * 64
        calls = []
        responses = [f"{first}\n{second}\n", f"{first}\n{extra}\n"]
        def runner(command):
            calls.append(command)
            return responses.pop(0)
        with self.assertRaises(collector.Blocked) as caught:
            collector.collect_validated_resources(self.run_id, self.manifest(), runner)
        self.assertEqual(str(caught.exception), "baseline_container_candidates")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("--no-trunc" in command for command in calls))

    def test_source_uses_only_fixed_privileged_reads_and_never_requests_container_env(self):
        source = Path(collector.__file__).read_text()
        self.assertIn('["/usr/bin/sudo", "-n", "/usr/bin/cat", str(path)]', source)
        self.assertIn('["/usr/bin/sudo", "-n", "/usr/bin/ss", "-lxnp"]', source)
        self.assertIn('"/usr/bin/stat"', source)
        self.assertIn('"/usr/bin/sha256sum"', source)
        self.assertNotIn(".Config.Env", source)
        self.assertIn('"--no-trunc"', source)
        inspected = source[source.index("def collect_validated_resources"):source.index("def _safe_blocked")]
        self.assertNotIn("sudo", inspected)

    def test_socket_listener_read_uses_fixed_sudo_ss_args_without_shell(self):
        with patch.object(
            collector.subprocess, "run", return_value=SimpleNamespace(stdout="synthetic listener fixture")
        ) as run:
            result = collector._read_socket_listeners()
        self.assertEqual(result, "synthetic listener fixture")
        run.assert_called_once_with(
            ["/usr/bin/sudo", "-n", "/usr/bin/ss", "-lxnp"],
            check=True,
            stdout=collector.subprocess.PIPE,
            stderr=collector.subprocess.DEVNULL,
            text=True,
            timeout=10,
        )

    def test_socket_listener_privilege_failure_is_sanitized_and_fails_closed(self):
        failures = (
            (OSError("SENSITIVE_SENTINEL /private/path"), "owner_command_os_error"),
            (collector.subprocess.CalledProcessError(
                37, ["private command"], stderr="SENSITIVE_SENTINEL /private/path"
            ), "owner_command_nonzero_exit"),
            (collector.subprocess.TimeoutExpired(
                ["private command"], 10, stderr="SENSITIVE_SENTINEL /private/path"
            ), "owner_command_timeout"),
        )
        for failure, expected in failures:
            with self.subTest(failure=type(failure).__name__), \
                 patch.object(collector.subprocess, "run", side_effect=failure), \
                 self.assertRaises(collector.Blocked) as caught:
                collector._read_socket_listeners()
            self.assertEqual(str(caught.exception), expected)
            self.assertNotIn("SENSITIVE_SENTINEL", str(caught.exception))

        with patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout=None)), \
             self.assertRaises(collector.Blocked) as caught:
            collector._read_socket_listeners()
        self.assertEqual(str(caught.exception), "owner_command_invalid_stdout")

    def test_socket_listener_privilege_failure_blocks_before_validation_or_inventory(self):
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        sentinel = "SENSITIVE_SENTINEL /private/path"
        failures = (
            (OSError(sentinel), "owner_command_os_error"),
            (collector.subprocess.CalledProcessError(37, ["private command"], stderr=sentinel),
             "owner_command_nonzero_exit"),
            (collector.subprocess.TimeoutExpired(["private command"], 10, stderr=sentinel),
             "owner_command_timeout"),
            (SimpleNamespace(stdout=None), "owner_command_invalid_stdout"),
        )
        for failure, expected in failures:
            stdout = io.StringIO()
            reports = []
            def capture_report(report):
                reports.append(report)
                return Path("/tmp/safe-report.json")

            run_patch = (
                patch.object(collector.subprocess, "run", side_effect=failure)
                if isinstance(failure, BaseException)
                else patch.object(collector.subprocess, "run", return_value=failure)
            )
            with self.subTest(category=expected), \
                 patch.dict(os.environ, {}, clear=True), \
                 patch.object(collector.os, "getuid", return_value=1000), \
                 patch.object(collector.os, "geteuid", return_value=1000), \
                 patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]), \
                 patch.object(collector.os, "stat", return_value=sock), \
                 run_patch, \
                 patch.object(collector.host_firewall_checks, "validate_current_docker_socket") as validate_socket, \
                 patch.object(collector, "validate_root_evidence") as read_inventory, \
                 patch.object(collector, "_emit_report", side_effect=capture_report), \
                 patch("sys.stdout", stdout):
                result = collector.main([self.run_id])

            self.assertEqual(result, 1)
            self.assertEqual(reports, [{
                "status": "CANDIDATE_PREFLIGHT_BLOCKED",
                "reason": expected,
                "cleanup_authorized": False,
                "stage": "evidence_collection",
                "check": "owner_command",
            }])
            validate_socket.assert_not_called()
            read_inventory.assert_not_called()
            self.assertIn(f"reason={expected}", stdout.getvalue())
            self.assertNotIn(sentinel, stdout.getvalue())

    def test_missing_socket_listener_output_fails_closed_before_inventory(self):
        stdout = io.StringIO()
        reports = []
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with patch.dict(os.environ, {}, clear=True), \
             patch.object(collector.os, "getuid", return_value=1000), \
             patch.object(collector.os, "geteuid", return_value=1000), \
             patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]), \
             patch.object(collector.os, "stat", return_value=sock), \
             patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout="unrelated listener fixture")), \
             patch.object(collector, "validate_root_evidence") as read_inventory, \
             patch.object(collector, "_emit_report", side_effect=capture_report), \
             patch("sys.stdout", stdout):
            result = collector.main([self.run_id])

        self.assertEqual(result, 1)
        self.assertEqual(reports, [{
            "status": "CANDIDATE_PREFLIGHT_BLOCKED",
            "reason": "listener_missing",
            "cleanup_authorized": False,
            "stage": "evidence_collection",
            "check": "owner_field",
        }])
        read_inventory.assert_not_called()
        self.assertIn("reason=listener_missing", stdout.getvalue())
        self.assertNotIn("unrelated listener fixture", stdout.getvalue())

    def test_valid_socket_owner_and_device_inode_identity_collect_evidence(self):
        stdout = io.StringIO()
        reports = []
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        listeners = (
            "LISTEN 0 4096 /run/docker.sock users:("
            + self.synthetic_owner("dockerd", 0)
            + ","
            + self.synthetic_owner("systemd", 1, pid=1)
            + ")"
        )
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(collector.os, "getuid", return_value=1000),
            patch.object(collector.os, "geteuid", return_value=1000),
            patch.object(collector, "_run_readonly", side_effect=[
                "default", "unix:///var/run/docker.sock", "29.1.3",
                "Docker Compose version fixture", "[]",
            ]),
            patch.object(collector.os, "stat", return_value=sock),
            patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout=listeners)) as listener_run,
            patch.object(collector.host_firewall_checks, "validate_current_docker_socket") as validate_socket,
            patch.object(collector, "validate_root_evidence", return_value=self.manifest()) as read_inventory,
            patch.object(collector, "collect_validated_resources", return_value={"container_ids": [], "network_id": "n"}),
            patch.object(collector, "_emit_report", side_effect=capture_report),
            patch("sys.stdout", stdout),
        ):
            result = collector.main([self.run_id])

        self.assertEqual(result, 0)
        validate_socket.assert_called_once_with(listeners, "/var/run/docker.sock", Path("/proc"))
        listener_run.assert_called_once_with(
            ["/usr/bin/sudo", "-n", "/usr/bin/ss", "-lxnp"],
            check=True,
            stdout=collector.subprocess.PIPE,
            stderr=collector.subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
        read_inventory.assert_called_once()
        self.assertEqual(reports[0]["status"], "CANDIDATE_PREFLIGHT_PASS")
        self.assertFalse(reports[0]["cleanup_authorized"])

    def test_socket_identity_and_root_owner_fail_independently(self):
        for uid, identity, reason in (
            (0, "0:123", "docker_socket_identity_changed"),
            (1000, "42:123", "docker_socket_owner"),
        ):
            manifest = self.manifest()
            manifest["docker_socket_identity"] = identity
            sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=uid, st_dev=42, st_ino=123)
            stdout = io.StringIO()
            with (
                self.subTest(reason=reason),
                patch.dict(os.environ, {}, clear=True),
                patch.object(collector.os, "getuid", return_value=1000),
                patch.object(collector.os, "geteuid", return_value=1000),
                patch.object(collector, "_run_readonly", side_effect=[
                    "default", "unix:///var/run/docker.sock",
                ]),
                patch.object(collector.os, "stat", return_value=sock),
                patch.object(collector, "_read_socket_listeners", return_value="synthetic listener fixture"),
                patch.object(collector.host_firewall_checks, "validate_current_docker_socket"),
                patch.object(collector, "validate_root_evidence", return_value=manifest),
                patch.object(collector, "collect_validated_resources") as collect_resources,
                patch.object(collector, "_emit_report", return_value=Path("/tmp/safe-report.json")) as emit_report,
                patch("sys.stdout", stdout),
            ):
                self.assertEqual(collector.main([self.run_id]), 1)
                emit_report.assert_called_once_with({
                    "status": "CANDIDATE_PREFLIGHT_BLOCKED",
                    "reason": reason,
                    "cleanup_authorized": False,
                    "stage": "evidence_collection",
                    "check": "socket_identity",
                })
                collect_resources.assert_not_called()
                self.assertIn(f"reason={reason} stage=evidence_collection check=socket_identity", stdout.getvalue())
                self.assertNotIn(identity, stdout.getvalue())

    def test_malformed_and_invalid_owner_shapes_fail_closed_before_inventory(self):
        rows = {
            "malformed": "LISTEN 0 4096 /run/docker.sock users:malformed",
            "unknown_owner": (
                "LISTEN 0 4096 /run/docker.sock users:("
                + self.synthetic_owner("dockerd", 0)
                + ","
                + self.synthetic_owner("unknown", 1)
                + ")"
            ),
            "duplicate_dockerd": (
                "LISTEN 0 4096 /run/docker.sock users:("
                + self.synthetic_owner("dockerd", 0)
                + ","
                + self.synthetic_owner("dockerd", 1)
                + ")"
            ),
            "systemd_wrong_pid": (
                "LISTEN 0 4096 /run/docker.sock users:("
                + self.synthetic_owner("dockerd", 0)
                + ","
                + self.synthetic_owner("systemd", 1)
                + ")"
            ),
        }
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        for case, row in rows.items():
            stdout = io.StringIO()
            reports = []
            def capture_report(report):
                reports.append(report)
                return Path("/tmp/safe-report.json")

            with (
                self.subTest(case=case),
                patch.dict(os.environ, {}, clear=True),
                patch.object(collector.os, "getuid", return_value=1000),
                patch.object(collector.os, "geteuid", return_value=1000),
                patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]),
                patch.object(collector.os, "stat", return_value=sock),
                patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout=row)),
                patch.object(collector, "validate_root_evidence") as read_inventory,
                patch.object(collector, "_emit_report", side_effect=capture_report),
                patch("sys.stdout", stdout),
            ):
                result = collector.main([self.run_id])

            self.assertEqual(result, 1)
            self.assertEqual(reports, [{
                "status": "CANDIDATE_PREFLIGHT_BLOCKED",
                "reason": "invalid_listener:1",
                "cleanup_authorized": False,
                "stage": "evidence_collection",
                "check": "owner_field",
            }])
            read_inventory.assert_not_called()
            self.assertIn("reason=invalid_listener:1", stdout.getvalue())
            self.assertNotIn(row, stdout.getvalue())

    def test_unexpected_docker_endpoint_blocks_before_privileged_command_or_inventory(self):
        stdout = io.StringIO()
        reports = []
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(collector.os, "getuid", return_value=1000),
            patch.object(collector.os, "geteuid", return_value=1000),
            patch.object(collector, "_run_readonly", side_effect=["default", "unix:///unexpected/docker.sock"]) as docker_read,
            patch.object(collector.subprocess, "run") as listener_run,
            patch.object(collector, "validate_root_evidence") as read_inventory,
            patch.object(collector, "_emit_report", side_effect=capture_report),
            patch("sys.stdout", stdout),
        ):
            result = collector.main([self.run_id])

        self.assertEqual(result, 1)
        self.assertEqual(docker_read.call_count, 2)
        listener_run.assert_not_called()
        read_inventory.assert_not_called()
        self.assertEqual(reports, [{
            "status": "CANDIDATE_PREFLIGHT_BLOCKED",
            "reason": "docker_context_not_expected_local_socket",
            "cleanup_authorized": False,
            "stage": "preflight",
            "check": "configuration",
        }])
        self.assertNotIn("unexpected", stdout.getvalue())

    def test_safe_blocked_allows_each_stage_check_pair_and_normalizes_invalid_pairs(self):
        allowed = {
            "preflight": ("configuration", "tool_availability", "listener_presence", "internal"),
            "evidence_collection": (
                "owner_command", "owner_field", "process_identity", "namespace_validation",
                "root_evidence", "socket_identity", "docker_compose_versions", "security_options",
                "resource_inspection_attestation", "internal",
            ),
            "report": ("report_construction", "report_write"),
        }
        for stage, checks in allowed.items():
            for check in checks:
                with self.subTest(stage=stage, check=check):
                    report = collector._safe_blocked("fixture", stage, check)
                    self.assertEqual(report["stage"], stage)
                    self.assertEqual(report["check"], check)
                    self.assertEqual(report["status"], "CANDIDATE_PREFLIGHT_BLOCKED")
                    self.assertEqual(report["reason"], "fixture")
                    self.assertFalse(report["cleanup_authorized"])

        for stage, check in (
            ("unknown", "internal"),
            ("preflight", "owner_field"),
            ("evidence_collection", "configuration"),
            ("report", "internal"),
            (None, "internal"),
            ("preflight", None),
        ):
            with self.subTest(stage=stage, check=check):
                report = collector._safe_blocked("fixture", stage, check)
                self.assertEqual((report["stage"], report["check"]), ("preflight", "internal"))

    def test_invalid_run_id_is_reported_as_preflight_configuration_failure(self):
        stdout = io.StringIO()
        with patch("sys.stdout", stdout):
            result = collector.main(["invalid-run"])
        self.assertEqual(result, 2)
        self.assertIn("CANDIDATE_PREFLIGHT_BLOCKED", stdout.getvalue())
        self.assertIn("stage=preflight check=configuration", stdout.getvalue())
        self.assertIn("cleanup_authorized=false", stdout.getvalue())

    def test_unexpected_exceptions_keep_fixed_active_boundary_and_redact_sentinels(self):
        sentinel = "SENSITIVE_SENTINEL /private/path"
        expected = {
            "owner_command": ("evidence_collection", "owner_command"),
            "owner_field": ("evidence_collection", "owner_field"),
            "root_evidence": ("evidence_collection", "root_evidence"),
            "socket_identity": ("evidence_collection", "socket_identity"),
            "docker_compose_versions": ("evidence_collection", "docker_compose_versions"),
            "security_options": ("evidence_collection", "security_options"),
            "resource_inspection_attestation": ("evidence_collection", "resource_inspection_attestation"),
            "report_construction": ("report", "report_construction"),
            "report_write": ("report", "report_write"),
        }
        for boundary, stage_check in expected.items():
            with self.subTest(boundary=boundary):
                result, stdout, report_text, report = self.run_unexpected_boundary(boundary, sentinel)
                self.assertEqual(result, 1)
                self.assertNotIn(sentinel, stdout)
                self.assertNotIn(sentinel, report_text)
                if boundary == "report_write":
                    self.assertIsNone(report)
                    self.assertIn("reason=report_write_failed", stdout)
                else:
                    self.assertEqual(report["status"], "CANDIDATE_PREFLIGHT_BLOCKED")
                    self.assertEqual(
                        (report["stage"], report["check"]),
                        stage_check,
                    )
                    self.assertEqual(report["reason"], "preflight_or_evidence_check")
                    self.assertFalse(report["cleanup_authorized"])

    def test_tool_availability_failure_has_preflight_category(self):
        stdout = io.StringIO()
        reports = []
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(collector.os, "getuid", return_value=1000),
            patch.object(collector.os, "geteuid", return_value=1000),
            patch.object(collector, "_run_readonly", side_effect=OSError("SENSITIVE_SENTINEL tool unavailable")),
            patch.object(collector.subprocess, "run") as listener_run,
            patch.object(collector, "_emit_report", side_effect=capture_report),
            patch("sys.stdout", stdout),
        ):
            result = collector.main([self.run_id])

        self.assertEqual(result, 1)
        self.assertEqual(reports[0]["reason"], "tool_unavailable")
        self.assertEqual((reports[0]["stage"], reports[0]["check"]), ("preflight", "tool_availability"))
        self.assertFalse(reports[0]["cleanup_authorized"])
        listener_run.assert_not_called()
        self.assertNotIn("SENSITIVE_SENTINEL", stdout.getvalue())

    def test_non_socket_docker_path_has_listener_presence_category(self):
        stdout = io.StringIO()
        reports = []
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(collector.os, "getuid", return_value=1000),
            patch.object(collector.os, "geteuid", return_value=1000),
            patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]),
            patch.object(collector.os, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)),
            patch.object(collector.subprocess, "run") as listener_run,
            patch.object(collector, "_emit_report", side_effect=capture_report),
            patch("sys.stdout", stdout),
        ):
            result = collector.main([self.run_id])

        self.assertEqual(result, 1)
        self.assertEqual(reports[0]["reason"], "local_docker_socket_unavailable")
        self.assertEqual((reports[0]["stage"], reports[0]["check"]), ("preflight", "listener_presence"))
        listener_run.assert_not_called()

    def test_owner_process_and_namespace_failures_have_distinct_categories(self):
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        listeners = "synthetic listener fixture SENSITIVE_SENTINEL"
        cases = [
            ("owner_field", "invalid_listener:1", "owner_field"),
            ("process_identity", "dockerd_process_identity_mismatch", "process_identity"),
            ("process_metadata", "dockerd_process_metadata_unavailable", "process_identity"),
            ("process_identity_changed", "dockerd_process_identity_changed", "process_identity"),
            ("namespace_invalid_owner", "dockerd_namespace_invalid_owner", "namespace_validation"),
            ("namespace_invalid_pid", "dockerd_namespace_invalid_pid", "namespace_validation"),
            ("namespace_invalid_name", "dockerd_namespace_invalid_name", "namespace_validation"),
            ("namespace_invalid_path", "dockerd_namespace_invalid_path", "namespace_validation"),
        ]
        for namespace in ("net", "pid", "user", "mnt"):
            cases.extend((
                (f"namespace_mismatch_{namespace}", f"dockerd_namespace_mismatch:{namespace}", "namespace_validation"),
                (f"namespace_owner_metadata_{namespace}", f"dockerd_namespace_owner_metadata_unavailable:{namespace}", "namespace_validation"),
                (f"namespace_reference_metadata_{namespace}", f"dockerd_namespace_reference_metadata_unavailable:{namespace}", "namespace_validation"),
                (f"namespace_stat_os_error_{namespace}", f"dockerd_namespace_stat_os_error:{namespace}", "namespace_validation"),
                (f"namespace_stat_nonzero_exit_{namespace}", f"dockerd_namespace_stat_nonzero_exit:{namespace}", "namespace_validation"),
                (f"namespace_stat_timeout_{namespace}", f"dockerd_namespace_stat_timeout:{namespace}", "namespace_validation"),
                (f"namespace_stat_invalid_output_{namespace}", f"dockerd_namespace_stat_invalid_output:{namespace}", "namespace_validation"),
            ))
        for case, reason, expected_check in cases:
            stdout = io.StringIO()
            reports = []
            def capture_report(report):
                reports.append(report)
                return Path("/tmp/safe-report.json")

            with (
                self.subTest(case=case),
                patch.dict(os.environ, {}, clear=True),
                patch.object(collector.os, "getuid", return_value=1000),
                patch.object(collector.os, "geteuid", return_value=1000),
                patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]),
                patch.object(collector.os, "stat", return_value=sock),
                patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout=listeners)),
                patch.object(
                    collector.host_firewall_checks,
                    "validate_current_docker_socket",
                    side_effect=ValueError(reason),
                ),
                patch.object(collector, "validate_root_evidence") as read_inventory,
                patch.object(collector, "_emit_report", side_effect=capture_report),
                patch("sys.stdout", stdout),
            ):
                result = collector.main([self.run_id])

            self.assertEqual(result, 1)
            self.assertEqual(reports[0]["reason"], reason)
            self.assertEqual((reports[0]["stage"], reports[0]["check"]), ("evidence_collection", expected_check))
            self.assertFalse(reports[0]["cleanup_authorized"])
            self.assertIn(f"reason={reason}", stdout.getvalue())
            self.assertNotIn("SENSITIVE_SENTINEL", stdout.getvalue())
            read_inventory.assert_not_called()

    def test_unexpected_preflight_exception_preserves_active_boundary_and_is_redacted(self):
        sentinel = "SENSITIVE_SENTINEL /private/path"
        stdout = io.StringIO()
        real_atomic_report = collector.atomic_report
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary)
            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(collector.os, "getuid", side_effect=RuntimeError(sentinel)),
                patch.object(collector, "atomic_report", side_effect=lambda report: real_atomic_report(report, output_dir)),
                patch("sys.stdout", stdout),
            ):
                result = collector.main([self.run_id])

            reports_on_disk = list(output_dir.glob("*.json"))
            self.assertEqual(result, 1)
            self.assertEqual(len(reports_on_disk), 1)
            content = reports_on_disk[0].read_text()
            report = json.loads(content)
            self.assertEqual((report["stage"], report["check"]), ("preflight", "configuration"))
            self.assertFalse(report["cleanup_authorized"])
            self.assertNotIn(sentinel, content)
            self.assertNotIn(sentinel, stdout.getvalue())

    def test_unexpected_root_evidence_exception_preserves_active_boundary_and_is_redacted(self):
        sentinel = "SENSITIVE_SENTINEL /private/path"
        stdout = io.StringIO()
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        listeners = "synthetic listener fixture"
        real_atomic_report = collector.atomic_report
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary)
            with (
                patch.dict(os.environ, {}, clear=True),
                patch.object(collector.os, "getuid", return_value=1000),
                patch.object(collector.os, "geteuid", return_value=1000),
                patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]),
                patch.object(collector.os, "stat", return_value=sock),
                patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout=listeners)),
                patch.object(collector.host_firewall_checks, "validate_current_docker_socket"),
                patch.object(collector, "validate_root_evidence", side_effect=RuntimeError(sentinel)),
                patch.object(collector, "atomic_report", side_effect=lambda report: real_atomic_report(report, output_dir)),
                patch("sys.stdout", stdout),
            ):
                result = collector.main([self.run_id])

            reports_on_disk = list(output_dir.glob("*.json"))
            self.assertEqual(result, 1)
            self.assertEqual(len(reports_on_disk), 1)
            content = reports_on_disk[0].read_text()
            report = json.loads(content)
            self.assertEqual((report["stage"], report["check"]), ("evidence_collection", "root_evidence"))
            self.assertFalse(report["cleanup_authorized"])
            self.assertNotIn(sentinel, content)
            self.assertNotIn(sentinel, stdout.getvalue())

    def test_malformed_socket_listener_output_is_rejected_by_existing_parser(self):
        with self.assertRaises(ValueError) as caught:
            collector.host_firewall_checks.parse_socket_listener(
                "LISTEN 0 4096 /run/docker.sock users:malformed", "/var/run/docker.sock"
            )
        self.assertEqual(str(caught.exception), "invalid_listener:1")

    def test_atomic_report_is_mode_600_and_contains_only_supplied_safe_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            report_path = collector.atomic_report(collector._safe_blocked("fixture"), Path(temporary))
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            report = json.loads(report_path.read_text())
            self.assertEqual(report, {
                "status": "CANDIDATE_PREFLIGHT_BLOCKED",
                "reason": "fixture",
                "cleanup_authorized": False,
                "stage": "preflight",
                "check": "internal",
            })
            self.assertFalse(any(secret in report_path.read_text() for secret in ("test.env contents", "docker://")))

    def test_report_write_failure_cannot_return_candidate_pass(self):
        stdout = io.StringIO()
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        with patch.dict(os.environ, {}, clear=True), \
             patch.object(collector.os, "getuid", return_value=1000), \
             patch.object(collector.os, "geteuid", return_value=1000), \
             patch.object(collector, "_run_readonly", side_effect=[
                 "default", "unix:///var/run/docker.sock", "29.1.3",
                 "Docker Compose version fixture", "[]",
             ]), \
             patch.object(collector.os, "stat", return_value=sock), \
             patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout="")), \
             patch.object(collector.host_firewall_checks, "validate_current_docker_socket"), \
             patch.object(collector, "validate_root_evidence", return_value=self.manifest()), \
             patch.object(collector, "collect_validated_resources", return_value={"container_ids": [], "network_id": "n"}), \
             patch.object(collector, "_emit_report", side_effect=OSError("suppressed")), \
             patch("sys.stdout", stdout):
            result = collector.main([self.run_id])
        self.assertEqual(result, 1)
        self.assertNotIn("CANDIDATE_PREFLIGHT_PASS", stdout.getvalue())
        self.assertIn("reason=report_write_failed", stdout.getvalue())
        self.assertIn("report_saved=false", stdout.getvalue())
        self.assertIn("stage=report check=report_write", stdout.getvalue())
        self.assertIn("cleanup_authorized=false", stdout.getvalue())

    def test_socket_validator_category_is_the_exact_sanitized_blocked_report_reason(self):
        stdout = io.StringIO()
        reports = []
        sock = SimpleNamespace(st_mode=stat.S_IFSOCK, st_uid=0, st_dev=42, st_ino=123)
        def capture_report(report):
            reports.append(report)
            return Path("/tmp/safe-report.json")

        with patch.dict(os.environ, {}, clear=True), \
             patch.object(collector.os, "getuid", return_value=1000), \
             patch.object(collector.os, "geteuid", return_value=1000), \
             patch.object(collector, "_run_readonly", side_effect=["default", "unix:///var/run/docker.sock"]), \
             patch.object(collector.os, "stat", return_value=sock), \
             patch.object(collector.subprocess, "run", return_value=SimpleNamespace(stdout="raw listener text")) as listener_run, \
             patch.object(collector.host_firewall_checks, "validate_current_docker_socket", side_effect=ValueError("invalid_listener:2")) as validate_socket, \
             patch.object(collector, "_emit_report", side_effect=capture_report), \
             patch("sys.stdout", stdout):
            result = collector.main([self.run_id])
        self.assertEqual(result, 1)
        self.assertEqual(reports, [{
            "status": "CANDIDATE_PREFLIGHT_BLOCKED",
            "reason": "invalid_listener:2",
            "cleanup_authorized": False,
            "stage": "evidence_collection",
            "check": "owner_field",
        }])
        validate_socket.assert_called_once_with("raw listener text", "/var/run/docker.sock", Path("/proc"))
        listener_run.assert_called_once_with(
            ["/usr/bin/sudo", "-n", "/usr/bin/ss", "-lxnp"],
            check=True,
            stdout=collector.subprocess.PIPE,
            stderr=collector.subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
        self.assertIn("reason=invalid_listener:2", stdout.getvalue())
        self.assertNotIn("raw listener text", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
