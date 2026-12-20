"""Offline unit tests for native-host preflight and cleanup predicates."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import host_firewall_checks as checks


class HostFirewallChecksTests(unittest.TestCase):
    def test_empty_and_stock_return_docker_user_baselines(self):
        self.assertEqual(checks.validate_user_baseline("-N DOCKER-USER\n"), [])
        self.assertEqual(
            checks.validate_user_baseline("-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n"),
            ["-A DOCKER-USER -j RETURN"],
        )

    def test_unexpected_docker_user_rule_is_rejected(self):
        with self.assertRaises(ValueError):
            checks.validate_user_baseline(
                "-N DOCKER-USER\n-A DOCKER-USER -s 192.0.2.1 -j DROP\n-A DOCKER-USER -j RETURN\n"
            )

    def test_baseline_restore_must_match_exactly(self):
        baseline = "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n"
        checks.validate_user_restored(baseline, baseline)
        with self.assertRaises(ValueError):
            checks.validate_user_restored("-N DOCKER-USER\n", baseline)

    def test_owned_jump_must_precede_exact_baseline(self):
        baseline = ["-A DOCKER-USER -j RETURN"]
        checks.validate_user_with_jump(
            "-N DOCKER-USER\n-A DOCKER-USER -i r7abc -j BR7_ABC\n-A DOCKER-USER -j RETURN\n",
            "r7abc",
            "BR7_ABC",
            baseline,
        )
        with self.assertRaises(ValueError):
            checks.validate_user_with_jump(
                "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n-A DOCKER-USER -i r7abc -j BR7_ABC\n",
                "r7abc",
                "BR7_ABC",
                baseline,
            )

    def test_owned_chain_cleanup_requires_exact_rules_and_order(self):
        expected = [
            "-A BR7_ABC -i r7abc -s 172.30.240.20 -d 172.30.240.10 -p tcp --dport 8080 -j ACCEPT",
            "-A BR7_ABC -i r7abc -s 172.30.240.10 -d 172.30.240.20 -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigsrc 172.30.240.20 --ctorigdst 172.30.240.10 --ctorigdstport 8080 -j ACCEPT",
            "-A BR7_ABC -i r7abc -s 172.30.240.10 -d 172.30.240.20 -p tcp --dport 5678 -j DROP",
            "-A BR7_ABC -i r7abc -s 172.30.240.10 -d 172.30.240.20 -j DROP",
            "-A BR7_ABC -j RETURN",
        ]
        output = "-N BR7_ABC\n" + "\n".join(expected) + "\n"
        checks.validate_owned_chain(output, "BR7_ABC", expected)
        with self.assertRaises(ValueError):
            checks.validate_owned_chain(output + "-A BR7_ABC -j DROP\n", "BR7_ABC", expected)
        with self.assertRaises(ValueError):
            checks.validate_owned_chain("-N BR7_ABC\n" + "\n".join(reversed(expected)), "BR7_ABC", expected)

    def test_broker_reply_allow_is_exact_and_precedes_the_n8n_ingress_drop(self):
        rules = checks.expected_policy_rules("BR7_ABC", "r7abc", "172.30.240.10", "172.30.240.20")
        reply_allow = rules[1]
        self.assertIn("--ctdir REPLY", reply_allow)
        self.assertIn("--ctorigsrc 172.30.240.20", reply_allow)
        self.assertIn("--ctorigdst 172.30.240.10", reply_allow)
        self.assertIn("--ctorigdstport 8080", reply_allow)
        self.assertLess(rules.index(reply_allow), rules.index("-A BR7_ABC -i r7abc -s 172.30.240.10 -d 172.30.240.20 -p tcp --dport 5678 -j DROP"))
        stale_broad_allow = reply_allow.replace(
            " --ctdir REPLY --ctorigsrc 172.30.240.20 --ctorigdst 172.30.240.10 --ctorigdstport 8080", ""
        )
        stale = [rules[0], stale_broad_allow, *rules[2:]]
        with self.assertRaises(ValueError):
            checks.validate_owned_chain("-N BR7_ABC\n" + "\n".join(stale) + "\n", "BR7_ABC", rules)

    def test_all_table_snapshot_normalization_removes_only_exact_owned_policy(self):
        chain, bridge = "BR7_ABC", "r7abc"
        rules = checks.expected_policy_rules(chain, bridge, "172.30.240.10", "172.30.240.20")
        snapshot = "*filter\n:INPUT ACCEPT [0:0]\n:DOCKER-USER - [0:0]\n"
        snapshot += f":{chain} - [0:0]\n" + "\n".join(rules) + "\n"
        snapshot += f"-A DOCKER-USER -i {bridge} -j {chain}\n-A DOCKER-USER -j RETURN\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"
        expected = "*filter\n:INPUT ACCEPT [0:0]\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j RETURN\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"
        self.assertEqual(checks.normalize_owned_snapshot(snapshot, chain, bridge, "172.30.240.10", "172.30.240.20"), expected)
        self.assertEqual(checks.normalize_owned_snapshot(expected, chain, bridge, "172.30.240.10", "172.30.240.20", 0, False), expected)

        partial_rules = rules[:2]
        partial = "*filter\n:DOCKER-USER - [0:0]\n" + f":{chain} - [0:0]\n"
        partial += "\n".join(partial_rules) + "\nCOMMIT\n"
        partial_expected = "*filter\n:DOCKER-USER - [0:0]\nCOMMIT\n"
        self.assertEqual(
            checks.normalize_owned_snapshot(partial, chain, bridge, "172.30.240.10", "172.30.240.20", 2, False),
            partial_expected,
        )

        altered = snapshot.replace(f"-A DOCKER-USER -i {bridge} -j {chain}", f"-A DOCKER-USER -s 172.30.240.10 -j {chain}")
        with self.assertRaises(ValueError):
            checks.normalize_owned_snapshot(altered, chain, bridge, "172.30.240.10", "172.30.240.20")
        altered = snapshot.replace("--ctorigdstport 8080", "--ctorigdstport 443")
        with self.assertRaises(ValueError):
            checks.normalize_owned_snapshot(altered, chain, bridge, "172.30.240.10", "172.30.240.20")

    def test_wrapper_snapshots_all_ipv4_ipv6_tables_before_and_after_project(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        self.assertIn('iptables-save >"$current_baseline_v4"', script)
        self.assertIn('ip6tables-save >"$current_baseline_v6"', script)
        self.assertIn('iptables-save >"$current"', script)
        self.assertIn('ip6tables-save >"$current6"', script)

    def test_preflight_records_sanitized_inventories_and_rechecks_all_expected_names(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        preflight_start = script.index("preflight() {")
        preflight_end = script.index("\nsave_project_network()", preflight_start)
        preflight = script[preflight_start:preflight_end]
        self.assertIn("docker_container_inventory_unavailable", preflight)
        self.assertIn("docker_network_inventory_unavailable", preflight)
        self.assertIn("pre-run-inventory", preflight)
        self.assertIn("generated_bridge_or_network_collision", preflight)
        self.assertIn("containers.before", script)
        self.assertIn("networks.before", script)
        self.assertIn("{{.ID}}|{{.Names}}|{{.Label \"com.docker.compose.project\"}}", script)
        self.assertIn("{{.ID}}|{{.Name}}|{{if .Labels}}{{index .Labels \"com.docker.compose.project\"}}{{end}}", script)
        self.assertIn("{{if .Options}}{{index .Options \"com.docker.network.bridge.name\"}}{{end}}", script)
        self.assertIn("assert_pre_run_inventory_unchanged", script)
        self.assertIn("docker_container_inventory_changed_before_start", script)
        self.assertIn("docker_network_inventory_changed_before_start", script)
        self.assertIn('inspect --format \'{{.Id}}|{{.Name}}|{{index .Config.Labels', script)
        self.assertIn('{{$network}}={{$endpoint.EndpointID}}={{$endpoint.IPAddress}}', script)
        self.assertNotIn('docker --context "$docker_context" inspect "${project_container_ids[@]}" >"$containers_json"', script)
        self.assertIn('network inspect --format', script)
        self.assertIn('{{$id}}={{$endpoint.Name}}={{$endpoint.EndpointID}}={{$endpoint.IPv4Address}}', script)

    def test_baseline_branch_rechecks_inventory_immediately_before_compose_up(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        start = script.index("compose_profile_start() {")
        end = script.index("\n}", start)
        body = script[start:end]
        baseline_start = body.index('if [[ "$profile" == baseline ]]; then')
        full_start = body.index('elif [[ "$profile" == full ]]; then', baseline_start)
        baseline_branch = body[baseline_start:full_start]
        recheck = baseline_branch.index("assert_pre_run_inventory_unchanged")
        compose_mutation = baseline_branch.index("run_mutation compose_baseline_up compose_baseline_up")
        self.assertLess(recheck, compose_mutation)

    def test_ipv6_is_a_hard_gate_before_policy_install(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        network_check = script.index("assert not data.get(\"EnableIPv6\", False)")
        baseline_start = script.index("baseline_direct_and_open_flow() {")
        baseline_network_check_call = script.index("  save_project_network", baseline_start)
        exercise_start = script.index("exercise_policy() {")
        install_call = script.index("  install_policy", exercise_start)
        save_start = script.index("save_project_network() {")
        save_end = script.index("\n}", save_start)
        baseline_call = script.rindex("baseline_direct_and_open_flow\nexercise_policy")
        self.assertLess(baseline_network_check_call, script.index("  compose exec", baseline_network_check_call))
        self.assertLess(save_start, network_check)
        self.assertLess(network_check, save_end)
        self.assertLess(exercise_start, install_call)
        self.assertLess(baseline_call, script.index("start_full_profile\n", baseline_call))
        self.assertIn("assert not any(item.get(\"IPv6Address\"", script)

    def test_preserved_recovery_failures_print_a_scoped_command(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        self.assertIn("print_recovery_command()", script)
        self.assertIn("RECOVERY_COMMAND %s", script)
        self.assertIn("--recover %q", script)
        self.assertIn("print_recovery_command >&2 || true", script)
        self.assertIn('iptables-save >"$runtime_dir/filter.after-cleanup"', script)
        self.assertIn('ip6tables-save >"$runtime_dir/filter6.after-cleanup"', script)

    def test_open_flow_probe_binds_api_source_port_and_runtime_asserts_drop(self):
        probe = Path(__file__).with_name("firewall_probe.py").read_text()
        self.assertIn('TARGET = "baseline-n8n"', probe)
        open_flow = probe[probe.index("def open_flow") : probe.index("def fresh_flow")]
        self.assertIn('source_address=("0.0.0.0", 8080)', open_flow)
        wrapper = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        self.assertIn('fail established_flow_drop_counter', wrapper)
        self.assertIn('fail established_flow_no_execution', wrapper)

    def test_subnet_overlap_and_generated_name_collisions_fail_closed(self):
        routes = json.dumps([{"dst": "default"}, {"dst": "10.0.0.0/8"}])
        self.assertFalse(checks.routes_overlap(routes, "172.30.240.0/24"))
        self.assertTrue(checks.routes_overlap(routes, "10.253.240.0/24"))
        with self.assertRaises(ValueError):
            checks.validate_collisions("r7abc", '[{"ifname":"r7abc"}]', "r7net", [])
        with self.assertRaises(ValueError):
            checks.validate_collisions("r7abc", "[]", "r7net", ["r7net"])
        checks.validate_collisions("r7abc", "[]", "r7network", ["prefix-r7network-suffix"])

    def test_route_inventory_rejects_malformed_rows(self):
        for value in ('[null]', '["10.0.0.0/8"]', '[{"dst": 7}]', '[{"dst": false}]', '[{"dst": 0}]', '[{"dst": []}]', '[{"dst": ""}]', '[{}]'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checks.routes_overlap(value, "10.253.240.0/24")
        with self.assertRaises(ValueError):
            checks.validate_recovery_routes('[null]', "10.253.240.0/24", "r7test")

    def test_daemon_rootless_detection_uses_security_options_and_socket_owner(self):
        info = {"SecurityOptions": ["name=seccomp"], "FirewallBackend": {"Driver": "iptables"}}
        checks.validate_daemon_info(json.dumps(info), socket_uid=0)
        checks.validate_daemon_info(json.dumps({**info, "FirewallBackend": "iptables"}), socket_uid=0)
        with self.assertRaises(ValueError):
            checks.validate_daemon_info(json.dumps({**info, "SecurityOptions": ["name=rootless"]}), 0)
        with self.assertRaises(ValueError):
            checks.validate_daemon_info(json.dumps(info), 1000)
        with self.assertRaises(ValueError):
            checks.validate_daemon_info(json.dumps({"SecurityOptions": []}), 0)
        with self.assertRaises(ValueError):
            checks.validate_daemon_info(json.dumps({**info, "Rootless": True}), 0)
        with self.assertRaises(ValueError):
            checks.validate_daemon_info(json.dumps({**info, "FirewallBackend": {"Driver": "nftables"}}), 0)

    def test_native_host_preflight_requires_host_userns_maps_and_netadmin(self):
        namespaces = {"net": "10", "pid": "20", "user": "30", "mnt": "40"}
        identity_map = "         0          0 4294967295\n"
        checks.validate_native_host_context(namespaces, namespaces.copy(), identity_map, identity_map, "0000000000001000")
        with self.assertRaises(ValueError):
            checks.validate_native_host_context(namespaces, {**namespaces, "user": "31"}, identity_map, identity_map, "1000")
        with self.assertRaises(ValueError):
            checks.validate_native_host_context(namespaces, {**namespaces, "mnt": "41"}, identity_map, identity_map, "1000")
        with self.assertRaises(ValueError):
            checks.validate_native_host_context(namespaces, namespaces.copy(), "0 100000 65536\n", identity_map, "1000")
        with self.assertRaises(ValueError):
            checks.validate_native_host_context(namespaces, namespaces.copy(), identity_map, identity_map, "0")

    def test_native_context_cli_reads_mock_proc_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            for namespace in ("net", "pid", "user", "mnt"):
                self_ns = proc / "self" / "ns" / namespace
                pid1_ns = proc / "1" / "ns" / namespace
                self_ns.parent.mkdir(parents=True, exist_ok=True)
                pid1_ns.parent.mkdir(parents=True, exist_ok=True)
                self_ns.write_text(namespace)
                os.link(self_ns, pid1_ns)
            (proc / "self" / "status").write_text("Name:\tmock\nCapEff:\t0000000000001000\n")
            (proc / "self" / "uid_map").write_text("0 0 4294967295\n")
            (proc / "self" / "gid_map").write_text("0 0 4294967295\n")
            self.assertEqual(checks.cli(["host_firewall_checks.py", "native-context", str(proc)]), 0)

    def test_docker_socket_requires_local_dockerd_owner_in_host_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            for namespace in ("net", "pid", "user", "mnt"):
                pid1_ns = proc / "1" / "ns" / namespace
                daemon_ns = proc / "4242" / "ns" / namespace
                pid1_ns.parent.mkdir(parents=True, exist_ok=True)
                daemon_ns.parent.mkdir(parents=True, exist_ok=True)
                pid1_ns.write_text(namespace)
                os.link(pid1_ns, daemon_ns)
            (proc / "4242" / "comm").write_text("dockerd\n")
            listener = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3))\n'
            real_stat = os.stat

            def fake_stat(command, **kwargs):
                path = Path(command[-1])
                namespace_pid = path.parts[-3]
                namespace = path.parts[-1]
                inode = real_stat(proc / namespace_pid / "ns" / namespace).st_ino
                return Mock(stdout=f"{inode}\n")

            with patch.object(checks.subprocess, "run", side_effect=fake_stat):
                checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
            proxy = listener.replace('("dockerd",pid=4242', '("socket-proxy",pid=4242')
            with patch.object(checks.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "^invalid_listener:1$"):
                    checks.validate_current_docker_socket(proxy, "/run/docker.sock", proc)
                with self.assertRaises(ValueError):
                    checks.validate_current_docker_socket(listener, "/tmp/remote-docker.sock", proc)
                run.assert_not_called()

            (proc / "4242" / "comm").write_text("containerd-shim\n")
            with patch.object(checks.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "^dockerd_process_identity_mismatch$"):
                    checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
                run.assert_not_called()
            (proc / "4242" / "comm").write_text("dockerd\n")
            for namespace in ("net", "pid", "user", "mnt"):
                daemon_ns = proc / "4242" / "ns" / namespace
                os.unlink(daemon_ns)
                daemon_ns.write_text("different namespace")
                with self.subTest(namespace=namespace), self.assertRaisesRegex(
                    ValueError, f"^dockerd_namespace_mismatch:{namespace}$"
                ):
                    with patch.object(checks.subprocess, "run", side_effect=fake_stat):
                        checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
                daemon_ns.unlink()
                os.link(proc / "1" / "ns" / namespace, daemon_ns)

    def test_dockerd_namespace_inode_reader_uses_fixed_command_and_validates_output(self):
        command = ["/usr/bin/sudo", "-n", "/usr/bin/stat", "-Lc", "%i", "--", "/proc/4242/ns/net"]
        with patch.object(checks.subprocess, "run", return_value=Mock(stdout="456\n")) as run:
            self.assertEqual(checks.read_dockerd_namespace_inode("dockerd", 4242, "net"), 456)
        run.assert_called_once_with(
            command,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )

        for output in ("", "0\n", "456\n789\n", "456 \n", 456):
            with self.subTest(output=output), \
                 patch.object(checks.subprocess, "run", return_value=Mock(stdout=output)), \
                 self.assertRaisesRegex(ValueError, "^dockerd_namespace_stat_invalid_output:net$"):
                checks.read_dockerd_namespace_inode("dockerd", 4242, "net")

    def test_dockerd_namespace_inode_reader_sanitizes_command_failures(self):
        sentinel = "SENSITIVE_NAMESPACE_FAILURE /private/path"
        failures = (
            (PermissionError(sentinel), "dockerd_namespace_stat_os_error:net"),
            (subprocess.CalledProcessError(7, ["/private/path"]), "dockerd_namespace_stat_nonzero_exit:net"),
            (subprocess.TimeoutExpired(["/private/path"], 10), "dockerd_namespace_stat_timeout:net"),
        )
        for failure, category in failures:
            with self.subTest(category=category), \
                 patch.object(checks.subprocess, "run", side_effect=failure), \
                 self.assertRaisesRegex(ValueError, f"^{category}$") as caught:
                checks.read_dockerd_namespace_inode("dockerd", 4242, "net")
            self.assertNotIn(sentinel, str(caught.exception))
            self.assertNotIn("/private/path", str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)

    def test_dockerd_namespace_inode_reader_rejects_invalid_pid_owner_namespace_and_path_before_command(self):
        cases = (
            ("proxy", 4242, "net", "dockerd_namespace_invalid_owner"),
            ("dockerd", 0, "net", "dockerd_namespace_invalid_pid"),
            ("dockerd", 1, "net", "dockerd_namespace_invalid_pid"),
            ("dockerd", -1, "net", "dockerd_namespace_invalid_pid"),
            ("dockerd", True, "net", "dockerd_namespace_invalid_pid"),
            ("dockerd", "٤٢٤٢", "net", "dockerd_namespace_invalid_pid"),
            ("dockerd", 4242, "mnt/extra", "dockerd_namespace_invalid_name"),
        )
        for owner, pid, namespace, category in cases:
            with self.subTest(category=category, namespace=namespace), \
                 patch.object(checks.subprocess, "run") as run, \
                 self.assertRaisesRegex(ValueError, f"^{category}$"):
                checks.read_dockerd_namespace_inode(owner, pid, namespace)
            run.assert_not_called()

        with patch.object(checks.subprocess, "run") as run, \
             self.assertRaises(TypeError):
            checks.read_dockerd_namespace_inode("dockerd", 4242, "net", Path("/tmp"))
        run.assert_not_called()

        for namespace in checks.DOCKER_NAMESPACE_NAMES:
            with self.subTest(reference_namespace=namespace), \
                 patch.object(checks.subprocess, "run", return_value=Mock(stdout="456\n")) as run:
                self.assertEqual(checks.read_pid1_namespace_inode(namespace), 456)
            run.assert_called_once_with(
                ["/usr/bin/sudo", "-n", "/usr/bin/stat", "-Lc", "%i", "--", f"/proc/1/ns/{namespace}"],
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
            )

        for namespace in ("mnt/extra", "٤net"):
            with self.subTest(namespace=namespace), patch.object(checks.subprocess, "run") as run, \
                 self.assertRaisesRegex(ValueError, "^dockerd_namespace_invalid_name$"):
                checks.read_pid1_namespace_inode(namespace)
            run.assert_not_called()

        with patch.object(checks.subprocess, "run") as run, \
             self.assertRaises(TypeError):
            checks.read_pid1_namespace_inode("net", Path("/tmp"))
        run.assert_not_called()

        reference_failures = (
            PermissionError("private detail"),
            subprocess.CalledProcessError(7, ["/private/path"]),
            subprocess.TimeoutExpired(["/private/path"], 10),
        )
        for failure in reference_failures:
            with patch.object(checks.subprocess, "run", side_effect=failure), \
                 self.assertRaisesRegex(
                     ValueError, "^dockerd_namespace_reference_metadata_unavailable:net$"
                 ):
                checks.read_pid1_namespace_inode("net")

        for output in ("", "0\n", "456\n789\n", "456 \n", 456):
            with self.subTest(reference_output=output), \
                 patch.object(checks.subprocess, "run", return_value=Mock(stdout=output)), \
                 self.assertRaisesRegex(
                     ValueError, "^dockerd_namespace_reference_metadata_unavailable:net$"
                 ):
                checks.read_pid1_namespace_inode("net")

    def test_socket_validator_rejects_nonpositive_parsed_pid_before_privileged_stat(self):
        listener = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=0,fd=3))\n'
        with patch.object(checks.subprocess, "run") as run, \
             self.assertRaisesRegex(ValueError, "^dockerd_process_identity_mismatch$"):
            checks.validate_current_docker_socket(listener, "/run/docker.sock")
        run.assert_not_called()

    def test_docker_socket_metadata_os_errors_are_fixed_and_redacted(self):
        sentinel = "SENSITIVE_METADATA_ERROR /private/path"
        listener = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3))\n'
        with tempfile.TemporaryDirectory() as directory:
            proc = Path(directory)
            for namespace in ("net", "pid", "user", "mnt"):
                pid1_ns = proc / "1" / "ns" / namespace
                daemon_ns = proc / "4242" / "ns" / namespace
                pid1_ns.parent.mkdir(parents=True, exist_ok=True)
                daemon_ns.parent.mkdir(parents=True, exist_ok=True)
                pid1_ns.write_text(namespace)
                os.link(pid1_ns, daemon_ns)
            (proc / "4242" / "comm").write_text("dockerd\n")

            read_text = Path.read_text

            def fail_process_metadata(path, *args, **kwargs):
                if Path(path) == proc / "4242" / "comm":
                    raise PermissionError(sentinel)
                return read_text(path, *args, **kwargs)

            with patch.object(Path, "read_text", fail_process_metadata):
                with self.assertRaisesRegex(ValueError, "^dockerd_process_metadata_unavailable$") as caught:
                    checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
            self.assertNotIn(sentinel, str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)

            real_stat = os.stat

            def fake_stat(command, **kwargs):
                path = Path(command[-1])
                namespace_pid = path.parts[-3]
                namespace = path.parts[-1]
                if path == Path("/proc/1/ns/net"):
                    raise PermissionError(sentinel)
                inode = real_stat(proc / namespace_pid / "ns" / namespace).st_ino
                return Mock(stdout=f"{inode}\n")

            with patch.object(checks.subprocess, "run", side_effect=PermissionError(sentinel)):
                with self.assertRaisesRegex(
                    ValueError, "^dockerd_namespace_stat_os_error:net$"
                ) as caught:
                    checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
            self.assertNotIn(sentinel, str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)

            with patch.object(checks.subprocess, "run", side_effect=fake_stat), \
                 self.assertRaisesRegex(
                     ValueError, "^dockerd_namespace_reference_metadata_unavailable:net$"
                 ) as caught:
                checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)
            self.assertNotIn(sentinel, str(caught.exception))
            self.assertTrue(caught.exception.__suppress_context__)

            comm_reads = 0

            def change_process_identity(path, *args, **kwargs):
                nonlocal comm_reads
                if Path(path) == proc / "4242" / "comm":
                    comm_reads += 1
                    return "dockerd\n" if comm_reads == 1 else "containerd-shim\n"
                return read_text(path, *args, **kwargs)

            with patch.object(Path, "read_text", change_process_identity), \
                 patch.object(checks.subprocess, "run", side_effect=fake_stat), \
                 self.assertRaisesRegex(ValueError, "^dockerd_process_identity_changed$"):
                checks.validate_current_docker_socket(listener, "/run/docker.sock", proc)

    def test_socket_listener_accepts_only_dockerd_and_optional_systemd_pid1(self):
        dockerd_only = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3))'
        dockerd_and_systemd = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("systemd",pid=1,fd=8))'
        native_pid = os.getpid()
        native_fd = (native_pid % 9000) + 3
        native_row_shape = (
            f'u_str LISTEN 0 4096 /run/docker.sock 19851 * 0 '
            f'users:(("dockerd",pid={native_pid},fd={native_fd}),'
            f'("systemd",pid=1,fd={native_fd + 1}))'
        )
        escaped_native = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:((\\"dockerd\\",pid=4242,fd=3),(\\"systemd\\",pid=1,fd=8))'
        spaced_escaped_native = r'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(( \ "dockerd \ ",pid=4242,fd=3),( \ "systemd \ ",pid=1,fd=8))'
        unexpected_owner = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("socket-proxy",pid=9,fd=8))'
        systemd_only = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("systemd",pid=1,fd=8))'
        duplicate_dockerd = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("dockerd",pid=4243,fd=8))'
        duplicate_systemd = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("systemd",pid=1,fd=8),("systemd",pid=1,fd=9))'
        wrong_systemd_pid = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("systemd",pid=2,fd=8))'
        trailing_data = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3))junk'
        trailing_comma = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),)'
        malformed_owner = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),garbage)'
        unclosed_outer_parenthesis = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=3),("systemd",pid=1,fd=8)'
        unicode_pid = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=٤٢٤٢,fd=3))'
        unicode_fd = 'u_str LISTEN 0 4096 /run/docker.sock 12345 * 0 users:(("dockerd",pid=4242,fd=٣))'

        self.assertEqual(checks.parse_socket_listener(dockerd_only, "/run/docker.sock"), ("dockerd", 4242))
        self.assertEqual(checks.parse_socket_listener(dockerd_and_systemd, "/run/docker.sock"), ("dockerd", 4242))
        self.assertEqual(
            checks.parse_socket_listener(native_row_shape, "/run/docker.sock"),
            ("dockerd", native_pid),
        )
        self.assertEqual(checks.parse_socket_listener(escaped_native, "/run/docker.sock"), ("dockerd", 4242))
        self.assertEqual(checks.parse_socket_listener(spaced_escaped_native, "/run/docker.sock"), ("dockerd", 4242))
        for invalid in (
            unexpected_owner,
            systemd_only,
            duplicate_dockerd,
            duplicate_systemd,
            wrong_systemd_pid,
            trailing_data,
            trailing_comma,
            malformed_owner,
            unclosed_outer_parenthesis,
            unicode_pid,
            unicode_fd,
        ):
            with self.subTest(listener=invalid), self.assertRaises(ValueError):
                checks.parse_socket_listener(invalid, "/run/docker.sock")

        with self.assertRaisesRegex(ValueError, "^invalid_listener:2$"):
            checks.parse_socket_listener(
                dockerd_only + "\nu_str LISTEN /run/docker.sock no-owner",
                "/run/docker.sock",
            )
        with self.assertRaisesRegex(ValueError, "^invalid_listener:2$"):
            checks.parse_socket_listener(dockerd_only + "\n" + dockerd_only, "/run/docker.sock")
        with self.assertRaisesRegex(ValueError, "^listener_missing$"):
            checks.parse_socket_listener("u_str LISTEN /run/other.sock no-owner", "/run/docker.sock")

    def test_engine_and_compose_versions_are_exact_prerequisites(self):
        full_compose_output = "Docker Compose version v2.40.3+ds1-0ubuntu1"
        checks.validate_runtime_versions("29.1.3", full_compose_output, "29.1.3", full_compose_output)
        with self.assertRaises(ValueError):
            checks.validate_runtime_versions("29.1.3", full_compose_output, "29.1.3", "")
        with self.assertRaises(ValueError):
            checks.validate_runtime_versions("29.1.3", "", "29.1.3", full_compose_output)
        with self.assertRaises(ValueError):
            checks.validate_runtime_versions("29.1.4", full_compose_output, "29.1.3", full_compose_output)
        with self.assertRaises(ValueError):
            checks.validate_runtime_versions("29.1.3", "Docker Compose version v2.40.4", "29.1.3", full_compose_output)
        with self.assertRaises(ValueError):
            checks.validate_runtime_versions("29.1.3", "v2.40.3+ds1-0ubuntu1", "29.1.3", full_compose_output)

    def test_inspected_docker_network_must_map_to_host_bridge_interface(self):
        checks.validate_bridge_link('[{"ifname":"r7abc","linkinfo":{"info_kind":"bridge"}}]', "r7abc")
        with self.assertRaises(ValueError):
            checks.validate_bridge_link('[{"ifname":"r7other","linkinfo":{"info_kind":"bridge"}}]', "r7abc")
        with self.assertRaises(ValueError):
            checks.validate_bridge_link('[{"ifname":"r7abc","linkinfo":{"info_kind":"veth"}}]', "r7abc")

    def test_compose_start_gate_allows_baseline_and_requires_verified_full_policy(self):
        runner = Mock()
        runner(checks.profile_start_args("baseline", policy_verified=False))
        runner.assert_called_once_with(["compose", "--profile", "baseline", "up", "-d"])
        with self.assertRaises(ValueError):
            runner(checks.profile_start_args("full", policy_verified=False))
        runner.assert_called_once()
        runner(checks.profile_start_args("full", policy_verified=True))
        self.assertEqual(runner.call_count, 2)

    def test_wrapper_orders_minimal_baseline_before_policy_and_full_after_gate(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        baseline_start = script.index('compose_baseline_up() { compose --profile baseline up -d baseline-n8n baseline-api-egress-probe')
        policy_install = script.index('install_policy\n', script.index('exercise_policy()'))
        full_gate = script.index('assert_policy_present', script.index('compose_profile_start()'))
        full_up = script.index('run_mutation compose_full_up compose_full_up', full_gate)
        main_order = script.index('baseline_direct_and_open_flow\nexercise_policy\nstart_full_profile')
        self.assertLess(baseline_start, policy_install)
        self.assertLess(full_gate, full_up)
        self.assertGreater(main_order, policy_install)
        self.assertIn('python3 "$script_dir/host_firewall_checks.py" gate "$profile" "$verified"', script)
        self.assertIn('local profile="$1" verified=false', script)
        self.assertIn('verified=true', script)
        preflight_call = script.rindex('\npreflight\n')
        baseline_call = script.rindex('\nbaseline_direct_and_open_flow\n')
        self.assertLess(script.index('network ls --filter'), preflight_call)
        self.assertIn('network ls -q', script)
        self.assertIn('network inspect --format', script)
        self.assertIn('recovery_state.py" pre-run-inventory', script)
        self.assertIn('api_ip="10.253.240.10"', script)
        self.assertIn('n8n_ip="10.253.240.20"', script)
        self.assertIn('subnet="10.253.240.0/24"', script)
        self.assertIn('R7_API_IP="$api_ip" R7_N8N_IP="$n8n_ip" R7_SUBNET="$subnet" docker', script)
        compose = Path(__file__).with_name("compose.yaml").read_text()
        self.assertEqual(compose.count('ipv4_address: ${R7_N8N_IP:-10.253.240.20}'), 2)
        self.assertEqual(compose.count('ipv4_address: ${R7_API_IP:-10.253.240.10}'), 2)
        self.assertIn('subnet: ${R7_SUBNET:-10.253.240.0/24}', compose)
        self.assertNotIn('172.30.240.', compose)
        route_recheck = script.index('routes.prebaseline.json')
        compose_start = script.index('run_mutation compose_baseline_up compose_baseline_up', script.index('compose_profile_start()'))
        self.assertLess(route_recheck, compose_start)
        self.assertLess(preflight_call, baseline_call)
        self.assertNotIn('iptables -F', script)
        self.assertIn('verify_owned_chain_count "$owned_rule_count"', script)
        p1_runner = Path(__file__).with_name("run_validation.sh").read_text()
        self.assertIn('compose --profile full \\\n', p1_runner)
        self.assertIn('unset R7_API_IP R7_N8N_IP R7_SUBNET', p1_runner)

    def test_preflight_only_exits_before_keys_compose_and_firewall_mutation(self):
        script = Path(__file__).with_name("run_native_host_validation.sh").read_text()
        branch_start = script.index('if [[ "$preflight_only" == true ]]; then', script.index('preflight\n'))
        preflight_exit = script.index('  exit 0\nfi', branch_start)
        preflight_branch = script[branch_start:preflight_exit]
        state_init = script.index('\ninitialize_run_state\n', preflight_exit)
        self.assertLess(preflight_exit, state_init)
        self.assertIn('workflow_key="$(python3 -c', script[script.index('initialize_run_state()'):])
        self.assertNotIn('compose ', preflight_branch)
        self.assertNotRegex(preflight_branch, r'\b(?:iptables|ip6tables)\s+(?:-A|-I|-D|-F|-X)\b')
        self.assertIn('preflight_only=true', script)
        self.assertIn('native_host_preflight_only_complete PASS', script)
        self.assertIn('rm -rf -- "$runtime_dir"', script)


if __name__ == "__main__":
    unittest.main()
