"""Offline-safe predicates used by the native-host validation handoff."""

import ipaddress
import json
import os
import re
from datetime import datetime
from pathlib import Path
import shlex
import subprocess
import sys


def parse_chain_rules(output: str, chain: str) -> list[str]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    headers = [line for line in lines if line == f"-N {chain}"]
    if len(headers) != 1:
        raise ValueError("chain header missing or duplicated")
    rules = [line for line in lines if line.startswith(f"-A {chain} ")]
    if any(line.startswith("-A ") and not line.startswith(f"-A {chain} ") for line in lines):
        raise ValueError("unexpected chain rule")
    return rules


def validate_user_baseline(output: str) -> list[str]:
    rules = parse_chain_rules(output, "DOCKER-USER")
    if rules not in ([], ["-A DOCKER-USER -j RETURN"]):
        raise ValueError("DOCKER-USER baseline is not empty or a sole terminal RETURN")
    return rules


def extract_user_baseline(snapshot: str) -> str:
    lines = snapshot.splitlines()
    declarations = [line for line in lines if line.startswith(":DOCKER-USER ")]
    if len(declarations) != 1:
        raise ValueError("baseline snapshot has no unique DOCKER-USER chain")
    rules = [line for line in lines if line.startswith("-A DOCKER-USER ")]
    result = "-N DOCKER-USER\n" + "\n".join(rules) + ("\n" if rules else "")
    validate_user_baseline(result)
    return result


def validate_user_with_jump(output: str, bridge: str, chain: str, baseline: list[str]) -> None:
    rules = parse_chain_rules(output, "DOCKER-USER")
    expected = [f"-A DOCKER-USER -i {bridge} -j {chain}", *baseline]
    if rules != expected:
        raise ValueError("owned jump or protected DOCKER-USER order changed")


def validate_user_restored(output: str, baseline_output: str) -> None:
    actual = validate_user_baseline(output)
    expected = validate_user_baseline(baseline_output)
    if actual != expected:
        raise ValueError("DOCKER-USER was not restored exactly")


def canonical_rule(line: str, chain: str) -> tuple[str, ...]:
    tokens = shlex.split(line)
    if len(tokens) < 3 or tokens[:2] != ["-A", chain]:
        raise ValueError("malformed chain rule")
    body = tokens[2:]
    normalized = []
    index = 0
    while index < len(body):
        if body[index:index + 2] == ["-m", "tcp"]:
            index += 2
            continue
        if body[index] in {"-s", "-d"} and index + 1 < len(body) and body[index + 1].endswith("/32"):
            normalized.extend((body[index], body[index + 1][:-3]))
            index += 2
            continue
        normalized.append(body[index])
        index += 1
    return tuple(sorted(normalized))


def validate_owned_chain(output: str, chain: str, expected: list[str]) -> None:
    actual = parse_chain_rules(output, chain)
    if len(actual) != len(expected):
        raise ValueError("owned chain rule count changed")
    if [canonical_rule(rule, chain) for rule in actual] != [canonical_rule(rule, chain) for rule in expected]:
        raise ValueError("owned chain contents or order changed")


def expected_policy_rules(chain: str, bridge: str, api_ip: str, n8n_ip: str) -> list[str]:
    return [
        f"-A {chain} -i {bridge} -s {n8n_ip} -d {api_ip} -p tcp --dport 8080 -j ACCEPT",
        f"-A {chain} -i {bridge} -s {api_ip} -d {n8n_ip} -p tcp --sport 8080 -m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctorigsrc {n8n_ip} --ctorigdst {api_ip} --ctorigdstport 8080 -j ACCEPT",
        f"-A {chain} -i {bridge} -s {api_ip} -d {n8n_ip} -p tcp --dport 5678 -j DROP",
        f"-A {chain} -i {bridge} -s {api_ip} -d {n8n_ip} -j DROP",
        f"-A {chain} -j RETURN",
    ]


def normalize_owned_snapshot(
    snapshot: str,
    chain: str,
    bridge: str,
    api_ip: str,
    n8n_ip: str,
    expected_count: int = 5,
    jump_installed: bool = True,
) -> str:
    lines = snapshot.splitlines()
    declarations = [line for line in lines if line.startswith(f":{chain} ")]
    chain_rules = [line for line in lines if line.startswith(f"-A {chain} ")]
    references = []
    for line in lines:
        if not line.startswith("-A "):
            continue
        tokens = shlex.split(line)
        if any(tokens[index:index + 2] in (["-j", chain], ["-g", chain]) for index in range(len(tokens) - 1)):
            references.append(tokens)

    expected_jump = ["-A", "DOCKER-USER", "-i", bridge, "-j", chain]
    if not declarations and not chain_rules and not references:
        if expected_count == 0 and not jump_installed:
            return snapshot
        raise ValueError("owned firewall snapshot is missing expected run artifacts")
    expected_references = [expected_jump] if jump_installed else []
    if len(declarations) != 1 or len(chain_rules) != expected_count or references != expected_references:
        raise ValueError("owned firewall snapshot artifacts are missing, duplicated, or altered")
    expected = expected_policy_rules(chain, bridge, api_ip, n8n_ip)[:expected_count]
    if [canonical_rule(rule, chain) for rule in chain_rules] != [canonical_rule(rule, chain) for rule in expected]:
        raise ValueError("owned firewall snapshot policy differs from the exact expected rules")

    normalized = []
    for line in lines:
        if line.startswith(f":{chain} ") or line.startswith(f"-A {chain} "):
            continue
        if line.startswith("-A ") and shlex.split(line) == expected_jump:
            continue
        normalized.append(line)
    return "\n".join(normalized) + ("\n" if snapshot.endswith("\n") else "")


_GENERATED_METADATA_RE = re.compile(
    r"^(# Generated by (?:ip|ip6)tables-save v[0-9]+(?:\.[0-9]+)+(?: \([A-Za-z0-9_-]+\))?) on "
    r"((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"(?: [1-9]|0[1-9]|[12][0-9]|3[01]) [0-2][0-9]:[0-5][0-9]:[0-5][0-9] [0-9]{4})$"
)
_COMPLETED_METADATA_RE = re.compile(
    r"^# Completed on ((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    r"(?: [1-9]|0[1-9]|[12][0-9]|3[01]) [0-2][0-9]:[0-5][0-9]:[0-5][0-9] [0-9]{4})$"
)
_CHAIN_DECLARATION_RE = re.compile(
    r"^:([A-Za-z0-9_.:+-]+) (ACCEPT|DROP|-) \[([0-9]+):([0-9]+)\]$"
)


def _valid_snapshot_timestamp(value: str) -> bool:
    timestamp = re.fullmatch(
        r"(?P<weekday>Mon|Tue|Wed|Thu|Fri|Sat|Sun) "
        r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
        r"(?P<day> [1-9]|0[1-9]|[12][0-9]|3[01]) "
        r"(?P<hour>[01][0-9]|2[0-3]):(?P<minute>[0-5][0-9]):(?P<second>[0-5][0-9]) "
        r"(?P<year>[0-9]{4})",
        value,
    )
    if timestamp is None:
        return False
    month_numbers = {
        "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
        "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
    }
    weekdays = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    try:
        parsed = datetime(
            int(timestamp["year"]), month_numbers[timestamp["month"]],
            int(timestamp["day"]), int(timestamp["hour"]),
            int(timestamp["minute"]), int(timestamp["second"]),
        )
    except (ValueError, TypeError):
        return False
    return weekdays[parsed.weekday()] == timestamp["weekday"]


def normalize_firewall_snapshot(snapshot: str) -> str:
    """Normalize generated timestamp metadata and numeric chain counters only."""
    normalized = []
    for raw_line in snapshot.splitlines(keepends=True):
        if raw_line.endswith("\r\n"):
            line, ending = raw_line[:-2], "\r\n"
        elif raw_line.endswith(("\n", "\r")):
            line, ending = raw_line[:-1], raw_line[-1:]
        else:
            line, ending = raw_line, ""
        generated = _GENERATED_METADATA_RE.fullmatch(line)
        completed = _COMPLETED_METADATA_RE.fullmatch(line)
        if generated and _valid_snapshot_timestamp(generated.group(2)):
            normalized.append(generated.group(1) + " on <timestamp>" + ending)
        elif completed and _valid_snapshot_timestamp(completed.group(1)):
            normalized.append("# Completed on <timestamp>" + ending)
        elif line.startswith(":"):
            declaration = _CHAIN_DECLARATION_RE.fullmatch(line)
            if declaration is None:
                raise ValueError("firewall snapshot chain declaration is malformed")
            normalized.append(f":{declaration.group(1)} {declaration.group(2)} [0:0]" + ending)
        else:
            normalized.append(raw_line)
    return "".join(normalized)


def inspect_recovery_policy(
    snapshot: str,
    baseline_snapshot: str,
    chain: str,
    bridge: str,
    api_ip: str,
    n8n_ip: str,
) -> tuple[int, bool, bool]:
    lines = snapshot.splitlines()
    baseline_lines = baseline_snapshot.splitlines()
    declarations = [line for line in lines if line.startswith(f":{chain} ")]
    actual_rules = [line for line in lines if line.startswith(f"-A {chain} ")]
    expected = expected_policy_rules(chain, bridge, api_ip, n8n_ip)
    if len(declarations) > 1 or len(actual_rules) > len(expected):
        raise ValueError("recovery owned chain is duplicated or oversized")
    if actual_rules and len(declarations) != 1:
        raise ValueError("recovery owned chain rules have no unique declaration")
    if [canonical_rule(rule, chain) for rule in actual_rules] != [
        canonical_rule(rule, chain) for rule in expected[:len(actual_rules)]
    ]:
        raise ValueError("recovery owned chain differs from an exact expected prefix")

    expected_jump = ["-A", "DOCKER-USER", "-i", bridge, "-j", chain]
    references = []
    current_user_rules = []
    baseline_user_rules = []
    for source, destination, collect_user in ((lines, references, False), (baseline_lines, baseline_user_rules, True)):
        for line in source:
            if not line.startswith("-A "):
                continue
            tokens = shlex.split(line)
            if collect_user and tokens[1] == "DOCKER-USER":
                destination.append(line)
            if not collect_user:
                if tokens[1] == "DOCKER-USER":
                    current_user_rules.append(line)
                if any(tokens[index:index + 2] in (["-j", chain], ["-g", chain]) for index in range(len(tokens) - 1)):
                    references.append(tokens)
    if len(references) > 1 or (references and references != [expected_jump]):
        raise ValueError("recovery owned jump is duplicated or altered")
    jump_installed = bool(references)
    if jump_installed and len(actual_rules) != len(expected):
        raise ValueError("recovery jump exists before the complete owned policy")
    expected_user = (["-A DOCKER-USER -i " + bridge + " -j " + chain] if jump_installed else []) + baseline_user_rules
    if current_user_rules != expected_user:
        raise ValueError("recovery DOCKER-USER baseline or jump order changed")
    return len(actual_rules), jump_installed, bool(declarations)


def routes_overlap(route_json: str, candidate: str) -> bool:
    network = ipaddress.ip_network(candidate, strict=True)
    routes = json.loads(route_json)
    if not isinstance(routes, list):
        raise ValueError("route result must be a JSON array")
    for route in routes:
        if not isinstance(route, dict):
            raise ValueError("route record is malformed")
        destination = route.get("dst")
        if destination == "default":
            continue
        if not isinstance(destination, str) or not destination:
            raise ValueError("route destination is malformed")
        try:
            current = ipaddress.ip_network(destination, strict=False)
        except ValueError as error:
            raise ValueError("unparseable host route") from error
        if current.version == network.version and current.overlaps(network):
            return True
    return False


def docker_ipam_overlaps(network_json: str, candidate: str) -> bool:
    """Fail closed on malformed complete Docker network/IPAM inventory."""
    network = ipaddress.ip_network(candidate, strict=True)
    records = json.loads(network_json)
    if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
        raise ValueError("Docker network inventory is malformed")
    for record in records:
        ipam = record.get("IPAM")
        if not isinstance(ipam, dict):
            raise ValueError("Docker IPAM record is malformed")
        configs = ipam.get("Config")
        if configs is None:
            continue
        if not isinstance(configs, list):
            raise ValueError("Docker IPAM configuration is malformed")
        for config in configs:
            if not isinstance(config, dict) or not isinstance(config.get("Subnet"), str):
                raise ValueError("Docker IPAM subnet is malformed")
            try:
                current = ipaddress.ip_network(config["Subnet"], strict=False)
            except ValueError as error:
                raise ValueError("Docker IPAM subnet is invalid") from error
            if current.version == network.version and current.overlaps(network):
                return True
    return False


def classify_docker_ipam(network_json: str, candidate: str) -> str:
    """Return a fixed IPAM validation result without exposing inventory data."""
    try:
        overlaps = docker_ipam_overlaps(network_json, candidate)
    except (TypeError, ValueError):
        return "invalid_inventory"
    return "overlap" if overlaps else "clear"


def validate_recovery_routes(route_json: str, candidate: str, bridge: str) -> None:
    network = ipaddress.ip_network(candidate, strict=True)
    routes = json.loads(route_json)
    if not isinstance(routes, list):
        raise ValueError("route result must be a JSON array")
    for route in routes:
        if not isinstance(route, dict):
            raise ValueError("route record is malformed")
        destination = route.get("dst")
        if destination == "default":
            continue
        if not isinstance(destination, str) or not destination:
            raise ValueError("route destination is malformed")
        try:
            current = ipaddress.ip_network(destination, strict=False)
        except ValueError as error:
            raise ValueError("unparseable host route") from error
        if current.version == network.version and current.overlaps(network):
            if route.get("dev") != bridge:
                raise ValueError("recovery subnet overlaps an unrelated host route")
            # `ip -j route show table all` also lists the kernel's local/broadcast
            # host entries for the owned bridge address; accept only those shapes.
            owned_local_entry = (
                route.get("table") == "local"
                and route.get("type") in {"local", "broadcast"}
                and current.prefixlen == current.max_prefixlen
                and current.subnet_of(network)
            )
            if str(current) != str(network) and not owned_local_entry:
                raise ValueError("recovery subnet overlaps an unrelated host route")


def validate_collisions(bridge: str, link_json: str, network: str, network_names: list[str]) -> None:
    links = json.loads(link_json)
    if not isinstance(links, list) or any(not isinstance(item, dict) for item in links):
        raise ValueError("link result must be a JSON array")
    if any(item.get("ifname") == bridge for item in links):
        raise ValueError("generated bridge name already exists")
    if any(name == network for name in network_names):
        raise ValueError("generated Compose network name already exists")


def validate_daemon_info(info_json: str, socket_uid: int) -> None:
    info = json.loads(info_json)
    if not isinstance(info, dict):
        raise ValueError("Docker info must be an object")
    options = info.get("SecurityOptions")
    if not isinstance(options, list) or not all(isinstance(item, str) for item in options):
        raise ValueError("Docker SecurityOptions metadata unavailable")
    if any("rootless" in option.casefold() for option in options):
        raise ValueError("rootless Docker is not accepted")
    if info.get("Rootless") not in (None, False):
        raise ValueError("Docker Rootless metadata indicates rootless mode")
    if socket_uid != 0:
        raise ValueError("Docker socket is not owned by root")
    backend = info.get("FirewallBackend")
    if isinstance(backend, dict):
        backend = backend.get("Driver")
    if backend != "iptables":
        raise ValueError("Docker iptables backend metadata unavailable or unsupported")


def validate_native_host_context(
    self_namespaces: dict[str, str],
    pid1_namespaces: dict[str, str],
    uid_map: str,
    gid_map: str,
    cap_eff: str,
) -> None:
    for namespace in ("net", "pid", "user", "mnt"):
        if self_namespaces.get(namespace) != pid1_namespaces.get(namespace):
            raise ValueError("runner is not in PID 1 host namespace")
    expected_map = ["0", "0", "4294967295"]
    if [line.split() for line in uid_map.splitlines() if line.strip()] != [expected_map]:
        raise ValueError("uid map is remapped or non-native")
    if [line.split() for line in gid_map.splitlines() if line.strip()] != [expected_map]:
        raise ValueError("gid map is remapped or non-native")
    try:
        effective = int(cap_eff, 16)
    except ValueError as error:
        raise ValueError("effective capability metadata is malformed") from error
    if effective & (1 << 12) == 0:
        raise ValueError("CAP_NET_ADMIN is not effective")


def validate_current_native_context(proc_root: Path = Path("/proc")) -> None:
    self_namespaces = {
        namespace: str(os.stat(proc_root / "self" / "ns" / namespace).st_ino)
        for namespace in ("net", "pid", "user", "mnt")
    }
    pid1_namespaces = {
        namespace: str(os.stat(proc_root / "1" / "ns" / namespace).st_ino)
        for namespace in ("net", "pid", "user", "mnt")
    }
    cap_eff = None
    for line in (proc_root / "self" / "status").read_text().splitlines():
        if line.startswith("CapEff:"):
            cap_eff = line.split(":", 1)[1].strip()
            break
    if cap_eff is None:
        raise ValueError("CapEff metadata unavailable")
    validate_native_host_context(
        self_namespaces,
        pid1_namespaces,
        (proc_root / "self" / "uid_map").read_text(),
        (proc_root / "self" / "gid_map").read_text(),
        cap_eff,
    )


def validate_runtime_versions(engine: str, compose: str, expected_engine: str, expected_compose: str) -> None:
    if not expected_compose or not compose:
        raise ValueError("an independently verified exact Compose version is required")
    if engine != expected_engine or compose != expected_compose:
        raise ValueError("Docker Engine or Compose version does not match the validated prerequisite")


def validate_bridge_link(link_json: str, bridge: str) -> None:
    links = json.loads(link_json)
    if not isinstance(links, list):
        raise ValueError("bridge link result must be an array")
    matches = [item for item in links if isinstance(item, dict) and item.get("ifname") == bridge]
    if len(matches) != 1 or (matches[0].get("linkinfo") or {}).get("info_kind") != "bridge":
        raise ValueError("expected Docker bridge is absent or has the wrong link kind")


def parse_socket_listener(ss_output: str, socket_path: str) -> tuple[str, int]:
    resolved = str(Path(socket_path).resolve())
    if resolved not in {"/run/docker.sock", "/var/run/docker.sock"}:
        raise ValueError("socket_path_not_canonical")
    listeners = []
    invalid_ordinals = []
    owner_pattern = re.compile(
        r'\((?:"(?P<plain_name>[^"\\]+)"|\\"(?P<escaped_name>[^"\\]+)\\"|'
        r' \\ "(?P<spaced_name>[^"\\]+) \\ "),'
        r'pid=(?P<pid>[0-9]+),fd=[0-9]+\)'
    )
    ordinal = 0
    for line in ss_output.splitlines():
        if resolved not in line.split():
            continue
        ordinal += 1
        users_match = re.search(r"users:(.*)$", line)
        if not users_match:
            invalid_ordinals.append(ordinal)
            continue
        users_field = users_match.group(1).strip()
        # ss reports a parenthesized owner list. Some sanitized native captures
        # preserve literal backslashes before the process-name quotes; accept
        # exactly that observed spelling alongside the ordinary form.
        if not users_field.startswith("(") or not users_field.endswith(")"):
            invalid_ordinals.append(ordinal)
            continue
        owners = []
        position = 1
        malformed_owner_list = False
        while position < len(users_field) - 1:
            match = owner_pattern.match(users_field, position)
            if match is None:
                break
            name = match.group("plain_name") or match.group("escaped_name") or match.group("spaced_name")
            owners.append((name, int(match.group("pid"))))
            position = match.end()
            if position >= len(users_field) - 1:
                break
            if users_field[position] != ",":
                break
            position += 1
            if position == len(users_field) - 1:
                malformed_owner_list = True
                break
        if (
            not owners
            or malformed_owner_list
            or position != len(users_field) - 1
            or users_field.count("(") != len(owners) + 1
            or users_field.count(")") != len(owners) + 1
            or len(set(owners)) != len(owners)
        ):
            invalid_ordinals.append(ordinal)
            continue
        dockerd = [(name, pid) for name, pid in owners if name == "dockerd"]
        systemd = [(name, pid) for name, pid in owners if name == "systemd"]
        if (
            len(dockerd) != 1
            or len(systemd) > 1
            or any(name not in {"dockerd", "systemd"} for name, _ in owners)
            or any(pid != 1 for _, pid in systemd)
        ):
            invalid_ordinals.append(ordinal)
            continue
        listeners.append((ordinal, dockerd[0]))
    if invalid_ordinals:
        raise ValueError(f"invalid_listener:{invalid_ordinals[0]}")
    if not listeners:
        raise ValueError("listener_missing")
    if len(listeners) != 1:
        raise ValueError(f"invalid_listener:{listeners[1][0]}")
    return listeners[0][1]


DOCKER_NAMESPACE_NAMES = ("net", "pid", "user", "mnt")


def read_dockerd_namespace_inode(
    process_name: str,
    pid: int,
    namespace: str,
) -> int:
    """Read one dockerd namespace inode with a fixed, noninteractive stat command."""
    if process_name != "dockerd":
        raise ValueError("dockerd_namespace_invalid_owner")
    if type(pid) is not int or pid <= 1:
        raise ValueError("dockerd_namespace_invalid_pid")
    if namespace not in DOCKER_NAMESPACE_NAMES:
        raise ValueError("dockerd_namespace_invalid_name")
    path = Path("/proc") / str(pid) / "ns" / namespace
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/stat", "-Lc", "%i", "--", str(path)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
    except OSError:
        raise ValueError(f"dockerd_namespace_stat_os_error:{namespace}") from None
    except subprocess.CalledProcessError:
        raise ValueError(f"dockerd_namespace_stat_nonzero_exit:{namespace}") from None
    except subprocess.TimeoutExpired:
        raise ValueError(f"dockerd_namespace_stat_timeout:{namespace}") from None

    if (not isinstance(result.stdout, str)
            or re.fullmatch(r"[1-9][0-9]*\n?", result.stdout) is None):
        raise ValueError(f"dockerd_namespace_stat_invalid_output:{namespace}")
    return int(result.stdout.rstrip("\n"))


def read_pid1_namespace_inode(namespace: str) -> int:
    """Read one fixed PID 1 namespace reference with the existing stat command."""
    if namespace not in DOCKER_NAMESPACE_NAMES:
        raise ValueError("dockerd_namespace_invalid_name")

    path = Path("/proc/1/ns") / namespace
    try:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "/usr/bin/stat", "-Lc", "%i", "--", str(path)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise ValueError(f"dockerd_namespace_reference_metadata_unavailable:{namespace}") from None

    if (not isinstance(result.stdout, str)
            or re.fullmatch(r"[1-9][0-9]*\n?", result.stdout) is None):
        raise ValueError(f"dockerd_namespace_reference_metadata_unavailable:{namespace}")
    return int(result.stdout.rstrip("\n"))


def validate_current_docker_socket(ss_output: str, socket_path: str, proc_root: Path = Path("/proc")) -> None:
    process_name, pid = parse_socket_listener(ss_output, socket_path)
    if process_name != "dockerd" or type(pid) is not int or pid <= 0:
        raise ValueError("dockerd_process_identity_mismatch")
    try:
        current_process_name = (proc_root / str(pid) / "comm").read_text().strip()
    except OSError:
        raise ValueError("dockerd_process_metadata_unavailable") from None
    if current_process_name != "dockerd":
        raise ValueError("dockerd_process_identity_mismatch")
    owner_inodes = {
        namespace: read_dockerd_namespace_inode(process_name, pid, namespace)
        for namespace in DOCKER_NAMESPACE_NAMES
    }
    try:
        current_process_name = (proc_root / str(pid) / "comm").read_text().strip()
    except OSError:
        raise ValueError("dockerd_process_metadata_unavailable") from None
    if current_process_name != "dockerd":
        raise ValueError("dockerd_process_identity_changed")
    for namespace in DOCKER_NAMESPACE_NAMES:
        pid1_inode = read_pid1_namespace_inode(namespace)
        if owner_inodes[namespace] != pid1_inode:
            raise ValueError(f"dockerd_namespace_mismatch:{namespace}")


def allow_profile_start(profile: str, policy_verified: bool) -> None:
    if profile == "baseline" and policy_verified:
        raise ValueError("baseline profile must be stopped before policy-gated full start")
    if profile == "full" and not policy_verified:
        raise ValueError("full profile requires a verified host policy")
    if profile not in {"baseline", "full"}:
        raise ValueError("unknown Compose profile")


def profile_start_args(profile: str, policy_verified: bool) -> list[str]:
    allow_profile_start(profile, policy_verified)
    return ["compose", "--profile", profile, "up", "-d"]


def cli(argv: list[str]) -> int:
    mode = argv[1] if len(argv) > 1 else ""
    try:
        if mode == "baseline" and len(argv) == 2:
            validate_user_baseline(sys.stdin.read())
        elif mode == "jump" and len(argv) == 5:
            baseline = validate_user_baseline(Path(argv[4]).read_text())
            validate_user_with_jump(sys.stdin.read(), argv[2], argv[3], baseline)
        elif mode == "restore" and len(argv) == 3:
            validate_user_restored(sys.stdin.read(), Path(argv[2]).read_text())
        elif mode == "chain" and len(argv) == 7:
            expected = expected_policy_rules(*argv[2:6])
            count = int(argv[6])
            validate_owned_chain(sys.stdin.read(), argv[2], expected[:count])
        elif mode == "routes" and len(argv) == 3:
            if routes_overlap(sys.stdin.read(), argv[2]):
                raise ValueError("candidate subnet overlaps a host route")
        elif mode == "ipam" and len(argv) == 3:
            if docker_ipam_overlaps(sys.stdin.read(), argv[2]):
                raise ValueError("candidate subnet overlaps Docker IPAM")
        elif mode == "ipam-classify" and len(argv) == 3:
            print(classify_docker_ipam(sys.stdin.read(), argv[2]))
        elif mode == "recovery-routes" and len(argv) == 4:
            validate_recovery_routes(sys.stdin.read(), argv[2], argv[3])
        elif mode == "collisions" and len(argv) == 6:
            links = Path(argv[4]).read_text()
            names = Path(argv[5]).read_text().splitlines()
            validate_collisions(argv[2], links, argv[3], names)
        elif mode == "daemon" and len(argv) == 3:
            validate_daemon_info(sys.stdin.read(), int(argv[2]))
        elif mode == "native-context" and len(argv) in (2, 3):
            proc_root = Path(argv[2]) if len(argv) == 3 else Path("/proc")
            validate_current_native_context(proc_root)
        elif mode == "versions" and len(argv) == 6:
            validate_runtime_versions(argv[4], argv[5], argv[2], argv[3])
        elif mode == "bridge" and len(argv) == 4:
            validate_bridge_link(Path(argv[3]).read_text(), argv[2])
        elif mode == "socket" and len(argv) == 5:
            validate_current_docker_socket(Path(argv[3]).read_text(), argv[2], Path(argv[4]))
        elif mode == "gate" and len(argv) == 4:
            profile_start_args(argv[2], argv[3] == "true")
        elif mode == "normalize-snapshot" and len(argv) == 8:
            if argv[7] not in {"true", "false"}:
                # Fail closed: any other spelling (e.g. "1") was previously read as False.
                raise ValueError("jump_installed must be exactly true or false")
            sys.stdout.write(normalize_owned_snapshot(
                sys.stdin.read(), argv[2], argv[3], argv[4], argv[5], int(argv[6]), argv[7] == "true"
            ))
        elif mode == "normalize-firewall-snapshot" and len(argv) == 2:
            sys.stdout.write(normalize_firewall_snapshot(sys.stdin.read()))
        elif mode == "inspect-policy" and len(argv) == 7:
            count, jump, chain_exists = inspect_recovery_policy(
                sys.stdin.read(), Path(argv[6]).read_text(), argv[2], argv[3], argv[4], argv[5]
            )
            print(count, str(jump).lower(), str(chain_exists).lower())
        elif mode == "user-baseline" and len(argv) == 2:
            sys.stdout.write(extract_user_baseline(sys.stdin.read()))
        else:
            return 2
    except (ValueError, TypeError, json.JSONDecodeError, OSError):
        return 1
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in {"baseline", "full"} or argv[2] not in {"true", "false"}:
        return 2
    try:
        allow_profile_start(argv[1], argv[2] == "true")
    except ValueError:
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] in {"baseline", "jump", "restore", "chain", "routes", "ipam", "ipam-classify", "recovery-routes", "collisions", "daemon", "native-context", "versions", "bridge", "socket", "gate", "normalize-snapshot", "normalize-firewall-snapshot", "inspect-policy", "user-baseline"}:
        raise SystemExit(cli(sys.argv))
    raise SystemExit(main(sys.argv))
