# N8N-005-R7 Compose-only validation harness

The Compose harness checks the repository gateway and API egress Nginx policies in a
randomly named disposable project. Compose uses only project-local internal
networks, synthetic runtime-generated keys, read-only bind mounts, mock API and
n8n servers, and an in-memory test driver. It declares no host ports, named
volumes, external/shared networks, privileged services, added capabilities,
or Docker socket mounts. Host firewall operations appear only in the separate,
unexecuted native-host handoff wrapper below.

The mock services retain only lowercased header names and boolean outcomes in
bounded memory. They do not save request bodies or header values, and their
access/error logging is disabled. The driver prints check names, booleans,
status codes, and counts only. The runtime env file is created in a private
temporary directory with mode `0600`; it is removed after the project cleanup.
The script's Docker cleanup is scoped to its random project and uses only
`docker compose ... down --remove-orphans`.

## Native-host handoff artifact

The separate full-validation run uses the test-only subnet
`10.253.242.0/24`, with n8n at `10.253.242.20`, api-egress at
`10.253.242.10`, IPv6 disabled, and a per-run generated Linux bridge name.
The preserved baseline remains on `10.253.241.0/24`; its existing manifest
and resource identities are read-only protected evidence. Historical schema-2
topology tuples remain accepted for exact evidence validation and recovery.
Route inventory is checked during preflight and rechecked immediately before
baseline Compose creation. The native-host wrapper is
`run_native_host_validation.sh`. It is a review artifact and has not been run
from the containerized development runner. It requires PID 1 network, PID,
and user namespaces, identity UID/GID maps, and effective `CAP_NET_ADMIN`; it
refuses non-native/rootless contexts, uncertain `DOCKER-USER` ownership/order, a non-iptables Engine
backend, an unexpected bridge/IP plan, IPv6 on the proof bridge, or firewall
baseline drift. The baseline phase uses only mock n8n and a minimal api-egress-address probe;
gateway, API, and test-driver services are in the `full` profile and start
only after the policy gate. It creates one uniquely named chain and jump,
exercises baseline and established-flow cases, then checks fresh-flow
counters, no mock execution, allowed gateway/broker traffic, and cleanup.
Its same-bridge control proves that the policy matches api-egress's source IP
instead of blocking every peer on that bridge; it is not an unrelated-network
sentinel. Any uncertain cleanup preserves the diagnostic runtime directory
and fails closed.

Schema-2 recovery manifests created with the former complete pinned tuple
`172.30.240.10` / `172.30.240.20` / `172.30.240.0/24` remain readable for
exact recovery; mixed or unpinned IP/subnet combinations are rejected. Schema-1
evidence remains unsupported and is not rewritten.

The wrapper requires Docker Engine `29.1.3` as the proposed one-run R7 target;
this target explicitly supersedes the earlier R8 VM Engine pin for this
validation only. It does not install, upgrade, downgrade, or reconfigure Docker.
Before execution, the owner must independently run `docker compose version` on
the target native host and provide its complete output, exactly including the
`Docker Compose version` prefix, as `R7_VERIFIED_COMPOSE_VERSION`. There is no
default Compose pin: an absent value or any output mismatch stops before
firewall mutation. The Compose version observed in the containerized runner is
not evidence for the native host. Engine/Compose version changes require review.
It also requires the canonical local Docker socket to be
directly owned by a host-namespace `dockerd` process, then checks that the
inspected project bridge name resolves to a bridge interface in the host
namespace before policy installation.

Before creating the new project, the wrapper rechecks the selected subnet
against the complete host route table and every current Docker IPAM subnet.
It then writes a mode-0600 preserved-baseline snapshot into the new run's
root-only recovery directory. The snapshot binds the baseline run ID, sealed
attestation digest, container IDs, and network ID. Before project teardown,
owned firewall-rule removal, and final completion, a read-only guard validates
the original sealed evidence and compares live resources with that snapshot.
Any missing, changed, or malformed snapshot or live identity blocks the
affected operation and preserves recovery evidence. The preserved baseline is
never a cleanup target. A hard interruption before the snapshot is written
leaves the new run unrecoverable automatically and requires separate review.

For the separately authorized read-only gate, invoke
`run_native_host_validation.sh --preflight-only`. It performs the native-host
and Docker metadata checks plus read-only firewall/network snapshots, then
exits before generating the test key, invoking Compose, or changing firewall
rules. Its temporary diagnostics are removed and completion is reported as
`native_host_preflight_only_complete`; this mode does not claim that the
disposable validation ran.

Host prerequisite for the full validation and `--preflight-only`: the
`br_netfilter` module must be loaded with
`net.bridge.bridge-nf-call-iptables=1`. Without it, same-bridge api-to-n8n
traffic is switched at layer 2 and never reaches host iptables or host
conntrack, so the owned `DOCKER-USER` policy cannot match it and the conntrack
proof cannot be observed. Docker Engine loads `br_netfilter` only when its own
configuration requires it, so a default daemon may leave it unloaded. The
wrapper only reads `/proc/sys/net/bridge/bridge-nf-call-iptables` and fails
closed with `bridge_netfilter_module_absent`, `bridge_netfilter_state_unreadable`
or `bridge_nf_call_iptables_disabled`; it never loads modules or writes
sysctls. Enabling it is a host-wide owner decision because it makes bridged
traffic on every Linux bridge traverse the host `FORWARD` chain. Recovery and
`--baseline-evidence-only` do not require it.

Normal-run firewall comparisons (each phase check and cleanup) normalize both
snapshots with `normalize-firewall-snapshot`, as recovery already does: only
the `# Generated`/`# Completed` timestamp comments and chain `[packets:bytes]`
counters are masked. Rule lines, chain names and chain policies are compared
exactly. A normalizer failure is reported as `firewall_comparison_error`, not
as drift.

Late attestation for a run blocked by `exact_resource_attestation_missing`
(for example a run that failed at `exact_resource_attestation_record` because
of the former `PROFILE_SERVICES` api/api-egress swap):
`run_native_host_validation.sh --attest-late-check RUN_ID` performs every check
and writes nothing; `--attest-late RUN_ID` then records the full-profile
attestation. Both run the recovery-mode identity preflight and never stop,
delete or change Docker resources or firewall rules. They refuse unless the run
is blocked for exactly that reason; its owned chain and jump are exactly the
5-rule policy with `DOCKER-USER` otherwise equal to the pre-run baseline; the
preserved baseline guard passes; the live inventory is exactly this run's
complete full topology (labels, names, attachments, pinned addresses, bridge
and subnet); every container and network was created between the
`compose_down_before_full` and `compose_full_up` checkpoints; and
`compose_full_up` is the last recorded lifecycle step. A root-only
`late-attestation.json` is written before the attestation and records
`validation_outcome: failed`; it is kept after recovery, and recovery prints
it as `RECOVERY_NOTE`. A completion receipt's `cleaned` status describes
cleanup only, never a validation pass. Teardown still requires a separate
`--recover RUN_ID`, which repeats its own checks.

For separately authorized candidate evidence capture, invoke
`run_native_host_validation.sh --baseline-evidence-only`. This mode performs
the same read-only host/Docker/firewall preflight, creates a fresh schema-2
run-state with a new generated run ID, starts only the baseline Compose
services `baseline-n8n` and `baseline-api-egress-probe`, verifies the exact
baseline project/network footprint, and records its resource attestation. It
exits before baseline traffic probes, firewall policy tests or installation,
full-profile startup, and network recreation. It prints
`cleanup_authorized=false`; once run-state initialization begins, failures and
catchable signals preserve the root-only state, diagnostics, test environment,
and any baseline resources already created. Success preserves the exact
baseline containers and `n8n_egress` network. The footprint is intentionally
persistent and requires a separate reviewed cleanup decision. This mode does not use
`compose down`, firewall cleanup, recovery, or automatic teardown. Existing
schema-1 evidence is left untouched; the mode always creates a fresh schema-2
run-state rather than converting legacy evidence.

The wrapper intentionally performs its initial direct-path and open-flow
baseline inside the disposable project before applying the host policy. The
later recreation is started only after the exact policy is verified. Do not
run this artifact in this runner or against a shared/production Engine. It
requires separate native-host review and a disposable host with no competing
firewall/network changes. No policy persists after successful cleanup.

The wrapper requires Docker Engine `29.1.3` as the proposed one-run R7 target;
this target explicitly supersedes the earlier R8 VM Engine pin for this
validation only. It does not install, upgrade, downgrade, or reconfigure Docker.
Before execution, the owner must independently run `docker compose version` on
the target native host and provide its complete output, exactly including the
`Docker Compose version` prefix, as `R7_VERIFIED_COMPOSE_VERSION`. There is no
default Compose pin: an absent value or any output mismatch stops before
firewall mutation. The Compose version observed in the containerized runner is
not evidence for the native host. Engine/Compose version changes require review.
It also requires the canonical local Docker socket to be
directly owned by a host-namespace `dockerd` process, then checks that the
inspected project bridge name resolves to a bridge interface in the host
namespace before policy installation.

For the separately authorized read-only gate, invoke
`run_native_host_validation.sh --preflight-only`. It performs the native-host
and Docker metadata checks plus read-only firewall/network snapshots, then
exits before generating the test key, invoking Compose, or changing firewall
rules. Its temporary diagnostics are removed and completion is reported as
`native_host_preflight_only_complete`; this mode does not claim that the
disposable validation ran.

## Coverage

- Direct `api-egress` to `n8n` reachability. This is expected to succeed because
  the test topology intentionally reproduces their shared egress network; the
  script reports this as a direct-path bypass.
- W1 and W2 gateway requests with valid, missing, malformed, duplicate, and
  wrong keys, plus credential-header rejection.
- Gateway header stripping and allowlisted upstream header names.
- Allowed narrow workflow, CRM, and follow-up API routes; denied broad,
  wrong-method, and query-string routes; header stripping at the broker.
- W2 broker access from a process running in the mock n8n container, attached
  to `n8n_egress` and not `api_egress`; the driver resets and verifies the
  single mock n8n capture to confirm the request traversed the gateway with
  only allowed headers. The repository W1 export targets the broker at
  `http://api:8080`.
- Fail-closed behavior while gateway-auth is stopped and successful recovery.
- A delayed mock W1 response to exercise the gateway's bounded timeout and
  post-timeout recovery.
- The native-host handoff adds baseline direct/open-flow checks, an exact
  `DOCKER-USER` policy and counter check for established and fresh api-egress
  traffic to n8n, a no-execution assertion, allowed broker/gateway and
  same-bridge control traffic, bridge recreation, and scoped rule/network
  cleanup. These checks remain unrun until native-host review and clearance.
- Root-only durable recovery metadata, atomic mutation checkpoints, guarded
  catchable-signal cleanup, and explicit recovery after untrappable interruption.
  Recovery has offline tests only and remains unrun on a native host.
- Root-only durable recovery metadata, atomic mutation checkpoints, guarded
  catchable-signal cleanup, and explicit recovery after untrappable interruption.
  Recovery has offline tests only and remains unrun on a native host.

The broker reply rule is restricted to conntrack reply direction and the
original n8n-to-api-egress TCP destination port 8080 tuple. The direct-flow
probe binds source port 8080 while connecting to n8n:5678. The baseline
conntrack proof matches only that exact tuple (`sport=8080 dport=5678`) and
requires `ESTABLISHED` and `[ASSURED]` on the same entry, so the earlier
health request's ASSURED `TIME_WAIT` entry cannot satisfy it. When a run
fails but cleanup succeeds, the root-only runtime diagnostics directory is
kept and reported as `DIAGNOSTICS_PRESERVED`. The policy check
requires a matching drop counter and no mock execution. Full IPv4 and IPv6
`iptables-save` snapshots cover all tables exposed by those tools before the
project lifecycle and after project teardown. Only the exact run-owned chain
and jump are normalized out, and altered or ambiguous owned rules fail closed.
This verifies residual iptables state after teardown; direct nftables changes,
other firewall managers, and transient changes removed during teardown are
outside this check.

The wrapper stores a root-only run directory below
`/var/lib/baia-n8n-r7/runs/`. Its mode-0600 manifest contains the run/project
identity, exact policy, backend/version pins, all-table baseline fingerprints,
test-env path/digest, hashes of mode-0600 sanitized pre-run container/network
inventories (IDs, names, Compose project/network labels, and bridge option only), and atomic
intent/completion checkpoints. These inventory files are retained as root-only
evidence after successful cleanup. Preflight refuses an existing run project,
any of its six expected network names, a generated bridge-name collision, or
an existing bridge option or host interface collision, or an unavailable/changed inventory. It repeats the full Docker inventory
comparison immediately before creating the baseline project. No container
environment values are queried. The separate
mode-0600 test environment is retained only while the project may exist and
is removed after verified cleanup. A sanitized mode-0600 completion receipt
remains.

Catchable INT/TERM/HUP signals enter guarded cleanup. SIGKILL, reboot, or power
loss leaves durable state for explicit operator recovery; the wrapper never
recovers automatically. To recover, use the run ID and state path emitted by
the failed run, verify the full `docker compose version` output on that same
native host, set `R7_VERIFIED_COMPOSE_VERSION` to that exact output, then run
`sudo env R7_VERIFIED_COMPOSE_VERSION='Docker Compose version …' tests/n8n_r7_compose/run_native_host_validation.sh --recover n8n-r7-host-<12-hex>`.
Recovery repeats root/native namespace, local daemon, backend, and version
checks, including the exact Docker context and local socket identity; validates
the manifest, environment digest, baseline hashes, project
and network labels, and exact present/absent policy prefix. Baseline startup
requires `n8n_egress`; full-profile startup requires exactly the six declared
project networks (`gateway_n8n`, `gateway_auth`, `gateway_client`,
`n8n_egress`, `api_egress`, and `w1_gateway`). Cleanup/recovery accepts any
subset of that phase's expected networks, including none after prior cleanup,
to handle an interrupted Compose create. Each present network is inspected for
its exact project/logical labels and all endpoints must belong to inspected
project containers. Unknown networks, label or endpoint mismatches, and
generated-name collisions stop recovery. It then performs only
scoped Compose cleanup and exact owned-rule removal. It stops and preserves
state on missing/corrupt files, altered rules, unexpected resources, or
baseline drift. Repeating recovery after verified completion is idempotent.
If cleanup preserves active recovery state, the wrapper prints the exact
shell-quoted `RECOVERY_COMMAND`, including the verified Compose version and
run ID; execute it only on the same reviewed native host and after inspecting
the failure context.
Never use `iptables-restore` or restore a whole saved table; snapshots are
comparison evidence only.

Compose cleanup is permitted only when the exact project container and network
IDs, names, services, labels, attachments, and endpoint identities match the
root-only attestation written after verified profile startup. The baseline
attestation contains only `baseline-n8n` and `baseline-api-egress-probe`; any
unexpected full-profile service or endpoint drift blocks `compose down`. The
probe addresses `baseline-n8n`, matching the baseline Compose service DNS name.
If profile startup is interrupted before its exact attestation is persisted,
or a partial `compose down` leaves inventory that does not match the recorded
attestation, `--recover` stops before Compose cleanup or policy removal and
preserves the manifest, environment, and snapshots. Inventory or attestation
drift has the same fail-closed behavior. These cases require manual,
owner-reviewed recovery using independently verified exact resource
identities; the harness does not attempt automatic or name-only cleanup.

Legacy run `n8n-r7-host-f945fd873062` has no supplied attested resource IDs and
must remain blocked. `--recover` reports
`legacy_exact_resource_attestation_missing` before Docker cleanup or firewall
changes; do not infer IDs from current names or labels. To unblock it, an
operator would need to independently supply and review exact container IDs,
names, services, network attachments, network IDs/names/labels, and endpoint
identities. No legacy attestation command or unsafe name-only fallback is
provided here.

The initial manifest and environment are staged in a private directory and
published together by an atomic directory rename before any Compose or
firewall mutation. A staging directory left by an interruption before publish
means the harness did not begin project/firewall mutations; do not pass that
staging ID to `--recover`. A changed or restarted Docker daemon has a different
socket identity and recovery stops for manual review.

## Safety status and limitations

The P1 Compose harness was previously run and reviewed. The native-host wrapper
and fixed-address bridge changes are preparation artifacts only; no native
host firewall policy was created by this implementation pass, and the wrapper
has not been executed here. Native host enforcement, exclusive gateway ingress
on the host, and protection from containers outside this proof project remain
unproven until the bounded native-host run is independently reviewed and
completed.

After independent review and explicit native-host runtime clearance, run only
on the disposable native host:

```sh
bash tests/n8n_r7_compose/run_native_host_validation.sh
```

Do not use this harness against the root BAIA Compose project or any live
resources. Proof D remains closed and unchanged.
