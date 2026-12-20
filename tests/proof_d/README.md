# Disposable proof D (N8N-005)

Isolated, disposable Docker Compose proof for the N8N-005 gateway mitigation:
an external authenticating gateway becomes the only ingress to n8n, compares
`X-LeadFlow-Workflow-Key` against a test-only key, strips credential-bearing
headers, allowlists upstream headers, path-scopes webhook ingress, and isolates
n8n from direct external/API reachability. All data is synthetic and all
secrets are ephemeral and generated at runtime.

The gateway and n8n share no Docker network. The gateway reaches n8n only
through an internal capture tap; W1 reaches the authenticated gateway through
the directional API egress broker. The tap keeps a bounded in-memory record of
only method, fixed webhook path, and lowercased header names. Its summary/reset
control listens on container loopback and the proof driver invokes it through
`docker compose exec`. The tap has no host port, mounts, writable root
filesystem, or elevated user.

**Authorization:** Task `N8N-005` in `PROGRESS.md`, supervisor order
`N8N-005-R2` (`CONTINUE`), disposable proof D only. No production files,
`.env`, volumes, containers, n8n, database, or HubSpot endpoints are touched.

## Files

- `compose.yaml` — disposable stack (`project: baia-proof-d`, explicit
  `baia-proof-d-*` container and network names, **no named volumes**, no host
  ports except `127.0.0.1:${PROOF_GATEWAY_PORT}`).
- `gateway/nginx.conf` — maintained `nginx:1.26.3-alpine` gateway:
  - exact routes only: `POST /webhook/leadflow-new-lead` and
    `POST /webhook/leadflow-crm-sync`
  - default-deny everything else, including `/webhook-test/`,
    `/webhook-waiting/`, `/rest/`, other `/webhook/`, query strings, and GET
  - `auth_request` to the sidecar (no secret in nginx config)
  - `proxy_pass_request_headers off` + explicit allowlist (`Host`,
    `Content-Type`, fixed `Accept`); never forwards the workflow key
  - strips Authorization/Cookie/Proxy-Authorization and rejects them at the
    edge; rejects comma-joined key values
  - `proxy_next_upstream off` and `proxy_next_upstream_tries 1`
  - proof-short `proxy_read_timeout 8s` for the timeout test; fails closed with
    nginx 502/504/500, never a direct unauthenticated fallback.
- `gateway/auth.py` — minimal stdlib sidecar (`python:3.12-slim`) performing:
  - exact constant-time `hmac.compare_digest` on the workflow key
  - raw-header scan rejecting duplicate header names (case-insensitive,
    including case-variant duplicates), comma/space-malformed values, and any
    Authorization/Cookie/Proxy-Authorization presence
  - fixed, value-free logging (no headers, query strings, or secrets).
- `api-egress/nginx.conf` — proof-only directional egress broker: n8n resolves
  `api` to this proxy via a network alias. It allows only the three internal
  API routes plus W1's exact W2 webhook POST to the gateway. Gateway has a
  separate network with the broker, not with n8n; its webhook upstream is the
  capture tap.
- `capture_tap/` — unprivileged, read-only-rootfs Python relay between gateway
  and n8n. It forwards each request once with bounded timeouts, stores no body
  or header values, and emits no request logs.
- `mock_hubspot/server.py` — TLS mock HubSpot using a runtime CA/cert with SAN
  `DNS:api.hubapi.com`; the API reaches it through a Docker network alias on an
  internal-only network. State lives in the ephemeral runtime directory; no
  header values or secrets are logged.
- `derive_workflows.py` — reads the checked-in workflow exports read-only and
  writes runtime-only derived copies.
- `proof_checks.py` — synthetic test matrix and boolean-only secret scans.
- `run_proof.sh` — runner and disposable cleanup.
- `RESULTS.md` — execution status for this Developer session.

## Prerequisites

- Docker Engine with Compose v2, `python3`, `openssl`.
- Pre-pull these trusted pinned images explicitly (the runner never pulls):
  ```sh
  docker pull postgres:16-alpine
  docker pull python:3.12-slim
  docker pull docker.n8n.io/n8nio/n8n:2.50.8
  docker pull nginx:1.26.3-alpine
  ```
  Tags match the production baseline where one exists (`postgres:16-alpine`,
  `python:3.12-slim`, `docker.n8n.io/n8nio/n8n:2.50.8`) and pin nginx to
  `1.26.3-alpine`. Digest pinning was not performed offline; pin digests in a
  networked environment before production use.

## Run

From the repository root:

```sh
bash tests/proof_d/run_proof.sh
```

The runner:

1. Refuses to run if any `baia-proof-d-*` containers already exist or a
   required image is missing.
2. Creates a mode-700 runtime directory `/tmp/opencode/baia-proof-d.XXXXXX`,
   generates random test-only keys/passwords and an ephemeral CA/server cert,
   and writes a mode-600 `proof.env` there. The repository `.env` is never
   read or passed to Compose.
3. Builds the API from the unchanged repository `Dockerfile` and starts the
   stack with `--pull never` and project `baia-proof-d`.
4. Imports proof-only n8n header credentials and derived workflow copies via
   n8n CLI, publishes W2 then W1, waits for active state.
5. Runs `proof_checks.py` (synthetic matrix + scans).
6. Cleans up using `docker compose down --remove-orphans`, then removes only
   leftover containers/networks whose names start with `baia-proof-d-`, then
   deletes the runtime directory. It never uses `down -v`.

`KEEP_PROOF_D=1 bash tests/proof_d/run_proof.sh` leaves the stack/runtime for
debugging; the runtime directory contains ephemeral test secrets and must be
removed afterwards.

Cleanup-only (verifies name prefix before removing anything):

```sh
bash tests/proof_d/run_proof.sh cleanup
```

## Derived workflow changes (runtime copies only; repository exports unchanged)

- Both webhook nodes: `authentication: headerAuth` -> `none`; no webhook
  credentials. The gateway is the authenticator.
- W1 `Queue Workflow 002 CRM Sync`: URL ->
  `http://api:8000/webhook/leadflow-crm-sync` through `api-egress`, then the
  authenticated gateway and capture tap.
- W1 `Fetch Workflow Routing Data`, `Record Idempotent Follow-up`, and
  `Queue Workflow 002 CRM Sync` bind the proof workflow-key n8n credential.
- W2 `Call FastAPI CRM Sync` binds the proof internal-key n8n credential.
- W1 `responseMode=responseNode` and W2 `responseMode=onReceived` are asserted
  and preserved.
- W2 `Wait Until FastAPI Retry Time` is unchanged. The retry test nudges only
  the disposable DB `next_retry_at` backward after the first failure so the
  resumed call cannot race a microsecond before the scheduled instant; the
  Wait node still wakes at the original timestamp.
- Production workflow exports contain no credential IDs and are not edited;
  n8n credential binding exists only in the disposable n8n database.

## Test matrix covered by `proof_checks.py`

- Negative auth: missing/wrong/case-variant/comma-joined/duplicate exact/
  duplicate case-variant/duplicate good+wrong/empty key; Authorization, Cookie,
  and Proxy-Authorization rejection. All expect 403 with zero n8n executions.
- Auth sidecar down: fail closed (5xx), zero executions; recovery after start.
- Path scoping: `/webhook-test/`, `/webhook-waiting/`, `/rest/*`, `/`, GET on
  webhook routes, query strings, unknown paths all 403 externally. Editor
  route reachability tested separately inside the unpublished n8n container.
- Header allowlist: a synthetic request containing the workflow key and
  forwarded/untrusted/injected headers is correlated to the tap's in-memory
  record. Checks require `Host`, `Content-Type`, and `Accept`, and reject the
  key, Authorization, Cookie, Proxy-Authorization, forwarded, untrusted, or
  other non-allowlisted names. Only booleans and counts are printed.
- Success: outbox -> gateway -> W1 -> API internal route -> gateway -> W2 ->
  API -> mock HubSpot, verifying mock contact properties and follow-up row;
  direct W1 call verifies synchronous response body/status; W2 async verified.
- W1 invalid event -> 400 expected body, no side effects.
- W1 API failure -> 502 `{status: retry, reason: upstream_failure}`, no side
  effects.
- W2 retryable mock failure -> API `retrying` -> Wait node resume -> second
  attempt `synced`, attempt count >= 2.
- W2 permanent mock auth failure -> API `auth_error`, no unbounded retries.
- Timeout: n8n paused -> gateway 504, zero upstream executions, single gateway
  access-log entry; n8n stopped -> 502/503/504 fail closed with no retry
  execution.
- Gateway + auth sidecar restart recovery; n8n restart recovery including full
  outbox-to-mock-HubSpot flow.
- Secret persistence: every raw serialized `execution_data` row plus
  `execution_entity`/`workflow_entity`/`credentials_entity` rows and
  n8n/api/gateway/gateway-auth/capture-tap/mock-hubspot/postgres logs scanned
  for all test keys with non-disclosing boolean counts. Captured names are
  checked at the tap, before requests reach n8n.
- Isolation: compose config valid, exact expected containers, no proof volumes,
  internal networks, n8n and tap unpublished, tap has no mounts and runs
  unprivileged, gateway loopback-only, no shared gateway/n8n network, restart
  policies, API cannot resolve n8n, and n8n resolves `api` through the egress
  alias.

Output is boolean/count-only: no keys, raw logs, raw execution rows, or
response bodies are printed.

## Known proof constraints / Medium 3 notes

- nginx never contains the workflow key. The comparison value lives only in
  the auth sidecar's container environment (`PROOF_WORKFLOW_KEY` from the
  mode-600 runtime env file), not in args, logs, or rendered nginx config.
  Any local Docker-root user can inspect container env; production should
  protect the secret source (secret mount/manager or equivalent).
- Duplicate/case-variant header handling depends on nginx's forwarding of raw
  duplicates to `auth_request`; nginx also rejects comma-joined values before
  the sidecar. This must be confirmed by actually running the harness.
- The auth sidecar is small stdlib code rather than a maintained auth product;
  nginx itself is a maintained pinned image.
- The gateway timeout is intentionally short (8s) for the proof; production
  timeouts need sizing.
- The `api-egress` directional broker is proof-only and not an approved
  production change.
