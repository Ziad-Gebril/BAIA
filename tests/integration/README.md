# Isolated LeadFlow lifecycle integration tests

These tests use real PostgreSQL with the repository migrations and never use the
normal BAIA Compose project, its persistent volumes, `.env`, or application
credentials. The test-only Compose project starts a disposable PostgreSQL 16
container and a test runner on an **internal Docker network**. It publishes no
ports, mounts no database volume, and has no n8n service. The test runner cannot
reach external networks while the tests execute.

The test database is named `leadflow_test` and has a dedicated test-only role.
`support.py` fails closed unless the configured host, port, database, role,
test-only password, and PostgreSQL `cluster_name` all match the test container.
It applies every SQL migration and confirms all migration versions are present
before tests or data cleanup. Cleanup truncates only `leads` and dependent test
data after rechecking that identity.

## Run

From the repository root:

```sh
docker compose --env-file /dev/null \
  --project-name baia-integration-test \
  --file tests/integration/compose.yaml \
  run --build --rm integration
```

After the suite, remove the disposable test containers and network:

```sh
docker compose --env-file /dev/null \
  --project-name baia-integration-test \
  --file tests/integration/compose.yaml \
  down --remove-orphans
```

There is no named or bind-mounted database volume. Removing the test PostgreSQL
container removes its data. Do not substitute the normal `compose.yaml` or point
the test runner at a developer database.

## External boundaries and coverage

- The OpenAI adapter is mocked with deterministic structured output; the real
  classification policy, intake route, and PostgreSQL persistence run.
- The dispatcher HTTP call is intercepted. `SimulatedN8n` checks the workflow
  authentication header and payload, then simulates the internal API calls made
  by Workflow 001 and Workflow 002. No n8n process or live workflow runs.
- HubSpot calls use a scripted in-memory HTTP transport. No HubSpot network
  transport is constructed or contacted.
- Retry times are moved into the past with SQL against the identity-checked test
  database. Tests do not sleep or wait for backoff intervals.
- Dashboard and analytics routes read the real test database; staff sessions
  are synthetic and supplied by the existing ASGI test helper.

The tests cover a successful eligible lead lifecycle, a failed n8n delivery
followed by outbox recovery, and a retryable HubSpot failure followed by CRM
recovery. n8n export tests remain the static workflow-contract check; these tests
do not verify n8n's runtime engine or live credential assignments.
