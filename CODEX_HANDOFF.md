# BAIA / LeadFlow AI — Codex Handoff

This document is an onboarding reference for a new developer or Codex session. It describes the repository and native development host as inspected on **2026-12-11**. It does not establish live external service or workflow state. No `.env` values or runtime credentials belong in this file.

## 1. Product purpose and current scope

BAIA is the repository and project name. Its current product application is **LeadFlow AI**, an HVAC lead intake and routing service. It accepts lead submissions through FastAPI, validates and stores them in PostgreSQL, optionally classifies the message with a selected AI provider, and uses n8n for post-intake processing. A separate CRM sync service can create or update HubSpot contacts for leads that pass a conservative server-side eligibility gate.

The database is the source of truth for leads, classifications, workflow delivery, follow-up records, CRM sync state, dashboard users, and sessions. n8n orchestrates workflow steps; it does not own a duplicate lead database. Workflow 001 notifications are mock-only. HubSpot is the only external CRM integration present in application code. A local React dashboard gives staff operational visibility; it does not initiate CRM or workflow actions.

The intended customer model is **one isolated BAIA/LeadFlow installation per customer**: each deployment has its own Compose stack, PostgreSQL data, n8n state, credentials, and dashboard accounts. This is not a multi-tenant shared service. There are no tenant IDs or cross-installation account model, and no automated customer provisioning/control plane is present. Keep customer deployments and their secrets/data isolated operationally.

## 2. Architecture and communication

```text
Lead submitter / staff operator
  │ POST /leads
  ▼
FastAPI ─────────────── PostgreSQL (leadflow database)
  │                       ├─ leads + original JSONB snapshot
  │                       ├─ lead_classifications
  │                       ├─ workflow_event_outbox
  │                       ├─ lead_follow_up_actions
  │                       └─ lead_crm_sync_state
  │
  ├─ selected AI adapter (OpenAI or Groq; message only)
  ├─ background outbox dispatcher ── POST lead-created event ──► n8n Workflow 001
  │                                                              │
  │                         GET lead / POST follow-up ◄───────────┘
  │
  └─ authenticated internal CRM endpoint ◄── n8n Workflow 002
          │
          └─ HubSpot Contacts API (TLS, Bearer service key)

n8n ───────────────────────────── PostgreSQL (separate n8n database)
Staff browser ── React/Vite dashboard ── session-authenticated FastAPI dashboard APIs
```

Docker Compose provides four services: `dashboard`, `api`, `db`, and `n8n`. They share a private Compose bridge network. PostgreSQL is not published to the host. The API and n8n connect to different databases in the same PostgreSQL server. Dashboard, API, and n8n host ports bind to loopback by default. PostgreSQL and n8n data use named persistent volumes; dashboard `node_modules` also uses a named volume. Do not remove persistent volumes as part of routine development. The Compose n8n image is `docker.n8n.io/n8nio/n8n:2.50.8` (exact tag); PostgreSQL uses the mutable `postgres:16-alpine` tag; dashboard development uses `node:22-alpine`.

The API starts after PostgreSQL passes its health check. FastAPI applies pending SQL migrations during lifespan startup, then starts a background worker that claims and dispatches outbox events. The worker logs a safe error code on failed webhook delivery and schedules a bounded exponential retry. The readiness endpoint also checks database connectivity.

## 3. Repository map

| Path | Responsibility |
|---|---|
| `app/leadflow/main.py` | FastAPI app, startup settings validation and migrations, outbox worker lifecycle, request protections, `/health`. |
| `app/leadflow/api/` | Public lead routes, staff auth, read-only dashboard/analytics, internal workflow and CRM routes, request/response schemas and auth dependencies. |
| `app/leadflow/services/` | Intake protections, intake, classification policy, dashboard auth, CRM eligibility/synchronization, outbox dispatch. |
| `app/leadflow/integrations/` | OpenAI-compatible AI adapters and the small HubSpot Contacts API client. |
| `app/leadflow/db/` | PostgreSQL connection, migrations, lead, workflow, and CRM persistence. |
| `migrations/` | Ordered SQL migration files named with three-digit sequence prefixes. |
| `docker/postgres/init/01-create-n8n-db.sh` | First-volume PostgreSQL initialization for the limited LeadFlow and n8n roles/databases. This script only runs during initial PostgreSQL data-directory creation. |
| `workflows/n8n/` | Importable n8n JSON exports for Workflow 001 and Workflow 002. Exports currently declare `active: false`; that is not proof of the live instance activation state. |
| `frontend/` | React 19 / TypeScript / Vite local dashboard, auth screens, analytics, and Vitest tests. |
| `tests/` | Python `unittest` tests using mocks/fakes for provider, API, auth, dashboard, analytics, CRM, and workflow-export behavior. |
| `Dockerfile` | Python 3.12 slim image for the API; installs the project from `pyproject.toml`. |
| `compose.yaml` | Local dashboard, API, PostgreSQL, and n8n services, private network, health checks, volumes, and environment wiring. |
| `pyproject.toml` | Python package metadata and runtime dependencies. |
| `Makefile` | Thin shortcuts for Compose lifecycle, status, and logs. |
| `README.md` | Current setup and feature notes for dashboard/auth, intake, workflows, and operations. Consult source if documentation conflicts. |
| `.env.example` | Placeholder-only template. Copy to ignored `.env` and replace required placeholders locally. Never copy actual values into docs, logs, workflow exports, or source. |
| `.gitignore` | Ignores `.env`, Python artifacts/virtual environments, local database files and `.n8n` data. |

There are no tracked files currently visible under `docs/`; the primary written project guides are `README.md` and this handoff.

### Technology and responsibilities

- **API:** Python package supports 3.11+ (container uses Python 3.12), FastAPI, Pydantic, Uvicorn, psycopg 3, email-validator, OpenAI SDK, and argon2-cffi. It owns validation, business policy, persistence, dashboard APIs, and internal workflow/CRM endpoints.
- **Dashboard:** React 19, TypeScript, Vite. Compose runs the development server in `node:22-alpine`; it reads the dashboard/analytics APIs. It does not perform CRM or workflow actions.
- **Database:** PostgreSQL 16 image; each installation has separate `leadflow` and `n8n` databases and limited roles on the same server. The API applies its SQL migrations at startup.
- **Automation:** n8n image `docker.n8n.io/n8nio/n8n:2.50.8`, configured with its own database. Repository exports do not establish live instance activation or credential state.
- **External services:** OpenAI or Groq for explicitly selected message classification; HubSpot Contacts API for eligible lead sync. No other CRM or real email/SMS provider is implemented.
- **Tests/development:** Python standard-library `unittest`; frontend uses Vitest. Compose and the Makefile are the documented local lifecycle tools.

The native Ubuntu host inspected on 2026-12-11 reports kernel `7.0.0-48-generic`, x86_64, Python 3.14.4, Docker 29.1.3, and Docker Compose 2.40.3. These are host observations, not project pins; API packaging supports Python 3.11+ and the Dockerfile uses Python 3.12. Docker daemon access was denied in this session, so running services and named-volume contents could not be checked.

## 4. API and business behavior

### Public lead endpoints

- `POST /leads`: validates the submitted lead, normalizes the email for persistence/deduplication, classifies the optional message, then atomically stores lead, original submission snapshot, classification, outbox event, and initial CRM sync state. Returns HTTP 201. Duplicate normalized email returns 409; invalid input returns 422; unavailable database returns 503.
- `GET /leads/{lead_id}`: returns the lead and separate stored classification.
- `POST /leads/{lead_id}/follow-ups`: records an idempotent mock follow-up for Workflow 001. The API checks the stored human-review flag and rejects a mismatched route. A repeat action for the same workflow key returns the existing action.
- `GET /leads/{lead_id}/workflow-delivery`: returns outbox delivery state and safe error code.
- `GET /health`: returns success only when PostgreSQL can be reached; otherwise returns HTTP 503.

`LeadCreate` rejects extra fields, requires `full_name` and `email`, limits field lengths, checks email validity, and retains the submitted spelling/spacing in the original submission snapshot. The stored `leads.email` uses a stripped, lowercase normalized value. Optional company, phone, and message are not sent to AI.

### Internal CRM endpoints

- `POST /internal/leads/{lead_id}/crm-sync`: requires `X-LeadFlow-Internal-Key`; reuses the sync service and returns safe state fields.
- `GET /internal/leads/{lead_id}/crm-sync`: requires the same key and returns persisted CRM state without contacting HubSpot.

The key is read from `LEADFLOW_INTERNAL_API_KEY`, checked with `hmac.compare_digest`, and fails closed: unset server configuration yields 503, invalid/missing caller key yields 401. The key is not returned or logged.

## 5. Dashboard and staff authentication

The local React dashboard (`frontend/`) provides paged/filterable lead views and detail, operational overview, and analytics (lead trends and current CRM performance), with light/dark themes and polling. It obtains all data through FastAPI; `/dashboard/*` and `/analytics/*` are read-only. Attempt counts/timestamps are only available where stored; no per-attempt history is inferred. The dashboard has no tenant selector because each installation serves one customer.

`migrations/011_create_dashboard_auth.sql` adds installation-local `dashboard_users`, `dashboard_sessions`, and `dashboard_login_limits`; it adds no tenant IDs. Roles are `admin` and `staff`. Passwords are Argon2id hashes, with a 14-character minimum, complexity checks and common-password/email-content rejection. Session cookie tokens are opaque random values; only SHA-256 hashes are stored. Cookies are HttpOnly and SameSite=Lax by default, Secure in production. Cookie-authenticated changes require a session-bound CSRF token and exact Origin validation. Defaults are 30-minute idle and 12-hour absolute expiry; dashboard polling does not extend idle expiry. Failed login limits are persisted as keyed buckets.

`APP_ENV`, `AUTH_COOKIE_SECURE`, `AUTH_ALLOWED_ORIGIN`, `AUTH_RATE_LIMIT_KEY`, and the dedicated workflow key are required explicit settings. Production additionally requires HTTPS origin, Secure cookies, trusted proxy CIDRs, and a distinct internal CRM key; configuration validation runs before migrations. The API trusts forwarded client addresses only behind explicitly configured proxy CIDRs. Compose currently publishes the dashboard/API only on loopback and has no reverse proxy configured.

Bootstrap the first administrator after the API has applied migration 011, from an interactive terminal:

```sh
docker compose exec api python -m leadflow.cli bootstrap-admin
```

The command checks that no administrator exists, prompts for the email/display name and hidden password confirmation, applies password policy, and creates the account. There is no default password or public registration. Administrators can create staff accounts with temporary passwords, disable staff, and reset staff passwords in the dashboard; staff must change temporary passwords at first sign-in. A privileged operator can use `docker compose exec api python -m leadflow.cli reset-admin-password`; it prompts interactively and revokes existing sessions. Never put account credentials in this handoff.

Public `POST /leads` and `GET /health` remain unauthenticated. Dashboard and analytics routes require a staff session. Lead read/follow-up routes accept either a staff session or the separate workflow credential. Internal CRM endpoints independently require the internal CRM key.

## 6. Lead classification and AI providers

`app/leadflow/integrations/openai_classifier.py` defines the strict Pydantic `OpenAIClassification` model. Allowed values:

- `lead_type`: `repair`, `installation`, `replacement`, `maintenance`, `quote`, `other`, `unknown`.
- `urgency`: `low`, `medium`, `high`, `unknown`.
- `intent`: `service_request`, `quote_request`, `product_inquiry`, `complaint`, `information_request`, `other`, `unknown`.
- `summary`: string.
- `requires_human_review`: boolean.
- `confidence`: numeric 0 through 1.

The prompt treats the message as untrusted, tells the model to ignore instructions inside it, use only stated facts, avoid invented prices/quotes/availability/appointments/timelines, use unknown for insufficient support, and require review for ambiguity. Only the customer message is sent to the selected provider. Application-side Pydantic and classification policy remain authoritative even with provider structured output.

`AI_PROVIDER` selects `openai` (default) or `groq`. There is no automatic failover. OpenAI uses the Responses API with Pydantic parsing, `OPENAI_MODEL` defaulting to `gpt-6-luna`. Groq uses the installed OpenAI SDK configured with Groq's OpenAI-compatible base URL, Chat Completions, `response_format` JSON Schema strict mode, and `GROQ_MODEL` defaulting to `openai/gpt-oss-20b`. The Groq model is checked against a hardcoded set of models documented in the adapter as strict-JSON supported. JSON is parsed and Pydantic-validated again locally. Missing key, timeout/API error, malformed JSON, invalid category, unsupported provider/model, or other handled validation failure routes intake to a safe unknown/fallback classification; intake itself is designed to continue.

Classification policy sets `requires_human_review` if the model requested it, confidence is below `0.7`, lead type is `unknown`, urgency is `high` or `unknown`, or intent is `other` or `unknown`. High urgency therefore always requires human review. The numeric confidence is model-estimated, not calibrated.

## 7. HubSpot sync design

`app/leadflow/integrations/hubspot.py` is a small standard-library HTTPS client, not a HubSpot SDK. It pins API version `2026-09`, uses Bearer auth and separate connect/read timeouts, and does not return raw remote response bodies in errors. It supports lookup by email (`idProperty=email`), contact create, and contact patch/update. It maps normalized email, first name, remaining name words as last name, phone, and company. Empty optional values are omitted; the client/service only sends non-empty LeadFlow values so it does not clear populated CRM fields. It does not create company records.

`app/leadflow/services/hubspot_sync.py` accepts a LeadFlow UUID and rechecks persisted classification eligibility while holding a `FOR UPDATE` lock on the CRM state row. It updates an already stored HubSpot ID first; otherwise it looks up by email and updates a match or creates one. Create conflict is reconciled through another email lookup. This handles simultaneous attempts and the case where HubSpot created a contact but the response/local commit was lost.

Automatic CRM sync is eligible only when all are true: human review is false, confidence is at least 0.7, lead type is a supported known value other than `unknown`, and urgency is `low` or `medium`. Missing or malformed classification is held. Held leads never contact HubSpot, and retries do not promote them automatically. The separate CRM state records eligibility and later outcomes.

Safe statuses are `eligible`, `held_for_review`, `synced`, `retrying`, `auth_error`, `failed_permanent`, and `retry_exhausted`. Retryable network/timeouts, 429, and server errors use exponential backoff (base 30 seconds, capped exponential component 3600 seconds), honor a larger Retry-After, and stop at eight attempts. Authentication/configuration failures and invalid requests are terminal. Error codes are constrained to lowercase safe identifiers; raw response body and credentials are not persisted in this status.

## 8. PostgreSQL schema and migration history

The API applies files from `migrations/` in lexical filename order. `schema_migrations` records each filename; already recorded files are skipped. Each migration runs within the psycopg connection context/transaction. Do not edit an already applied migration; add the next numbered migration. Review the SQL against both a fresh schema and an upgrade path using an isolated database before deploying. Startup migration logic has no explicit advisory lock, so the intended Compose topology is one API instance during startup migrations.

| Migration | Effect |
|---|---|
| `001_create_leads.sql` | `leads`: UUID primary key, name/email, optional company/phone, timestamp, basic checks, raw email unique constraint. |
| `002_unique_normalized_email.sql` | Unique index on `lower(email)` for case-insensitive duplicate prevention. |
| `003_add_lead_message.sql` | Adds optional customer message. |
| `004_preserve_original_submission.sql` | Adds JSONB snapshot, backfills existing records from lead fields, makes it non-null. |
| `005_create_lead_classifications.sql` | Separate per-lead classification table with FK/PK, urgency/intent/confidence checks, source and model. |
| `006_constrain_lead_type.sql` | Normalizes recognized legacy HVAC labels and maps unsupported labels to `unknown` with review before applying taxonomy check. |
| `007_workflow_events_and_followups.sql` | Durable `workflow_event_outbox` with unique `(lead_id,event_type)` and pending index; `lead_follow_up_actions` with unique `(lead_id,workflow_key)`, mock-only and route constraints. |
| `008_create_lead_crm_sync_state.sql` | One `lead_crm_sync_state` row per lead via PK/FK, eligibility state, optional HubSpot ID, attempts/times/safe error, timestamps; backfills existing leads conservatively. |
| `009_expand_crm_sync_statuses.sql` | Adds synced/retry/error/terminal statuses to CRM status check. |
| `010_allow_groq_classification_source.sql` | Extends classification source check from OpenAI/fallback to OpenAI/Groq/fallback. |
| `011_create_dashboard_auth.sql` | Adds installation-local dashboard users, opaque server-managed sessions, and keyed login-throttle buckets. No tenant IDs. |

Important tables:

- `leads`: original business/contact fields, normalized stored email, immutable-at-intake `original_submission` JSONB snapshot.
- `lead_classifications`: classification is stored separately; FK cascades when a lead is intentionally deleted.
- `workflow_event_outbox`: event payload currently contains event ID/type and lead UUID; leased with `SKIP LOCKED`, retry delay, delivery status.
- `lead_follow_up_actions`: one action per lead/workflow key; mock notification labels `normal` or `human_review`, statuses `queued` or `pending_human_review`.
- `lead_crm_sync_state`: one row per lead; sync status, HubSpot contact ID, attempt count and timestamps, constrained safe error code.
- `dashboard_users`: installation-local admin/staff accounts, password hashes, active and forced-password-change flags, timestamps.
- `dashboard_sessions`: hashes of opaque session tokens, expiry/idle tracking and revocation state.
- `dashboard_login_limits`: keyed failed-login counters and temporary blocks; raw emails/IP addresses are not stored in the bucket key.
- `schema_migrations`: applied migration filenames and timestamps.

Do not run broad DELETE/TRUNCATE, `docker compose down -v`, or database resets against a working developer database. A fresh PostgreSQL init script only runs against an empty data directory; it is not a migration mechanism for an existing volume.

## 9. n8n workflows

### Workflow 001 — New Lead Processing

Export: `workflows/n8n/workflow_001_new_lead_processing.json`.

- Trigger: POST webhook path `leadflow-new-lead`, protected by n8n Header Auth; response is handled by response nodes.
- Validates event structure, fetches narrow lead-routing data from FastAPI by UUID, validates returned classification fields, and routes based on the stored `requires_human_review`.
- Both paths run mock-only notification nodes and call the FastAPI follow-up endpoint. The API enforces route consistency and unique workflow key.
- A normal `queued` follow-up proceeds to Workflow 002's webhook. Human-review follow-up does not. Workflow 001 preserves the normal response payload; failure paths return retryable status or explicitly fail execution so outbox delivery can retry.
- The outbox is the durable source for webhook delivery/retry, not n8n's in-memory execution alone.

### Workflow 002 — HubSpot CRM Synchronization

Export: `workflows/n8n/workflow_002_hubspot_crm_synchronization.json`.

- Trigger: POST webhook path `leadflow-crm-sync`, protected by n8n Header Auth and responding immediately.
- Validates that the event contains a UUID; does not accept/retain lead contact details as its source of truth.
- Calls the authenticated FastAPI POST CRM-sync route using `X-LeadFlow-Internal-Key` through an n8n HTTP Header Auth credential reference. No key is in the JSON export. The API does all eligibility, HubSpot calls, retries, and persistence.
- Normalizes safe result states: synced, held, retrying, auth/permanent failure, retry exhaustion. Retry waits for persisted API retry time, loops to the API, and is bounded by the API's eight attempt count. HTTP request node retries are bounded. Failures are made visible in n8n executions.

The export tests verify no credential object/secret in either workflow JSON, workflow connections point to defined nodes, the W1→W2 call occurs after normal queued follow-up, the webhooks require Header Auth with unchanged paths, and the paths/status loops are wired. An export with `active: false` does not guarantee a live n8n workflow is inactive; inspect a target instance read-only before changing it. Never update/replace a live workflow without backup, reviewed diff, approval, and a plan to preserve its webhook path and activation state.

### Webhook authentication status and live rollout

The API outbox dispatcher in `app/leadflow/services/workflow_dispatch.py` obtains `load_auth_settings().workflow_api_key` and sends it in the `X-LeadFlow-Workflow-Key` header to Workflow 001. The Workflow 001 and Workflow 002 webhook nodes require Header Auth. Workflow 001's `Queue Workflow 002 CRM Sync` HTTP Request node also uses generic HTTP Header Auth. Both webhook paths remain unchanged. The same dedicated workflow-key Header Auth credential can be assigned to both webhook triggers and the W1→W2 request. Workflow exports intentionally omit credential values and bindings; select the credential in n8n's encrypted credential store.

These are repository changes only. Live n8n workflows and credentials have not been changed, activated, or executed. Before rollout, back up the current live workflows and record activation state and credential assignments. Create or reuse an HTTP Header Auth credential with header name `X-LeadFlow-Workflow-Key`, enter the existing workflow key directly in the n8n credential UI, then assign it to both webhook triggers and Workflow 001's `Queue Workflow 002 CRM Sync` node. Keep credential values out of node parameters and exports. Deploy the API dispatcher change before requiring Header Auth on Workflow 001; configure Workflow 001's outbound credential before enabling Header Auth on Workflow 002. Edit existing workflows in place and preserve paths, behavior, and activation state. Verify with an isolated/synthetic check before any approved live execution.

Manual setup on a new n8n instance: import the JSON exports; create an encrypted HTTP Header Auth credential with header name `X-LeadFlow-Workflow-Key` and assign it to Workflow 001's webhook, its FastAPI routing/follow-up requests, its Workflow 002 request, and Workflow 002's webhook. Create a separate credential with header name `X-LeadFlow-Internal-Key` and assign it only to Workflow 002's FastAPI request node. Keep both key values out of workflow parameters, Code nodes, exports, and execution payloads. Save and validate configuration with synthetic data in a controlled environment before activation. Activate Workflow 002 before Workflow 001 calls it. Compose does not pass either key as an n8n environment variable.

## 10. Environment variables

The `.env.example` file contains placeholders, not values. Compose injects environment values into containers; never print `docker compose config` output, process environments, or `.env` contents in shared logs/reports.

| Variable | Purpose / consumer |
|---|---|
| `POSTGRES_ADMIN_PASSWORD` | Required Compose bootstrap password for PostgreSQL superuser. Not used for application queries. |
| `LEADFLOW_DB_USER` | LeadFlow PostgreSQL role; Compose/init script; defaults to `leadflow`. |
| `LEADFLOW_DB_PASSWORD` | Required limited LeadFlow DB role password; API and PostgreSQL init. |
| `N8N_DB_USER` | n8n PostgreSQL role; Compose/init script; defaults to `n8n`. |
| `N8N_DB_PASSWORD` | Required limited n8n DB role password; n8n and PostgreSQL init. |
| `N8N_ENCRYPTION_KEY` | Required stable key for encrypting n8n stored credentials; only n8n. Preserve across restarts/backups. |
| `AI_PROVIDER` | API classifier choice `openai` or `groq`; defaults to `openai`. |
| `OPENAI_API_KEY` | OpenAI credential, passed only to FastAPI; optional if provider is not OpenAI. |
| `OPENAI_MODEL` | OpenAI model setting, FastAPI; defaults `gpt-6-luna`. |
| `GROQ_API_KEY` | Groq credential, passed only to FastAPI; optional if provider is not Groq. |
| `GROQ_MODEL` | Groq model, FastAPI; defaults `openai/gpt-oss-20b`. Must be in the adapter's strict JSON Schema supported list. |
| `HUBSPOT_SERVICE_KEY` | HubSpot Bearer credential, passed only to FastAPI. |
| `LEADFLOW_INTERNAL_API_KEY` | Separate key FastAPI checks for internal CRM routes. Configure the matching value in n8n's encrypted credential store manually; Compose does not pass it to n8n. |
| `LEADFLOW_WORKFLOW_API_KEY` | Dedicated workflow credential read by FastAPI and sent to Workflow 001 as `X-LeadFlow-Workflow-Key`; matching value is stored in n8n's encrypted credential store, not passed as an n8n container environment variable. |
| `APP_ENV`, `AUTH_COOKIE_SECURE`, `AUTH_COOKIE_SAMESITE`, `AUTH_ALLOWED_ORIGIN`, `TRUSTED_PROXY_CIDRS` | Explicit dashboard/API security mode, cookie policy, exact browser origin and trusted proxy networks. Production requires secure cookies, HTTPS origin and configured proxy CIDRs. |
| `SESSION_IDLE_SECONDS`, `SESSION_ABSOLUTE_SECONDS`, `AUTH_RATE_LIMIT_KEY` | Staff session lifetimes and key used for login throttling buckets. |
| `DASHBOARD_PORT` | Host loopback port for the React/Vite dashboard; defaults 5173. |
| `N8N_NEW_LEAD_WEBHOOK_URL` | Internal webhook URL used by FastAPI outbox dispatcher; defaults to the Compose n8n webhook route. |
| `API_PORT` | Host loopback port for API; defaults 8000. |
| `N8N_PORT` | Host loopback port for n8n editor/webhook; defaults 5678. |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | API-internal PostgreSQL connection values set in Compose (`db`, 5432, `leadflow`, limited role/password). Not expected in `.env`. |
| n8n `DB_TYPE`, `DB_POSTGRESDB_*`, `N8N_HOST`, `N8N_PORT`, `N8N_PROTOCOL`, `N8N_EDITOR_BASE_URL`, `WEBHOOK_URL`, `GENERIC_TIMEZONE`, `TZ`, `N8N_ENFORCE_SETTINGS_FILE_PERMISSIONS` | n8n configuration defined directly in Compose. Database secrets are interpolated from `.env`. |
| `N8N_API_KEY` | Placeholder exists in `.env.example` for optional local n8n public API administration. Not referenced by application code or Compose. If used by a local script, keep it local and do not send it to workflows. |

`DB_PORT` inside the API container is fixed by Compose to 5432; host PostgreSQL port publishing is intentionally absent. AI and CRM keys are never passed to n8n.

## 11. Fresh-machine setup and operations

Prerequisites in the README: Ubuntu or compatible host, Git, Docker Engine, Docker Compose plugin, and a modest single VM (README targets at least 8 GB RAM). The API image uses Python 3.12; package metadata requires Python 3.11 or newer for local development.

1. Clone the repository and enter its root on an Ubuntu-compatible host with Docker Engine and Compose plugin.
2. Create `.env` from the template: `cp .env.example .env`.
3. Replace required placeholders with distinct strong values for the PostgreSQL admin and limited roles, n8n encryption key, authentication rate-limit key, workflow key and internal CRM key. Add provider/HubSpot credentials only when those integrations are intended. Never reuse the PostgreSQL admin password as an application role password. Keep `.env` local and ignored.
4. Validate Compose without printing its resolved configuration: `docker compose config -q`.
5. Start/build: `make up` or `docker compose up -d --build`.
6. Check containers: `make status` or `docker compose ps`.
7. Check API health: `curl --fail http://127.0.0.1:8000/health` (adjust host port if changed). Confirm n8n health from Compose status and open its local editor only on the host.
8. Logs: `make logs` or `docker compose logs -f api n8n db`. Logs can contain operational context; do not share raw environment/config output.
9. Stop while preserving data: `make down` or `docker compose down`.
10. Restart all services using Makefile: `make restart` (this runs down then up, rebuilding). To recreate only API after a source/config change: `docker compose up -d --build --no-deps api` when PostgreSQL is already healthy. To rebuild only dashboard, use `docker compose up -d --build --no-deps dashboard`.

Never use `docker compose down -v` for routine stops; it deletes named database and n8n data volumes. Back up both PostgreSQL and n8n encryption key/config before migrations or n8n credential changes. API migrations are applied automatically at startup, so a new API start can mutate database schema; review unapplied migrations first.

## 12. Makefile and tests

Makefile commands (all use `docker compose`):

- `make up`: build and start services in the background.
- `make down`: stop/remove containers while preserving volumes.
- `make restart`: `down` followed by `up`; rebuilds on startup. This is broader than an API-only restart.
- `make status`: display Compose service status/health.
- `make logs`: follow all service logs.
- `docker compose logs --tail=200 api dashboard n8n db`: inspect recent service logs without following indefinitely; review before sharing because operational errors may contain sensitive context.
- `docker compose exec api python -m leadflow.cli bootstrap-admin`: create the first administrator interactively after migration 011.
- `docker compose exec api python -m leadflow.cli reset-admin-password`: interactively reset the administrator password and revoke sessions.
- `docker compose config -q`: validate Compose without printing resolved configuration or interpolated secrets.

Native development commands (run from the repository root; use an isolated Python environment):

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
PYTHONPATH=app python -m unittest discover -s tests -v
cd frontend && npm ci && npm test && npm run build
```

The Compose dashboard service runs `npm ci` and the Vite development server on port 5173. The native frontend commands install only from the checked-in lockfile. Do not use real customer records or provider/HubSpot calls in routine tests; use the mocks/fakes in the suite.

Tests use Python's standard `unittest`, not pytest. With a suitable Python installation, use an isolated virtual environment rather than system Python:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
PYTHONPATH=app python -m unittest discover -s tests -v
```

Most tests use mocked HTTP transports, fake DB connections, or static workflow-export inspection and do not need live services. Do not run tests with real provider calls or real customer records. No test-specific dependencies are declared separately in `pyproject.toml`.

### Validation status

Earlier validation (2026-12-09) recorded source/test compilation, `docker compose config -q`, and `git diff --check` passing; full-suite discovery failed due unavailable dependencies/imports. For the n8n webhook-auth change, all 9 tests in `test_workflow_002_export.py` passed. All 3 tests in `test_workflow_dispatch.py` passed when run with mocked settings/database imports because this host lacks `psycopg` and `fastapi`; normal discovery of workflow tests fails importing those missing packages. Python syntax compilation of the dispatcher and its tests passed. These focused results do not constitute a full test-suite pass. Re-run the backend suite in the provisioned project environment before deployment. Subsequent observed native Ubuntu deployment history confirms manual migration/restoration completed, all four Compose services started, the API and dashboard were accessible, a new administrator was bootstrapped, and dashboard login succeeded. This operational verification does not establish a passing automated test suite.

### PostgreSQL and n8n backup/restore status

Manual migration and restoration on native Ubuntu are **completed**. The PostgreSQL `leadflow` backup and PostgreSQL `n8n` backup were restored successfully; the `baia_n8n_data` persistent volume was restored from its archive; PostgreSQL schemas and tables were verified after restoration. All four Compose services started successfully, the API and dashboard were accessible, a new administrator was created with the interactive bootstrap command, and dashboard login succeeded. These are observed outcomes, not claims that restoration commands or backups are tracked in this repository.

Future backup operations still need a documented, repeatable procedure covering PostgreSQL databases, the `n8n_data` volume, and secure preservation of the matching n8n encryption key. Backup scheduling, retention, off-host storage, integrity checks, and a repeatable restore drill also need to be defined and tested. The repository currently has no tracked backup/restore scripts or backup artifacts. Preserve the encryption key used by the restored n8n data; credentials cannot be decrypted with a different key.

## 13. Completed implementation stages (repository evidence)

1. **Foundation** — FastAPI package, Docker image, Compose API/n8n/PostgreSQL, separate DBs/roles, health checks, private network, named volumes and placeholders.
2. **Lead intake (0.1)** — request validation, normalized-email uniqueness, UUID, original submission persistence, idempotent duplicate response.
3. **Classification (0.2)** — controlled HVAC labels, confidence and review routing, structured provider output, safe fallback that does not block intake.
4. **Controlled HVAC taxonomy** — seven exact lead types and DB constraint/legacy normalization in migration 006.
5. **Workflow 001** — durable lead-created event outbox, n8n validation/retrieval, human-review vs normal paths, mock notifications, follow-up action idempotency and safe failure response.
6. **HubSpot Stage 1** — separate CRM sync state table and conservative eligibility gate.
7. **HubSpot Stage 2** — secure minimal Contacts client, mapping/lookup/create/update, safe error mapping, database row lock, retry reconciliation and bounded attempts.
8. **Internal CRM API (Stage 3)** — key-protected sync and status routes.
9. **Workflow 002 (Stage 4)** — UUID-only n8n webhook, API call, bounded retry handling; Workflow 001 normal queued branch calls it.
10. **Groq selectable provider** — Groq adapter, strict JSON Schema request, provider setting and classification source migration 010.
11. **Dashboard and staff auth** — React/Vite operational dashboard and analytics; cookie sessions, Argon2id passwords, admin/staff management, login throttling, CSRF/origin checks, and migration 011.
12. **Lead intake abuse controls** — streamed 64 KiB request cap, process-local IP token bucket (burst 5/refill 10 per minute), and maximum three concurrent classifications; trusted proxy handling is configuration-controlled.
13. **n8n webhook authentication (repository)** — API outbox dispatch sends the dedicated workflow header; both webhook exports require Header Auth; Workflow 001's Workflow 002 call uses the header credential. Live n8n credential assignment and rollout remain pending.

These descriptions reflect code/migration/export presence. They do not assert that a real HubSpot request or current live n8n workflow has been tested on the machine receiving this handoff.

## 14. Limitations, risks, and decisions

- The dashboard provides operational visibility but no human-review queue/action UI or manual approval endpoint. There is no real email/SMS notification.
- No lead update/delete API is present. The intake snapshot preserves the submitted raw fields; classification is separate.
- Human-review/unknown/low-confidence/high/unknown urgency leads are prevented from automatic CRM sync; no approval/release mechanism exists.
- HubSpot sync runs only when called by its internal API / Workflow 002; no independent scheduled worker for CRM state is present in application code.
- Live n8n activation and credential assignments are instance state and cannot be inferred from exports. Workflow exports declare inactive and omit credential bindings; manually assign the encrypted workflow-key credential on both webhook nodes and Workflow 001's Workflow 002 call during rollout.
- One installation is intended per customer; this is isolation by deployment, not application-level tenant isolation. There is no tenant model or central customer provisioning system.
- Migration runner relies on process current working directory being repository root (`Path.cwd()/migrations`) and does not coordinate multiple API replicas via a database advisory lock.
- Startup migration 010 assumes the source constraint has its PostgreSQL default generated name and that earlier migrations were applied in order. Migration 011 and the complete set should be validated on isolated fresh and upgrade databases before production deployment.
- Compose pins n8n to `2.50.8`; PostgreSQL and Node use mutable tags (`postgres:16-alpine`, `node:22-alpine`) and need deliberate upgrade review and backups.
- `N8N_API_KEY` is in the sample but is not wired to the application or Compose.
- Intake rate limiter and classification concurrency cap are process-local; multiple API workers/replicas multiply effective limits. Startup migrations do not use an advisory lock and assume one API instance during migration startup.
- Manual migration and restoration, schema/table verification, successful startup of all Compose services, and dashboard login are completed per observed native Ubuntu history. Repeatable backup procedures, retention/integrity checks, and a documented restore drill remain outstanding.
- Test suite status is not fully passing/verified; earlier discovery failed on missing Python project dependencies. Successful manual deployment does not substitute for automated tests.
- API dependency ranges are not lockfile-pinned. `pyproject.toml` includes `openai>=2,<4`, FastAPI, email-validator, psycopg binary, Uvicorn; no Groq-specific SDK was added.

## 15. Recommended roadmap

### Completed (present in repository)

Core intake/storage, AI classification with conservative review policy, PostgreSQL outbox/follow-up record, HubSpot sync state/client/internal API, n8n workflow exports, and selectable Groq provider.

### Recommended next work (proposed, not implemented here)

1. Provision a local isolated test environment and run backend and frontend suites; validate migrations 010 and 011 on fresh and representative upgrade PostgreSQL databases.
2. Reconcile test status and migration validation records with actual runs.
3. In a sandbox, verify Groq strict schema behavior and classification quality using synthetic inputs only; compare outcomes against OpenAI before deciding whether Groq remains temporary.
4. Back up live n8n workflows and record activation/credential state; assign the workflow-key credential and apply the repository webhook-auth changes in place, preserving activation state and paths. Validate against synthetic data before any approved live execution.
5. Add safe operational visibility for outbox backlog and CRM retry states; define alerting without logging customer content or secrets.
6. Define a human-review workflow and explicit approval policy before any way to release held leads to CRM.
7. Document and test repeatable PostgreSQL/n8n backup procedures, retention/integrity checks, and restore drills, preserving the n8n encryption key; the initial manual restore is complete. Add migration concurrency protection before scaling beyond one API instance.
8. Pin container images and introduce a dependency lock/update process after compatibility review.

## 16. Safe contribution guidance

- Start with `git status --short`; preserve unrelated existing changes. This repository has historically carried uncommitted workflow and test work.
- Read this handoff, relevant `AGENTS.md` if present in the working tree/ancestors, and the touched code/tests before editing. Do not infer runtime workflow state from an export.
- Never read secrets into terminal output. Do not include `.env`, raw API responses, Authorization headers, or credentials in issue reports, tests, or workflow JSON. Use synthetic test values and mocks.
- Keep `OPENAI_API_KEY`, `GROQ_API_KEY`, `HUBSPOT_SERVICE_KEY`, database passwords, and internal key isolated to their intended service. In particular, neither AI nor HubSpot keys belong in n8n.
- Keep lead data and classification in PostgreSQL; do not duplicate customer records in n8n or overwrite `original_submission` when classification changes.
- Preserve classification policy and CRM eligibility independently. Any policy change needs explicit tests for every allow/hold condition and database compatibility.
- Add a new numbered migration instead of rewriting applied migration files. Test fresh install and upgrade paths in isolated databases; never use the primary database as a test fixture. Do not reset volumes to make a migration pass.
- Preserve uniqueness/idempotency: normalized email unique index, unique outbox lead/event, unique follow-up lead/workflow, one CRM state row per lead, and row locking/contact lookup reconciliation.
- For n8n edits, export and back up the current workflow first; compare node settings/connections; preserve webhook path and existing node behavior; keep credentials in n8n's credential store; configure/verify inactive before an explicitly approved activation. Never trigger live webhooks during a read-only review.
- Use mock provider/HubSpot transports for routine tests. Live API calls, contact creation, real leads, workflow activation, schema upgrades, and any destructive action require explicit scope/approval and a verified sandbox/isolated target.
- Before handing off, run the full automated suite, `docker compose config -q`, Python compile checks, and `git diff --check`; clearly report any checks blocked by environment access.
- Do not commit or push unless specifically asked.
