# BAIA LeadFlow AI

LeadFlow AI accepts HVAC leads through FastAPI, stores lead and classification data in PostgreSQL, dispatches durable events to n8n, and synchronizes eligible leads with HubSpot. The local React dashboard provides read-only operational visibility into leads, workflow delivery, and CRM sync state.

## Prerequisites

- Ubuntu VM with Docker Engine and the Docker Compose plugin (`docker compose`).
- At least 8 GB RAM is suitable for this initial, lightly loaded stack. The API and n8n are the only application services; PostgreSQL runs in a single container.
- Git, if you are checking out or updating the repository.

## Configuration

From the repository root, create a local environment file:

```sh
cp .env.example .env
```

Replace the placeholder values in `.env` with distinct, strong passwords for the PostgreSQL bootstrap administrator and the two limited database roles, plus a stable, randomly generated n8n encryption key of at least 32 characters. For example, generate values locally with:

```sh
openssl rand -hex 32
```

Also set distinct random values for `AUTH_RATE_LIMIT_KEY`, `LEADFLOW_WORKFLOW_API_KEY`, and `LEADFLOW_INTERNAL_API_KEY`. Keep them in the ignored `.env`; none belongs in a browser bundle or workflow export. Local development explicitly uses `APP_ENV=development`, `AUTH_COOKIE_SECURE=false`, `AUTH_ALLOWED_ORIGIN=http://127.0.0.1:5173`, and 1,800/43,200-second idle/absolute session lifetimes. For production set `APP_ENV=production`, `AUTH_COOKIE_SECURE=true`, the exact HTTPS browser origin, and the trusted reverse-proxy CIDR list. The API refuses startup with production settings missing or inconsistent, before applying migrations.

Do not commit `.env`. Keep the encryption key safe and backed up: n8n uses it to protect stored credentials. The sample ports bind to `127.0.0.1` so they are not directly exposed to the network. For remote access, use an SSH tunnel or configure a TLS reverse proxy and update the n8n public URL settings accordingly.

### n8n gateway and network boundaries

The gateway is the only published webhook ingress. It accepts only authenticated POST requests to the two production webhook paths, compares the workflow key in a separate sidecar, and sends n8n only the explicit Host, Content-Type, and Accept application headers plus request framing. Credential-bearing and forwarded headers are rejected or stripped; proxy retries are disabled and upstream timeouts are bounded. The webhook nodes in the n8n exports have n8n-level authentication disabled because the gateway is the authentication boundary; do not expose the n8n container directly. These are repository artifacts only; existing live workflows may still use Header Auth and require a separately approved coordinated cutover before the gateway strips the key.

n8n has no host-published port and shares no network with the API. Its narrow workflow API calls resolve `api` to the internal egress broker, which permits only workflow routing, follow-up, CRM sync, and the W1-to-W2 webhook route. The egress broker sends the W1-to-W2 call through the authenticated gateway. The editor is available only through the loopback-only `n8n-admin` proxy on `N8N_PORT`; this proxy denies `/webhook/`, `/webhook-test/`, and `/webhook-waiting/` paths. Do not publish that admin port externally. If using a TLS reverse proxy, forward only the two webhook routes to `N8N_GATEWAY_PORT`, keep `N8N_PORT` private, and set `N8N_WEBHOOK_BASE_URL` to the public gateway base URL.

AI classification uses the OpenAI provider by default. Set `AI_PROVIDER=openai` and configure `OPENAI_API_KEY`; `OPENAI_MODEL` defaults to `gpt-6-luna`. For temporary Groq use, set `AI_PROVIDER=groq`, configure `GROQ_API_KEY`, and optionally set `GROQ_MODEL` (default `openai/gpt-oss-20b`). The Groq model must support strict JSON Schema output. Provider selection is explicit: BAIA does not fall back to the other provider. If the selected provider is unconfigured or unavailable, intake still saves the lead with an `unknown` classification routed for human review. Keep `.env` local and never put API keys in workflow exports.

## Start

```sh
docker compose up --build -d
```

The first PostgreSQL startup uses `POSTGRES_ADMIN_PASSWORD` only for its bootstrap superuser. Its initialization script creates a separate `leadflow` database and limited role using `LEADFLOW_DB_USER` and `LEADFLOW_DB_PASSWORD`, plus an `n8n` database and limited role using `N8N_DB_USER` and `N8N_DB_PASSWORD`. n8n waits until PostgreSQL is healthy before starting. PostgreSQL is not published on a host port.

Containers use the private Compose network: n8n can reach the API at `http://api:8000`, and the API and n8n connect to their separate PostgreSQL databases on `db:5432`.

## Health checks

```sh
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

The API returns `{"status":"ok"}`. Compose also checks PostgreSQL readiness and n8n's `/healthz` endpoint. To inspect service logs:

```sh
docker compose logs -f api n8n db
```

## Local dashboard

Start the complete stack with `docker compose up -d --build` or `make up`, then open `http://127.0.0.1:5173`. The React/Vite dashboard reads data only through the FastAPI `/dashboard/*` endpoints and is bound to localhost by default. It refreshes the current view every 15 seconds and supports light and dark themes. Its routes are read-only; CRM sync and workflow actions remain controlled by the existing API and n8n flows.

The dashboard summarizes CRM and workflow attempt counts and timestamps stored by the current schema. The schema does not retain a chronological record of each attempt, and the workflow outbox does not record a last-attempt timestamp, so the dashboard labels those fields as unavailable instead of inferring them.

The Analytics page offers 7-day, 30-day, 90-day, and all-time lead trends with period comparisons. Lead categories and urgency are grouped by lead creation date using the classifications currently stored for each lead. CRM status and success-rate figures are current-state snapshots; no CRM status history is stored or inferred.

## Dashboard authentication

Migration `011_create_dashboard_auth.sql` adds installation-local dashboard users, server-managed sessions, and short-lived login-throttle buckets. It does not add tenant IDs. Passwords use Argon2id. Session cookies are HttpOnly and SameSite protected; production cookies are Secure. Session tokens are random, opaque values stored only as hashes in PostgreSQL. The dashboard uses a session-bound CSRF token and exact Origin validation for cookie-authenticated state changes. Sessions expire after 30 minutes of user inactivity or 12 hours absolute; dashboard polling alone does not extend the idle timeout.

After starting the API with the new migration, create the first administrator from an interactive terminal. The command checks for an existing administrator, prompts for the password without echoing it, enforces the configured password policy, and has no default password or public registration path:

```sh
docker compose exec api python -m leadflow.cli bootstrap-admin
```

Use an administrator account in the dashboard’s **Staff accounts** section to create staff users with temporary passwords, disable accounts, and reset staff passwords. Temporary passwords must be shared securely and are required to be changed at first sign-in. If the administrator password is lost, run `docker compose exec api python -m leadflow.cli reset-admin-password` from a privileged operator terminal; that command also revokes existing sessions.

`POST /leads` and `GET /health` remain unauthenticated. Dashboard and analytics routes require a staff session. Lead read/follow-up routes require either a staff session or the distinct workflow credential; workflow credentials do not authorize dashboard or administrator routes. Internal CRM routes continue to require `LEADFLOW_INTERNAL_API_KEY` independently.

### Configure the active n8n Workflow 001 manually

The repository export contains no credential value or credential ID. Do not create or replace the active credential as part of this change. The live n8n instance is not modified by repository changes.

## Lead intake

The public `POST /leads` endpoint accepts unauthenticated website submissions. It enforces a 64 KiB streamed-body limit, a process-local token bucket (5-request burst, refilling at 10 requests per minute per client IP), and at most three simultaneous AI classifications. Oversized requests return `413`, throttled requests return `429` with `Retry-After`, and classification capacity exhaustion returns `503` with `Retry-After`. These controls run before classification and persistence. Duplicate normalized emails are checked before classification; the database unique constraint remains authoritative for concurrent requests, so simultaneous duplicates can still incur more than one classification call.

The IP limiter uses the direct socket peer unless that peer belongs to `TRUSTED_PROXY_CIDRS`; only then does it consider a validated forwarded-address chain. Uvicorn is configured not to rewrite the direct peer from forwarded headers. The current Compose API port binds to localhost and no reverse proxy is configured. Before introducing public ingress, configure Uvicorn/application trust with only the proxy's exact source CIDRs, ensure the proxy overwrites or correctly appends `X-Forwarded-For`, and test the real proxy chain. Never include general client or Compose-network ranges as trusted proxies. Limits and classification slots are process-local and assume one API process; multiple workers or replicas multiply the effective allowance.

Submit a lead to `POST /leads` with required `full_name` and `email`, and optional `company`, `phone`, and `message` fields. For example:

```json
{
  "full_name": "Ada Lovelace",
  "email": "ada@example.com",
  "company": "Analytical Engines",
  "phone": "+1 555 0100",
  "message": "Our office AC has stopped cooling and the building is getting hot."
}
```

Successful submissions return HTTP `201` with a UUID, creation timestamp, and structured classification fields: `lead_type`, `urgency`, `intent`, `summary`, `requires_human_review`, and `confidence`. HVAC `lead_type` is restricted server-side to `repair`, `installation`, `replacement`, `maintenance`, `quote`, `other`, or `unknown`. Urgency values are `low`, `medium`, `high`, or `unknown`; intent uses a fixed set that includes `service_request`, `quote_request`, `product_inquiry`, and `unknown`. Confidence below `0.7`, unknown labels, or the model's review flag route the lead to human review. If the message is missing or the selected AI provider is unavailable, intake still succeeds with unknown labels and human review required. Invalid fields return HTTP `422`; a duplicate normalized email returns HTTP `409`.

Only the customer message is sent to the selected AI provider. Both providers use the same prompt safeguards and application-side classification validation. The original submitted fields are stored in `leads.original_submission` as a JSONB snapshot. Classification is stored separately in `lead_classifications` and does not overwrite the lead fields or snapshot. The confidence score is model-estimated and should not be treated as a calibrated probability.

## n8n Workflow 001

The importable workflow is `workflows/n8n/workflow_001_new_lead_processing.json`. The API outbox dispatcher sends events to the authenticated gateway (`N8N_NEW_LEAD_WEBHOOK_URL`, default `http://gateway:8080/webhook/leadflow-new-lead`) and retries failed deliveries with backoff; `GET /leads/{lead_id}/workflow-delivery` shows the delivery state and safe error code. The gateway validates the workflow key, then forwards only the two allowed webhook routes and strips credentials and untrusted headers. n8n has no published port; the editor is available through the loopback-only admin proxy on `N8N_PORT`, which denies webhook paths. Workflow 001 reaches only the narrow routing endpoint and follow-up endpoint through the API egress broker. Workflow 002 reaches only the CRM sync endpoint through that broker. W1 remains synchronous (`responseNode`), W2 remains asynchronous (`onReceived`), and its Wait node retry/resume path is unchanged. The database unique key makes workflow retries idempotent, and the API rejects a follow-up status that does not match the stored human-review flag.

The local editor is `http://127.0.0.1:${N8N_PORT:-5678}`; only gateway webhook routes are published on `N8N_GATEWAY_PORT`. Set `N8N_WEBHOOK_BASE_URL` to the externally reachable gateway URL when using a TLS reverse proxy. The two notification nodes are mock-only and send nothing. A review lead is recorded as `pending_human_review`; a normal lead is recorded as `queued`. Neither status promises a response time or appointment. Malformed webhook bodies receive HTTP 400; API/follow-up failures are visible in n8n executions and remain pending in the API outbox for retry. When updating an already-active workflow, edit the existing workflow in place; do not import over it, since an import can replace live workflow settings or credential bindings.

The export configures `saveExecutionProgress=false` and `saveManualExecutions=false`. It changes the fetch node to **Fetch Workflow Routing Data**, which calls the narrow endpoint and emits only the lead ID and review-route boolean into subsequent workflow nodes. Its minimal API response contains `id`, `lead_type`, `urgency`, `intent`, `requires_human_review`, and `confidence`; no contact or message fields are returned.

### n8n execution retention and privacy

Compose explicitly configures n8n to save no successful execution payloads, save failed executions, disable execution-progress and manual-execution saving, prune execution data after 336 hours (14 days), and cap retained records at 2,000. The age and count caps are shared limits; whichever is reached first can remove older records, so a high failure volume can shorten troubleshooting history. Pruning is enabled and requires no schema migration.

Production workflow concurrency is limited to 5. This limit applies to this n8n instance; it is not a distributed deployment-wide limit. Multiple n8n replicas can each use their own configured capacity. The current installation uses one n8n instance. Workflow timeout configuration remains unchanged so Workflow 002's delayed retry behavior is not interrupted.

Failed execution records can contain node input/output or error context. Keep n8n editor and database access restricted and avoid copying customer data into tickets or logs. Successful execution data is not saved under the configured policy; Workflow 001 also disables its workflow-level progress saving. These controls reduce future retained data but do not erase existing records immediately or remove copies in backups. PostgreSQL backups and snapshots can retain old execution data after n8n pruning; set and verify secure backup expiration and access controls separately. Preserve the n8n PostgreSQL database, `n8n_data` volume, and `N8N_ENCRYPTION_KEY` for recovery of workflow definitions and encrypted credentials.

Safe live update steps (not performed by this implementation):

1. Back up the n8n PostgreSQL database and `n8n_data` volume and verify both backups. Preserve the existing `N8N_ENCRYPTION_KEY` securely and separately; it is required to recover encrypted credentials. Do not change the database, volume, encryption key, or credentials.
2. Deploy the API and Compose configuration in a planned maintenance window. The API must be healthy and the new endpoint available before changing Workflow 001.
3. In the existing active workflow, change only the fetch node URL to `http://api:8000/internal/workflow/leads/{{$json.lead_id}}` using n8n's expression syntax. Keep the existing HTTP Header Auth credential selected on that node and on **Record Idempotent Follow-up**. The selected credential must send `X-LeadFlow-Workflow-Key`; never paste the key into a node, expression, export, or request body. The CRM key is not valid for this endpoint.
4. Turn off **Save execution progress** and **Save manual executions** in Workflow 001 settings to match the repository export and retention policy. Preserve the webhook path `leadflow-new-lead`, all connections and other node behavior, other settings, credentials, and the current activation state. Do not import the export over the active workflow.
5. Run synthetic tests through the existing webhook: verify both the review and normal routes, follow-up creation, and that only the normal `queued` route calls Workflow 002. Confirm no PII appears in the workflow's node data and that failures remain visible for troubleshooting. If any check fails, restore the previously backed-up workflow configuration without changing credentials.

## Internal CRM endpoints

The internal endpoints `POST /internal/leads/{lead_id}/crm-sync` and `GET /internal/leads/{lead_id}/crm-sync` require the `X-LeadFlow-Internal-Key` header. Set `LEADFLOW_INTERNAL_API_KEY` in the ignored local `.env` to a separate random value (for example, generate one with `openssl rand -hex 32`). It is separate from `HUBSPOT_SERVICE_KEY`, is passed only to FastAPI, and is never included in a workflow export. Authentication fails closed while the variable is unset. The POST endpoint reuses the server-side CRM eligibility and idempotency rules; human-review leads remain held. The GET endpoint reports persisted state and safe error codes without contacting HubSpot. Configure n8n through its encrypted credential store as described below, not by adding the key to a workflow.

## n8n Workflow 002: HubSpot CRM Synchronization

The importable workflow is `workflows/n8n/workflow_002_hubspot_crm_synchronization.json`. Workflow 001 calls its `leadflow-crm-sync` webhook only after the existing follow-up action succeeds with status `queued`; the human-review branch does not call Workflow 002. The webhook receives only the LeadFlow UUID. It responds immediately, then Workflow 002 calls FastAPI's authenticated CRM sync endpoint. FastAPI remains responsible for eligibility, HubSpot requests, state persistence, and duplicate-contact protection.

Before activating Workflow 002, create its credential in n8n:

1. In n8n, open **Credentials → Create new → HTTP Header Auth**.
2. Name it `LeadFlow Internal API Header`.
3. Set the header name to `X-LeadFlow-Internal-Key` and the value to the local `LEADFLOW_INTERNAL_API_KEY` from `.env`.
4. Save the credential. In the imported Workflow 002, open **Call FastAPI CRM Sync** and select this credential under **Authentication → Generic Credential Type → HTTP Header Auth**.
5. Save and activate Workflow 002. Then update/activate Workflow 001 from its revised export so its normal queued path calls the now-active webhook. Keep Workflow 001's existing webhook path `leadflow-new-lead` unchanged.

The key is not part of either workflow export, node parameters, or request body. Do not paste it into an HTTP header field, Code node, or workflow variable. n8n keeps it in its encrypted credential store; FastAPI remains the only service receiving the key from Compose. The workflow reduces execution data to lead UUIDs and safe CRM status fields.

Workflow 002 completes for `synced` and `held_for_review`. For `retrying`, it waits until FastAPI's persisted `next_retry_at`, calls FastAPI again, and stops at FastAPI's eight-attempt limit. `auth_error`, `failed_permanent`, and `retry_exhausted` surface as failed n8n executions with safe status/error codes. Failed HTTP requests to FastAPI receive at most three node-level attempts before the execution fails visibly. Replaying an event is safe: the API reuses the stored HubSpot contact ID or reconciles by normalized email. If Workflow 002 has not been configured and activated, leave the revised Workflow 001 inactive; once deployed, an unavailable Workflow 002 webhook causes Workflow 001 to fail so the PostgreSQL outbox can retry, while the idempotent follow-up remains unchanged.

## Stop

```sh
docker compose down
```

This stops and removes the containers while preserving the named PostgreSQL and n8n volumes. `docker compose down -v` deletes those volumes and their data; use it only when intentionally resetting the local stack.

## Project layout

- `app/leadflow/`: FastAPI application, API routes, services, integrations, and database modules.
- `docker/postgres/init/`: one-time initialization for the separate n8n database role and database.
- `workflows/n8n/`: importable Workflow 001 and Workflow 002 exports.
- `frontend/`: React/Vite local operations dashboard.
- `migrations/`: versioned PostgreSQL schema migrations, applied by the API at startup (including migration 010, which allows `groq` as a classification source).
- `docs/`: project documentation.
- `pyproject.toml`: Python package metadata and FastAPI/Uvicorn dependencies.
- `Dockerfile`: builds the API image.
- `compose.yaml`: local multi-service stack, private network, health checks, and named volumes.
- `.env.example`: safe configuration template; copy it to the ignored `.env` and replace placeholders.
- `.gitignore`: excludes local secrets, Python build artifacts, and local persistent data.
