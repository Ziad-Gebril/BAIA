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

Do not commit `.env`. Keep the encryption key safe and backed up: n8n uses it to protect stored credentials. The sample ports bind to `127.0.0.1` so they are not directly exposed to the network. For remote access, use an SSH tunnel or configure a TLS reverse proxy and update the n8n public URL settings accordingly.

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

## Lead intake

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

The importable workflow is `workflows/n8n/workflow_001_new_lead_processing.json`. Set `N8N_NEW_LEAD_WEBHOOK_URL` to the internal n8n production webhook URL (default `http://n8n:5678/webhook/leadflow-new-lead`). The API writes a `lead.created` event to a PostgreSQL outbox in the same transaction as the lead. A background dispatcher posts the event and retries failed deliveries with backoff; `GET /leads/{lead_id}/workflow-delivery` shows the delivery state and safe error code. n8n retrieves the complete lead from `GET /leads/{lead_id}` and records one follow-up action through `POST /leads/{lead_id}/follow-ups`. The database unique key makes workflow retries idempotent, and the API rejects a follow-up status that does not match the stored human-review flag.

To install it, open the local n8n editor, choose **Workflows → Import from File**, select the JSON export, save it, and publish/activate the workflow. The production webhook is `http://localhost:${N8N_PORT:-5678}/webhook/leadflow-new-lead`; the API uses the internal URL above. The two notification nodes are mock-only and send nothing. A review lead is recorded as `pending_human_review`; a normal lead is recorded as `queued`. Neither status promises a response time or appointment. Malformed webhook bodies receive HTTP 400; API/follow-up failures are visible in n8n executions and remain pending in the API outbox for retry.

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
