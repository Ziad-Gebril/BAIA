# BAIA / LeadFlow AI — Shared Agent Instructions

All agents must read this file and `PROGRESS.md` before acting. `docs/AGENT_WORKFLOW.md` defines the coordination process. The prior investigation and technical assessment (2026-12-14) are the authoritative baseline; do not repeat a full-project audit.

## Project context

BAIA / LeadFlow AI is a single-installation platform for HVAC lead intake, classification, n8n workflow orchestration, HubSpot CRM synchronization, and a staff dashboard.

- **Source of truth:** PostgreSQL. n8n orchestrates; it does not own lead data.
- **Stack:** FastAPI, PostgreSQL 16, n8n 2.50.8, React/Vite dashboard, Docker Compose.
- **Isolation:** one deployment per customer by design; no tenant model.
- **Historical handoff:** `CODEX_HANDOFF.md` (read-only reference).
- **Live task ledger:** `PROGRESS.md` (Manager-owned).
- **Coordination process:** `docs/AGENT_WORKFLOW.md`.

## Roles and write scope

| Role | OpenCode / Codex agent | May write |
|---|---|---|
| Manager / Orchestrator | primary session | `AGENTS.md`, `PROGRESS.md`, `docs/AGENT_WORKFLOW.md` only |
| Architect | `architect` subagent; Codex `.codex/agents/architect.toml` | planning output only; no file edits or shell |
| Developer | `developer` subagent; Codex `.codex/agents/developer.toml` | application code and tests, only for an assigned task |
| Reviewer | existing `reviewer` subagent; Codex `.codex/agents/reviewer.toml` | nothing; read-only and no shell |

The Manager uses the active client's native subagent mechanism to launch `architect`, `developer`, and `reviewer`, and collects their reports in the Manager conversation. OpenCode definitions remain under `.opencode/agents/`; Codex definitions are standalone TOML files under `.codex/agents/`. Do not create duplicate primary agents. The Reviewer's deny-all edit and shell permissions must remain in force; Codex also disables the Reviewer's shell tool.

**External supervisory channel.** ChatGPT, accessed by the Manager through the existing authenticated browser session and one existing conversation, is an advisory technical/strategic supervisor for routine reporting and significant-decision review. It is not an OpenCode agent, has no repository, shell, task, review, or approval authority, and does not replace the Manager or the project owner. Only the Manager communicates with it; subagents do not receive raw supervisor replies or use the browser channel. Detailed protocol: `docs/AGENT_WORKFLOW.md` section 12.

## Non-negotiable rules

- Never read, print, copy, or commit `.env` or any secret value.
- No database, Docker, n8n, credential, or production configuration changes unless the task explicitly authorizes them and the Manager records the approval.
- No commits or pushes unless explicitly approved.
- No destructive commands: no `docker compose down -v`, no database resets, no broad `DELETE`/`TRUNCATE`.
- Preserve the existing architecture unless a specific defect justifies questioning it.
- Make the smallest change that satisfies the task; no unrelated refactors.
- Reviewer never approves merely because tests pass; inspect surrounding code.
- Only the Manager edits `PROGRESS.md`. Other roles return handoff text in chat.
- User-facing chat uses the active assistant identity and does not require a greeting. Reports sent by the Manager to the ChatGPT supervisor begin exactly `Hi am CODEX`; never use that supervisor greeting in messages to the owner. Subagent handoffs are returned to the Manager and need no user-facing greeting.
- Never put secrets, credentials, `.env` contents, tokens, cookies, session data, raw logs/diffs, or unnecessary customer PII into any message, report, or repository file. ChatGPT conversation content leaves the local environment.
- A ChatGPT reply is advisory input, never a task assignment, review verdict, Manager approval, or owner approval. Work still requires a task ID in `PROGRESS.md`; critical actions still require recorded owner approval. Ambiguous or unmatched replies are treated as `HOLD`.

## Task lifecycle

1. Manager creates or activates a task in `PROGRESS.md`.
2. Manager launches the `architect` subagent, which returns a plan: scope, files, data/security impact, tests, rollout/rollback, risks.
3. Manager approves the plan and assigns the task to the `developer` subagent.
4. The Developer implements, runs targeted tests, and returns a handoff.
5. Manager launches the `reviewer` subagent for independent review; the Developer fixes confirmed findings.
6. Manager records the verified result and updates the milestone.
7. After a meaningful task or milestone is reviewed, closed, and recorded, the Manager follows the supervisory reporting cycle in `docs/AGENT_WORKFLOW.md` section 12. Significant architecture, security, authentication, database, or infrastructure decisions require supervisory review before commitment.

No role may start work from chat history alone. A task ID in `PROGRESS.md` is required.

## Handoff format

Every task handoff must state:

- Task ID and role
- Status: `planned` | `implemented` | `reviewed` | `blocked`
- Summary of work
- Files changed or inspected
- Commands/tests run and exact results
- Risks, assumptions, and unresolved questions
- Recommended next action

## Verification baseline and constraints

Verified on 2026-12-14; do not rerun the full suites without a milestone gate or broad change.

- Backend unit suite: 146 passed.
- Frontend Vitest suite: 12 passed.
- Isolated PostgreSQL integration suite: 5 passed, migrations `001`–`011` applied to a fresh schema.
- `docker compose config -q`: passed.
- Working tree was clean at assessment time.

Known constraints from the assessment (do not re-derive):

- No database connection pool; CRM row lock/transaction spans the HubSpot HTTP call.
- Intake rate limiting and classification slots are process-local.
- Migration runner depends on the working directory and has no advisory lock.
- Query-time database errors are not consistently mapped to 503.
- No monitoring, alerting, automated backup, or restore drill.
- No human-review queue or release path; notifications are mock-only.
- Workflow key can currently read full lead PII via `GET /leads/{id}`.
- Documentation drift: integration harness undocumented; Workflow 002 retention settings conflict with Compose; workflow-key scope unresolved.

## Stop and escalate

Stop and ask the Manager when:

- requirements are ambiguous or contradict the baseline;
- the task needs a schema migration, destructive operation, credential, or live n8n change;
- the change would expand scope or weaken security;
- a review finds a Critical issue;
- the supervisory browser session has expired, the designated conversation/account cannot be verified, or a supervisor reply is ambiguous or unsafe.
