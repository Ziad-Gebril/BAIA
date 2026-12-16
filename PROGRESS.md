# BAIA — Progress and Coordination Ledger

**Last updated:** 2026-12-14  
**Owner:** Manager / Orchestrator  
**Status:** Native subagent delegation prepared; no feature work started.

This ledger is the shared handoff bus. Only the Manager edits it. Role subagents return handoff text to the Manager; the Manager records the verified result here.

## Status legend

- `planned` — approved scope, not started
- `in_progress` — assigned and active
- `review` — implementation complete, awaiting Reviewer
- `blocked` — waiting on a decision, access, or dependency
- `done` — reviewed and verified
- `deferred` — intentionally postponed

## Milestones

| ID | Milestone | Owner | Status | Exit criteria |
|---|---|---|---|---|
| M0 | Agent environment and coordination | Manager | `done` | Shared instructions, ledger, workflow doc, Architect/Developer/Reviewer subagents exist and are verified |
| M1 | Trust the baseline | Manager + Developer | `planned` | Documentation drift fixed; CI covers unit, frontend, integration, Compose config; Workflow 002 retention decision recorded |
| M2 | Safe live n8n rollout | Manager + Developer | `blocked` | Approval and live access; backups, credentials, W2-before-W1 activation, synthetic-path validation |
| M3 | Reliability baseline | Developer | `planned` | Connection pool, bounded CRM transaction, advisory-locked migrations, consistent DB error mapping, outbox/CRM metrics |
| M4 | Operations readiness | Developer | `planned` | Automated backups and restore drill, alerting, pinned images and dependencies |
| M5 | Human review and notifications | Architect + Developer | `planned` | Review queue with audited release path, real notification channel |

## Task ledger

| Task ID | Task | Owner | Status | Review | Notes |
|---|---|---|---|---|---|
| ENV-000 | Create read-only Reviewer subagent | Manager | `done` | n/a | `.opencode/agents/reviewer.md`; edit and shell denied; discovered as `reviewer` |
| ENV-001 | Create shared agent instructions | Manager | `done` | n/a | `AGENTS.md` |
| ENV-002 | Create progress and coordination ledger | Manager | `done` | n/a | `PROGRESS.md` |
| ENV-003 | Define agent workflow and session coordination | Manager | `done` | n/a | `docs/AGENT_WORKFLOW.md` |
| ENV-004 | Create read-only Architect subagent | Manager | `done` | n/a | `.opencode/agents/architect.md`; edit, shell, and subagent denied |
| ENV-005 | Create controlled Developer subagent | Manager | `done` | n/a | `.opencode/agents/developer.md`; approval gate, path-scoped edits, allowlisted shell |
| ENV-006 | Verify native delegation and permissions | Manager | `done` | n/a | All three subagents discovered; readiness pings returned ARCHITECT READY, DEVELOPER READY, REVIEWER READY |

No feature, schema, infrastructure, or workflow task is assigned.

## Backlog candidates (not assigned)

| Candidate | Scope | Suggested owner | Priority |
|---|---|---|---|
| DOC-001 | Reconcile handoff/README drift; document integration harness; resolve Workflow 002 retention inconsistency | Developer | P0 |
| CI-001 | Add CI for backend unit, frontend, integration Compose, and Compose config | Developer | P0 |
| N8N-001 | Verify Workflow 002 retention behavior on 2.50.8; align export with Compose | Developer | P0 |
| SEC-001 | Decide and enforce workflow-key scope; document or restrict PII access | Architect then Developer | P0 |
| REL-001 | Add connection pool; shorten CRM lock/transaction window | Developer | P1 |
| REL-002 | Add migration advisory lock and upgrade-path test | Developer | P1 |
| OPS-001 | Backup/restore automation, alerting, image and dependency pinning | Developer | P1 |
| FEAT-001 | Human-review queue with audited release path | Architect then Developer | P2 |

## Verified baseline (2026-12-14)

These results come from the completed investigation. Do not rerun the full suites unless a milestone gate or broad change requires it.

| Check | Result |
|---|---|
| Backend unit tests | 146 passed |
| Frontend Vitest | 12 passed |
| Isolated PostgreSQL integration | 5 passed |
| Migrations `001`–`011` on fresh schema | Passed |
| `docker compose config -q` | Passed |
| Git working tree at assessment | Clean |

## Open decisions and blockers

| Item | Needed decision or access | Owner | Status |
|---|---|---|---|
| First milestone | Confirm whether to start with M1 (documentation/CI) or another milestone | User | `open` |
| Live n8n | Approval and access to back up, bind credentials, and activate W2 then W1 | User | `blocked` |
| Workflow-key scope | Accept documented PII access or restrict to narrow routing/follow-up endpoints | User + Architect | `open` |
| Workflow 002 retention | Determine whether Compose env or export settings are authoritative on 2.50.8 | User + Developer | `open` |
| Migration upgrade path | Representative pre-011 database for an isolated upgrade test | User | `open` |
| Production ingress/backup | Confirm reverse proxy/TLS, backup retention, and restore expectations | User | `open` |
| Commit policy | Confirm when commits are allowed | User | `open` |

## Handoff log

### 2026-12-14 — Manager → all roles

- Environment is prepared. `AGENTS.md`, `PROGRESS.md`, and `docs/AGENT_WORKFLOW.md` are authoritative.
- Reviewer is available as the read-only `reviewer` subagent.
- No task is assigned. Do not modify application code until the Manager activates a task ID.

### 2026-12-14 — Manager → Architect, Developer, Reviewer

- `architect` and `developer` subagents are configured alongside the existing `reviewer`.
- The Manager delegates through OpenCode's native subagent mechanism and records all handoffs here.
- Developer implementation still requires a task ID and explicit Manager approval.
- Native delegation verified: all three subagents returned their readiness ping.
- No BAIA feature task has been launched.

## Next action

User selects the first milestone or task. Manager will create the task brief, launch the Architect subagent for planning, and record the approved plan here.
