# BAIA — Progress and Coordination Ledger

**Last updated:** 2026-12-23
**Owner:** Manager / Orchestrator  
**Status:** Regular BAIA development resumed on `baia-mainline` from `40df2ea`.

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
| M1 | Trust the baseline | Manager + Developer | `in_progress` | Documentation drift fixed; CI covers unit, frontend, integration, Compose config; Workflow 002 retention decision recorded |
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
| SEC-001 | Restore the restriction on workflow-key access to full lead details and its regression tests | Manager + Architect + Developer + Reviewer | `done` | `APPROVED` | Commit `cd0f7f9` contains only the lead API fix and authorization tests. Full local backend suite: 146 passed. |
| CI-001 | Add CI for backend unit tests, frontend tests and build, isolated PostgreSQL integration, and Compose config | Manager + Architect + Developer + Reviewer | `review` | `APPROVED` | Workflow YAML, shell syntax and both Compose configs checked. Local backend: 146 passed. Frontend: 12 passed and build passed. Hosted CI and PostgreSQL integration execution pending. |
| BAIA-SMOKE-001 | Start and verify the existing `baia-mainline` Compose stack on the workstation | Manager + Architect + Developer + Reviewer | `done` | `APPROVED WITH WARNINGS` | Compose validation and startup passed. PostgreSQL applied 11 migrations, API returned healthy, dashboard HTTP and login passed, and n8n readiness returned 200. Synthetic lead returned 201, persisted and appeared in dashboard data with `unknown` classification and `held_for_review` with zero CRM attempts. Full lead access returned 401 for a workflow key and 200 for a dashboard session. Narrow workflow routing returned 200. Mainline has no gateway. Empty n8n workflow database causes the local outbox to retry a 404. All four services left running. |
| BAIA-SMOKE-002 | Enable the owner's configured AI provider and hand first-admin bootstrap back to the owner | Manager + Architect + Developer + Reviewer | `done` | `APPROVED WITH WARNINGS` | Recreated only the API; Groq `openai/gpt-oss-20b` classified synthetic text as `repair` without writing a lead. Removed exactly the temporary admin and two sessions. Zero administrators and zero login-limit rows verified. Both existing lead IDs preserved. Bootstrap available for the owner. Dashboard, PostgreSQL and n8n remain running. HubSpot disabled and zero active n8n workflows. |
| ARCH-MULTICOMPANY-001 | Assess reusable company configuration and compare dedicated versus shared deployment | Manager + Architect + Reviewer | `in_progress` | Pending | Architecture report and independent review only. Preserve the current installation and working behavior. Submit the report for supervisory review before implementation. |

## Backlog candidates (not assigned)

| Candidate | Scope | Suggested owner | Priority |
|---|---|---|---|
| DOC-001 | Reconcile handoff/README drift; document integration harness; resolve Workflow 002 retention inconsistency | Developer | P0 |
| N8N-001 | Verify Workflow 002 retention behavior on 2.50.8; align export with Compose | Developer | P0 |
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
| First milestone | Start M1 with CI-001 | User | `done` |
| Live n8n | Approval and access to back up, bind credentials, and activate W2 then W1 | User | `blocked` |
| Workflow-key scope | Full lead details require a dashboard session; narrow routing and follow-up access remains available | Manager + Developer | `done` |
| Workflow 002 retention | Determine whether Compose env or export settings are authoritative on 2.50.8 | User + Developer | `open` |
| Migration upgrade path | Representative pre-011 database for an isolated upgrade test | User | `open` |
| Production ingress/backup | Confirm reverse proxy/TLS, backup retention, and restore expectations | User | `open` |
| Publication of SEC-001 and CI-001 | The owner directed preparation of separate local commits. Pushing `baia-mainline` and triggering hosted CI require separate authorization. | User | `open` |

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

Verify all four jobs in the first hosted CI-001 run under M1 after the owner approves publication. Then close the remaining M1 documentation and Workflow 002 retention items. The recommended first product task is FEAT-001: add an audited staff decision for leads held for review, using the existing dashboard review filter. Plan the release behavior separately from notifications.
