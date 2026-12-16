# BAIA Agent Workflow

**Purpose:** coordinate the Architect, Developer, and Reviewer around one shared, approved task at a time. This document defines roles, native delegation, handoffs, review gates, and write boundaries.

## 1. Operating model

The Manager session is the single coordination point. It owns `PROGRESS.md`, approves scope, launches the three role subagents through OpenCode's native subagent mechanism, and collects their reports in the Manager conversation. Role subagents do not coordinate with each other directly.

Only one task is active at a time. The sequence is Architect plan, Manager approval, Developer implementation, then independent Reviewer review. The Developer is the only role that mutates application code, and only after the Manager records an approved plan.

## 2. Roles and capabilities

| Role | OpenCode agent | Responsibilities | Write boundary |
|---|---|---|---|
| Manager | primary session | Triage, task briefs, approvals, delegation, ledger updates, final verification | `AGENTS.md`, `PROGRESS.md`, `docs/AGENT_WORKFLOW.md` |
| Architect | `architect` subagent | Investigate, design, identify risks and tests, propose rollout/rollback | None; edit and shell are denied |
| Developer | `developer` subagent | Implement the approved plan, add tests, run targeted verification | Application code and tests for the active task, within permission rules |
| Reviewer | `reviewer` subagent | Independent read-only review of correctness, security, architecture, reliability, and test gaps | None; edit and shell are denied |

No duplicate agents are needed. Do not weaken the Architect or Reviewer read-only permissions, and do not broaden the Developer's permission rules without a Manager task.

## 3. Native delegation

The Manager invokes the three role subagents directly through OpenCode's native `subagent` mechanism. Keep the Manager session open; separate Architect, Developer, and Reviewer GUI sessions are not required.

1. The Manager creates or activates the task in `PROGRESS.md`.
2. The Manager launches the `architect` subagent with the task brief and collects the plan.
3. The Manager records approval, then launches the `developer` subagent with the task ID and approved plan.
4. After the Developer returns, the Manager launches the `reviewer` subagent against the frozen working tree and the Developer handoff.
5. The Manager records findings, requests fixes through the Developer's child session if needed, and closes the task.

Each subagent runs in its own child session. Pass the returned session ID back to the subagent mechanism to follow up with that same role; do not start a fresh child for a clarification or fix round. Do not launch the Developer and Reviewer concurrently: wait for the Developer to finish, freeze the tree, then review.

The user may open a read-only GUI session to watch a child, but the Manager remains the only coordinator. Do not create duplicate primary agents.

## 4. Shared artifacts

- `AGENTS.md` — shared rules, roles, baseline, constraints.
- `PROGRESS.md` — live task ledger, milestones, decisions, handoffs, verified results.
- `docs/AGENT_WORKFLOW.md` — this process.
- `CODEX_HANDOFF.md` — historical reference; do not treat it as live state.
- `.opencode/agents/reviewer.md` — read-only Reviewer definition.

Only the Manager writes the coordination files. Role subagents return handoff text to the Manager.

## 5. Task lifecycle

1. **Triage.** Manager defines the task ID, goal, non-goals, constraints, and acceptance criteria in `PROGRESS.md`.
2. **Plan.** Manager launches the `architect` subagent with the brief. The Architect returns a plan with scope, files, data/security impact, tests, rollout/rollback, and risks.
3. **Approve.** Manager records the plan summary and sets the task to `in_progress`. No implementation starts before this.
4. **Implement.** Manager launches the `developer` subagent with the task ID and approved plan. The Developer changes only the planned surface, runs targeted tests, and returns a handoff.
5. **Review.** Manager sets the task to `review` and launches the `reviewer` subagent. The Developer pauses edits while review is in progress.
6. **Resolve.** Manager sends confirmed Critical/High findings back to the Developer's child session. The Developer returns an updated handoff, and the Reviewer rechecks.
7. **Close.** Manager records the verdict, test evidence, and residual risks, then marks the task `done` and updates the milestone.

## 6. Handoff template

```text
Task ID:
Role:
Status: planned | implemented | reviewed | blocked
Summary:
Files changed or inspected:
Commands/tests run and exact results:
Risks / assumptions / open questions:
Recommended next action:
```

The Developer's handoff must include the changed-file list and exact targeted test results. The Reviewer cannot run shell commands, so it depends on this evidence plus direct file inspection.

## 7. Review gate

The Reviewer must inspect surrounding code, cite file paths and line references, distinguish confirmed bugs from risks, and assign Critical / High / Medium / Low severity. The required report ends with one verdict:

- `APPROVED`
- `APPROVED WITH WARNINGS`
- `CHANGES REQUIRED`

A task cannot close with `CHANGES REQUIRED`. Critical findings stop the task and escalate to the Manager. Passing tests alone is not approval.

## 8. Write boundaries and concurrency

- Manager: coordination files only; no application code.
- Architect: no project edits and no shell; return the plan in the subagent report.
- Developer: only the active task's application code and tests; no unrelated refactors. Permission rules deny coordination files, secrets, and agent configuration, and require approval for infrastructure/config paths.
- Reviewer: no writes and no shell.
- Never edit `.env` or print secrets.
- No commits, pushes, database resets, destructive Docker commands, or live n8n/credential changes without explicit approval.
- Freeze the working tree during review so the Reviewer sees the implemented state.
- Do not run multiple mutating children at once. The Manager waits for the Developer to finish before launching the Reviewer.

## 9. Subagent prompts

**Architect** (`architect` subagent)

```text
Read AGENTS.md and PROGRESS.md. Task <ID>: <title>.
Produce a plan only: scope, files, data/security impact, tests, rollout/rollback, risks.
Do not edit project files or run shell commands.
Return the Architect output format.
```

**Developer** (`developer` subagent)

```text
Read AGENTS.md and PROGRESS.md. Task <ID> is approved by the Manager.
Approval evidence: <PROGRESS.md entry or Manager statement>.
Implement only the approved plan. Run targeted tests. Do not commit.
Return the Developer output format with changed files and exact results.
```

**Reviewer** (`reviewer` subagent)

```text
Read AGENTS.md and PROGRESS.md. Task <ID> is ready for review.
Review the frozen working tree and the Developer handoff. Do not edit files or run shell commands.
Return findings and the required verdict.
```

**Manager**

```text
Record the approved plan, launch the Developer, collect the handoff, launch the Reviewer,
resolve findings through the Developer's child session, update PROGRESS.md, and report the milestone status.
```

## 10. Definition of done

- Task ID exists in `PROGRESS.md` and scope matches the approved plan.
- Targeted tests pass and exact evidence is recorded.
- Reviewer verdict is `APPROVED` or `APPROVED WITH WARNINGS`.
- No secrets, unrelated changes, or unapproved infrastructure changes.
- Documentation is updated if behavior or operations changed.
- Manager records residual risks and the next action.
- No commit or push unless explicitly approved.

## 11. Escalation

Stop and escalate to the Manager when requirements are ambiguous, the task needs a migration or destructive operation, live access or credentials are required, scope expands, security weakens, or the Reviewer reports a Critical issue.

## 12. Change control

Changes to this workflow, `AGENTS.md`, or the Reviewer permissions require an explicit Manager task. Do not silently alter coordination rules mid-task.
