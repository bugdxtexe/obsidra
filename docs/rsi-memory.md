# RSI memory lifecycle, Dreamer writebacks, blindspots, KB and legislation

Status: **Slice 3 (US3) implemented** — schema v65. Builds on the shared audit/settings foundation (v62). See `specs/001-rsi-remaining-backlog/` for the full contract.

## Fact supersession and current memory

Facts remain `exploration_nodes(kind='fact')`. The payload is extended additively:

- `claim_key` — deterministic normalized key (lowercased, punctuation collapsed to spaces, trimmed; ≤200 chars). Defaults to the normalized `summary`; callers may pass an explicit `claim_key`/structured key.
- `superseded_by`, `superseded_at` — annotation on a superseded fact pointing at its newer replacement.
- optional `proposal_id`, `supersedes_reason`, `evidence_refs`, `conflicts_with`, `contradicted_by`, `retracted`/`retracted_by_proposal`/`retracted_at`/`retracted_reason`.

`record_fact` now writes through `RecordFactMemory`:

- **Dedupe**: an identical current claim with the same confidence rank and normalized summary returns the existing fact (`duplicate:true`), no new node.
- **Supersession**: a current fact with the same/near claim (exact claim key or token-Jaccard ≥0.9 fallback) is superseded when the new confidence rank ≥ the old rank (`inferred < observed < verified`). A `supersedes` edge `new → old` is written and the old fact is annotated; history stays readable.
- **Observed/verified protection**: inferred writes never supersede observed/verified evidence; they are recorded as a conflicting fact with a `contradicts` edge and both remain current/conflicting until a stronger fact or operator action resolves it. Observed never supersedes verified. The task origin fact can never be superseded/contradicted.
- **No resurrection**: re-importing an old claim creates/supersedes as a new fact but never clears the `superseded_by` annotation on historical nodes.
- **History**: `GET`/`list_facts(include_superseded=true)` returns superseded/retracted rows; `list_facts` and `graph_overview` default to current memory (no superseded/retracted facts). `FactHistory` walks the supersession chain both directions (bounded depth).

Confidence stays honest: Dreamer/proposal writes are always `inferred` + `provenance:unverified` (operator approval does not silently upgrade confidence); observed/verified evidence is never overwritten.

## Dreamer modes and writebacks

Effective mode resolution: env `OBSIDRA_DREAMER` > setting `rsi_dreamer_mode` > default `off`; the global automation pause (`rsi_automation_paused`) forces effective mode `off`. `GET /api/rsi/dreamer` reports `mode`, `effective_mode`, `source`, `env_override`, `paused`; `PUT /api/rsi/dreamer/mode` sets the DB setting with audit (an env pin still wins and is reported).

- **off**: no claims/passes, no proposals, no writebacks.
- **shadow**: claims/reflects and stores the candidate batch; `rsi_memory_proposals` are created `pending` (`auto_applied=false`), blindspot/advice proposals are upserted into `rsi_blindspots`; **no graph facts, no lessons**.
- **on**: writebacks promote candidates as before (inferred facts), proposals are linked to the writeback nodes and marked `applied` (`auto_applied=true`), blindspot proposals are upserted, and eligible relation proposals write `supersedes`/`contradicts`/`derived_from` edges. Verified/observed facts are never superseded; relation proposals targeting them stay pending for operator review. Advice lessons are admitted only under the rules in `docs/rsi-lessons.md` (retired lessons/closed blindspots block re-admission).

Proposal lifecycle: `pending → applied | rejected | withdrawn`; applied proposals may be rejected by an operator, which retracts the applied **inferred** fact (payload `retracted` annotation; row/history retained) while observed/verified facts cannot be retracted by rejection. Rejected proposals are never auto-applied again (same/near claim in the task is skipped by Dreamer on-mode auto-apply; the writeback is skipped and the proposal left pending for operator review). Rejecting a blindspot/advice proposal (`kind=blindspot`) is durable: its matching open/reviewed blindspot is dismissed, the Dreamer-source evidence for that advice/batch is withdrawn (evidence-less lessons retire), and later same-claim advice is neither queued as a new proposal nor re-admitted as a lesson. Each state change is audited (`memory_proposal.approve/reject/withdraw/auto_apply`).

## Blindspot queue

`rsi_blindspots` dedupes by `dedupe_key` (scope + category + normalized summary; caller may supply). Upsert increments `occurrences`, advances `last_seen_at`, fills missing detail/evidence, and preserves status/summary (an operator-resolved blindspot is not silently reopened). Sources: `dreamer|reviewer|planner|conflict|edge|operator`; categories: `gap|unknown|contradiction|missing_evidence|other`; statuses: `open|reviewed|resolved|dismissed`. Agents get a `record_blindspot` tool (worker/main tool sets); Dreamer advice/conflict handling and operator API share the same queue. Transitions are audited and never delete rows.

## KB usage and retirement

`kb_entries` gains `usage_count`, `last_used_at`, `status` (`active|retired`), `retired_at/by`, `retirement_reason`, `updated_at`. Existing rows default to `active`/0.

- `SearchKBEntries` (agent/legacy) filters active entries by default; `SearchKBEntriesOpts(..., includeRetired)` exposes history to operators.
- `kb_usage` records `search_hit`/`explicit_use` events with hashed query fingerprints (`db.KBQueryFingerprint`, never raw queries), agent/task/score/outcome; inserting a usage event increments `usage_count`/`last_used_at` atomically.
- `kb_search` logs one `search_hit` per returned brief when the store supports usage logging; `kb_add`/`kb_show` behavior is unchanged.
- Retire/reactivate require active↔retired state transitions, actor/reason (retire requires a reason) and write `kb.retire`/`kb.reactivate` audit rows.

## Legislation lifecycle

`legislation_proposals` adds `expires_at`, `applied_at/by`, `dismissed_at/by`, `dismiss_reason`, `rolled_back_at/by`, `rollback_reason`, `updated_at`, and the status vocabulary widens to `pending|applied|dismissed|expired|rolled_back`.

- `ApplyLegislationProposal` creates the KB entry + marks applied (actor, optional expiry, audit) atomically; legacy `MarkLegislationApplied` keeps its signature and stamps `applied_at`/`applied_by`.
- `DismissLegislationProposal` only pending; `RollbackLegislationProposal` requires applied (or expired-with-applied-KB) and retires the linked KB entry idempotently, keeping full history; both audited.
- `ExpireLegislationProposals` is evaluated lazily on list/get/apply/dismiss/rollback/expiry-set: pending/applied rows with `expires_at <= now()` become `expired`, and applied ones retire their KB entry. History is never deleted.
- `SetLegislationExpiry` sets/clears expiry on pending/applied proposals with audit.

## Target-learning scope

`target_learnings` adds `scope_kind` (`task|company|program`, default `task`), `company_id`, `program_id`; existing rows stay task-scoped (company backfilled from the owning task for provenance only). Admission keeps the evidence/death-condition gate; `scope_kind='task'` requires no tags, `company` requires an existing company, `program` requires an existing program.

Selection for a task: `scope_kind='task' AND task_id=T` OR `company` matching the task's company OR `program` matching programs resolved from the task's company (`bounty_programs.company_id` or linked `company_programs`). Null/other-company/other-program rows are never selected; program/company rows remain tied to their originating task for provenance. Operator endpoints list all scopes, change scope (audited) and expire with reason (audited); traffic-driven death conditions still expire across the selected scope.

## Operator API

All routes are additive under authenticated `/api/rsi` (see `contracts/rsi-api.md`): Dreamer status/mode, memory proposals list/get/approve/reject/withdraw, blindspot list/create/transition, memory health, KB list/get/retire/reactivate, legislation list/get/patch/dismiss/rollback, learnings list/scope/expire. Mutations audit through `rsi_audit_log` and validate before DB (`400`), no-DB `503`, missing `404`, state conflicts `409`.

## Limits and retention

- Fact summaries/details/evidence, blindspot summaries/details/evidence, proposal payloads, and reasons are bounded; audit rows are append-only.
- Retraction/supersession/retirement are annotations/status changes — no memory row is hard-deleted by these paths; KB usage rows cascade only if an operator deletes a KB entry through existing deletion paths (none added in this slice).
- Dreamer proposal payload is treated as untrusted model output: stored as data, never executed; citations are stored as evidence and not replayed as instructions. Skill/fact/lesson text is framed as data in prompts; scope/authorization remain code-enforced.
