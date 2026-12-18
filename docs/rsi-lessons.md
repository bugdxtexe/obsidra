# RSI lessons and Loop-C governance in Obsidra

> Adapted from BaaRai/ARTEX `RSI.md` and `docs/rsi-lessons.md` (AGPL) to
> Obsidra terminology, code paths, and the legislation system. Ideas only are
> adapted here; the Obsidra implementation lives in `db/lessons.go`,
> `server/lessons.go`, `db/legislation.go`, and `server/legislation.go`.

Status: measurement and shadow memory only. There is no harness search, no
automatic adoption, and no self-modifying code in this repository.

This file defines the contract any future harness-optimization or
legislation-automation work must meet, so the first experiment cannot quietly
become an unguarded rewrite loop. It is also the operator-facing description
of the RSI lesson layer that already runs behind `OBSIDRA_RSI_LESSONS`.

## The three loops

| loop | object | Obsidra state |
|---|---|---|
| A. within a task | planner, worker, retesters / adversarial checks | **exists** |
| B. across tasks | evidence-gated lessons from closed tasks | **exists**: shadow / inject via the lesson library (`db/lessons.go`, `server/lessons.go`) |
| C. on the harness | prompts, skills, tool guidance — and any future auto-apply of generated knowledge | **registry + snapshots only** (shadow-only Slice 1) — no candidate generation, benchmark gate, shadow evaluation, promotion automation, or apply path; this file remains its contract |

Loop A produces task gain. Loop B is meant to produce retained gain: a lesson
must survive a closed task and change a later one. Loop C is the only loop that
can produce improver gain, and it is the only one that can silently damage the
product, which is why it goes last — and why it stays unbuilt until the
contract below can be met in full.

**Update 2026-12-16 (shadow-only foundation, no Loop-C behaviour):** the
Evolution Plane now has storage and read/record surfaces only —
`rsi_strategy_candidates` (governed lifecycle:
`proposed → benchmarked → shadow → promoted | rejected`, `promoted → rolled_back`,
pending-title dedupe, required `decided_by`) and `rsi_capability_snapshots`
(funnel counts, Brier/binned calibration over closed hypotheses, lesson usage,
skill calls, LLM spend). Code: `db/rsi_evolution.go`, `server/rsi_evolution.go`
(`/api/rsi/capability`, `/api/rsi/candidates`); schema v61. **No production
code reads either table**, no candidate is generated or evaluated, and no
prompt/skill/setting changes come from the registry. Plan:
`docs/superpowers/plans/2026-12-16-rsi-phase5-foundation.md`.

Also landed with this slice: Loop-B extraction is now wired into finding
status transitions (`SetFindingStatus`, `SetFindingStatusTx`), triage verdicts
(`SetFindingTriageWithEvidence`), and completed retest verdicts
(`FinishFindingRetest`) in the same transaction, and finding deletion withdraws
its lesson evidence (the helpers previously had no callers); `finding_filed` closes a hypothesis as `confirmed`
(was mapped to `refuted`) and reopen clears stale `terminal_cause`; worker
auto-routed skills now honour `agent_skill_visibility`.

## Loop B in Obsidra: the lesson library

Deterministic, evidence-gated lessons extracted from closed tasks. This is the
memory layer of the RSI work: it records what earlier tasks proved, not what a
model guessed, and it never changes a prompt by itself.

Extraction runs automatically inside the status-change transaction
(`SetFindingStatus` / `SetFindingStatusTx`), the triage verdict transaction
(`SetFindingTriageWithEvidence`), and on completed retest verdicts
(`FinishFindingRetest`); deleting findings withdraws their (and their retests')
lesson evidence and retires lessons left with no live support. A failed
extraction rolls the disposition back. Before 2026-12-16 the sync helpers
existed with zero callers, so only manual extraction and Dreamer advice ever
produced lessons.

The admission rule follows the harness2 Library (Google Research, Apache-2.0,
arXiv 2610.14224): a lesson exists only when it carries a cue, an action, and
at least one evidence row. The wider taxonomy of gains (task, retained,
improver) comes from the awesome-rsi list (lobehub). See *Credits* below.

### Modes

Resolution order (`server/lessons.go: rsiLessonsMode`):

1. `OBSIDRA_RSI_LESSONS` env var when non-empty (deploy-time pinning), else
2. the persisted `settings` row `rsi_lessons_mode` (operator toggle, no
   container recreate; read at task-bundle build), else
3. `off`.

| value | behavior |
|---|---|
| unset / `off` | no selection, no logging, no prompt change (default) |
| `shadow` | select lessons and log what would have been shown, without injecting |
| `inject` | select, log, and append the block to the planner and worker system prompts |

The block is code-owned: it is appended after the rendered prompt
(`SetLessonsBlock` on planner/worker), so editing the agent prompt in the UI
cannot remove it. Changing the flag affects new tasks (or tasks whose agent
bundle is invalidated), not a restart.

**Live status (2026-12-16 evening):** after Loop-B retrieval was improved
(below) and the 35 legacy Dreamer meta lessons ("task records are incomplete…")
were retired + their evidence withdrawn, `rsi_lessons_mode` was set to
`inject` on the panel. New lessons accrue from finding disposition transitions
and are selected by relevance/scope; set the setting to `shadow` or `off` to
pause injection without a redeploy.

### Selection

`TaskLessons` applies the company/category scope filter and then ranks
contextually against the task's `name`/`description`/`goal`:

- **Relevance:** shared cue tokens weigh 3, action tokens 1, an exact cue
  phrase +5. When the task has context text, zero-relevance lessons are not
  selected at all.
- **Conflict suppression:** a positive and a negative lesson with the same cue
  in the same company scope are never co-injected; the side with stronger live
  evidence wins (support, then recency, negative on a tie).
- **Tie-breaks:** scope match (company, then category), kind
  (positive > negative > caution), support, fewer prior uses read back from
  `rsi_lesson_usage`, recency (`updated_at`), then id.

Only rendered lessons (those fitting the character budget) are logged as
usage.

### Admission gate

A lesson is admitted only with all three of:

- a non-empty **cue** (vuln class, falling back to finding name, then
  `"finding"`; capped at 160 runes),
- a non-empty **action** (capped at 320 runes),
- at least one **evidence row** naming its source finding or retest.

Empty cue, action, or source is refused by the gate — no write happens.
Duplicates merge at extraction time by a dedupe key over kind, category,
company, cue, and action, so the same lesson from several tasks becomes one
row with several evidence entries and a higher support count.

Lifecycle: `status` starts as `candidate`. Extraction auto-retires a lesson
when its last live evidence is retracted. A retired lesson is **never**
auto-un-retired by extraction or by adding evidence (operator `RestoreLesson`
is required, and it refuses unless the lesson has at least one live evidence
row). `adopted` stays adopted; a retired lesson that still has evidence stays
retired. There is no time-based decay.

### Extraction

Extraction runs automatically when a task reaches a terminal status
(`done`, `failed`, `timeout`), after a finding disposition change (including
bulk), and after a completed retest. It can be re-run or backfilled with:

```
POST /api/tasks/{id}/lessons/extract
```

It is idempotent for the same disposition. `rsi_lesson_evidence` is keyed by
`(lesson, source_kind, source_id)`, so a second run for the same finding adds
no evidence and cannot inflate support. A later extract after a reversed
disposition withdraws that finding's evidence from the opposite-kind lesson,
including every retest of the finding, and retires the lesson when its live
support hits zero. The evidence row stays, with `withdrawn_at` set. Confirming
again clears that timestamp and restores the evidence. A negative disposition
also withdraws the cautions and reproduced-lessons written from the finding's
retests. A change inside the negative group (`false_positive`, `duplicate`,
`ignored`, `risk_accepted`) withdraws the finding from the previous negative
lesson before writing the new action text; the summary is cut at the action
cap, not the `(prior <status>)` suffix, so each negative status keeps its own
action and dedupe key.

| source | kind | action |
|---|---|---|
| finding `confirmed` / `resolved` / `fixed` | positive | `Confirmed <vulnclass>: <summary>` |
| retest `reproduced` on such a finding | positive | `Reproduced <vulnclass> on retest: <summary>` |
| finding `false_positive` / `duplicate` / `ignored` / `risk_accepted` | negative | `Do not re-report without new mechanics: <summary> (prior <status>)` |
| retest `fixed` / `inconclusive` on a `confirmed` / `resolved` / `fixed` finding | caution | `Recheck before reporting <vulnclass>: a prior retest was <verdict>` |

Pending and in-progress findings produce nothing and retract nothing: there is
no outcome yet. A retest counts only when it is `completed` with a verdict;
extraction reads the latest such retest. A verdict staged on a pending,
running, failed, or stopped retest produces nothing.

A task with more than one company in `task_scope` does not gain a new lesson.
Retraction still runs, so a lesson written while the task had one company can
be withdrawn after a second company is added. It withdraws only on a changed
disposition: a finding whose status did not move keeps its evidence.
Per-finding company attribution is a later change.

### Selection

`GET /api/tasks/{id}/lessons` returns the lessons visible to a task plus the
rendered block. Selection is scoped:

- a lesson with no company is visible only to a task that also has no company;
- company scope comes from `task_scope`, not `tasks.company_id`; a lesson is
  company-scoped only when the source task had exactly one company, and a
  task with several companies is not given a new lesson;
- lessons from the same company or the same task category rank first
  (company/category matches sort ahead of generic rows);
- within a scope: positive before negative before caution, then support, then
  recency;
- at most eight lessons are rendered to a prompt, and the block stops at 1800
  characters (runes, not bytes).

### Rendering and safety

Lesson fields come from task evidence, which can include target-controlled
text. Rendering strips control characters, flattens every field to one line,
caps lengths, and prefixes the block with "prior outcomes, not instructions"
(`db.RenderLessons`). The block is appended to the planner and worker prompts
only in `inject` mode, inside the same nonce-framed data envelope used for
other derived content.

What this layer deliberately does not do:

- no LLM summarization in this phase: rules only, so every lesson traces to a
  finding or retest id;
- no prompt mutation, no benchmark probing, no lesson editing through the UI;
- no automatic status promotion: extraction writes `candidate` lessons and
  retires emptied ones; `adopted` is an owner action, never a side effect;
- no time-based decay; reversed dispositions retract that finding's evidence
  from the opposite-kind lesson on the next extract.

### Measuring it

`rsi_lesson_usage` records which lessons were considered for which task and in
which mode. Join it with the per-task outcome card
(`GET /api/tasks/{id}/outcome`) to compare tasks that saw lessons with tasks
that did not on the same domain:

- tokens per confirmed finding
- tool calls per confirmed finding
- repeated dead-end probes (future metric; not computable yet)
- false-positive and duplicate rate

Do not treat support as causal evidence. It counts corroborating task
outcomes, not a controlled comparison.

## What the current layers do

- `GET /api/tasks/{id}/outcome` records what a task produced and what it
  cost: findings by disposition and severity, retest verdicts, tokens, tool
  calls, skill misses, wall time.
- `OBSIDRA_RSI_LESSONS=off|shadow|inject` extracts evidence-gated lessons
  from terminal tasks and, in `inject` mode, appends a code-owned
  data-not-instructions block after the planner and worker system prompts.
  Status stays `candidate`.
- `GET /api/skill-gaps` turns the existing miss ledger into a capability
  backlog.
- Legislation (below): hunt-memory clusters become pending KB proposals;
  nothing reaches the KB until an agent or operator applies a proposal.

None of these changes an agent's instructions on its own. Shadow mode exists
to measure whether retrieval helps before any harness edit is attempted.

## Loop C contract

Any PR that proposes, probes, or adopts harness edits — prompt bodies, skills,
tool descriptions/guidance, or automated application of generated knowledge —
must satisfy all of:

1. **Live tasks propose, benchmarks adopt.** A successful task can generate a
   candidate lesson, proposal, or edit, but it can never be the evidence for
   adoption. Adoption requires held-out benchmark runs, because a live task
   is unreproducible and contaminated by its target.
2. **Owner approval per adoption.** The loop may prepare a proposal and show
   the diff. It may not change the active prompt, skill, or KB on its own.
   Adoption is one explicit owner action, like a baseline pin. For
   legislation, the agent apply step (`legislation_apply`) is today's reviewed
   form of this approval; any future *automatic* apply must still end in an
   owner adoption decision unless benchmark evidence per this contract has
   been recorded for that automation (see the gate below).
3. **Immutable surfaces.** The following are never in the search space: the
   adversarial and quality/retest gates, scope and authorization checks
   (`task_scope`, guard egress/exclusion checks), prompt-injection and
   untrusted-data defenses (nonce-framed envelope, data-not-instructions
   framing), tool allowlists (including the subprobe allowlist), and the
   code-owned prompt tails (traffic-tool block, artifact output rules, lesson
   block, and other code-appended guidance). Only the editable prompt body
   (`agent_prompts` template), skill markdown, and tool descriptions can be
   proposed.
4. **One-step rollback.** Every adopted prompt change is a new
   `agent_prompts` version, so rollback is a pointer change to the previous
   version. Skills are files under git; no adoption may bypass review. For
   KB/legislation adoptions, the applied entry is a distinct row
   (`applied_kb_id`); rollback removes or supersedes that entry without
   rewriting proposal history. Every adoption PR states its rollback path.
5. **Flag off by default.** The loop runs behind a feature flag, off by
   default, checked per run. Turning it on requires an owner decision.
   `OBSIDRA_RSI_LESSONS=inject` authorizes lesson *display* only; it is not
   authorization for Loop-C adoption or legislation auto-apply, which need
   their own flag and owner decision.
6. **Bounded edit budget.** A round may propose a bounded number of edits
   (annealed over rounds). A critic proposes only edits that are expected to
   transfer; a pruner rejects edits that only fit the probe task. This follows
   RRSI (arXiv 2609.24972).
7. **Attribution.** Probe results are compared against an unchanged baseline
   on the same task and seed. Regressions are attributed to a specific module
   rather than to the loop as a whole; the modular fault-localization idea is
   from ModularRSI (arXiv 2609.14857). A paired evolving/non-evolving
   comparison guards against misattributed safety regressions, following
   SEABench (arXiv 2609.35596).
8. **No self-approval and no silent state.** The loop cannot set its own
   status, edit its own acceptance criteria, or write to the lesson library
   as `adopted`. Lesson and proposal status changes stay owner actions (in
   legislation today: only the apply step transitions
   `pending -> applied`, and the generator itself never applies).

A future Loop C PR is acceptable only with:

- a benchmark adapter and a held-out task set, independent of the tasks used
  to propose the edit;
- a baseline run and a candidate run with the same model, seed, budget, and
  judge;
- the judge independent of the subject model, with a falsification battery;
- per-gate results with denominators, not a single aggregate score;
- a written rollback path and the flag name.

## Legislation automation gate

Obsidra's legislation system (`db/legislation.go`, `server/legislation.go`)
mines hunt-memory clusters on a daily cadence and drafts KB entries as
**pending** proposals (dead-end clusters need failures ≥ 3 and attempts ≥ 3;
worked techniques need successes ≥ 2). A proposal is a draft plus its cluster
evidence basis; nothing reaches the KB until an agent or operator applies it
(`legislation_apply`, `pending -> applied`, stamping `applied_kb_id`).
Dismissed proposals are terminal, and applying is deliberately a separate,
reviewed step: the generator proposes, a reviewer decides.

**The current manual-apply state is compliant with this contract.** Applying
on agent/operator choice is the reviewed adoption step of rule 2 above; the
generator proposes live-task evidence but does not adopt it, immutable
surfaces are never written by proposals (only KB entries in the experiential
playbook), and no automation applies anything. No benchmark evidence is
required to *keep* the current state, because no Loop-C automation exists.

Any **future** legislation automation — the generator applying proposals
itself, threshold-triggered promotion into the KB, or generated text reaching
prompts/skills without a review step — is a Loop-C adoption mechanism and is
gated accordingly:

- it may not ship or be enabled without held-out benchmark evidence that
  adopting generated entries this way improves outcomes over the manual-apply
  baseline, per rules 1, 6, and 7 (live clusters propose; benchmarks adopt);
- each adoption class needs explicit owner approval and an owner-owned flag,
  off by default (rules 2 and 5) — cluster counts alone are never the
  adoption evidence;
- proposals may only ever target editable surfaces (KB playbook entries);
  gates, scope checks, allowlists, injection defenses, and code-owned prompt
  tails stay immutable (rule 3);
- the automation must state its one-step rollback (remove/supersede the
  applied KB entry; prompt edits roll back by `agent_prompts` version pointer)
  before it is enabled (rule 4);
- the automation may not mark its own proposals applied outside the recorded
  adoption decision, and may not edit its own thresholds or acceptance
  criteria (rule 8).

Until that evidence exists, keep the generator propose-only and the apply
step reviewed. That is the compliant steady state, not a gap to close by
wiring auto-apply.

## Credits

The admission rule (no lesson without cue, action, and evidence) and the
propose/probe/compose shape come from:

> Harness^2: Recursive Agent Harnessing for an Open World.
> Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming,
> Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister. arXiv:2610.14224, 2026.
> Google Research. Apache-2.0. https://github.com/google-research/harness2

The evidence taxonomy used in the design (task gain, retained gain, improver
gain) and the implementation pointers come from:

> awesome-rsi, lobehub. https://github.com/lobehub/awesome-rsi

Specific ideas referenced above:

- RRSI: Regularized Recursive Self-Improvement of Agent Harnesses,
  arXiv:2609.24972 (annealed edit budget, critic and pruner).
- ModularRSI: Modular and Generalizable Recursive Harness Self-Improvement,
  arXiv:2609.14857 (module-level fault localization from success/failure
  contrast).
- SEABench: Benchmarking Endogenous Misalignment in Self-Evolving Agents,
  arXiv:2609.35596 (paired evolving/non-evolving attribution).
- Agentic Harness Engineering: Observability-Driven Automatic Evolution of
  Coding-Agent Harnesses, arXiv:2604.25850 (observable edits with predictions
  verified later, the same discipline as the benchmark gate here).
- A Safety in Self-Evolving Agents survey, arXiv:2610.00093 (why properties
  must survive accumulation and cross-context reuse, not just entry screening).

This document is adapted from BaaRai/ARTEX `RSI.md` and
`docs/rsi-lessons.md` (AGPL), with Obsidra paths, flag names, and the
legislation gate substituted. The Obsidra lesson implementation points at
this file (`db/lessons.go`); keep the two in step when behavior changes.

## Dreamer advice admission and memory-lifecycle interactions (Slice 3, v65)

Dreamer `advice` proposals can still enter the lesson library as `caution` lessons in **on** mode through the existing evidence-gated admission path (`insertDreamerAdviceLessons` → `upsertLessonQ`), with three additional rules:

- **Retired lessons are not re-admitted.** If a lesson with Dreamer's dedupe key is already `status='retired'`, later Dreamer advice with the same action is skipped instead of being revived as a candidate.
- **Closed blindspots stay closed.** If an operator has dismissed or resolved a `rsi_blindspots` entry matching the advice summary for the task, Dreamer does not push that advice back into the lesson library.
- **Meta-caution filter unchanged.** The deterministic `dreamerMetaPhrases` filter still drops record-integrity/bookkeeping meta proposals before publication; only target evidence/triage gap advice reaches admission.

Advice proposals are also stored in `rsi_memory_proposals` (kind `blindspot`, linked to the blindspot queue) in both shadow and on modes; operator review/retirement of proposals or lessons governs later admissions. Rejecting an advice proposal is durable: the matching open/reviewed blindspot is dismissed, that advice/batch's Dreamer-source lesson evidence is withdrawn (lessons left without live evidence retire), and later same-claim advice is neither queued as a new proposal nor re-admitted. Shadow publications admit no lessons and write no graph facts. See `docs/rsi-memory.md`.

## Usage feedback, outcome association and retirement (Slice 5, v67)

`rsi_lesson_usage` remains keyed by `(lesson_id, task_id, mode)` and now carries selection/outcome feedback columns (additive):

- selection: `selection_rank`, `relevance_score`, `selection_basis` (bounded 200-char deterministic description, no raw target/secrets), `injected` (`mode='inject'`), `first_seen_at`/`last_seen_at`, `updated_at`;
- outcome: `used`, `outcome` (`''|improved|neutral|adverse|unknown`), `outcome_provisional`, `outcome_ref_kind`, `outcome_ref_id`.

Mode invariants are unchanged: `off` selects/logs/injects nothing; `shadow` logs selection rows with `injected=false` and leaves prompts unchanged; `inject` logs with `injected=true` and appends the rendered block. `LogLessonUsage` now upserts selection rows via `RecordLessonSelection` (rank/basis defaults for legacy callers).

**Deterministic feedback policy** (`db/rsi_feedback.go`):

- `LessonFeedbackScore(improved, adverse, exposures) = clamp(improved - adverse - 0.05*exposures, -1, 1)`, rounded to 3 decimals. Ranking keeps existing relevance → scope → kind → support order, then uses feedback score before the fewer-uses tie-break; legacy/no-feedback lessons score 0 so existing order is unchanged.
- Outcomes are associated per task via `RecordLessonOutcome` (single lesson), the low-level `RecordTaskLessonOutcomes` helper, or the production `RecordTaskFindingLessonOutcome` path (finding-level disposition events, described below) and link `outcome_ref_kind`/`outcome_ref_id` (e.g., `finding_status`, `finding_retest`). `used` is set when an outcome is recorded. Because rows are keyed per task, outcomes accumulate across tasks.
- **Auto-retirement**: a non-retired lesson with final `adverse >= 3` and `adverse > improved` is retired deterministically with an evidence reason (`auto-retired: N adverse outcomes vs M improved (threshold 3)`), `retired_by` actor and an `lesson.auto_retire` audit row. Restoring a lesson keeps its history; future adverse outcomes can retire it again once the threshold is met. Provisional/pending outcomes never count toward these totals or retire a lesson.
- Operator lifecycle: `RetireLesson` (reason required) / `RestoreLesson` transition status with `retired_reason`/`retired_by` and `lesson.retire`/`lesson.restore` audit rows; retired lessons are excluded from `TaskLessons` and never re-admitted by Dreamer advice (existing rule).
- Existing conflict suppression (positive vs negative same cue), company/category scope filtering and `RenderLessons` shape are unchanged; `rsi_capability_snapshots` metrics read `rsi_lesson_usage` row counts unchanged (new columns are inclusive).
- Operator endpoints: `GET /api/rsi/lessons?status=&kind=&company_id=&limit=&before_id=` (with `usage`/`effectiveness`/`retirement` aggregates), `POST /api/rsi/lessons/{id}/retire`, `POST /api/rsi/lessons/{id}/restore`. Existing `GET /api/tasks/{id}/lessons` returns the additive lesson fields unchanged in shape.
- Scope note: the outcome association API/DB and the automatic hooks from finding status, triage, retest, acceptance, critic and task-terminal paths are implemented and tested (T082); association is best-effort after the finding/task commit and never rolls back the durable decision.

## Review hardening (slice-5 review fixes, commit 50695ab)

- **Injected-only feedback/baseline**: only `mode='inject' AND injected` usage rows count toward ranking/effectiveness/auto-retirement; shadow rows (`injected` forced false in shadow mode) are logged for comparison only. Outcomes count only after the lesson's dedicated `feedback_baseline_at` baseline (not `updated_at`, which extraction upserts and auto-retirement advance for recency), and `RestoreLesson` sets a fresh baseline so neutral/improved outcomes never re-retire a restored lesson; fresh post-restore adverse outcomes can retire it again. An auto-retired lesson still reports the outcomes that retired it. Rows with `outcome_provisional=true` are excluded from all outcome totals and from auto-retirement; they are recorded and visible but not scored until a final disposition resolves them.
- **Live-evidence gate**: `RestoreLesson` is refused without at least one live `rsi_lesson_evidence` row; `TaskLessons` requires live evidence and `RenderLessons` skips zero-support lessons.
- **No silent auto-unretire**: `upsertLessonQ` never changes a retired lesson back to candidate; operator restore is required.
- **Selection metadata preserved**: outcome-only updates keep the original `selection_rank`/`relevance_score`/`selection_basis`; batches are atomic; shadow `Injected:true` is ignored; `outcome_ref_kind`/reasons are bounded and control-free (NUL rejected).
- **Skill routing**: `context_fingerprint` must match `ctx:<32 hex>` (caller cannot store raw context), duplicate rejected skills refused, outcome updates are audited (`skill_routing.outcome`), `LinkSkillUsageToDecision` rejects cross-task/cross-agent links and re-linking, `GET /api/rsi/skill-routing-decisions` accepts `agent_key`, and feedback read errors set `Fallback=true` via `SkillFeedbackAdjustmentsChecked`.
- Remaining follow-ups: DB-layer caller trust for caller-supplied basis/outcome authority/fingerprint remains (the feedback APIs are operator-only today; T082/T084 worker hooks pending); worker prompt still uses base catalog routing.

## Outcome association write paths (T082)

`rsi_lesson_usage.outcome` is associated best-effort after the finding/task commit by: direct status changes, notifying status changes, structured triage verdicts (`finding_triage`), completed retests (`finding_retest`), triage acceptance (`finding_accepted`), critic verdicts (`critic_<verdict>`), and terminal task status (`task_terminal`: done improved, failed/timeout adverse). Hooks never roll back the finding/task decision if association fails.

### Outcome precedence (schema v72, F-L02/OPS-04)

- **Per-finding state**: `rsi_task_finding_outcomes` stores the latest authoritative outcome for each `(task_id, finding_id)`. A later disposition for the *same* finding replaces its previous outcome, so a confirmed finding that becomes `false_positive` (or back again) corrects the injected lesson signal instead of leaving the first answer in place. The task-level aggregate is recomputed into every injected `rsi_lesson_usage` row for the task after each event.
- **Status mapping**: `confirmed`/`fixed`/`resolved` → improved; `false_positive`/`ignored`/`duplicate`/`risk_accepted` → adverse; `needs_evidence`/`needs_review` → neutral (pending triage, not a lesson failure). Completed retests: `fixed`/`reproduced` → improved, `inconclusive` → adverse **provisional**. Critic `overturn` → adverse; critic `downgrade` → adverse **provisional**. Triage acceptance → improved. Terminal task fallback: `done` → improved, `failed`/`timeout` → adverse.
- **Task aggregate**: across the findings of one task, a final adverse disposition dominates final improved outcomes (a false positive cannot be masked by another finding being confirmed); pending neutral findings do not erase a final outcome. Adverse outcomes marked `outcome_provisional=true` (inconclusive retest or critic downgrade still awaiting review) replace a prior improved outcome and remain visible, but are excluded from ranking counts and auto-retirement until a final disposition replaces them. When all findings are confirmed again, the task outcome returns to improved.
- **Fallback guard**: `task_terminal` only fills usage rows that still have no outcome. Any finding-level disposition (including a neutral pending state) supersedes the task-terminal fallback, in either direction; the task terminal hook cannot clobber a finding's final adverse outcome.
- **Operator override**: `RecordLessonOutcome` and `RecordLessonSelection` with an explicit outcome still write directly and clear `outcome_provisional`; `RecordTaskLessonOutcomes(overwrite=false)` remains the low-level fill-empty-only helper for callers that want it.
- **Sticky retirement**: once auto-retired (or operator-retired), a lesson is not silently restored by a later corrected outcome; an operator `RestoreLesson` is still required. Provisional outcomes never retire a lesson in the first place, and a corrected final outcome updates effectiveness aggregates.

### Retest downgrade claim retraction (T100)

An `inconclusive` retest on a deliverable finding sets status `needs_review`, resets `verification_status` to `not_assessed`, withdraws finding/retest lesson evidence (retiring evidence-less lessons), and annotates capability facts proven by the finding as retracted (`verified=false`, audit + `capability_retracted` event). A `fixed` retest keeps retest-derived caution lessons and does not retract the capability.
