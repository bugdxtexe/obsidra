# Autonomous LLM / review lane audit

Date: 2026-12-15 (after task 82 was paused at 04:12:36 UTC)
Scope: every autonomous or background LLM/agent path in the Go codebase, with
live `llm_usage`, `task_dreamer_state`, `conversations`, and scheduler evidence.
No live LLM calls were made for this audit; task 82 stays paused.

> **Status:** the inventory and duplicate findings below describe the **deployed
> binary** (`f3452da`) that was audited. The overlapping blindspot/missed-review/
> Dreamer lanes have since been merged into one automatic reviewer — see
> "Merged single autonomous reviewer (implemented)" at the end. The deployed
> binary was not changed; task 82 remains paused and no reviewer is running live.

## Why this exists

The A/B postmortem found that task 82 kept spending after its second flag and
that all four cold-review calls failed open. A follow-up question — "is the
missed-reviewer another lane beyond Dreamer?" — exposed a broader problem:
there are several independent automatic reviewer/agent lanes, some overlap,
some are not pause-safe, and three of them never reached the cost ledger at all.

Method: enumerate every `llm.Provider.Complete/Stream` caller, every background
goroutine and scheduler tick, every agent trigger, and every conversation-run
path; then reconcile against the live Postgres ledger.

## Live stop state (verified 05:30 UTC)

- Task **82**: `paused=true`, no worker/planner/triager activity since 04:12:36.
- `missed_review_interval_min = 0` (auto-fire off).
- `programs.insights.auto = false` (hunt-board auto passes off).
- `task_dreamer_state.enabled` true count = **0** (all Dreamer passes off).
- After 04:30:25 UTC the only new LLM rows are 18 `goals` calls
  ($0.0042, `POST /api/tasks/goals/preview`, 05:29–05:32:51). Those are
  human/UI goal previews, not a background lane. No agent/reviewer/compactor/
  dreamer/blindspot row has appeared since cleanup.

## Autonomous LLM/agent lane inventory

| Lane (worker) | Call site / trigger | How it starts | Disable switch | Paused/queued safe? | Attribution before fix | Live cost evidence |
|---|---|---|---|---|---|---|
| `planner`, `worker` | `agent/planner.go`, `agent/worker.go`; task engine | Task running loop | Task pause/delete | Yes (engine stops) | `expN-role` session → task/worker | Task 82: 1,188 worker + 164 planner = **$3.1636** of recorded $3.1694 |
| `compactor` | `agent/compaction.go`; context-window compaction | Automatic during agent loop | Compaction config; task pause | Yes | `expN-compactor` | All-time 4,423 / **$1.44**; task 81: 224 / **$0.1968**; task 82: 0 |
| `main` | `server/conversations.go` manual chat | Human UI message | None needed (human) | n/a | `conv-N` + explicit main lane | Task 82: 3 / $0.0019 (human "any flags" at 04:30); task 81: 5 / $0.0036 |
| `goals` | `server/task_goal_preview.go`; `POST /api/tasks/goals/preview` + goal rewrite | Human/UI task setup | n/a | n/a | Explicit lane, task may be null | All-time 633 / **$0.30**; task 82: 2 / $0.0011 |
| `hunt-board` | `server/programinsights.go`; program insight pass | Periodic per-program auto pass | `programs.insights.auto` (now false), `enabled`, `max_per_run` | Global, not task-bound | Worker set, task null | All-time 7,131 / **$0.26**; recent 3 calls; disabled |
| `js_deep_re` | `server/js_deep_re.go`; deep JS analysis on discovered JS | Tool/discovery-triggered background | No explicit on/off; per-file budget | Stops with task activity | Explicit worker + task | All-time 4,420 / **$0.95**; task 82: 1 / $0.0020 |
| `vision` | `server/vision.go`; `analyze_image` tool | Agent/human tool call, approval-gated | `vision_auto_approve` / operator approval | No new calls when paused | Explicit `vision` lane | All-time 998 / **$1.11**; task 82: 0 |
| `reviewer` (missed-review) | `server/missed_review.go:487` `missedReviewSweep`; scheduler tick, 60m cadence default | **Automatic**, independent of agent triggers | `missed_review_interval_min=0` (now set) | **NO before fix** — ran on paused task 82; queued also not skipped | Worker set, **task null** | All-time 146 / **$0.26**; task 81: 9 / ~$0.0393; task 82: 3 / **$0.0125** after pause |
| `blindspot_llm` | `agent/blindspot_llm.go:50` `blindspotLLMSection`; planner calls every ≥4 rounds on real triggers | Automatic inside planner (Tier-1) | No standalone switch; gated by triggers/concurrency | Stops with planner pause | **Worker empty** (task id present) | All-time 25 / **$0.01**; task 82: 2 / **$0.0011** (03:54 accepted, 04:12 rejected) |
| `dreamer` | `server/dreamer.go:63/125`; background loop + `task_dreamer_state` lease | **Automatic** background consolidation; default on per task | `task_dreamer_state.enabled=false` (all off now); `OBSIDRA_DREAMER=off` env | Yes — `engineOK` skips paused/deleting/settling | **None** — raw provider bypassed `llmrec.Wrap`; no `llm_usage` rows | `task_dreamer_state`: 10 tasks, **168,197 in / 189,083 out tokens**, all-time; task 82: 2 passes, **10,927 / 15,448**, last 03:54:10 `reflection_failed` |
| `triager` | Agent trigger `report_finding` + `update_finding_escalation`; `server/scheduler.go` `recoverTriage`; `server/triage_tools.go` | **Automatic** on finding events + 15m/3h recovery lanes | Disable agent triggers; recovery code (no single switch) | Trigger runs on events; **triage recovery did NOT skip paused/queued** (fixed) | **Worker/task null** (`conv-N` sessions unparsed) | All-time **10,367 / $7.96** (537 convs); task 81: 97 / **$0.1607**; task 82: 111 / **$0.2178** |
| `recon_hunter` | `server/recon_agent.go:290` auto dispatch on wide-scope launch; trigger `request_deep_recon` | **Automatic** for qualifying task description; parallel agent | Trigger enabled; marker; no global switch | Runs from launchTask only | Worker/task null (`conv-N`) | All-time **972 / $0.45**; task 82: 0 |
| `mobile_pentest` | `server/mobile_agent.go:293` auto dispatch on mobile target; trigger `request_mobile_pentest` | **Automatic** for mobile/APK descriptions; parallel agent | Trigger enabled; marker | Runs from launchTask only | Worker/task null (`conv-N`) | All-time **7,341 / $4.51**; task 82: 0 |
| `reporter` | Agent trigger `report_finding` (fallback lane) | Disabled (`enabled=f`) | Disabled by design; triager owns reports | n/a | `conv-N` if re-enabled | 0 conversations all-time |
| `retester` | Manual `/findings/{id}/retest`; `server/finding_retests.go` | Human endpoint only | Agent disabled=409 | n/a | `conv-N` if used | 0 conversations all-time |
| `judge` (intercept) | `server/intercept.go:56` fallback LLM rule judge | Automatic per tool call when no intercept rule matches | Interceptor rules/approval config | No new tool calls when paused | Explicit `judge` lane | 0 calls all-time |
| `cold_validator`, `cold_owner` | `server/cold_review.go:141`; on accepted triage | Automatic acceptance gate | Gate code; fail-open | No triage acceptance while paused | Explicit lanes + task | Task 82: 4 / **$0.0016**; all 4 failed JSON parse at 900-token cap (fixed `47deb7f`, not deployed) |
| `second_account_replay` | `server/second_account_replay.go`; host-executed replay | Automatic after acceptance | Part of acceptance gate | Paused task: none | Deterministic host path | Task 82: 0 |
| `planner` blindspot Tier-0 | `agent/blindspot.go`, `agent/planner.go` | Deterministic, no LLM | n/a | n/a | n/a | $0 |
| `side_questions` (`btw`) | `server/side_questions.go`; `expN-btw-*` | Human side question | n/a | n/a | Human-triggered | Included in human chat/worker rows |

Background loops that do **not** call an LLM: `runHuntMemoryGC`,
`runMemoryGC`, `runEvPriorLearning`, `runLegislationGenerator` (deterministic
drafting only), `captureHealthLoop`, `startTrafficDiscoveryLoop`,
`reconcileProviderCosts`, `evidenceStore().RunGC`, notifier, chat bridges.
There is no hidden `Complete`/`Stream` call site outside the lanes above.

## Duplicate / overlapping findings

### D1 — Four "what did we miss / blindspot" layers, three with LLMs

1. `agent/blindspot.go` — deterministic Tier-0 audit in every planner round.
2. `agent/blindspot_llm.go:50` — Tier-1 LLM synthesis every ≥4 planner rounds on
   real triggers; direct `Complete`; only a 4-round cooldown; no setting.
3. `agent/dreamer.go` (`proposal.Kind == "blindspot"`, `filterDreamerBlindspots`)
   — background Dreamer writes blindspot intents and dedupes them only against
   existing open/settled intents.
4. `server/missed_review.go:20` — Tier-2 independent post-hunt "what did we
   miss?" reviewer; own evidence pack, own prompt, own `missedDuplicate`
   dedupe, 60m auto cadence, writes hints.

These overlap heavily in purpose, evidence used, and output (divergence
advice/hints) but share **no cooldown, no dedupe, and no budget**: Dreamer,
blindspot-llm, and missed-review can all review the same task in the same
session. On task 82 all three ran: Dreamer 2 passes + blindspot-llm 2 calls +
missed-review 3 calls (the last after pause).

### D2 — Missed-review auto-fired on a paused task

Root cause:

- `RunningTasks()` (`server/manager.go:2041`) returns every non-terminal task,
  including user-paused/queued tasks.
- `missedReviewSweep` (`server/missed_review.go:501`) iterated that snapshot and
  passed literal `running=true` into `missedReviewDue`.
- Recency gate (node in last 15m) still passed at 04:24 because the last node
  was 04:12; the missing interval was 60m from first activity (03:23).

Evidence: task 82 paused 04:12:36 (`[task] #82 paused`); missed-review auto-fire
at 04:24:10 (`the reviewer model returned an unparseable review`) and 04:26:04
(`verdict=incomplete`); 3 LLM calls, **$0.0125**. Dreamer explicitly skips
paused tasks (`engineOK`), so this was a gate missing only in missed-review.

Fix: `missedReviewTaskInactive` skips `Paused` and `Queued`; sweep also checks
`engine.IsPaused`; test `TestMissedReviewTaskInactiveSkipsAutoFire`.

### D3 — Triage recovery can re-fire on paused/queued tasks

`PendingFindingsForTriageRecovery` (`db/findings_triage_recovery.go:31`) joined
`tasks` only on `deleted_at IS NULL`, so a paused task with a pending finding
would get a new triager conversation. Fixed with
`COALESCE(t.paused,false)=false AND COALESCE(t.queued,false)=false`; test
`TestPendingFindingsForTriageRecoverySelectsOrphans` now inserts a pending
finding on a paused task and asserts exclusion.

### D4 — Duplicate triage of the same finding (#281)

Task 82 finding #281 was triaged **twice**:

| Conversation | Lane | Time | Calls / cost | Outcome |
|---|---|---|---|---|
| `conv-711` | initial `report_finding` trigger | 03:28:57–03:33:54 | 29 / **$0.0618** | ended after malformed `bind_reviewer_evidence` traffic_refs payload; model emitted "Let me redo it cleanly..." as final text with no tool call; **no verdict**; finding stayed `pending` |
| `conv-712` | initial trigger for #282 | 03:33:42–03:38:13 | 35 / **$0.0475** | #282 accepted 03:38:10 |
| `conv-713` | **triage recovery** for #281 | 03:44:52–03:49:35 | 25 / **$0.0711** | #281 accepted 03:49:32; latency 20.6m from report |
| `conv-714` | `update_finding_escalation` trigger for #282 | 03:55:57–03:58:12 | 22 / **$0.0374** | escalation confirmed `not_escalatable` |

Total triager task 82 = 111 calls / **$0.2178**; #281 alone cost **$0.1329**.
The recovery lane exists to rescue interrupted runs, but it re-runs the whole
verification from a new conversation; the initial `conv-711` was not actually
interrupted (run budget 1200s, used ~5m) — it ended prematurely after the agent
returned a non-tool final message. The 15m min-age + 20m retry-gap design means
the duplicate is not detected until after the first conversation is long gone.

### D5 — Acceptance/review chain has multiple LLM judges (mostly intentional)

Per accepted finding: triager verdict → cold validator → cold component owner
(`cold_review.go`) → deterministic clean replay / second-account replay;
separately there is the manual `retester` and the intercept `judge`. These are
layered gates, not accidental copies, but they multiply LLM cost per finding
and only the triager/cold paths carry task attribution. Keep the independent
gates; do not merge them blindly. The cold gate's fail-open 900-token bug is
fixed in `47deb7f` (1800-token first attempt + compact-JSON retry), not deployed.

### D6 — Specialist auto agents overlap planner/worker recon/mobile

`recon_hunter` (wide-scope tasks) and `mobile_pentest` (mobile/APK tasks) are
launched as parallel LLM agents on top of planner/worker; the planner is told
not to duplicate their work, but there is no shared budget. All-time cost:
**$0.45** and **$4.51**. Neither ran on task 82. They are deliberate specialist
lanes; flag for explicit budget/opt-in rather than silently merging.

### D7 — Cost ledger blind spots (all confirmed with live data)

1. **Trigger conversations (`conv-N`)**: `llmrec.parseSession` only understands
   `exp<N>-role`; conversation runs (`server/conversations.go`) never called
   `WithWorker`/`WithTaskID`. Result: **18,680 calls / $12.92 all-time** in the
   empty-worker/null-task bucket: triager **$7.96** (537 convs), mobile_pentest
   **$4.51** (133), recon_hunter **$0.45** (42). Task 82 triager $0.2178 and
   task 81 triager $0.1607 were completely outside their task cost.
   Fix: tag worker = `c.AgentKey` in `runConversationTurn`; tag task id in
   `runConversationSyncWithTask`.
2. **Dreamer**: `runDreamerPass` built `cfg.NewProvider()` directly, bypassing
   the cached `llmrec.Wrap` provider used by every other lane; no `llm_usage`
   rows exist for it. `task_dreamer_state` records **168,197 input / 189,083
   output tokens** all-time and 10,927/15,448 for task 82. Fix: wrap the
   production provider with `llmrec.Wrap`, tag `worker=dreamer` and task id.
3. **blindspot-llm**: direct planner-context `Complete` with session
   `blindspot-llm-*`; task id present but worker empty (25 calls / $0.01
   all-time; task 82 2 / $0.0011). Fix: tag `worker=blindspot_llm` and task id
   from `RunInfoFrom(ctx)`; test asserts both.
4. **missed-review**: worker `reviewer` set, but no task id (146 calls / $0.26
   all-time, all null task). Fix: `WithTaskID` in `runMissedReviewCore`.

### D8 — Corrected A/B spend (ledger vs true)

The earlier A/B numbers were **recorded `llm_usage` only**; they undercounted
background lanes.

| Run | Recorded (`llm_usage`) | Hidden / unrecorded | True estimate |
|---|---|---|---|
| Task 81 baseline (197m, 1 flag) | 4,774 calls / 478.13M / **$11.5552** (pre-deploy snapshot; +5 human chat calls $0.0036 = $11.5588) | triager convs 5.71M / **$0.1607**; missed-review 9 calls / ~0.011M / **$0.0393**; Dreamer disabled | **~$11.7588 / ~483.85M** (1 confirmed, 1 submitted flag) |
| Task 82 A/B (paused 49m, 2 flags) | 1,364 calls / 143.76M / **$3.1712** (includes 3 human main calls $0.0019; at pause 1,361 / 143.68M / $3.1694) | triager convs 8.94M / **$0.2178**; missed-review 3 calls / **$0.0125**; Dreamer 2 passes 10,927 in / 15,448 out (unrecorded, cost unknown); blindspot-llm 2 calls $0.0011 already inside recorded | **≥ $3.4015 + Dreamer** (engine-only ≥ $3.3997 + Dreamer); input **~152.7M incl human / ~152.6M engine**; cost/confirmed **≥$1.70** |

So the A/B was even more cost-efficient per observed result than the raw
ledger suggested ($1.70 vs $11.76 per confirmed; ~76M vs ~484M input per
confirmed), while also showing where the hidden spend was. The A/B is still a
partial, paused run and cannot be presented as a full-duration causal result.

## Fixes in this change (local; not deployed)

- `server/missed_review.go`: skip paused/queued tasks in missed-review sweep;
  tag task id; `TestMissedReviewTaskInactiveSkipsAutoFire`.
- `db/findings_triage_recovery.go`: skip paused/queued tasks in recovery query;
  `TestPendingFindingsForTriageRecoverySelectsOrphans` covers a paused task.
- `server/conversations.go`: attribute conversation LLM calls to agent key and
  task id.
- `agent/blindspot_llm.go`: attribute `blindspot_llm` lane + task id;
  `TestBlindspotLLMAttributesWorkerAndTask`.
- `server/dreamer.go`: wrap production provider with `llmrec.Wrap`, tag
  `dreamer` + task id.
- Previously committed on this branch: `47deb7f` (cold-review token cap/retry),
  `a53ba3f` (flag/spend audit + bench stop guards + A/B postmortem).

## Recommended consolidation (next, needs product choice)

1. Pick **one** post-hunt LLM blindspot reviewer per task: either missed-review
   (60m/post-hunt) or Dreamer blindspot proposals; disable the other for normal
   hunts (keep planner Tier-0 deterministic always, and keep Tier-1 only if it
   stays trigger-gated). Share a single cooldown/dedupe ledger and a budget.
2. Add one global **autonomous LLM kill switch / daily budget** setting read by
   scheduler, Dreamer, insights, missed-review, triggers, and planner Tier-1;
   enforce paused/queued at that choke point instead of per lane.
3. Fix triage duplication: record the initial triage run's start and whether it
   is still in flight; skip recovery while the initial conversation is alive
   (the 15m min-age currently allows re-fire after an early ended turn). Require
   the triager to emit `set_finding_triage` before a final answer, or resume the
   same conversation instead of starting a new full verification.
4. Keep layered acceptance gates (triager, cold validator/owner, clean replay)
   but budget/count them explicitly; deploy the cold-review token-cap fix after
   approval.
5. Put recon_hunter/mobile_pentest auto-dispatch behind explicit per-task
   opt-in or a budget, given they duplicate part of planner/worker coverage.

## Merged single autonomous reviewer (implemented, not deployed)

The overlapping layers were merged into **one** automatic task reviewer:

- **One lane, one code path:** `server/reviewer.go` (`reviewerSweep` in the
  scheduler + `runReviewerCore`). `POST /api/tasks/{id}/review` is the canonical
  force-run; `POST /api/tasks/{id}/missed-review` remains an alias. Manual is
  only a force-run/debug path; the normal path is automatic.
- **Removed independent blindspot/missed features:**
  - deleted deterministic planner blindspot `agent/blindspot.go`;
  - deleted planner Tier-1 blindspot LLM `agent/blindspot_llm.go`;
  - removed the planner injection/log block from `agent/planner.go`;
  - stripped blindspot proposals from Dreamer (`agent/dreamer.go`,
    `server/dreamer.go`): proposal kind `blindspot` is rejected; no blindspot
    filters remain. Dreamer writes facts/lessons only (advice is an inferred
    fact, never an intent/hint/planner action), default **off**
    (`OBSIDRA_DREAMER` must be `on`/`shadow`; metered/attributed when on);
  - replaced the old 60m `missedReviewSweep`/pack with the unified reviewer.
- **Automatic trigger (budgeted, not deterministic blindspot logic):**
  `reviewerSweep` runs at most once/minute for active non-terminal tasks only.
  It skips paused/queued/deleting/engine-paused tasks. Deterministic gating
  only decides **when** to spend; it never selects blindspots or curates the
  evidence. It also skips dormant tasks (no node in 15m) and applies a
  boot-grace anchor (first review waits one interval after process boot) so a
  restart cannot trigger a review burst. Defaults (settings keys):
  - `reviewer_auto_enabled` = true;
  - `reviewer_interval_min` = 20 (0 disables);
  - `reviewer_min_new_nodes` = 20;
  - `reviewer_max_per_task` = 6;
  - `reviewer_max_per_day` = 12 (global);
  - `reviewer_max_actions` = 2.
  Budget counts come from metered `llm_usage` rows with `worker='reviewer'` and
  the task id. Every failure path (no provider, provider error, empty,
  unparseable after one compact retry) records a `Missed-opportunities review
  failed` activity, which anchors cooldown so a broken provider cannot retry
  every sweep; metered calls count budget.
- **Raw evidence, not a deterministic pack:** `buildReviewerPack` dumps task
  text/deadline, every finding's raw fields (including structured
  `{"by","poc"}` evidence via `missedPayloadText`, worker/class/severity and
  standalone finding id), every intent state, facts (detail/evidence/
  confidence), active hints, health/activity digests, and scope up to 150 KB.
  Per-field clips are marked with `…`; section caps and the byte budget set the
  explicit truncation marker; query failures render as `UNAVAILABLE` rather than
  empty state. No lossy top-N/class-histogram selection. Citations accept both
  rendered **node IDs** (`node #N`) and standalone **finding IDs**
  (`finding #N`); both namespaces are registered in the action validator, and
  the prompt/dump state that both are citable. Dreamer-style untrusted-data
  framing wraps the dump, with an explicit prompt-injection rule.
- **One output path:** validated P1/P2 actions (must carry a dimension tag,
  evidence IDs must be node IDs actually rendered in the raw state, deduped
  against **all** intent states and **all** hints including expired/consumed
  ones and prior reviewer actions read straight from the DB, capped by
  `reviewer_max_actions`) become `source="reviewer"` hint nodes; the report is
  stored as one `worker="reviewer"` activity. Every call is tagged
  `worker=reviewer` + task id via `llmrec`, uses the task's model provider, and
  sends the raw state inside an explicit untrusted-data envelope with a prompt-
  injection rule.
- **Pause safety:** automatic reviews never fire on paused/queued/terminal/
  engine-not-started tasks; eligibility is rechecked immediately before the
  provider call, and if a task becomes paused/terminal mid-call, the report is
  stored but no automatic hints are written. This closes the 04:24/04:26
  post-pause burn on task 82.
- **Dedupe now covers all states and expiry:** the old missed-review deduped
  only active hints + open intents; the unified reviewer reads dedupe material
  directly from the DB (all intent states, all hint rows regardless of TTL,
  reviewer hints unwrapped to their action summaries), so it cannot re-propose
  finished work or repeat actions after the 30m hint TTL expires. Short exact
  repeats dedupe; containment applies only to non-trivial summaries (>=24
  runes) so short generic intents do not permanently block new actions.

Tests covering the merge:

- `TestReviewerSettingsAutonomousDefaultsAndOffSwitch` (auto on by default; off
  switches work);
- `TestReviewerDueGate` (paused/inactive, cooldown, min new nodes, task/day
  budgets);
- `TestReviewerSweepAutoFiresOnlyForActiveTasks` (sweep does not fire on a
  paused task, auto-fires once on an unpaused due task, attributes the call,
  writes one hint + review activity);
- `TestBuildReviewerPackIncludesRawState` (full report/evidence, all-state
  intent, facts, hints, IDs, dedupe set);
- `TestReviewerCoreWritesValidatedHintsAndAttributes` (validation, dedupe,
  action budget, attribution, hint source);
- `TestReviewerAutoPausedDuringCallWritesReportButNoHints`;
- `TestReviewerHistoryReadsMeteredCallsForBudget`;
- `TestDreamerRejectsBlindspotProposals`,
  `TestDreamerWritebackIsMemoryOnlyFact`,
  `TestDreamerModeFlag` (default off), updated meta-proposal tests.

Not deployed by this change: live `/api/health` verified `version=262eb18` at
06:32 UTC (another session's upload commit; it still carries the pre-merge
reviewer lanes). `f3452da` was the A/B binary during the audit. Task 82 stays
paused. Task 83 (created 06:22 UTC by another operator/session) is active and
spending (`llm_usage` after 05:32 UTC: 302 calls / $0.5561 at 06:32 UTC); none of
that is the new reviewer, which is not live. No live reviewer LLM calls were
made during development. Old live setting `missed_review_interval_min=0` is
legacy and unread by the new reviewer; on deploy the reviewer defaults to
automatic with the budgets above.
