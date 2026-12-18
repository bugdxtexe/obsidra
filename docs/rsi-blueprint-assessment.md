# RSI Blueprint — Deep Phase 0 Assessment

Date: 2026-12-16 (≈14:20–14:45 UTC). Spec: the RSI vision blueprint (five planes,
Phases 0–5, §16 principles). Baseline inspected: git `87f483e`, live panel
`7e1ed39`, live DB aggregates from the VPS Postgres at 14:26 UTC.
Method: three read-only source traces (research loop, memory loop, control/
evidence/eval) plus live SQL aggregates. Every verdict below cites code or
measured data. Status vocabulary:

- **REAL** — wired into the running system and observed to operate.
- **PARTIAL** — machinery exists but has a named hole that caps its value.
- **NOMINAL** — schema/prompt/prose exists; no code path exercises it.
- **MISSING** — nothing to reuse.

Design text is never counted as implementation.

---

## 0. Live capability baseline — the system is not yet learning

Read from the VPS database (`obsidra`), 2026-12-16 ~14:26 UTC:

| Signal | Measured |
|---|---|
| Tasks | 42 total: 30 created, 7 timeout, 3 done, 2 running |
| Findings | 228: 138 `unverified`, 90 `verified` (severity: 94 medium, 77 high, 39 low, 18 critical) |
| Hypotheses | 341: 168 refuted, 125 proposed, 35 blocked, 10 testing, **3 confirmed** |
| Hypothesis confidence | mean **0.433**; never updated after creation |
| Terminal causes | clean_negative 160, finding_filed 13, budget_exhausted 13, waf_filtered 11, auth_expired 10, tool_error 3, rate_limited 2 (15 proposed rows still carry a stale terminal_cause from before reopen) |
| Competing hypotheses | 20 intents with >1 sibling hypothesis out of **319** intents with any hypothesis (6%) |
| RSI lessons | 35 rows, all `candidate`/`caution`; **0 usage rows**; mode flag unset (default off) |
| Dreamer | `task_dreamer_state.enabled=true` rows: **0**; passes_today historical sum 40; `OBSIDRA_DREAMER` unset (default **off**) |
| LLM spend | 208,347 `llm_usage` rows, 21.0B input tokens, $175.43 recorded cost |
| Skills | 357 `skill_usage` calls; usage never feeds selection |
| Benchmarks | evaluator exists; A/B runs are operator-driven; no calibration metric anywhere |

Interpretation: the loop *executes* (tasks, tools, hypotheses, findings appear),
but the two feedback loops that would make it self-improving are dormant:
Loop B (lessons) has almost no trigger and zero uses; `confirmed` is
effectively unreachable; confidence is never scored. A 37% stranded-`proposed`
hypothesis rate plus three legacy confirms is not an RSI baseline — it is the
absence of a funnel.

---

## 1. What genuinely works (keep; do not rebuild)

- **Task/worker loop mechanics:** intent claim with random fencing token
  (`ClaimIntentToken`, `db/exploration.go:1640`), 3×20 s heartbeat lease and
  reaper (`server/engine.go:1722-1812`), fenced settlement
  (`server/engine.go:1578-1600`), tier budgets (`agent/worker_tiers.go:280`).
- **Guarded egress once scope is declared:** sealed per-task guard policy
  (`task_guard_policy`, guard policy loader `server/manager.go:1101-1106`),
  fail-closed guard hooks, path guard for transcripts/protected evidence.
- **Evidence integrity primitives:** content-addressed snapshots with
  `req_hash`/`resp_hash`; `OpenBody` verifies hash+length before serving
  (`evidence/store.go:266`, `evidence_screenshot_test` guardrail); hash-chained
  audit log (`audit_chain_log` v47 UNIQUE(prev_hash)); optional strict
  snapshot-export path.
- **Finding acceptance gates:** triage tools require report + readiness + POE-L3
  verified evidence then a cold review veto (`server/triage_tools.go:67-152`);
  cold and component-owner reviewers are zero-tool independent prompts
  (`server/cold_review.go:25-59`).
- **Deterministic lesson admission/retirement:** cue+action+≥1 evidence row;
  withdrawal on disposition reversal retires lessons with no live evidence
  (`db/lessons.go:337-417`).
- **Working controls:** evidence- and control-ref-gated memory with a
  machine-checkable contradiction kill and 24 h TTL — the strongest correctable
  memory in the repo (`db/working_controls.go`), though only for explicitly
  captured controls.
- **Dreamer citation validator:** literal verbatim quote must be a substring of
  a supplied source, 1–4 citations, cross-task/duplicate rejected
  (`agent/dreamer.go:212-349`). Weakness: literal only (see §2.4).
- **Bench evaluator:** staged first-loss analysis with surface/input/matrix/
  vulnerability/evidence recall and precision (`bench/evaluator.go:171-230`),
  IN-22 exact-match precision.
- **Legislation proposal pattern:** generated draft → separate reviewed apply →
  terminal, dedupe by pending title (`db/legislation.go`).

---

## 2. Plane-by-plane deep findings

### 2.1 Control Plane — REAL foundation, PARTIAL boundary

- **Scope gate is conditional and default-warn.** `server/manager.go:1093-1123`:
  declared task scope is default-deny for URL egress; **undeclared scope stays
  permissive** (historical model). Out-of-scope egress is recorded but allowed
  unless the operator sets `egress_scope_mode=block`; default is `warn`
  (`server/intercept.go:34`, `guard/guard.go:664-697`). The scope checker itself
  returns `allowed=true` when `TaskDeclaresScope` errors
  (`server/manager.go:1117`). Blueprint §16.1 (discovering an asset does not
  authorize testing it) is not automatic: a newly discovered host is outside a
  declared scope and warn-allowed.
- **No unified risk taxonomy.** Auto-approve knobs are scattered per tool family
  (`account_auto_approve`, `vision_auto_approve`, `browser_auto_approve`;
  `server/server.go:4007-4008,4162-4169`); approval/classifier gates exist per
  surface (`server/browser_policy.go:284`), and no R0–R4 policy level exists
  anywhere (repo grep for a risk-level taxonomy: none).
- **Isolation/termination present:** host-mode sandbox task UID `20000+taskID`
  (`agent/sandbox.go:18`), path/egress guards, process kills on shutdown and
  per-task engine controls.
- **Sealed guard hashes policy** per task revision, validated at eval; history
  is write-once (`task_guard_policy`, v60).

Verdict: the control plane is real, but authority is enforced by many local
gates whose aggregate is weaker than the blueprint's single policy plane.

### 2.2 Research Plane — loop REAL, intelligence NOMINAL

- **Hypothesis lifecycle is structurally broken for improvement.**
  `CloseHypothesis` accepts only `refuted|blocked`
  (`db/canonical_hunting.go:672-705`); `CloseStateForCause` maps any
  non-blocking cause to `refuted` (`:656-662`), so `finding_filed` closes as
  `refuted`. `propose_hypothesis` rejects terminal states
  (`agent/tools_canonical.go:56-66`). `confirmed` has **no reachable writer**;
  the 3 confirmed rows are legacy, last updated 12-04/12-06. Consequence: the
  validation funnel cannot be computed honestly; a filed finding is recorded as
  a refutation.
- **No competing hypotheses.** `ProposeHypothesis` always INSERTs; no sibling
  grouping/dedupe (`db/canonical_hunting.go:612-631`). Workers propose one
  hypothesis per intent in practice (20/319 intents have >1). Planner prompts
  never mention the hypothesis tools; a worker uses them ad hoc from a skill
  nudge. `ClaimedIntentID` is never set.
- **No falsification / experiment structure.** No columns for predicted
  observations, falsifiers, alternative explanations, or a distinguishing
  experiment. The only falsifier language lives in free-text prompts
  (`agent/worker.go:426`, `agent/planner.go:624`) and one KB row
  (`db/kb.go:364`). The closed-hypothesis guard blocks untested coordinates
  after a refuted close while the worker may have tested only one variant.
- **Confidence is never scored.** Stored at create (default 0.5, clamped),
  ordered by, then dropped from planner overview (`agent/tools.go:590-596`).
  No update path; no Brier/ECE calibration anywhere in the repo (search hits
  are recon "baseline-calibrated" probes and token estimates).
- **Capability ledger over-claims.** `record_capability` requires evidence, but
  auto-extraction is keyword-based and sets `verified:true` when text merely
  mentions markers like `..;/` or "waf bypass"
  (`agent/capability.go:324-329,457-468`). `required` capabilities have no
  dispatch/blocking path (only overview + synthesizer prompts). Phantom
  `verified` capabilities can drive chain synthesis and planner budget.
- **EV planner is real but static.** `payout×likelihood/cost`
  (`db/intent_value.go:137-176`); Beta-smoothed class priors learn and refresh
  (`db/ev_learn.go:265-309`); **`ev_score` is computed once at intent insert**
  (`db/exploration.go:227-246`) and never rescored when priors or evidence
  change. `budget_max_intents` is stored/prompted ("about 12") with no
  enforcement in `add_intent`. No information-gain / value-of-information term;
  no hypothesis linkage in intent items; no predicted-outcome stopping rule.
- **Edge/WAF handling is labels only.** `ClassifySurfaceAccess` is status-only
  (`db/surface_access.go:25-54`): 403→`forbidden_policy`, 429→`other` (no
  case), 200 challenge pages→`reachable`. Terminal causes (`waf_filtered`,
  `auth_expired`, …) are a manual LLM enum (`agent/hypothesis.go:34`); no code
  path derives `waf_filtered` from observed 403/429/challenge responses. Edge
  probes are optional manual `probe_gateway` calls. Worker prompt even says on
  403 to "record the page blocked and move on" (`agent/worker.go:429`).
- **Reviewer/retester:** task reviewer emits report + ≤2 hints at cadence, can
  overturn nothing (`server/reviewer.go:582-596`). Cold review fires lazily at
  accept-attempt, and **fails open on provider error**
  (`server/cold_review.go:477-480`); cache keyed by evidence version so a later
  evidence change never re-fires the veto. Retester is manual; only `fixed`
  changes status (`server/finding_retests.go:170-175`); no downgrade path.

### 2.3 Evidence Plane — strong primitives, ad-hoc envelope

- Snapshots are hashed and verified on read via `OpenBody`
  (`evidence/store.go:266`, callers `server/finding_traffic.go`,
  `finding_verification.go`, `finding_traffic_export.go`). Audit chain exists.
  Gaps: no uniform evidence envelope carrying experiment id, scope snapshot,
  collector identity; provenance is per-subsystem.
- Finding gates are real (`verification_status`, `poe_level`, triage +
  cold review), but the cold-review fail-open is the single structural fail
  path in acceptance: provider down at accept time → accepted on L3 alone.
- Reviewer cannot invalidate a finding; there is no continuous adversarial
  critic lane with overturn authority (blueprint §8).

### 2.4 Memory Plane — three of five layers, and the working ones are gated off

- **Dreamer:** default **off** (`OBSIDRA_DREAMER` unset → off;
  `server/dreamer.go:38-49`). All writebacks become `KindFact` nodes with
  `state=confirmed` even though payload says `confidence=inferred,
  provenance=unverified` (`server/dreamer.go:314-333`). `supersedes` relations
  are validated then dropped — no edge written (`server/dreamer.go:327-331`).
  Blindspot→intent plumbing is dead in production (no caller sets
  `dreamer_kind=blindspot`). Only `advice` proposals additionally become
  `caution` lessons (`db/dreamer_background.go:396-447`) — that is where all 35
  live lessons came from. Literal citation checks cannot catch a true-but-stale
  quote; no semantic dedupe against existing facts.
- **Loop B (lessons) is effectively inert.** `syncLessonsForFindingTx` /
  `syncLessonsForFindingsTx` (`db/lessons.go:498-536`) have **zero callers**;
  the only production admissions are Dreamer advice (dreamer off) and the
  manual HTTP endpoint. The comment claiming the manager triggers extraction on
  terminal status (`server/lessons.go:96-97`) is false. Mode flag
  `OBSIDRA_RSI_LESSONS` unset → default off; 35 lessons, 0 usage rows.
- **Lesson selection is not contextual:** company/category filter, then kind
  (positive before negative before caution), support count, id — no task-text
  relevance, recency, evidence-quality weighting, or conflict suppression;
  contradictory positive+negative lessons co-inject
  (`db/lessons.go:424-477`). Usage rows are never read back.
- **Legislation:** generated clusters → pending proposals; apply is agent-manual;
  no dismiss/expire/rollback path (the `dismissed` constant has no writer).
- **KB:** pull-only `kb_search`; token-overlap scoring with no feedback/usage
  ledger, append-only unique titles, no retirement.
- **Skills:** `Skill()` honours visibility, but **auto-routing bypasses it**:
  `routeWorkerSkillsBlock` → `SelectSkillsForIntent` reads `SKILL.md` from disk
  with no visibility check (`agent/skill_router.go:241,323`,
  `agent/worker.go:743`). A disabled skill still digests into matching worker
  prompts. `skill_usage` stats exist but never feed selection.
- **Graph facts:** `recordOneFact` writes every fact `confirmed` with no
  existing-fact lookup, dedupe, conflict or expiry (`agent/tools.go:2695-2740`);
  only hints get TTL (30 min); only working_controls gets evidence-gated
  contradiction kill. `target_learnings` is task-scoped.
- **Cross-task carriers** (exact): (a) hunt_memory counters — push + pull,
  host/root scoped; (b) RSI lessons — inject only, default off; (c)
  working_controls — push + pull, host/root, 24 h TTL; (d) KB — pull-only, never
  pushed; (e) skills — disk auto-route + voluntary `Skill()`; (f) Dreamer
  advice→lessons — requires dreamer on; (g) explicit `source_task_ids` — opt-in
  read-only; (h) shared company asset graph. Non-carriers: Dreamer facts,
  target_learnings, compaction digests.

### 2.5 Evolution Plane — MISSING (the Loop-C contract is the only artifact)

- No capability matrix, gap detector, candidate registry, benchmark gate,
  shadow evaluation, promotion, or rollback. `docs/rsi-lessons.md` names this
  explicitly. Bench A/B is real but operator-run; metrics are evaluator-side,
  not attached to any strategy version; no calibration (Brier/ECE) exists.
- Usage stats exist for dashboards (`/api/tokens/usage`, skill usage display)
  but are never aggregated into capability/gap signals.

---

## 3. Six failure scenarios the blueprint would catch

1. **Silent Loop B:** task 85 closes with a strong finding; no lesson is
   extracted because the sync hook has no caller; even if one were, the mode is
   off and the next task on the same product sees nothing. (Evidence: zero
   callers, 0 usages, flag unset.)
2. **Broken funnel:** a worker files a finding, closes its hypothesis via
   `finding_filed`, and the row lands `refuted`; `confirmed` is unreachable.
   Any "validation rate" measured today is wrong by construction; 125
   hypotheses stay `proposed` forever.
3. **Inert self-improvement:** an operator disables an outdated skill to
   improve strategy quality — workers still receive its digest through
   auto-routing. A strategy "change" at the skill layer cannot take effect, so
   Phase 5 would measure noise.
4. **Uncorrectable knowledge:** Dreamer writes an inferred fact as
   `state=confirmed`; a later contradictory exchange falls outside the
   10-activity window; both facts remain confirmed forever, and `supersedes`
   was discarded. The planner must notice via prose.
5. **Phantom capability chain:** a finding that merely mentions `..;/` mints a
   `verified` `bypass_edge_or_waf` capability, ranks a chain on a primitive that
   does not exist, and spends chain_lead budget.
6. **Edge blind spot:** ffuf hits 100% edge 403s; classifier labels
   `forbidden_policy`, no challenge fingerprint, worker records a negative,
   coordinates marked tested; planner files `clean_negative`. Same for a 200
   "Request Rejected" body, classified `reachable`.

---

## 4. Ranked gaps (impact, fix difficulty)

| # | Gap | Evidence | Impact | Fix |
|---|---|---|---|---|
| G1 | Loop B extraction trigger dead | zero callers `db/lessons.go:498-536` | memory never accumulates | small (hook status/retest paths) |
| G2 | Hypothesis funnel broken: `confirmed` unreachable, `finding_filed→refuted`, 125 stranded proposed, 15 stale causes | `db/canonical_hunting.go:656-705`; live DB | no honest validation/calibration | small |
| G3 | No capability snapshot / evolution registry / benchmark gate | `docs/rsi-lessons.md`; repo grep | RSI impossible to measure or govern | medium (plan) |
| G4 | Skill auto-route bypasses visibility; usage never feeds selection | `agent/skill_router.go:241-357` | improvements cannot take effect | small–medium |
| G5 | Contextual memory/conflict: lessons non-contextual co-inject; facts permanent; dreamer facts confirmed; no versioning | `db/lessons.go:424-477`, `server/dreamer.go:314-333` | stale knowledge compounds | medium |
| G6 | EV static (frozen `ev_score`, no VOI, unenforced `budget_max_intents`) | `db/exploration.go:227-246` | experiment choice not discriminating | medium |
| G7 | Edge model absent; status-only classifier; manual causes | `db/surface_access.go:25-54` | false negatives / false positives on defended targets | medium |
| G8 | Scope gate conditional/fail-open; no risk taxonomy | `server/manager.go:1117`; `server/intercept.go:34` | autonomy boundary weak on undeclared scope | small–medium |
| G9 | Cold review fail-open; no continuous critic/overturn; manual retester | `server/cold_review.go:477-480` | acceptance integrity hole | medium |
| G10 | Calibration absent | repo-wide search | no honest confidence | small once G1–G3 exist |
| G11 | KB no feedback/retirement; legislation no dismiss/expiry/rollback | `db/kb.go:134-163`, `db/legislation.go` | procedural memory rots | medium |
| G12 | Dreamer off; dead blindspot path; no semantic dedupe | `server/dreamer.go:38-49,309-331` | memory layer dormant | small config + medium work |

---

## 5. Phase verdicts (blueprint §15)

| Phase | Verdict |
|---|---|
| 0 Assessment | this document |
| 1 Trusted execution | **PARTIAL**: loop fencing, sealed guard, hashes, audit chain, approvals are real; scope gate is conditional/default-warn, no unified risk taxonomy, cold review fail-open |
| 2 Research framework | **PARTIAL**: hypothesis/EV entities exist; terminal truth broken, competing/falsifier/experiment entities absent; experiment selection has no info-gain |
| 3 Persistent memory | **PARTIAL**: Dreamer, Loop-B library, legislation, KB, working_controls exist; Loop-B trigger dead and default off, Dreamer off, no versioning/conflict context, KB/skills no feedback |
| 4 Advanced intelligence | **PARTIAL**: edge labels only; no edge engine, no continuous critic, no LOI/probe planning, no falsification experiment ranking |
| 5 Strategy-level RSI | **MISSING**: registry/gate/shadow/rollback not built; bench A/B manual; no calibration |

---

## 6. Honest corrections to the previous (skim-level) assessment

- Previous claim "Loop B exists" → **trigger path is dead**; lessons are
  entirely Dreamer-advice or manual, and the default flag is off (0 uses).
- Previous claim "Dreamer defaults on" → current code defaults **off**
  (`server/dreamer.go:38-49`); the earlier reading was stale.
- Previous claim "hypothesis lifecycle exists" → lifecycle table exists but
  **`confirmed` is unreachable** and `finding_filed` closes as `refuted`.
- Previous claim "skill visibility exists" → it exists only for the voluntary
  `Skill()` tool; **auto-routing ignores it**.
- Previous claim "control plane substantial" → mostly true minus the
  **default-warn / undeclared-permissive scope gate** and missing risk taxonomy.
- Previous claim "evidence plane strongest" holds; cold-review fail-open is the
  one structural hole.
- Live baseline was not measured before; it now shows the consequence
  numerically (0 lesson uses, 3 legacy confirmed, 125 stranded proposed).

---

## 7. Recommended sequence (revised, tiny-first)

**P0 measurement-integrity repairs** (do before any "RSI" claim; each small and
testable):
1. Restore Loop-B extraction trigger on finding status transitions + retest
   completion; clear stale `terminal_cause` on reopen.
2. Make hypothesis terminal truth reachable: `finding_filed` closes
   `confirmed`; `confirmed|refuted|blocked` accepted where allowed.
3. Honour `agent_skill_visibility` in worker skill auto-routing (and later feed
   `skill_usage` into selection).
4. (P1) Fix capability auto-extraction to require real evidence refs, not
   keyword mention.

**S1 — Capability snapshot + evolution registry (shadow-only).**
Snapshot over existing tables with funnel, calibration (Brier + bins), lesson
usage, skill calls, spend; versioned candidate registry with governed
lifecycle. No apply path. **Plan below.**

**S2 — Benchmark gate.** Candidate must reference bench runs/evaluator
reports; promotion precondition recorded; still human-only action.

**S3 — Shadow strategy evaluation.** Candidate prompt/skill strategy evaluated
offline against held-out/negative sets before any production injection.

**S4 — Memory correctness.** Fact versioning/supersession, Dreamer writebacks
as inferred not confirmed, contextual lesson retrieval, KB usage feedback.

**S5 — Experiment value.** Hypothesis-linked intents, EV rescore on prior
refresh, distinguishing-power/VOI term, enforce `budget_max_intents`.

Non-goals for all: no self-modifying prompts/skills, no auto-promotion, no
changes to guard/scope/approval code paths without separate review.

---

## 8. Reproduce the baseline

```sql
-- VPS, read-only
SELECT state, count(*) FROM hypotheses GROUP BY state ORDER BY 2 DESC;
SELECT verification_status, count(*) FROM findings GROUP BY 1;
SELECT status, count(*) FROM rsi_lessons GROUP BY 1;
SELECT count(*) FROM rsi_lesson_usage;
SELECT enabled, count(*) FROM task_dreamer_state GROUP BY 1;
SELECT count(*) FROM hypotheses WHERE state NOT IN ('refuted','blocked','confirmed') AND terminal_cause<>'';
```

## 9. Implementation status (2026-12-16)

Phase 5 Foundation plan (`docs/superpowers/plans/2026-12-16-rsi-phase5-foundation.md`)
implemented through Task 7; docs (Task 8) committed with it:

| Task | Commit | What landed |
|---|---|---|
| 1 Hypothesis terminal truth | `d04ab2d` | `finding_filed` closes `confirmed`; cause/state mismatch rejected; re-close refused; reopen clears `terminal_cause` |
| 2 Loop-B trigger | `174b62e` + `e927b18` | extraction wired into status, triage and retest transactions; rollback on failure; deletion withdraws finding/retest evidence and retires empty lessons |
| 3 Skill visibility | `a717ee2` | worker auto-routing filters to `agent_skill_visibility` (per-run resolver; nil = legacy unrestricted, empty = none) |
| 4 Schema v61 | `fb637e7` | `rsi_strategy_candidates`, `rsi_capability_snapshots`; schemaVersion 60→61 |
| 5 Candidate registry | `4b25da4` | validated insert/dedupe, exhaustive transitions, list |
| 6 Capability snapshot | `222c808` | read-only aggregate + Brier/binned calibration + insert/list |
| 7 HTTP surfaces | `fc9a4e9` | five `/api/rsi/*` endpoints, bounded JSON, 400/404/503 mapping; no consumers |

Verified locally with scratch Postgres: targeted `db`/`server`/`agent` tests
for hypotheses, lessons/retests, skill routing, and RSI pass; the full `db`
package passes on rerun (163.5s); `go build ./...` clean; `guard`/`intercept`
pass. `server` has two environment-only failures in the local DB
(`TestSetFindingTriageAndReadinessToolEndToEndLivePG`,
`TestAcceptedFindingBecomesEscalationCandidate`) caused by cold review calling
a real LLM profile with an invalid API key (401); the first was verified to fail
identically on baseline `c0d1109`.

**Deployed + live verified (2026-12-16):** panel binary `f88402d`
(sha256 `7bfbc6a782441f80`), schema migrated to 61, both RSI tables present.
`POST /api/rsi/capability/snapshot` (30d) stored snapshot `id=1`
(`generated_by=baseline-2026-12-16`) returning the live baseline above plus
calibration: **scored 171, Brier 0.34155**, bins
`0.8-1.0: n=56, mean_conf 0.9198, outcome_rate 0.0536` (all other bins outcome
0), `lessons_created=35`, `lesson_usage={}`, `skill_calls=357`,
`llm_calls=208347, cost_usd=175.42643`. Candidate smoke covered
create → duplicate-dedupe → `benchmarked` → illegal `promoted` (400) →
`rejected`, missing-hypothesis (400), missing-id (404), list filter; smoke row
deleted afterward (`candidates_left=0`). CI run `49782517763` for `f88402d`:
`pg=success`, `go=success`, `guard=success`, `web=success`; the remaining
`traffic-windows` job failure (pre-existing `wal_space.go` syscall.Statfs_t)
is fixed in `0d79a05`.

#### Follow-up wave (2026-12-16 evening)

| Change | Commit | What landed |
|---|---|---|
| Loop-B triage + deletion sync | `e927b18` | `SetFindingTriageWithEvidence` syncs lessons in-tx; `DeleteFinding`/`DeleteFindingsByTask` withdraw evidence and retire empty lessons |
| Remaining delete sweep | `e5a4953` | `CancelIntent`, `DeleteTaskCascadePrepared`, `CompleteTaskArchivePrepared` withdraw evidence before deleting findings |
| Loop B retrieval + mode | `a088be8` | contextual relevance, conflict suppression, usage-feedback read-back, recency tie-breaks; `rsi_lessons_mode` DB setting (env still wins). Live: 35 legacy Dreamer meta lessons retired/withdrawn; mode set to `inject` |
| P0.4 capability proof gate | `1a6bf77` | auto-mint of verified capabilities now requires a deliverable finding carrying proof refs (traffic snapshots / artifact receipts); facts and unreferenced findings mint nothing |
| Deadlock fix | `13987b0` | consistent lock order (findings → rsi_lessons ids → rsi_lesson_evidence) in all lesson-mutation paths; fixed CI deadlock in BrowserLeaseArchiveRoundTrip |
| Cold review fail-closed (G9) | `2ac4b80` | unreadable/unavailable review or any missing required role vetoes acceptance instead of failing open; tests stubbed where acceptance mechanics are under test |
| S2 benchmark gate | `1ee3c41` | `POST /api/rsi/candidates/{id}/benchmark`; shadow/promotion require recorded benchmark refs (`ErrBenchmarkEvidenceRequired` → 400); promoted rows immutable for refs |

**Live deployment + verification (2026-12-16 evening):** panel `13987b0`
(sha `cf70560a149bf428`; upgrade from `74be604` adds the `db/lessons.go`
lock-order fix), schema 61 unchanged, CI run `49800943463` fully green
(previous run `49799075719` failed only on the CI cross-package deadlock fixed
by `13987b0`). Live actions/evidence:
- 35 legacy Dreamer meta lessons ("task records are incomplete…") retired with
  evidence withdrawn (`lessons_active=0`, `lessons_retired=35`);
  `rsi_lessons_mode=inject` set; `GET /api/tasks/85/lessons` → `mode: inject`.
- Temporary lessons inserted for task 85 verified Loop-B retrieval live:
  task-text-relevant `coupang` negative lesson selected (support 3), its
  positive same-cue conflict suppressed; `android` lesson matched task text;
  unrelated high-support `xss` lesson excluded; temp lessons deleted
  afterwards (`lessons_active=0`).
- S2 benchmark gate exercised live on candidate #3:
  `proposed→benchmarked`; `benchmarked→shadow` without refs → HTTP 400
  `benchmark evidence required`; empty refs → HTTP 400; POST benchmark with
  two refs → 200; `shadow→promoted→rolled_back` → 200/200; row stored refs and
  notes; smoke candidate deleted (`candidates_left=0`).
- Cold-review fail-closed and capability proof gate are verified by unit
  suites (`cold_review_test.go`, `capability_evidence_gate_test.go`,
  `capability_auto_test.go`); no live acceptance was attempted because it would
  mutate production findings.

Remaining after this wave: **S3** shadow strategy evaluation (versioned
prompt/skill artifacts, offline comparison, rollback automation), **S4** memory
correctness (fact supersession/expiry, Dreamer inferred-write/supersedes edges,
KB usage/retirement, legislation dismiss/expiry/rollback), **S5** experiment
value (EV rescore, VOI, budget enforcement, falsifier fields), edge-layer
classifier/behavior model, unified risk taxonomy, continuous critic with
overturn authority, retester downgrade, RSI UI/scheduling, and a **S2 follow-up**
that validates `benchmark_refs` against actual evaluator/bench report artifacts
(today the gate checks presence, not the content of those refs).

#### Implementation wave 3 — feature `001-rsi-remaining-backlog` (in progress)

- **Foundation v62 (commit `6fbb215`)**: append-only `rsi_audit_log` + `AppendRSIAudit`/`ListRSIAudit`; shared mode resolution (`rsi_dreamer_mode` / `OBSIDRA_DREAMER`, `rsi_critic_mode` / `OBSIDRA_CRITIC`, `rsi_automation_paused`); fixture suite scaffolding. Schema v62.
- **Slice 1 / US1 verified benchmark evidence (v63, this wave)**: immutable `rsi_benchmark_runs` registry with artifact containment + digests; strict `benchmark_refs` resolution/verification at shadow/promotion with immutable `rsi_candidate_evidence_snapshots`; referenced-run withdrawal/content protection triggers; legacy refs flagged `legacy_unverified`; operator endpoints + audit. See `docs/rsi-benchmark.md` and `specs/001-rsi-remaining-backlog/`.
- **Slice 2 / US2 shadow evaluation, overlays and rollback (v64, this wave)**: deterministic offline fixture runner + local-report import; `rsi_shadow_evaluations`; immutable `rsi_strategy_versions`; promotion gate requiring completed eligible evaluation + explicit note for equivalent/inconclusive; `rsi_strategy_targets` active/previous pointers, append-only activations, opt-in rollback policy and automatic rollback; verified fail-safe operator rollback with failed-row + retry history; planner/worker/skill overlays captured at bundle build. See `docs/rsi-evaluation.md`.
- **Slice 1 independent review fixes**: transition/withdrawal TOCTOU serialized via `FOR SHARE` on referenced runs; record-time artifact content SHA-256 verification; `BEFORE TRUNCATE` guard on `rsi_benchmark_runs`; contract drift corrected; re-review verdict **approve** recorded in `security-review-slice1.md`; residual risks recorded with owner/expiry.
- **Slice 3 / US3 memory lifecycle, Dreamer, blindspots, KB, legislation, learning scope (v65, this wave)**: fact claim-key dedupe/supersession/conflicts/history/no-resurrection; Dreamer shared mode resolution and shadow pending proposals + blindspot queue vs on inferred auto-apply/reject-never-reapply; KB usage ledger/retirement; legislation dismiss/expiry/rollback + KB retirement; scoped target learnings with cross-program isolation; operator endpoints (`server/rsi_memory.go`), agent memory tools/views. See `docs/rsi-memory.md`.
- **Slice 2 independent review fixes**: reviewer verdict change-request (no High/Critical) addressed in follow-up commit — strict fail-closed auto-rollback policy gates (`min_samples`/`max_error_rate`/window/min-findings), candidate-bound imported reports with positive integer samples/allowlisted metrics, `FOR UPDATE` target locking + pinned rollback expectations + per-evaluation idempotency, nested retry/failed-row hardening, decoded secret screen + control-char paths, import bounds, TRUNCATE guards, fixture symlink containment, serialized evaluation completion; F8 (durable provenance/notify/post-commit verify) accepted residual. Re-review requested in `security-review-slice2.md`.
- **Slice 4 / US4 experiments, VOI and enforced budgets (v66, this wave)**: planner-path structured experiment metadata with falsifiers/competing hypotheses and legacy flagging; deterministic entropy-based VOI + total score and structured-first frontier ordering; hypothesis experiment columns; advisory-locked task/goal/per-intent budget reservations with structured refusals before side effects, settlement/release and pre-existing intent accounting; idempotent experiment outcome settlement/calibration; operator budget and experiment endpoints; graph_overview budget/experiment summaries. See `docs/rsi-experiments.md`.
- **Slice 5 / US5 lesson/skill usage feedback (v67, this wave)**: lesson usage selection/outcome columns + deterministic feedback score/tie-break, 3-adverse auto-retirement with audit and operator retire/restore; skill routing decisions (hashed context fingerprints, selected/rejected, optional usage linkage), bounded outcome feedback with fallback, visibility hard pre-filter in feedback-aware selection helper; operator lesson/effectiveness/routing endpoints. See `docs/rsi-skills.md`/`docs/rsi-lessons.md`.
- **Slice 6 / US6 hardening (v68, this wave)**: deterministic edge classifier + persistence/aggregates and unchanged access classification; advisory-only R0–R4 risk tiers with audited explicit classification; continuous critic core (off/shadow/on, idempotent reviews, fail-closed blocked, on-mode overturn/downgrade transitions); retest downgrade propagation; cold-review acceptance binding/invalidation with legacy flagging; operator endpoints and docs. See `docs/rsi-edge.md`, `docs/rsi-risk-tiers.md`, `docs/rsi-critic.md`.
- **Slice 7 / US7 Evolution Center and operating cadence (v69, this wave)**: idempotent timezone/day/weekly schedules with unique window-keyed capability snapshots and pause-suppressed scheduler ticker; alert rules/events with allowlisted context, dedupe/cooldown/refire/resolve and delivery retry tracking; versioned metric definitions and honest `ok|partial|insufficient_data` KPIs; dashboard composite, audit action filtering and transactional automation pause; operator endpoints; minimal Evolution Center console model/tests/page/sidebar. See `docs/rsi-ops.md`.
- **Post-slice wiring and hardening (goal rounds 1–3)**:
  - **Lesson/skill (T082/T084):** finding disposition, completed retest and triage-acceptance hooks associate outcomes with injected lesson rows (after commit, best-effort); worker prompts route skills through feedback-aware selection with decision recording, visibility hard pre-filter, overlay-after-selection and DB-error fallback.
  - **Cold review/critic (T099/T100/T101/T103/T119):** automatic cold-acceptance invalidation on evidence-version/report/duplicate-merge changes; automatic critic sweeper (retest-downgrade + post-accept-evidence triggers) with off/shadow/on, pause fail-closed, provider-failure blocked, no-provider blocked-once and idempotent reviews; lesson-claim retraction on critic overturn/downgrade and inconclusive retest downgrades; operator challenge replay serialized on the finding row with mode/verdict-aware fingerprint; retest deliverable set includes `fixed`.
  - **Finding responses (T098/T102):** additive advisory `risk_tier` and cold-acceptance binding/validity fields on finding list/detail/export DTOs.
  - **Ops/alerts (T116/T119):** alert evaluation on the scheduler tick from durable rollback/regressed-eval/schedule-failure/budget-exhaustion/task-failure sources plus `capability_drop` from the latest two snapshots; enabled-rule scan up to 1000; budget refusals audit `budget.exhausted`; pause suppresses scheduler/dreamer/critic sweeper/alert evaluation with unreadable pause failing closed.
  - **Round 9:** cold-acceptance invalidation on evidence/report changes re-gates deliverable findings to `needs_evidence`/`needs_review` with status event, push notification and regate audit (T101 closed); full clean-env suite green again.
  - **Round 7–8 completion:** Evolution Center now includes recharts capability trend, metric definitions, candidate evidence drawer, memory health (proposals/blindspots/KB/legislation/learnings) and lesson/skill effectiveness panels, plus full operator actions (T121/T122 closed); lesson outcomes associate with terminal task status in addition to finding/triage/retest/acceptance/critic paths (T082 closed); capability snapshots carry `findings_by_risk_tier`; sentinel coverage spans 30+ read surfaces, logs, and env+DB injection (T130 complete); clean-env full `./test.sh` was last green before the audit wave (47 packages, 0 FAIL).
  - **Cross-cutting (T094/T129/T130/T132):** dedicated scope-gate baseline regression test; combined seeded v61→v69 migration executed and verified with rows preserved; RSI read sentinel sweep; targeted `-race` suites pass; `npm run build:static` passes and new Evolution Center files are lint-clean.
  - **Web/CI audit remediation (2026-12-18; AUD-WEB-01..05, AUD-SSE-01/PLAT-06, AUD-CI-01/PLAT-09, AUD-CI-02, AUD-TEST-01, AUD-BENCH-01, AUD-DOC-01):** Evolution Center capability history/trend calls the registered `GET /api/rsi/capability?limit=10` route; the page imports the tested pure model for KPI state (`partial`+null → **Partial**) and server-DTO panel mapping (`active_version_id`/`previous_version_id`, `outcome`, `line`/`host`/`kind`, `description`/`basis`, `window_rule`, `score`, payload-aware memory proposals); memory-proposal actions reload only after success and keep API errors; the mock preview renders `/system/evolution` via synthetic `rsiOps` handlers covered by the contract test. Browser SSE is cookie-authenticated (credentialed `EventSource`, no JWT/ticket query credentials, no cached single-use ticket); server CORS echoes only explicit allowlisted origins (`OBSIDRA_CORS_ORIGINS`; dev defaults `http://localhost:5173`, `http://127.0.0.1:5173`) with `Access-Control-Allow-Credentials: true`. CI runs `go test ./... -p 1` against Postgres (all test-bearing packages), node tests + `npm run check` + `npm run build:static`, and `release.yml` reuses `ci.yml` so every release job is transitively gated. The sentinel sweep now goes through `Server.Handler()` with auth and corrected three wrong paths; fixture thresholds preserve explicit zero-tolerance values while omitted keys default and ambiguous non-positive `min_lift`/`min_samples` fail closed. Verification commands/results are recorded in `docs/rsi-audit-lane-reports/web.md` follow-up evidence and the audit remediation log; GitHub Actions runtime and browser CORS E2E were not executed in this environment.
- Remaining work: partial follow-ups recorded in `tasks.md` (other finding write paths, capability-node retraction, alert channel dispatch/burst coalescing, console detail drawers, counterevidence/contradiction/periodic critic triggers). T128 quickstart transcript and T135 CI/Windows jobs + lint baseline were closed in the pre-audit verification (see CHANGELOG); the web/CI audit remediation above updates the CI, SSE, console and doc claims to the 2026-12-18 state.

## Security review status (2026-12-17)

- Slice 1: approved after fixes. Slice 2: approved on re-review (`f1fc846`; R1 fixed in `8facd28`).
- Slice 3: re-review **approve**; residuals owner `lead`, expiry 2027-01-15.
- Slice 4: re-review **accept-with-follow-ups** (no High/blocking Medium).
- Slice 5: re-review **accept-with-follow-ups** (no High/Critical).
- Slice 6: initial review change-request (no High/Critical) → fixes → narrow re-checks → final **accept-with-follow-ups** (`slice6-r3`).
- Slice 7: initial review change-request (F1 High resolved by included commit) → fixes → re-review **accept** (`slice7-r2`).
- **0 unresolved High/Critical**; all residual Low/Medium items are tracked in each packet with owner `lead` and expiry 2027-01-15, and partial follow-ups in `tasks.md`/`validation-report.md`.
