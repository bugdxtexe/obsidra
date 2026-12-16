# RSI Blueprint — Phase 0 Assessment: What Obsidra Already Is

Date: 2026-12-16. Spec: the RSI vision blueprint pasted into the session
("Let Traditional Vulnerability Mining Move Toward Recursive Self-Improvement").
Method: blueprint §15 Phase 0 — every claim below is backed by a source path,
symbol, or schema table inspected at assessment time (HEAD `87f483e` lineage;
live panel `7e1ed39`). Design-doc intent alone is not counted as implementation.

## Verdict in one paragraph

Obsidra is already most of the way to the blueprint's Phases 1–2 and has the
control/evidence planes of §3 substantially built. The genuinely missing core
is **Phase 5 / Loop C**: a governed evolution plane that turns the existing
bench A/B practice and Loop-B lesson library into measurable, shadow-evaluated,
human-promoted strategy versions. `docs/rsi-lessons.md` already names this
("Loop C is not built; this file is its contract"). The blueprint therefore
mostly *ratifies* existing architecture and gives the missing evolution plane
its acceptance criteria — it does not require a rebuild.

## Plane-by-plane mapping (blueprint §3)

### Control Plane — substantially exists

| Blueprint duty | Obsidra evidence |
|---|---|
| IAM / identity | `account/` package, operators, cloud accounts (`server/accounts.go`) |
| Scope & authorization | `task_scope`, `task_scope_exclusion`, `task_scope_audit` (trigger, v27), program scope import with provenance (v30), dependency accession contract (v32) |
| Policy independent of reasoning | sealed per-task guard snapshots `task_guard_policy` (v60) — write-once revisions, digest validated before evaluation; `guard/`, `requestpolicy/`, `netguard/`, `pathguard/` packages |
| Execution approvals | intercept approval queue (`server/intercept.go`), browser approval flow with signed one-use tokens (`server/browser_policy.go`, `browserApprovalFlowDeps`) |
| Scheduling / worker lifecycle | scheduler with outbox + claim lease (`scheduler_events`, v49–50), planner/worker engine, task leases with heartbeat/fencing (`exploration_nodes.unclaim_token`, v54) |
| Emergency stop | pause/terminate task controls; worker termination independent of the agent |
| Isolation | per-task sandbox UID (host-mode), `task_guard_policy` sealing, egress gateway (`egress/`, `cmd/egressgw`, fail-closed token) |

Gap: there is no single "Governance Center" policy-version surface unifying
guard revisions + scope audits + approvals, and no formal R0–R4 risk taxonomy
(blueprint §10.2) — risk is enforced by scattered gates (classifier, approvals,
egress policy) rather than one policy engine with named levels.

### Research Plane — exists, hypothesis-centric

| Blueprint duty | Obsidra evidence |
|---|---|
| System understanding | exploration graph (`explorations`, `exploration_nodes`, `exploration_edges`, `exploration_anchors`), canonical routes/inputs (`canonical_routes`, `canonical_inputs`, v41), asset/coverage ledgers |
| Hypothesis engine | `hypotheses` table (v41): states `proposed/queued/testing/confirmed/refuted/blocked`, `confidence`, `parent_intent_id`, `route_id`, `matrix_cell_id`, close/reopen lifecycle (v45); `agent/hypothesis.go`, planner/worker integration (`agent/planner.go`, `agent/worker.go`) |
| Experiment planning | intents as graph nodes (`kind='intent'`) claimed by workers; per-surface spend/verdict ledgers (`surface_spend`, `surface_verdict`, v34–35); terminal causes include disconfirming outcomes (`clean_negative`, `waf_filtered`, `auth_expired`, `rate_limited`, `budget_exhausted`) |
| Adversarial critic / independent retest | merged reviewer lane (`server/reviewer.go`, `reviewerDue`), blindspot→Dreamer pipeline, finding workflow tools (`server/finding_workflow.go`), cold reviews (v46) |
| Capability chain reasoning | capability ledger (`agent/capability.go`): operator-held verbs over objects, required/held/closed grouping for the planner — note this is *target* capability, not agent capability matrix |

Gaps: no first-class **Experiment** entity linking hypothesis → controlled
steps → result (intents+activity approximate it); no structured
supporting/contradicting evidence lists or explicit falsification conditions
on hypotheses (blueprint §4.2); competing hypotheses exist as rows but nothing
ranks experiments by distinguishing power (§4.3).

### Evidence Plane — exists and is the strongest plane

| Blueprint duty | Obsidra evidence |
|---|---|
| Observations / traces | `activity`, `observations` (canonical hunting, dedupe by shape+hash), raw traffic exchanges |
| Provenance + integrity | `traffic_evidence_snapshots` with content hashes (`req_hash`/`resp_hash`); OpenBody verifies hash+length on read (GD-15); `audit_chain_log` hash-chained (v47 UNIQUE(prev_hash)); `findings_events` transitions |
| Reproducibility | Caido-faithful screenshot renderer (`evidence/screenshot.go`) with GD-16 default redaction; evidence-gated finding states |
| Finding validation | `findings.verification_status`, `poe_level` CHECKs (v47), duplicate linking, reviewer/cold-review lanes, acceptance audit |

Gap: evidence objects lack a uniform envelope (experiment_id, scope snapshot,
collector identity — blueprint §9.2); provenance fields are per-subsystem.

### Memory Plane — three of five layers exist

| Blueprint layer | Obsidra state |
|---|---|
| 1 Episodic | Exists: activity/exploration graph per task, retro exports (`scripts/retro-export.sh`) |
| 2 Semantic | Partial: graph facts with provenance, `kb_entries` experiential playbook table (v51), `knowledge/` corpus; no confidence/expiry classification per fact |
| 3 Procedural | Partial: `skills/` playbook library (hundreds of SKILL.md), `agent_prompts`/`agent_prompt_vars`, task templates; procedures are documents, not versioned executable strategies with eval history |
| 4 Meta-cognitive | **Missing as a system**: fragments exist (llm profile health, surface verdicts, skill_usage ledger v1268) but no capability-gap detection over them |
| 5 Evolution | **Missing**: see below. `rsi_lessons`/`rsi_lesson_evidence`/`rsi_lesson_usage` (schema ~2512) store Loop-B lessons with usage logging |

Existing memory machinery worth naming: Dreamer background consolidation
(lease-gated, 30-min start delay, citation-validated writebacks into the graph
as facts/intents), Loop-B lesson library (`db/lessons.go`, `server/lessons.go`;
`OBSIDRA_RSI_LESSONS=off|shadow|inject`, evidence-gated admission: cue+action+
≥1 evidence row), legislation proposals (v52: automated KB drafts, human/agent
apply step is separate and reviewed), working_controls memory (v59).

Gaps vs §6: no memory versioning/conflict-correction protocol (lessons are
admitted/retired, not versioned with supersession chains); retrieval is
selection-by-relevance in lessons + graph recall pushes, not contextual
retrieval scored by evidence quality/time/scope (§6.2); no pgvector (grep:
zero hits — retrieval is SQL/FTS/graph, which is fine, but blueprint §11
names pgvector).

### Evolution Plane — the missing plane (Loop C)

Exists today, fragments only:
- Manual A/B practice: `bench/blackboxarena_eval.py`, `bench/bare_hunter_eval.py`,
  `bench/evaluator.go` (recall/precision, first-loss stages, IN-22 exact-match),
  `docs/phase5-ab-plan.md` deploy+A/B sequence, retro ledgers in `docs/retro/`.
- Governance contract: `docs/rsi-lessons.md` — Loop C must not auto-apply;
  candidates are prompts/skills/tool guidance, independently evaluated.
- Precedent pattern: legislation proposals (generated draft → reviewed apply →
  terminal dismiss) and lesson shadow mode (log what *would* be injected).

Missing (blueprint §7, §13, Phase 5 acceptance):
1. **Capability matrix / gap detection** — no periodic snapshot of
   per-category validation rates, FP proxies, cost-per-verified-finding,
   calibration (Brier/ECE). Data exists (`findings`, `llm_usage`,
   `skill_usage`, `surface_verdict`) but is never aggregated into a profile.
2. **Candidate strategy registry** — no versioned candidate entity with
   lifecycle (proposed → benchmarked → shadow → promoted/rejected → rolled back).
3. **Independent benchmark harness** — bench exists but is operator-driven;
   no gate that a candidate *must* pass before any promotion path exists,
   no held-out/negative sets discipline (evaluator has the loss-stage
   machinery; the harness discipline is manual).
4. **Shadow deployment of strategies** — lessons have shadow mode; prompt/
   skill strategies do not.
5. **Rollback + evolution memory** — no records of prior strategy versions
   to roll back to (today: git history of prompts/skills, informally).

## Phase-by-phase verdict (blueprint §15)

| Phase | Verdict |
|---|---|
| 0 Assessment | This document |
| 1 Trusted execution | **Mostly done**: leases/heartbeats/fencing, scope audit triggers, guard sealing, snapshot hash verification, sandbox isolation, approvals. Residual: unified risk taxonomy (R0–R4) and governance surface |
| 2 Research framework | **Core done**: hypotheses with lifecycle + terminal disconfirming causes, intents, findings validation, coverage ledgers. Residual: Experiment entity, falsification fields, discriminating-power ranking |
| 3 Persistent memory | **Partial**: episodic + lesson library + Dreamer + KB. Residual: versioned/correctable memory, meta-cognitive layer, contextual retrieval scoring |
| 4 Advanced intelligence | **Partial**: edge behavior is captured via terminal causes (`waf_filtered`) and traffic classification, but there is no Edge Intelligence engine (§5) — defensive responses are recorded, not modeled per-layer. Protocol differential exists via canonical observations/auth matrix; business-logic via capability ledger |
| 5 Strategy-level RSI | **Not built** (Loop C contract exists, machinery doesn't). Bench A/B is the manual predecessor |

## Cross-cutting gaps ranked

- **G1 (Phase 5 blocker): no capability snapshot.** Without per-category
  metrics, "improvement hypothesis" (§7.2 step 2) is vibes. Data is in DB.
- **G2: no candidate registry/lifecycle.** Legislation proposals prove the
  pattern (draft→reviewed apply) but only for KB entries, not strategies.
- **G3: evaluation is operator-run, not a gate.** Bench/evaluator measure
  well; nothing forces a candidate through them.
- **G4: hypothesis richness.** No falsification conditions / distinguishing
  experiment choice (§4.2–4.3). Planner prompts could carry it, but the
  entity doesn't store it.
- **G5: memory correctability.** No supersession/version chain for facts or
  lessons (§6.3); stale knowledge can keep being injected.
- **G6: edge modeling.** §5 engine absent; WAF/CDN behavior lumped into
  terminal causes. Lower priority: value is real but narrower.
- **G7: calibration.** Confidence is stored (hypotheses) but never scored
  against outcomes (Brier/ECE, §13.2). Cheap to add once G1 exists.

## Principles already honored (blueprint §16)

1. Authorization before autonomy — scope audit triggers, guard sealing,
   approval flows; agent cannot widen scope (acession contract v32).
2. Evidence before conclusions — hash-verified snapshots, verification
   states, reviewer lanes; Dreamer citations are exact-quote validated.
3. Independent evaluation before evolution — Loop C unbuilt *because* the
   contract (rsi-lessons.md) requires it; legislation apply is separate.
4. Memory verifiable — lesson admission needs ≥1 evidence row; Dreamer
   writebacks need citations.
5. Failures preserved — hypothesis terminal causes, negative surface
   verdicts, bench first-loss stages, retro ledgers.
6. Research/execution separation — approvals + guard policy sit outside
   the LLM loop; workers run sandboxed with independent termination.
8. Security controls outside RSI boundary — guard/scope code is not
   prompt-editable; lesson injection is code-owned append (`server/lessons.go`).

## Recommended slice sequence

Each slice is independently shippable and testable; none touches planner
prompts or security controls.

- **S1 — Evolution registry + capability snapshot (shadow-only).**
  Tables + DB API + read APIs + snapshot aggregation over existing data.
  No apply path. Plan: `docs/superpowers/plans/2026-12-16-rsi-evolution-registry-slice1.md`.
- **S2 — Benchmark gate.** Wire S1 candidates to `bench/evaluator.go`
  stages: a candidate records benchmark run IDs; promotion precondition
  (recorded, still human-clicked) checks gate results.
- **S3 — Hypothesis falsification fields.** `hypotheses` gains
  `falsification`, `distinguishes` (experiment intent link) — additive schema.
- **S4 — Memory supersession.** `supersedes_id` chains for lessons/facts
  with retrieval excluding superseded rows.
- **S5 — Calibration report.** Brier/ECE over hypothesis confidence vs
  terminal state, surfaced in the S1 capability snapshot.

Explicit non-goals for all slices: no self-modifying prompts/skills, no
auto-promotion, no changes to guard/scope/approval code paths.
