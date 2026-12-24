# Planner / harness fixes — Wave 1 (from the Tarnblisset r4 review)

Date: 2026-12-23. Status: approved in conversation ("go better"); implemented in this wave.

## Intent and why

Task 113 (Tarnblisset hard lab, 4 flags) ended 1/4 flags — the XSW receipt that was
already earned — after ~2h47m and ~224M input tokens. The run review split the
weaknesses into **A. planner/strategy** and **B. harness/worker-facing defects**.
This wave fixes the deterministic ones (harness bugs + planner mechanics that close
the loops); strategy/pace (post-finding depth guidance, steering nudges, context
size) is Wave 2, tuned against a fresh run.

## Approaches considered

- All-in-one (A+B before the next run): one deploy, but a big diff and no way to
  attribute which change moved the needle.
- **Wave by wave (chosen)**: Wave 1 = harness bugs + planner mechanics (testable,
  deterministic); deploy, run one lab; Wave 2 = strategy & pace.
- Harness-only now: leaves the loop-closing gaps (feedback ignored, escalation
  one-shot) in place.

## Wave 1 changes

A1 (done earlier, `8254f57`): coverage-first guard allows `follow_up` and
`covered`-with-reported classes; refuses only `covered && reported==0`.

### B1 — quote check (server/finding_verification.go)
Root cause of the task-113 finding-346 "quote not found in bound evidence":
the verifier searched only proof/verification-role bodies, but the triager quoted
the baseline (negative control) body `{"applied":[...repairs...],"receipt":null}`
(binding 2697, role baseline). Fix: quote search covers **every** bound exchange;
the POE / negative-control gates and the non-text/truncated fallback stay on proof
bodies. Regression test `TestVerificationQuoteFromBaselineBodyCounts` (red-green).

### B2 — add_intent friction (agent/tools.go)
- Summary over 280 runes / multi-line: folded into `detail` via the existing
  `foldHintGist` instead of rejecting the batch (10 failures on task 113).
- `competing_hypothesis_ids` empty while alternatives exist: auto-filled with the
  real competing hypothesis ids (same question_key, else the task's other live
  hypotheses); never invented.

### B3 — planner round budget (agent/planner.go)
`defaultPlannerRoundTimeout` 5m -> 8m: the planner hit the 5m deadline mid-read
three times (authz_sweep_plan deadline exceeded; Bash deadline exceeded x2;
22 synthetic "tool execution interrupted" results).

### B4 — state-drift noise (agent/intent_stats.go, agent/tools.go)
State drift stays a live block in `http_traffic`; it is no longer persisted as a
fact on every change (49/244 facts on task 113 were drift noise), and legacy
`subtype=state_drift` facts are hidden from `list_facts` default.

### A3 — coverage eligibility (agent/coverage_ledger.go)
New `mark_classes_inapplicable(classes[], reason)` tool: records `not_applicable`
for several canonical classes in one call so `coverage_matrix.pending` is real
work. Guidance added (retire target-scope classes that cannot apply).

### A4 — re-openable escalation (server/escalation_tools.go)
New planner tool `reopen_escalation_candidate(finding_id, hypothesis, reason)`:
a dismissed (`not_escalatable`) candidate can be re-opened with a materially new
hypothesis (not the same one), back to `candidate` so one bounded escalation
intent can be dispatched. Refused once the finding is `escalated`. Seeded +
bound to planner; guidance updated.

### A5 — triage feedback actionable (agent/tools.go, agent/triage_feedback.go,
server/triage_feedback_tools.go)
`triage_feedback` entries carry a `disposition` (`open` | `acted` | `dismissed`).
`add_intent(follow_up_finding_id=<id>)` marks the finding's feedback `acted`;
new planner tool `dismiss_triage_feedback(finding_id, reason)` marks it
`dismissed`. Guidance: every open entry must be resolved in the round it is read.
Disposition is stored in the hint payload (`payload || {...}`).

### A6 — lead/anomaly capture (agent/leads.go, agent/tools.go)
`graph_overview.leads` lists recorded handoff-lead facts ("Handoff lead: ...",
"Leads for the Planner: ...", "Lead: ...") that no intent has been derived from
yet; a lead leaves the block once an intent is derived from its fact
(`parent_ids=[fact_id]`). Guidance added: work the highest-value lead before a
new class sweep.

## Non-goals (Wave 2)

Post-finding depth guidance, planner steering / worker budget nudges, context
size reduction beyond drift noise, triager round-trip cost.

## Wave 2 (continued in the same pass: "continue all A, B")

### A2 — after a finding: depth on the primitive, not a new sweep
Planner guidance bullet "After a finding." (agent/bug_bounty_harness.go): treat the
confirmed primitive as a platform (what it writes, which gates/objects/consumers
read it, which sibling routes share the parser or auth path) and dispatch bounded
follow-ups on those consumers before any new class sweep; name the mechanism each
follow-up tests.

### A7 / B5 — pacing and steering
- `graph_overview.running_intents[*].elapsed_min` (minutes since the intent was
  created) — the planner's steering signal.
- Planner guidance "Pacing and steering.": a worker running most of its budget with
  no new fact gets `steer_work` (single next step, or bank + close); when a hotter
  lead appears, steer the longest-running low-yield workers to close.
- Worker budget block (agent/worker.go): at ~70% of the wall clock stop starting
  new probes, bank every confirmed fact/capability/hypothesis and write the
  conclusion — a run that hits the deadline without a written conclusion loses its
  work.

### A8 — context weight
- State-drift facts removed (B4) — 20% of facts on task 113.
- Triage-feedback hints are rendered once (structured `triage_feedback` block),
  no longer duplicated in the generic `hints` list.
- Triager round-trips: the quote-check fix (B1) removes the retry loop that made
  the triager rewrite the report three times on finding 346.

## Post-r5 systematic debugging (2026-12-24)

r5 (task 114, 47930fd) ended 1/4 flags (same already-earned XSW receipt) at the
180-min soft cap. Mechanics improved (guard refusals 10→2, add_intent errors
29→5, drift facts 49→0, exhausted intents 20→9, triage feedback acted 2/2, XXE
follow-up allowed and executed → clean negative) but the outcome did not.

Root cause of the one open triage_feedback (finding 353, hint 29939): the
planner DID try to dispatch its suggested "Delivery-vector hunt" at 12:58:44
with follow_up_finding_id=353, but `isDuplicateActiveIntent` refused it as
"duplicate of active intent #29962 (info-disclosure on the same asset_ids)" —
the coarse (vuln_class, sorted_asset_ids) rule ignores the mechanism, and on a
single-asset target any two same-class intents collide. Escalation intents were
already exempt from that rule; follow-up intents were not. Fix: exempt
`follow_up_finding_id` candidates and existing follow-up intents from the
class+anchor dedupe (exact-summary duplicate still applies). Regression test
`TestIsDuplicateActiveIntentExemptsTriageFollowUp` (red-green).

Secondary findings (not product bugs): (a) planner stalled 12:08→12:58 with
reads only and two "Planner stall detected" notes — strategy gap when coverage
saturates; (b) the bench driver never paused the Obsidra task on exit — r5 kept
planning ~10 min after soft_idle; driver now calls pause_task(task_id) at loop
end.

## Wave 3 — saturation playbook and overdue steering (2026-12-24)

From the r5 stall (12:08→12:58, no intents, two "Planner stall detected" notes):
- `graph_overview.saturation` when frontier_open == 0 and coverage_matrix.pending
  is empty: states there is no queued or uncovered class work left and what to do
  next (one bounded intent on the best remaining lead — open triage_feedback,
  leads, open hypothesis, escalation candidate, fact-named gate — or record why
  none is left and close the goal). Clears once an intent is open.
- `running_intents[*].overdue = true` when elapsed_min >= 40 (r5 worker runs
  measured 4–36 min): a stuck/retrying worker the planner should steer or trace.
- Guidance "Saturation playbook." and updated "Pacing and steering." bullet;
  `plannerStallNote` now carries the next-round directive.
