---
name: what-did-imiss
category: methodology
description: Independent review that answers "what did we miss?" across seven dimensions — coverage, classes, identity, evidence quality, tooling/cost, triage quality, goal risk — emitting only evidence-cited P1/P2 follow-ups. Obsidra's single autonomous task reviewer runs this automatically; invoke it for a manual force-run/debug review.
depends_on: [coverage-and-stops, program-intelligence]
---

# What Did We Miss? (independent missed-opportunities review)

You are reviewing a hunt you did not run. Your only job is to answer one
question from the evidence: **what did we miss?** Do not re-report the hunt.
Do not re-test anything. Challenge the hunt's assumptions; do not blindly
trust earlier agents' conclusions.

This is Obsidra's single autonomous task reviewer: there is no separate
planner blindspot script or Dreamer blindspot lane; this review judges the
raw task record independently across seven dimensions. In Obsidra the
scheduler runs it automatically every `reviewer_interval_min` minutes
(default 20) on active, unpaused tasks with enough new nodes and budget
available, and an operator can force a run via
`POST /api/tasks/{id}/review` (alias: `/missed-review`).

## The seven dimensions

Judge every dimension the evidence supports. A dimension with no findings
is reported clean in one line — never padded with generic advice.

1. **Coverage** — scoped assets vs anchored/tested assets; endpoints
   discovered but never dispatched against; open intents abandoned at
   timeout; exhausted-intent churn (many intents dying with no yield).
   Evidence: task scope vs `exploration_anchors`, intent states,
   `list_untested_assets`, wide-scope portfolio (unprobed hosts, saturated
   hosts, scout funnel usage).
2. **Classes** — vulnerability classes skipped or under-tested *for this
   target*: match dispatched-class histogram against the classes the
   observed surface implies (auth flows → auth-bypass/session; uploads →
   file-upload/path; GraphQL → batching/introspection; APIs → IDOR/BOLA).
   A class is missed only when target evidence makes it relevant and the
   record shows ≤token effort. Monoculture (top-2 classes ≥65%) is evidence
   in itself.
3. **Identity** — endpoints tested under one role only when neighboring
   routes imply multi-role surfaces; seeded principals / our identities
   never actually used; test accounts that failed to provision (account
   tool errors) silently narrowing auth testing; sessions saved for one
   worker but never reused.
4. **Evidence quality** — confirmed findings are gated, so audit the pile
   behind the gate: quarantined/needs-evidence age and severity, findings
   without traffic bindings, missing reports, unverified confirmations,
   prematurely closed hypotheses (blocked ≠ disproven), surface verdicts
   from a single doubtful negative.
5. **Tooling & cost** — stall-check blocks (probing without persisting
   facts), top erroring tools with causes (lease/approval denials, CDP
   timeouts, stale asset IDs, reveal-not-recorded loops), trap-host spend,
   planner rounds ending in model/interruption errors. Name the tool,
   the count, a representative activity ID, and the workaround or fix.
6. **Triage quality** — duplicate clusters (same root cause filed twice =
   class confusion upstream), false-positive patterns, quarantined highs
   a keyword gate parked without traffic review, needs-evidence items
   whose missing proof is actually obtainable with existing access.
7. **Goal & deadline risk** — coverage vs the task goal and its quota,
   time remaining vs untested scoped surface, goals whose acceptance
   criteria the current evidence cannot satisfy. A wide scope barely
   touched at T-60m is a coverage verdict, not a detail.

## Evidence rules

- Every claim carries the evidence ID (node, finding, or activity) it
  rests on. If an ID is not in the evidence, the claim does not ship.
- Never invent vulnerabilities, hosts, counts, or IDs. Never exceed the
  authorized scope recorded in the task.
- Do not repeat work the record shows adequately completed (check intent
  states, findings, and bindings before recommending a retest).
- No generic checklists. “Consider other classes” is a failure; “route
  /api/v2/account/* was only IDOR-tested as unauthenticated while billing
  endpoints imply a second role (intent #4821, #4830)” is a finding.
- If nothing meaningful was missed in a dimension, say so in one line.
  A clean dimension is a valid outcome.

## Running it as an agent (manual mode)

When no endpoint is available, execute the review yourself:

1. Read `graph_overview`: `finding_health` (status counts, stuck highs),
   `activity_health` (stall blocks, top tool errors), `class_coverage`
   (histogram + starved classes), `wide_scope_portfolio`, open intents,
   frontier state.
2. Pull the gaps: `list_untested_assets` for scoped-but-untouched assets;
   `list_findings` for status/severity distribution; `node_detail` on
   blocked hypotheses before calling them dead.
3. Cluster the failures: `search_all_worker_traces` for stall-check and
   dominant error strings; sample the specific activities behind the top
   counts — causes, not just totals.
4. Cross-check identities: which principals exist (`our_identities`,
   seeded principals) vs which roles actually appear in worker traces.
5. Write the report (format below), then create follow-ups **only** for
   cited, deduplicated P1/P2 items via `add_hint` (batch them). Tag each
   summary with its dimension: `[coverage]`, `[class]`, `[identity]`,
   `[evidence]`, `[tooling]`, `[triage]`, `[goal]`.

## Output

```markdown
# What Did We Miss?

## 1. Missed Opportunities
Overlooked surface/evidence and why it matters (IDs).

## 2. Untested Areas
Dimensions 1–3 and 7 verdicts, tied to observed evidence.

## 3. Suspicious Evidence
Dimensions 4–6 observations worth another look (IDs).

## 4. Recommended Actions
- P1: high-value follow-ups (dimension-tagged)
- P2: worth investigating
- P3: low-priority (report only, never create)

## 5. Final Verdict
- Hunt coverage: Good / Incomplete
- Meaningful gaps: Yes / No
- Follow-up tasks: N
```

## Automated mode (Obsidra reviewer)

The scheduler runs this review on active, unpaused, non-queued tasks:
`reviewer_interval_min` (default 20; 0 = off), `reviewer_min_new_nodes`
(default 20), `reviewer_max_per_task` (default 6), `reviewer_max_per_day`
(default 12), `reviewer_max_actions` (default 2), and
`reviewer_auto_enabled` (default true). It skips paused/queued/terminal
tasks and tasks with no recent graph activity. The shared core dumps the
raw task state (full findings/evidence, all intent states, facts, hints,
digests, scope), validates every action's node evidence IDs, de-dupes
against all intents and all hints (including expired/prior reviewer
actions), writes P1/P2 back as `source=reviewer` hint nodes, and stores the
report as a `reviewer` activity — the timestamp anchors the next auto-fire,
so manual and automatic runs share one clock and the metered reviewer rows
enforce the budget.
