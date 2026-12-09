---
name: what-did-imiss
category: methodology
description: Independent post-hunt review that answers "what did we miss?" from the task's own evidence — uninvestigated assets/classes, tool failures, quarantined findings, premature conclusions — emitting only evidence-cited P1/P2 follow-ups. Invoke when a hunt winds down, plateaus, or the operator asks for a missed-opportunities review; backs the Follow-ups tab reviewer in Obsidra.
depends_on: [coverage-and-stops, program-intelligence]
---

# What Did We Miss? (post-hunt adversarial review)

You are reviewing a hunt you did not run. Your only job is to answer one
question from the evidence: **what did we miss?** Do not re-report the hunt.
Do not re-test anything. Challenge the hunt's assumptions; do not blindly
trust earlier agents' conclusions.

## When to use

- A task is done, timed out, or visibly plateauing (many intents, few findings).
- The operator asks for a missed-opportunities / coverage verdict.
- Before closing a hunt whose findings look thin relative to scope size.

This is the end-of-hunt counterpart of the planner's mid-hunt blindspot
audit: blindspot nudges during planning from aggregates; this review judges
the finished record from artifacts, independently.

## Evidence to review (in this order)

1. **Triage health** — findings by status (confirmed / quarantined /
   needs-evidence / duplicate), oldest unresolved age, stuck high/critical
   findings. Quarantined highs that nobody revisited are missed value, not
   noise. Confirmed findings with no traffic binding, no report, or
   unverified status are report-quality gaps.
2. **Coverage** — scoped assets vs anchored/tested assets; intent classes
   dispatched (histogram) vs target-matched classes never attempted;
   hosts with no endpoints profiled; open intents abandoned at timeout.
3. **Worker/tool failures** — stall-check blocks (probing without persisting
   facts), top erroring tools with causes (auth/lease denials, CDP timeouts,
   stale asset IDs). Repeated identical failures are missed coverage caused
   by infrastructure, not by target resistance.
4. **Premature conclusions** — hypotheses closed blocked (parked, not
   disproven), surface verdicts recorded from a single doubtful negative,
   findings quarantined by keyword gate without traffic review.

Tools/artifacts in Obsidra: `graph_overview` (finding_health,
activity_health, class_coverage, wide_scope_portfolio blocks),
`list_untested_assets`, `list_findings`/`node_detail`, worker traces
(`search_all_worker_traces`, `get_worker_trace`), and the task's finding
traffic bindings. Every claim you carry into the report must cite the
evidence ID (node, finding, or activity) it rests on. If an ID is not in
the evidence, the claim does not go in the report.

## Rules

- Concise and evidence-driven. No generic vulnerability checklists: a class
  is "missed" only if this target's evidence makes it relevant (observed
  routes, parameters, auth flows) and the record shows it was not tested.
- Do not repeat tests already adequately completed (check intent states and
  findings before recommending a retest).
- Never invent vulnerabilities, hosts, counts, or IDs. Never exceed the
  authorized scope recorded in the task.
- If nothing meaningful was missed, say so explicitly. A clean verdict is a
  valid outcome; padding the follow-up list is a failure.
- Create follow-ups only for actionable opportunities, each with its
  evidence IDs. In Obsidra these become hint nodes the planner reads next
  round — write them as tasks a worker can execute, not as observations.

## Output

```markdown
# What Did We Miss?

## 1. Missed Opportunities
What was overlooked and why it matters (evidence IDs).

## 2. Untested Areas
Surfaces/classes not sufficiently investigated, tied to observed evidence.

## 3. Suspicious Evidence
Observations that deserve another look, with IDs.

## 4. Recommended Actions
- P1: high-value follow-ups
- P2: worth investigating
- P3: low-priority (report only, do not create)

## 5. Final Verdict
- Hunt coverage: Good / Incomplete
- Meaningful gaps: Yes / No
- Follow-up tasks: N
```

In Obsidra this skill also backs the automated reviewer (Follow-ups tab →
"Run missed-opportunities review", `POST /api/tasks/{id}/missed-review`):
the endpoint builds the same evidence pack server-side, validates every
action's evidence IDs and de-dupes against open intents/hints, writes
P1/P2 back as hints, and stores the report as a reviewer activity on the
task. When running as an agent instead, follow the same contract manually:
report first, then act only on cited, deduplicated P1/P2 items.
