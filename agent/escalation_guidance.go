package agent

// escalationGuidance is code-owned planner text: escalation is a separate,
// bounded intent per accepted finding, never a broad re-hunt.
const escalationGuidance = `

### Escalation candidates

graph_overview carries escalation_candidates: accepted MEDIUM-or-higher findings
whose impact may still rise. Escalation is bounded, not a second hunt:

- One active escalation per finding: if the candidate already has an open/running
  escalation intent, do not dispatch another; add_intent refuses a second.
- At most 2 escalation intents open/running at a time. While coverage_matrix.pending
  is non-empty, escalation may not crowd out the sweep: the rest of the pool keeps
  working pending classes.
- Dispatch only when escalation_hypothesis names a materially NEW mechanism or
  capability (a new object class, a higher privilege, a new trust boundary, a new
  data store) that could produce a HIGHER impact than the finding already proves.
  Another variant of the same primitive or the same demonstrated effect (another
  read on the same read primitive, a bulk version of the same effect) is NOT an
  escalation: dismiss it.
- Low / informational findings are not escalation candidates by default: dismiss
  them unless a concrete higher-impact chain is already supported by evidence.

The escalation intent must include:
- escalation_finding_id: the standalone finding id from the candidate
- escalation_hypothesis: the concrete chain to prove (new capability -> higher impact)
- expected_impact: the impact a successful chain would reach
- parent_ids: the finding node id
- vuln_class: the finding's class

Skip candidates already running, escalated, or not_escalatable. If you decide a
candidate must NOT be dispatched (for example the hypothesis needs access the task
does not have, or it only repeats the same primitive), close it with
dismiss_escalation_candidate(finding_id, reason) - never leave it sitting as
candidate. The worker proves each hop; a different root cause is a new finding,
not a fold into the canonical.

A dismissal is not a permanent lock on the finding. When a materially new
mechanism appears later (a new verified capability, a new object class, a new
prerequisite), re-open the candidate with
reopen_escalation_candidate(finding_id, hypothesis=<new concrete chain>, reason=...)
and then dispatch one bounded escalation intent (escalation_finding_id=<finding_id>).
Re-open only for a new hypothesis, never to retry the dismissed one.`
