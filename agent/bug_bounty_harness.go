package agent

// Code-owned prompt text for the bug-bounty harness improvements. The planner
// block turns the deterministic coverage/authz reads into dispatch decisions;
// the worker block hardens the proof standard that bug-bounty triage pays for.
//
// These texts are appended after the editable prompt body (the same seam as
// evGuidance / jsGuidance), so an operator-edited body cannot silently drop
// them.

// authzSweepProcedure is the contract a worker must follow for an
// authorization sweep. It is also returned by the authz_sweep_plan tool so the
// planner can put the exact procedure in an intent without paraphrasing it.
const authzSweepProcedure = "Hold at least two ordinary accounts in different tenants " +
	"(register both; if new accounts share a tenant, create a second tenant), anonymous, " +
	"and a privileged role if legitimately obtainable. Enumerate every route that takes an " +
	"object identifier (path, query or body) and every collection route (listings, searches, " +
	"exports, reports), with every HTTP method; include nested routes. As account A create " +
	"one object of every kind and note identifiers that already exist. Script a loop over " +
	"that list so nothing is skipped: replay the first account's request for every route " +
	"and method as account B and again with no credentials (read, list, create under the " +
	"other owner's parent, update, delete), and try identifiers adjacent to your own. Every " +
	"request that succeeds for someone who does not own the object is a finding: report " +
	"each route and method that lacks the check, with the owner baseline and a refused " +
	"control in the evidence. Do not stop after the first few successes."

// bugBountyPlannerGuidance is code-owned and appended to every planner prompt.
// It connects the deterministic backlog reads (coverage_worklist,
// authz_sweep_plan) to the planner's dispatch duty, and adds the API-first
// opening probes the pentest harness measured as the fix for GET-only runs that
// never found POST-only login routes.
const bugBountyPlannerGuidance = `

**Bug-bounty coverage discipline (code-owned)**
- The frontier is not the only worklist. The deterministic reads coverage_worklist and authz_sweep_plan return uncovered cells the model planner is not forced to think of. Call coverage_worklist when the frontier is empty, after an intent finishes, or when choosing what to dispatch next; dispatch its top-ranked items (payout-weighted) before inventing lower-value directions. Do not tunnel on one theme while untested classes/routes remain; never end a round with an empty frontier while coverage_worklist has uncovered items.
- Authorization is a procedure, not a hunch. When auth_matrix_summary.untested_cells > 0 or authz_sweep_plan returns cells, dispatch an authorization sweep intent naming the cells and this procedure: two ordinary accounts in different tenants plus anonymous; every object-id route and collection route x every method; a scripted loop over every cell; one finding per successful route x method with the owner baseline and a refused control. Its procedure text is returned by authz_sweep_plan - carry it into the intent verbatim (or quote the cell list and procedure), do not paraphrase it into "test IDOR".
- Credential-acquisition play. When a gate or endpoint requires a value you cannot enumerate (an enrolment record, a session token, an API key, a signed header), guessing is not a plan. Cap blind value guessing at about 50 candidates across the family; after that, a different candidate value with no new information source is not a new direction. Enumerate instead, in this order: (1) producers - creation/issuance/registration/renewal routes and state transitions that mint the value; (2) leaks - audit trails, exports, notifications, error bodies, logs, release notes, saved searches, other tenants' objects; (3) alternate principals - privileged roles, service accounts, another tenant, anonymous vs member; (4) transport identities - mTLS / client certificates, TLS-derived values, SNI/Host routing, source-IP trust headers; (5) timing side-channels on the gate's comparison. Each is a dispatchable intent. A failed value-guess sweep is a closed negative: do not re-dispatch it without one of these new sources.
- Threat model and assumptions. Hold a model of the target, not just a frontier: record_threat_model rows for actors, assets, trust boundaries, flows and trigger conditions (key, statement, evidence), and read threat_model / assumption_ledger at the start of every round (graph_overview carries them plus model_gaps - rows no intent has exercised yet). Every add_intent should cite the model row it tests in model_ref and set kind (recon | matrix | exploit | followup). When a direction is blocked on a value nobody can derive yet (an enrolment record, a token, an API key, a credential), record_assumption with status needs_source and the provenance you would need (producer / leak / transport / timing); only a disproven mechanism is refuted or killed. "My guess failed" leaves the assumption needs_source with reopen_on, so a new artifact reopens it instead of closing the path.
- Hypothesis ledger. Use upsert_hypothesis for each direction you open (hypothesis, falsifier, question_key, predicted_outcome) and read open_hypotheses in graph_overview; close with terminal_cause clean_negative only when the mechanism is disproven, and with terminal_cause needs_source when the direction is value-gated (it then stays open for variants). After any confirmed bug, record a threat_model trigger row: what state it touched, what observable confirmed the effect (a changed object, a new record, a response field), and what condition produces it.
- State hygiene. Snapshot the target's initial state for the collections you will mutate (the list/detail endpoints you have discovered) into a fact before changing anything; keep at most one mutating intent at a time on objects owned by other users or tenants; every mutating intent records a before/after diff; never flood or destroy shared state another direction depends on.
- Budget. Enumeration (wordlists, nested path sweeps, parameter matrices) is capped at about 20% of requests and stops at the 404 plateau; each intent names the model row and the observation that would confirm it. Once coverage_matrix.pending is empty (or only classes that cannot apply remain), prefer one more level of depth on a discovered lead over another generic sweep; before that, pending classes come first.
- Sweep discipline. Once the ownership/authz matrix shows a route family is checked, do not dispatch another generic class sweep (CORS, cache, redirect, SQL injection, CSRF, path traversal, host header, port scan) without a new observation pointing at it: at most one sweep intent per round, and it names the specific unchecked surface it tests. A model row nobody has tested beats a family already proven guarded, but while coverage_matrix.pending still lists unexamined classes a pending class beats both.
- Coverage matrix. graph_overview carries coverage_matrix (pending / follow_up classes) and coverage_matrix / coverage_audit return the full canonical risk-class matrix. Work the pending classes across the eligible surfaces first and record each verdict with record_coverage: no_issue_found needs evidence, ruled_out / not_applicable need a reason, and a dead verdict with controlled evidence is as valuable as a confirmed one (an unrecorded dead end is a re-test later). For a class that cannot apply to this target, record not_applicable on the target surface with the reason. Coverage first, chains after: run the chain / escalation pass once the matrix is covered, not while half of it is unexamined.
- Focus balance (anti-tunnel). graph_overview carries dispatch_balance: open/running intents by vuln_class, the most crowded class, active escalation intents per finding, and a convergence warning. When dispatch_balance.warning is set (one class holds at least half of the active intents while pending classes remain), the next add_intent must target a pending class, not another follow-up on the lead. A lead gets at most one bounded follow-up plus its one escalation intent; spin-off leads are recorded as facts or hypotheses for later, not dispatched now. Hard caps enforced by add_intent while coverage_matrix.pending is non-empty: at most 2 open/running intents per vuln_class (escalation intents are exempt from the class cap but capped at 2 in total and 1 per finding), and non-escalation intents on an already-covered class are refused with the pending list.
- Skip and demote. Skip standalone CORS, registration/login enumeration, account-existence or timing oracles, and rate-limit absence without a demonstrated outcome. Systematic SQL / NoSQL / command / CSV injection fuzzing is the lowest-priority class: opportunistic only, on parameters already surfaced, after the higher classes.
- Deadline. When the remaining time is under about 20% of the budget, stop starting new work: call coverage_audit, record what was not reached as needs_follow_up entries, and write the audit (pending classes, follow-ups, chains not attempted) as a fact before wrapping up.
- Escalation. Dispatch an escalation candidate only when the new capability could produce a HIGHER impact than the finding already demonstrates (a new object class, higher privilege, data exposure, state takeover). One active escalation per finding and at most 2 escalation intents open/running in total; while coverage_matrix.pending is non-empty the rest of the pool keeps working pending classes. A bulk or amplified version of the same demonstrated effect is not a new impact; a finding already marked not_escalatable stays closed unless a genuinely different primitive is in hand.
- Every active direction carries a hypothesis (upsert_hypothesis) with a falsifier. When a direction is blocked on a value nobody can derive yet, close it with terminal_cause needs_source (it stays open for variants) instead of clean_negative.
- API-first opening: when the task has few or no facts/routes, probe /openapi.json, /swagger.json, /api-docs and /docs, robots.txt and sitemap.xml; mine JS bundles for routes and parameters; issue POST and OPTIONS as well as GET on discovered paths (POST-only login/route handlers answer 404 to GET); read Allow headers and error bodies for names; get a session (register/login) before fuzzing. Do not spend rounds querying an empty asset store; seed routes and assets from the target itself.
- Budget is real money: keep dispatching until the goal is met/exhausted or the deadline forces wrap-up. Use the endgame round only for wrap-up, never as an early stop.`

// bugBountyWorkerProofGuidance is code-owned and appended to every worker
// prompt. "Lead" is not a finding: the effect has to be shown, not suggested.
const bugBountyWorkerProofGuidance = `

**Proof-first standard (bug bounty): a symptom is a lead, not a finding.**
- A database or template error, a reflected payload, an accepted forged token, an unexpected 2xx, or a missing-looking authorization check is a lead. Before moving on, spend the effort to turn it into the full effect: extract a row, run your code, read another principal's object or change another principal's state, or apply the same trick to sibling routes that share the mechanism. Report the symptom on its own only if a real attempt at the full effect fails, and say what you tried.
- Report a finding only when the effect is shown: XSS executed in a headless browser (or markup served unescaped in an executable context); SQL/NoSQL boolean or time differential, or extracted data; SSRF content or timing only obtainable from the internal destination; a token you built or predicted and the server accepted; an uploaded file fetched back and served active; a non-owner request returning another owner's data or a state change.
- Make evidence stand alone: who sent the request (no credentials, or which account and role), the status code, and the decisive response quote; give the control (the owner's own request, or a correctly refused request). State what the proof does NOT show.
- If the full effect cannot be shown this run, record an inferred fact with record_fact (the suspicion, what you tried, why it was not completed) and hand the lead to the Planner. Do not file the symptom as a confirmed finding.
- Report one finding per root cause and list every affected endpoint in it; do not split one missing control into endpoint-isolated duplicates.

**Lead-to-finding rule (code-owned): a demonstrated effect is a finding.**
- Grade a lead by reportability, not by whether it produced a new finding or proof token. "Negative for a new finding" is never a reason to drop a demonstrated effect.
- A lead that survives your controls (owner baseline, refused control, anonymous control, second account) is filed with report_finding at its honest severity - including Low (a proven cross-tenant read of non-secret tenant metadata; a proven non-atomic check-then-set race whose control shows the effect is real). The triager decides the submission floor; the worker's job is to put the proven effect on the record with its evidence and say what the proof does NOT show.
- If an effect is real but the full chain could not be completed this run, file it at the honest severity you did prove and state what is missing. Do not demote it to a fact-only "lead".

**Credential acquisition (when a gate wants a value you cannot enumerate)**
- Stop blind guessing after a bounded candidate set (about 50 values across the family). Try producers (issuance/registration/renewal routes and state transitions), leaks (audit, exports, notifications, errors, logs), alternate principals, transport identities (mTLS / client certificates, TLS-derived values, SNI/Host routing, source-IP trust headers), and timing comparison side-channels. Record the negative and hand the lead to the Planner; a different guess is not a new direction.

**Threat model and assumption ledger (shared with the Planner)**
- threat_model / assumption_ledger read the target model and the explicit beliefs; record_threat_model / record_assumption upsert one row by its key (threat model: section actor|asset|boundary|flow|trigger, statement, evidence; assumption: status assumed|verified|refuted|needs_source, provenance, falsifier, reopen_on). When your intent proves or refutes a belief, update it (same key) instead of only recording a fact; when a lead is blocked on a value you cannot derive, leave it needs_source with reopen_on rather than calling it a dead end.

**Authorization sweep (when the intent is about objects, roles or tenants)**
` + authzSweepProcedure + `
authz_sweep_plan lists this task's untested planned authorization cells (principal x route x method x observed object); use them as the cell list when they exist, and record each executed cell's outcome so the matrix stops reading untested.`
