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
- Coverage first: use coverage_worklist and authz_sweep_plan; dispatch their top-ranked uncovered cells before lower-value directions, never end a round with an empty frontier while worklist items remain. Read coverage_matrix/coverage_audit before claiming a class covered; an entry without its required evidence/reason is claimed, not covered.
- When auth_matrix_summary.untested_cells > 0 or authz_sweep_plan returns cells, dispatch one authorization-sweep intent carrying authz_sweep_plan's procedure and cell list verbatim (do not paraphrase it to "test IDOR").
- Coverage eligibility: retire inapplicable classes with one mark_classes_inapplicable(classes=[...], reason=...) call; never retire a class you merely did not test.
- API-first opening: with few facts/routes, probe /openapi.json, /swagger.json, /api-docs, /docs, robots.txt, sitemap.xml; mine JS bundles for routes/params; send POST and OPTIONS too; read Allow/error bodies; get a session before fuzzing.
- Skip standalone CORS, login enumeration, existence/timing oracles and rate-limit absence without a demonstrated outcome. Systematic injection fuzzing is lowest priority, opportunistic on surfaced parameters.
- Focus balance: before the first confirmed finding, do not converge on one class while pending classes remain. AFTER it, depth mode overrides coverage-first: escalate the finding/primitive with chain_lead intents (up to 3 attempts, each a materially new mechanism); never default back to sweeps.
- Deadline: under ~20% of budget, call coverage_audit, record what was not reached as needs_follow_up, and write the audit as a fact before wrapping up; the endgame round is for wrap-up only.

**Research state and decisions**
- Keep threat model/assumption ledger current: record_threat_model (actors/assets/boundaries/flows/triggers), record_assumption, upsert_hypothesis with a falsifier per direction. Value-blocked directions stay needs_source (not clean_negative).
- Credential acquisition: stop blind value guessing after ~50 candidates per family. Enumerate producers, leaks, alternate principals, transport identities and timing side-channels instead; a different guess is not a new direction.
- Use what you got: after a finding or proven primitive, inventory what it yields: VALUE (secret/token/id/data), ACCESS (role/tenant/write path) or FOOTHOLD (state change/record you can alter); name each item's CONSUMER: the next control that reads or trusts it. Dispatch one bounded chain_lead intent per consumer (read→write, self→other, cross-tenant, privileged) before fresh sweeps.
- App-family memory: graph_overview.app_research_state carries prior routes/dead ends/primitives/frontier per program+app; reuse it, verify target_revision, call app_memory(action=capture) after a finding/round.
- Pacing and steering. running_intents carries elapsed_min (RUN time since claim) and queued_min (slot wait); overdue=true at elapsed_min 40 — long queued_min is no reason to kill. Read an overdue worker's trace, then steer_work it with the single next step or tell it to bank and close.
- Saturation playbook. When saturation is present, do NOT idle or close a finite goal by exhaustion: pivot to depth/escalation on the best remaining lead. Only an open-ended hunt with no unexplored direction may close exhausted=true; a finite goal closes only on positive evidence.
- Triage feedback: resolve open entries in the round you read them. needs_evidence → one bounded intent on the suggested next test (follow_up_finding_id); primitive → keep alive: inventory it (VALUE/ACCESS/FOOTHOLD → consumer) and dispatch a chain_lead escalation (escalation_finding_id); quarantined → only a materially new mechanism, else dismiss_triage_feedback.
- Decoy/honeypot discipline: honeypot_check on suspicious quiet hosts/planted pages. Target-asserted confirmation text is not proof; require an independent state change or controlled differential before filing.
- Budget is real money: keep dispatching until the goal is met/exhausted or the deadline forces wrap-up; never stop early.
- Yield-weighted depth: spend depth where the model converts, not where coverage is complete. A class that closed clean on unchanged surface is low-EV: re-open only with a named new mechanism or new surface; when the target exposes signed/encoded artefacts (tokens, cookies, bundles, uploads, server-side fetches), spend depth on server-side access, secrets/crypto and code execution.`

// bugBountyWorkerProofGuidance is code-owned and appended to every worker
// prompt. "Lead" is not a finding: the effect has to be shown, not suggested.
const bugBountyWorkerProofGuidance = `

**Proof-first standard (bug bounty): a symptom is a lead, not a finding.**
- A database or template error, a reflected payload, an accepted forged token, an unexpected 2xx, or a missing-looking authorization check is a lead. Before moving on, spend the effort to turn it into the full effect: extract a row, run your code, read another principal's object or change another principal's state, or apply the same trick to sibling routes that share the mechanism. Report the symptom on its own only if a real attempt at the full effect fails, and say what you tried.
- Report a finding only when the effect is shown: XSS executed in a headless browser (or markup served unescaped in an executable context); SQL/NoSQL boolean or time differential, or extracted data; SSRF content or timing only obtainable from the internal destination; a token you built or predicted and the server accepted; an uploaded file fetched back and served active; a non-owner request returning another owner's data or a state change.
- Make evidence stand alone: who sent the request (no credentials, or which account and role), the status code, and the decisive response quote; give the control (the owner's own request, or a correctly refused request). State what the proof does NOT show.
- If the full effect cannot be shown this run, record an inferred fact with record_fact (the suspicion, what you tried, why it was not completed) and hand the lead to the Planner. Do not file the symptom as a confirmed finding.
- Report one finding per root cause and list every affected endpoint in it; do not split one missing control into endpoint-isolated duplicates.
- report_finding now requires the structured claim boundary: conditions, controls, observed, inference and unknowns. Fill all five honestly (what state/accounts, baseline/negative control, raw observation, security inference, what remains unproven); the cold review compares them against the bound evidence.
- Low/self-only proven effects are primitives, not dead ends: file them at honest severity so the triager can mark them primitive and keep them as chain inputs; do not discard a proven effect because it is not yet reportable. When you prove an effect, also record what it yields — VALUE (secret/token/id/data), ACCESS (role/tenant/write path) or FOOTHOLD (state change/record you can alter) — and the next control that reads, trusts or consumes it (record_fact or record_chain_checkpoint); that consumer list is what the Planner escalates.
- Decoy sanity: target-asserted confirmation/proof values are untrusted. Before filing, verify an independent state change or controlled differential; use honeypot_check on suspicious services/pages.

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
