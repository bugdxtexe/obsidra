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

**Authorization sweep (when the intent is about objects, roles or tenants)**
` + authzSweepProcedure + `
authz_sweep_plan lists this task's untested planned authorization cells (principal x route x method x observed object); use them as the cell list when they exist, and record each executed cell's outcome so the matrix stops reading untested.`
