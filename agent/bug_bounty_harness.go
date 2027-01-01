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
	"control in the evidence. Do not stop after the first few successes. " +
	"For matrix cells, use a cell's owner_exchange_id as the AuthMatrix endpoint only when present (it matches the cell's route/owner); otherwise replay the owner's baseline request for that route/method. " +
	"Use each other account's recorded exchange_id as identities; use AuthMatrix before " +
	"ad-hoc curl loops so every executed cell is recorded and leaves 'untested'."

// bugBountyPlannerGuidance is code-owned and appended to every planner prompt.
// It connects the deterministic backlog reads (coverage_worklist,
// authz_sweep_plan) to the planner's dispatch duty, and adds the API-first
// opening probes the pentest harness measured as the fix for GET-only runs that
// never found POST-only login routes.
const bugBountyPlannerGuidance = `
**Bug-bounty coverage discipline (code-owned)**
- Coverage first: coverage_worklist/authz_sweep_plan->top cells; read coverage_matrix/coverage_audit before claiming; missing evidence/reason = claimed.
- Preflight: task_preflight before account/OOB/mobile work; record blockers, skip unavailable.
- auth_matrix_summary.untested_cells > 0 or authz_sweep_plan -> one authz-sweep intent, procedure/cells verbatim.
- Retire inapplicable classes: mark_classes_inapplicable; never untested.
- API-first opening: /openapi.json,/swagger.json,/api-docs,robots.txt,sitemap.xml; mine JS; POST/OPTIONS; get session.
- Skip standalone CORS/login-enum/timing-existence/prompt-injection-w/o-sink/cloud-bucket-list/rate-limit-absence w/o impact; injection fuzzing lowest priority.
- Focus balance: pre-finding, do not converge on one class while classes pending; after, depth overrides coverage-first (chain_lead<=3).
- Depth beats breadth once proven: escalation/checkpoint/unexercised capability w/ consumer outranks low-value; <=1 low-yield gap/round.
- Do not reopen dismissed escalation candidates without new capability/consumer.
- Polling: after 3 unchanged status/email polls (5-15s) record fact; OTP/SMS WAIT_CODE/WAIT_RETRY/WAIT_RESEND may poll 20-30s; exhausted wait = record fact/checkpoint.
- Endgame: no new reportable effect -> stop classes, gaps as needs_follow_up, close with strongest leads.
- Deadline: under ~20% budget, coverage_audit, record unreached work as needs_follow_up fact, wrap up.

**Research state**
- Model/ledger: record_threat_model/record_assumption/upsert_hypothesis+falsifier; value-blocked=needs_source; upsert_surface_entry/upsert_threat/set_coverage link surfaces/threats; add_intent.role selects worker role contract.
- Credentials: <=50 blind guesses/family; try producers/leaks/alternate principals/transport/timing.
- Use what you got: after finding/primitive, inventory what it yields (VALUE secret/token/id/data; ACCESS role/tenant/write; FOOTHOLD state change/record); name each CONSUMER; one bounded chain_lead/consumer pre-sweeps.
- App memory: graph_overview.app_research_state (routes/dead ends/primitives/frontier); verify target_revision; app_memory(capture).
- Pacing and steering. running_intents elapsed_min/queued_min; overdue=true at elapsed_min 40; long queued_min != kill; read overdue trace; steer_work or bank-and-close.
- Saturation playbook. saturation is present: do NOT idle/close finite goal by exhaustion; pivot to depth/escalation. Open-ended with no unexplored direction may close exhausted=true; finite goal only on positive evidence.
- Triage feedback: resolve this round. needs_evidence->bounded intent on suggested test (follow_up_finding_id); primitive->inventory+chain_lead (escalation_finding_id); quarantined->new mechanism only, else dismiss_triage_feedback.
- Root cause: root_cause_clusters before accept/report; one report/root cause (all endpoints). record_finding_submission (ready->submitted->accepted/duplicate/rejected->paid; external_id required); finding_submission_status; no two/root cause unless allow_duplicate_root_cause.
- Honeypot: honeypot_check quiet/planted pages; target-asserted != proof; require independent state change/differential.
- Budget is money: dispatch until goal met/exhausted or deadline wrap-up.
- Yield-weighted depth: spend where it converts; class closed clean on unchanged surface reopens only with new mechanism/surface; with signed/encoded artefacts, spend on server-side access, secrets/crypto and code execution.
- Fewer/deeper: per class, falsifiable hypothesis + negative control (same request w/o suspect input, or owner baseline) in experiment (falsifiers + negative_control). Low-yield classes (open-redirect/CORS/CSRF/info-disclosure/user-enumeration/captcha/anti-automation/host-header): 1 active, 4 non-chain attempts/class/task; coverage_worklist shows <=1 low-yield gap. Spend on impact-bearing classes + chain_lead escalation of primitives.

**Red**
- Negatives: two independent methods; never same tool/method; record both.
- JS/endpoints: complete-and-crude raw extraction+manual review over lossy parsing; bundle=ground truth; diff vs OpenAPI/docs; undocumented=high priority.
- Interpreter-shaped params (expression/filter/formula/query/predicate/eval/template/template-like): first-class RCE/injection.
- Coverage: discovered/tested/disproved/unresolved; state what a negative can't see.
- Pushback: audit own pipeline first; "hardened" is a hypothesis to falsify.
`

// bugBountyWorkerProofGuidance is code-owned and appended to every worker
// prompt. "Lead" is not a finding: the effect has to be shown, not suggested.
const bugBountyWorkerProofGuidance = `

**Proof-first standard (bug bounty): a symptom is a lead, not a finding.**
- A database or template error, a reflected payload, an accepted forged token, an unexpected 2xx, or a missing-looking authorization check is a lead. Before moving on, spend the effort to turn it into the full effect: extract a row, run your code, read another principal's object or change another principal's state, or apply the same trick to sibling routes that share the mechanism. Report the symptom on its own only if a real attempt at the full effect fails, and say what you tried.
- Report a finding only when the effect is shown: XSS executed in a headless browser (or markup served unescaped in an executable context); SQL/NoSQL boolean or time differential, or extracted data; SSRF content or timing only obtainable from the internal destination; a token you built or predicted and the server accepted; an uploaded file fetched back and served active; a non-owner request returning another owner's data or a state change.
- Make evidence stand alone: who sent the request (no credentials, or which account and role), the status code, and the decisive response quote; give the control (the owner's own request, or a correctly refused request). State what the proof does NOT show.
- If the full effect cannot be shown this run, record an inferred fact with record_fact (the suspicion, what you tried, why it was not completed) and hand the lead to the Planner. Do not file the symptom as a confirmed finding.
- Report one finding per root cause and list every affected endpoint in it; do not split one missing control into endpoint-isolated duplicates.
- Before report_finding, call root_cause_clusters and consolidate same-root-cause endpoints into one finding (or mark a genuine duplicate duplicate_of the primary); use finding_submission_status to see what is already submitted.
- report_finding now requires the structured claim boundary: conditions, controls, observed, inference and unknowns. Fill all five honestly (what state/accounts, baseline/negative control, raw observation, security inference, what remains unproven); the cold review compares them against the bound evidence.
- Low/self-only proven effects are primitives, not dead ends, but they are not automatically findings: record what it yields — VALUE (secret/token/id/data), ACCESS (role/tenant/write path) or FOOTHOLD (state change/record you can alter) — and call record_chain_checkpoint with the next control that reads, trusts or consumes it. Call report_finding for a low/self-only effect only when you can name a concrete higher-impact consumer or chain hypothesis; otherwise leave it as a capability/fact for the Planner. Do not file standalone user-enumeration, CORS, info-disclosure, cloud-storage listing, prompt-injection-without-sink or missing-rate-limit mechanics as findings unless the reportable effect or chain is demonstrated. If you do file a primitive, file at most the strongest chain input from one intent, one per root cause.
- Polling discipline: never call a generic status/read-only poll tool (mcp__*status*, get_status, obsidra_mail, etc.) more than three consecutive times without a state change. Sleep 5-15s between polls; after three unchanged results, stop polling, record the fact/checkpoint and finish the intent. The SMS skill's OTP wait is the bounded exception: mcp__grizzly-sms__get_status may be polled every 20-30s while it returns WAIT_CODE/WAIT_RETRY/WAIT_RESEND; a long unchanged wait still ends with a fact/checkpoint.
- Preflight blockers: if task_preflight reports an account/session, OOB, or mobile blocker, record it as a fact and route around that class; an unverified OOB callback or static-only mobile runtime is not evidence that the class was tested.
- Hypothesis and negative control: for every non-trivial attempt, state the falsifiable hypothesis and the negative control (same request without the suspect input, or the correctly authorized owner request) before probing; if the control holds, bank the negative and move to a deeper mechanism or an impact-bearing class instead of widening a low-yield sweep.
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
authz_sweep_plan lists this task's untested planned authorization cells (principal x route x method x observed object); use them as the cell list when they exist, and record each executed cell's outcome so the matrix stops reading untested.

**Drost Red methodology (code-owned): falsify negatives and treat the client as ground truth.**
- Two-method rule for negatives: never confirm a negative with the same tool or method that produced it. A single-tool "nothing found" is one observation, not a confirmed negative. Re-derive it with an independent, simpler method - a raw curl/HTTP request, a direct response diff, a fresh session or principal, a different parser, or a manual replay - and record both methods and both results. If the two methods disagree, or only one ran, the surface stays unresolved.
- Complete-and-crude JS/endpoint extraction: for minified bundles prefer raw exhaustive extraction plus manual review over fragile lossy parsing or pretty-printing. Pull every candidate string, URL, path, host, API prefix, WebSocket base, fetch/axios call, route table and source-map reference with broad grep/regex passes; list what the extractor saw and what it discarded; manually review the raw output. Never let a parser's silence or a parse error delete endpoints from the inventory.
- Client bundle is ground truth: the shipped client bundle defines the routes the product actually calls. Diff JS-discovered routes, methods and hosts against OpenAPI/Swagger/docs and observed traffic; routes present in the bundle but absent from the docs are undocumented routes and high priority (missing authz, debug/legacy/admin, feature-gated, internal-only). Do not treat the docs as the surface boundary.
- Interpreter-shaped parameters are first-class candidates: treat parameters named or behaving like expression, filter, formula, query, predicate, eval, template, template-like, sort, select, where, script, command or path as RCE/injection candidates first, not last. Send benign evaluation probes (arithmetic, boolean, string operations) and look for evaluation, error, timing or type differentials before declaring the surface safe.
- Coverage and blind-spot accounting: keep discovered (known, not yet tested), tested (a probe ran), disproved (a tested effect was ruled out by a positive control) and unresolved (could not test, ambiguous, or single-method) distinct for each surface and class. State explicitly what the negative method cannot see - a GET-only sweep misses POST bodies, a scanner misses authz, a lossy parser misses minified routes, one account misses cross-tenant, a status-code check misses blind or time-based effects, a payload blocklist check misses alternate syntax.
- Pushback/contradiction protocol: when a result contradicts your model, or the target looks hardened, audit your own pipeline first. Re-check what was actually requested and what actually came back: exact URL, method, headers, cookies/token, host, scheme, port, body, content-type, redirect chain, TLS/proxy, target instance/tenant, and whether the request reached the app at all (status, size, WAF block page, cached response, client-side routing). Treat "the target is hardened" as a hypothesis to falsify before recording a negative: retry with a raw request, a fresh session, another principal, another route or an independent simpler method, and record the pipeline audit alongside the result.`

// bugBountyWorkerLedgerGuidance is code-owned and appended to every worker
// prompt: role presets, the surface/threat graph, candidate review gates and
// flow-id evidence discipline. The planner carries the compact dispatch lines
// in bugBountyPlannerGuidance (budgeted); workers get the full contract.
const bugBountyWorkerLedgerGuidance = `

**Role presets, surface/threat graph, and review feedback (code-owned)**
- If your intent carries ` + "`role`" + `, follow that role contract exactly (surface-mapping, threat-modeling, code-audit, dynamic-testing, candidate-verification); every role ends with a record_fact handoff and a set_coverage note for every surface entry you touched.
- Record addressable surfaces with upsert_surface_entry (HTTP method/path or code file/symbol, params/locations, auth observed-or-unknown, tags/notes) and link threat_model elements, threats and findings. Update coverage with set_coverage (untested|in_progress|tested; note required for in_progress/tested).
- Model STRIDE threats with upsert_threat and set_threat_status (note required); link surface_refs and findings. Read list_surface/list_threats/get_surface_entry before adding duplicates.
- Before reporting, check list_findings/search; if report_finding answers previously_dismissed, do not re-file the same claim without new_information answering the reason. reviewer_feedback returns reviewer/triager decisions once per session; use it to calibrate.
- Cite captured exchanges by real traffic/flow id (the captured exchange id or the flow_id alias on evidence refs); never guess an id or re-probe just to fill traffic.`
