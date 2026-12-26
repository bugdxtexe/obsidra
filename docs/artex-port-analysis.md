# ARTEX → Obsidra: black-box pentest port analysis

Analyzed `BaaRai/ARTEX` at `0d386d6` (2026-12-26) against Obsidra at `f440917`.
Goal: **best black-box pentest harness** — deeper coverage, deeper chains, deeper finding
recall, without losing precision or proof integrity. CTF/lab-only behavior is excluded.

Both projects are AGPL-3.0. Porting code is license-compatible if license/attribution and
source obligations are preserved; imports/types must be adapted (`github.com/Autumn-27/artex`
and `norma` → `obsidra` and `obsidra-sdk`). Prefer porting algorithms/tests over whole packages.

## Bottom line

ARTEX's best idea for Obsidra is not another scanner. It is a **deterministic, redacted,
evidence-linked lead and proof layer** over traffic and source, consumed incrementally by the
planner, plus the execution primitives needed to test classes Obsidra currently cannot test
reliably.

Obsidra is already ahead on RSI/lessons, task outcome, skill routing, canonical coverage
matrix/worklist, evidence receipts/OOB DNS, multi-role HTTP workbench, browser/account vault,
JS/source-map analysis, mobile analysis, and triage/review. Do **not** replace those.

## Priority table

| # | Port | Effort | Impact | Primary Obsidra gap |
|---|---|---|---|---|
| 1 | Task-attributed capture + task-bound evidence | L | Very high | `exchanges` has no `task_id`; evidence binding lacks task ownership |
| 2 | Passive traffic signal engine + planner feed | L (MVP M) | Very high | no deterministic CORS/JWT/cookie/source-map/secret/error/reflection leads |
| 3 | Cross-account object flow / access-gap identity attribution | M | Very high | auth matrix is planned, not derived/replayed from captured identities |
| 4 | `sourceintel` + source-derived leads | L (MVP M) | Very high | no server-side route/sink/parameter extractor |
| 5 | Executable `AuthMatrix` replay + `diff_identity` | L / S | Very high | only planning + single-finding replay; no exploratory matrix |
| 6 | Proof-gated coverage frontier + route/auth blind-spot veto | L / M | Very high | coverage ledger is free-text, asset-level, no per-method/actor cells |
| 7 | Typed capability graph + finding pairs + variant sweep | L (M tables) | Very high | free-text capability verbs; keyword chain synthesis |
| 8 | Deterministic probes: `verify_sqli`, `verify_timing`, `batch_probe`, `probe_body_contract` | M–L | High | workers hand-roll curl loops; only passive schema oracles |
| 9 | WS/SSE recording and evidence transcripts | L | Very high | stream messages are invisible; modern auth/IDOR/AI bugs missed |
| 10 | Report-time impact oracle + hardened quote verification + fact self-echo guard | M | High | proof gates exist at goal time, not at report/quote/fact provenance |
| 11 | Worker continuity/efficiency: `py_exec`, auto-checkpoint, dead-ends/debrief, fail-loop guard, cut-call guard | S–L | High | Bash one-shots; no auto handoff; no fail-loop; no debrief |
| 12 | LLM reliability: refusal/quota failover, stream idle timeout, `between_tools`, message_start hold-back | S | High | all 400s treated non-retryable; no stream idle timeout |
| 13 | Planner/worker reliability: planner role enforcement, worker projection/task brief, planner no-progress state, stall escalation | S–L | Med–High | planner can probe late; workers see full overview; no persisted wait/escalation |
| 14 | Scoped negative facts + negation audit + observation blind spots | M | High | 403 as anon can become “not vulnerable” and prune a class |
| 15 | Recon coverage/404-storm/WAF-ban guard; login lockout guard; AI-surface detector; blind-diff oracle | S–L | Med–High | no runtime sweep memory, no lockout guard, no AI inventory, no offline blind diff |
| 16 | Report/product quick wins: `auth_select`, CVSS parser, `UnsupportedClaim`, systemic dedup, duplicate better-proof, residual section | S–M | Med–High | newest-20 facts; vector contains-check; duplicate report drops proof |

## 1. Deterministic lead layer (highest recall leverage)

### Passive traffic signal engine
ARTEX `traffic/signals.go`, `signal_rows.go`, `agent/passive_signals.go`,
`server/passive_signals.go`; docs in `traffic/lead_flow.go`, `ai_surface.go`.

- Read-only scan of recorded exchanges; emits `PassiveSignal{Key,Kind,Severity,Host,Method,
  Template,Param,Context,Detail,Count,SampleID}`.
- Detectors: CORS, weak JWT, cookie flags, source-map exposure, secret leaks, error
  disclosure, reflected params, access gaps, object flow, AI surface, timing.
- Folding/dedupe by `kind|host|method|template|param|context`; severity upgrades only; max 10
  new/escalated high/medium leads per planner round; redacted and wrapped in the untrusted
  data envelope; low noise stays in the full tool result.
- Obsidra already has `traffic_discovery.go` (2-minute loop), `traffic_search/get/blob`,
  `traffic/schema_oracles.go`, `learning_signals.go`; no general signal engine.
- Port MVP: CORS, weak JWT, cookie flags, source-map exposure, secret leak, error
  disclosure, reflected params. Add `traffic_signals` tool + `passive_traffic_signals` in
  `graph_overview` near `chain_opportunities`.
- Caveat: Obsidra exchanges are host-global; pass the task's declared-scope hosts explicitly.
  Never scan undeclared hosts. Preserve ARTEX's false-positive caveats: CORS `*`+credentials
  is low (browser-blocked); `alg=none` on a request is low unless route also refuses others;
  reflection is a lead, not XSS proof.

### Cross-account object flow and access-gap identity attribution
ARTEX `traffic/access_gaps.go` (accessObserver, login→token/cookie ownership, refused-only,
single-identity routes), `traffic/lead_flow.go` (`OBJECT_CROSS_ACCOUNT`),
`traffic/producer_consumer.go` (`cross_actor_2xx_overlap`, `cross_actor_untested`).
Obsidra has passive auth-matrix planning (`agent/authz_sweep.go`,
`db/auth_matrix_sweep.go`) and `record_second_account_replay` for findings, but no
producer→consumer actor overlap or identity attribution from captured logins.

- Emit `OBJECT_CROSS_ACCOUNT` / `access_gap` as passive leads with producer/consumer
  exchange IDs and actor labels, never raw credentials.
- Feed into `authz_sweep_plan` / `auth_matrix_cells`; use existing `RecordAuthMatrixProbe`.
- Preserve exclusions: shared/public objects, anonymous-open routes, incomplete bodies;
  identity resolution for MFA/SSO/custom tokens should degrade to hashed identities and
  `CoverageUnknown`, not assert ownership.
- This directly targets IDOR/BOLA, the highest-value bug class.

### `sourceintel` (server-side source intelligence)
ARTEX `sourceintel/` is pure stdlib: `types.go`, `extract.go`, `dataflow.go`, `leads.go`,
`sourcemap.go`, `first_party.go`; tool `agent/source_ingest_tool.go`; exposure tracking
`agent/source_exposure.go`, `agent/source_leads.go`.

- Extracts routes (Go/Python/JS/TS/Java/PHP), auth hints, dangerous sinks, hardcoded
  secrets; ties sinks to enclosing functions and request parameters without a parser.
- `Leads()` produces route×class×param leads; `missing_guard` finds routes lacking the auth
  check neighbours have; `Unsure` marks weak attribution; source maps unpack `sourcesContent`.
- Obsidra has JS client bundle/source-map pipeline and code-audit skills, but no
  server-side deterministic extractor. This is the cleanest large port: vendor
  `sourceintel/` unchanged, add `ingest_source_surface` worker tool alongside `map_surface`.
- Reuse `TaskAllowsHostAuthorized`; insert routes via
  `IngestCanonicalEndpointWithAuthResult`; emit coverage items through `record_coverage`.
- Treat source as target-controlled data: structured fields/redacted snippets only, never raw
  source in planner prompts; source leads are assumed chains, never findings.

### Variant sweep from confirmed findings
ARTEX `agent/variant_sweep.go`: once a finding is confirmed, find sibling routes/params on
the same host sharing structure and untested for that class; emit at most 3 sweeps,
priority 40, skip systemic findings and conclusive negatives. Obsidra has canonical routes
and depth-mode prompt guidance, but no generator. Add a `variant_sweep_<class>`
`ChainOpportunity` in `chain_synthesizer.go` using Obsidra canonical routes/inputs.
This multiplies a confirmed bug into adjacent variants without relying on the model to
think of them.

### Recon runtime memory
ARTEX `traffic/recon.go`, `recon_brief.go`: per-task/host tested paths/prefixes, catch-all
convergence (20 consecutive same answers), 404 shapes, blocked-page run (10 consecutive
403/406 on previously working pages), `recon_covered` prefixes in task brief. Obsidra has
recon sources and ffuf guidance but no runtime sweep memory. Port tracker, replace
`jepa.ShapeOf` with a local skeleton hash (status+content-type+normalized structure), expose
read-only coverage in `graph_overview`/worker state. Keep env-disable and thresholds.
This prevents catch-all 200s becoming hundreds of fake routes and 404 storms burning budget.

### WS/SSE first-class evidence
ARTEX `traffic/stream.go`, `stream_evidence.go`, `stream_signals.go`,
`server/stream_evidence.go`: stream hooks create one exchange; `stream_messages` stores
bounded messages; `StreamTranscript` frames each message; evidence uses transcript; signals
scan newest messages for keys/errors/weak tokens/JSON-RPC/GraphQL.
Obsidra uses same `go-mitmproxy` version but only implements Requestheaders/Response/
RequestError; streams are invisible. This is the largest recall gap after passive leads for
CSWSH, subscription IDOR, SSE leaks, AI streaming. High effort; add bounded tables and
tests for stream boundaries and decompression.

## 2. Deeper chains and coverage

### Proof-gated coverage frontier + route/auth blind-spot veto
ARTEX `db/coverage_frontier.go`, `coverage_epochs.go`, `agent/coverage_frontier.go`,
`coverage_proof.go`, `frontier_gate.go`, `server/coverage_frontier.go`.

- Cells: `surface × risk_area × vector(method) × actor`; states `untested|running|
  verified_clean|vulnerable|waived|out_of_scope`; actor materialized from task credentials;
  GET result cannot close POST cell.
- Closure is proof-gated: `no_issue_found`/`ruled_out` requires a recorded exchange of this
  task matching host+path+method, or an observed fact tied to recorded output; otherwise
  cell stays open.
- Epochs freeze cells known at epoch start; up to 4; late cells reported as
  `untested_at_finish`; residual section names blocked/untested cells.
- `frontier_gate.go`: `unprobed_route`, `anon_only_sensitive`, `unconsumed_causal_lead`,
  `untested_candidate_vhost`; only structured scopes count; batches fresh spots, remembers
  prompted/stalled keys, epochs to avoid loops.
- Obsidra has a 47-class canonical matrix, EV worklist, authz sweep, and free-text coverage
  ledger. Do **not** replace those. Build frontier underneath: start with proof-gating +
  method/actor cells + waive (warn only), then completion gate + epochs + residual + UI.
- Cheapest high-leverage first step: `unprobed_route` + `anon_only_sensitive` blind-spot
  veto using Obsidra canonical routes/inputs and scoped observation facts. This catches
  "host counted as tested after one asset" and "route tested only as anon".

### Typed capability graph, finding pairs, negative closure
ARTEX `agent/capability_chain.go` (15-verb vocabulary, 35+ directed hops, BFS path),
`finding_chains.go` (class→powers, finding pairs), `chain_perceptor.go` (unlocked chains,
priority, negative closure, steered chains), `variant_sweep.go`.
Obsidra `agent/capability.go` uses free-text verbs and `chain_synthesizer.go` keyword
primitives; no hop table, no pair rules, no negative closure.
Port tables/pure functions first (PR A), then optional `grants` on record_finding/fact,
then `unlocked_chains` in graph_overview with code-owned planner rule, then variant sweep.
Examples: read_file→know_signing_key→act_as_admin→execute_command; file_read+upload→RCE;
leak+deserialization→RCE; xss+csrf→admin. Cap 10 chains; close on negative facts; re-open
on newer evidence; require proof IDs. This is the "deeper chain" engine.

### Scoped observation facts + negation audit + blind spots
ARTEX `agent/fact_scope.go` (`observation_scope{host,path,method,actor,status_code,
untested_dimensions}`), `negation_audit.go` (flags overbroad universal negatives, adds
open-frontier count), `observation_blindspots.go` (newest unique scopes; only verified
observation on comparable scope clears). Obsidra `record_fact` has no outcome/scope fields;
negative facts can prune a class. Add additive fields + warning-only audit; show blind
spots in planner overview; use for `anon_only_sensitive`.

## 3. Execution primitives that unlock bug classes

- **`py_exec`** — ARTEX `agent/py_exec.go`, `py_exec.py`: persistent task-lifetime Python
  interpreter, ≤4 named sessions shared by workers, variables/imports/logged-in
  `requests.Session` persist; proxy/CA env forwarded; preloads json/re/base64/hashlib/
  urllib/pathlib/SHARED_DIR/http; timeout kills interpreter; classified by antipoll.
  Obsidra has no equivalent (only one-shot Bash/custom Python). High value for multi-step
  auth/token/parse/loop chains. **Do not copy the unsandboxed local path** that inherits
  `os.Environ()`; run inside Obsidra per-task sandbox/uid with env allowlist, kill on
  pause/delete, pids limits. Separate L project.
- **Executable `AuthMatrix`** — ARTEX `agent/auth_matrix.go` + `traffic/access_replay.go`,
  `access_gaps.go`: owner/anon/up-to-3 identities, ≤24 endpoints/64 requests/4 mutations/
  4 min; reads only by default; credentials from recorded exchange, never printed; strips
  carried credential headers for anon; refuses different Host/method override/logout/
  credentials in URL/body; classes access_gap/denied/public_identical/inconclusive; leads,
  never findings. Obsidra has planning + second-account finding replay; missing exploratory
  matrix. Start with GET/HEAD-only differential over task-owned exchanges; reuse
  `http_session` jars and `RecordAuthMatrixProbe`.
- **`diff_identity`** — ARTEX `traffic/identity_diff.go`: offline compare two captures;
  method/URL/non-credential headers/body match; credentials same/different without values;
  response body equality ignoring JSON whitespace/key order; changed JSON field names only;
  limitations for incomplete/rewritten/stream. Obsidra has no equivalent; S effort; add to
  `Traffic.Tools()` using `ReadEvidence`.
- **Deterministic probes** — ARTEX `agent/probe_tools.go`, `probe_contract.go`,
  `traffic/probe_compare.go`: `verify_sqli` (quote/arithmetic families, balanced repairs,
  positive repeated twice; confirmed/likely/filtered/not_detected/inconclusive),
  `verify_timing` (alternating local controls, 3 delays + 2 double delays, `noisy`,
  `detectable_delay_ms`), `batch_probe` (≤25 values, echo normalization, only distinct
  differences), `probe_body_contract` (≤60 requests; REQUIRED/NOT_REQUIRED/TYPE_VALIDATED/
  RECOGNIZED/IGNORED/REJECTED; random-name same-type control twice). Obsidra has only
  passive schema oracles. Start with `batch_probe` + `verify_sqli` + body contract; timing
  last (needs duration capture). Enforce read-only default, `allow_mutations`, same-origin,
  request caps, stop on rate limit/bot check/2 transport failures; every response recorded.
- **RawHTTP + RaceHTTP** — ARTEX `agent/wiretools.go`, `wire/rawhttp.go`, `race.go`,
  `waf_evasion.go`, `attack_v2.go`: byte-preserving ordered/duplicate headers, `raw_wire`,
  pipelining, desync probes, WAF differential variants; synchronized last-byte H1 and H2
  single-packet races (2–32 requests, ≤256 total). Obsidra `http_request` uses net/http and
  cannot test smuggling/parser differential/races reliably. High effort/high risk; later
  wave, with strict scope/pinning/lease/mutation limits and `MaybeSent` semantics.

## 4. Proof integrity and precision

- **Task-attributed capture + task-bound evidence** — ARTEX `traffic/capture.go` signed
  task credentials, `flowAttribution`; `evidence/store.go` `prepare` checks
  `ExchangeExistsForTask`, `BindForTask`, `BindBetterForTask`; `db/finding_better_proof.go`.
  Obsidra `exchanges` has no `task_id`, `Get(id)` global; `evidence.Store.prepare` has no
  task ownership. Add task_id + signed task proxy credentials + flow attribution; thread
  taskID through evidence binding; explicit operator/unowned path. This is prerequisite for
  AuthMatrix/probes/login guard/clean-room/debrief verification.
- **Report-time impact oracle** — ARTEX `agent/impact_oracle.go`, `decoy_evidence.go`:
  `report_finding` reads cited exchanges and refuses only when every proof contradicts the
  claim: open redirect (no 3xx off-host/Refresh/client redirect), XSS (empty body/no
  execution context), access control (all denials/no differential pair). Unknown/chained
  classes skipped; unreadable exchange fail-open; otherwise append doubt to counterevidence.
  Obsidra never reads cited exchanges for contradiction. Port narrow judges first.
- **Quote verification hardening** — ARTEX `server/finding_verification.go`: callback/ack
  bodies cannot corroborate execution; header quote must be a complete exact recorded header
  line, not status/Content-Type/partial cookie; stream messages parsed individually;
  gzip/deflate/br decoded as stream up to cap instead of pre-truncating raw bytes; snapshot
  identity revalidated. Obsidra verifier has `head/text/truncated/nonText` only; `Contains`
  on normalized head accepts trivial header quotes; pre-truncates compressed input. Port
  tests.
- **Fact self-echo guard** — ARTEX `agent/tools.go` factProvenance, `db/exploration.go`:
  every evidence line must appear in same recorded tool_result; lines <12 runes must equal
  whole output line; reject evidence that appeared in input of earlier tool call (heredoc/
  echo/printf/read-back); store unverified with note rather than drop. Obsidra factItem has
  no source/provenance/activity_id; `factProvenancePhase1` treats no provenance as no issue.
  This closes self-certification via echoed command output.
- **Duplicate better-proof merge** — ARTEX `agent/duplicate_better.go`,
  `db/finding_better_proof.go`: duplicate report's traffic is bound to canonical finding;
  if first proof or missing baseline now present, append evidence and bump version; never
  change status/severity/verification. Obsidra returns on fingerprint duplicate and drops
  refs/evidence (`agent/tools.go:3106-3120`). S/M win.
- **Proof invalidation / goal reopening** — ARTEX `agent/proof_state.go`,
  `db/notification.go`: false_positive invalidates capabilities/goals; duplicate/ignored
  also invalid for goal proof? (ARTEX GoalInvalidatingFindingStatuses includes
  false_positive, duplicate, ignored; risk_accepted excluded); re-evaluate alternate
  proofs, traffic bindings, decoy suspicion; preserve RelProves history. Obsidra never
  reopens goals after triage rejection; capability verified computed once. Port
  transactionally, lock goals ascending.
- **Decoy/honeypot suspicion** — ARTEX `traffic/decoy_guessed.go`, `llm_honeypot.go`,
  `decoy_evidence.go`, `agent/decoy_evidence.go`: compare guessed-path 200 against
  application's confirmed routes and recurring upstream headers; require 5 baseline
  responses/2 confirmed routes; LLM honeypot needs 2 of 3 independent traces; report adds
  doubt; prove_goal refuses only if all proof is suspected. Obsidra has static honeydetect
  only. Keep advisory/suspected; never auto-delete or suppress real routes; lower priority
  for bug bounty than proof hardening.
- **Clean-room retest** — ARTEX `server/clean_room.go`: high/critical held unverified;
  restricted retest session gets only proof exchanges/quotes/constraints, no finding name/
  class/report; tool whitelist; server checks recorded request and XSS marker; two
  concurrent/two per evidence version/five per finding. Obsidra manual retester sees full
  finding; no automatic hold. Later L item.

## 5. Harness reliability and token efficiency

- **Fail-loop guard** — ARTEX `agent/failloop.go`, `capture.go`, `server/engine.go`:
  canonical tool+input+output hash, threshold 3, success clears failures; skip wrap-up/gate
  refusals; on detection settle exhausted/pause + auto-checkpoint + notify planner.
  Obsidra only poll detector; engine generic `blocked` with no handoff. S, high.
- **Auto-checkpoint** — ARTEX `agent/auto_checkpoint.go`, `checkpoint_redaction.go`: after
  unfinished intent, if no worker checkpoint, write inferred/unverified fact with stop
  reason, work-dir, newest ≤10 files, last ≤5 tool calls; redact whole string before
  truncation; skip no-tool/no-file; dismiss previous auto checkpoint on rerun. Obsidra only
  chain checkpoint on timeout/maxturns. M, high continuity.
- **LLM reliability** — ARTEX `llmpolicy/compat.go`, `quota.go`, `llmpool/pool.go`,
  `agent/llm_timeout.go`, `providerstop.go`: fail over on content-policy/quota-as-400;
  retry same member once with thinking `between_tools`; hold `message_start` until content
  before failover; separate response-header/stream-idle timeouts re-armed per Read;
  refusal stop tracked. Obsidra `llmpool/pool.go:431-432` returns false for all 400s; no
  stream idle timeout; no refusal tracking. S, high for offensive prompts.
- **Cut-call guard + interrupted-call note** — ARTEX `agent/cut_calls.go`,
  `interrupted_calls.go`: detect truncated tool args, replace with marker and refuse before
  hooks; on resume list calls with no/lost result as “may or may not have taken effect”.
  Obsidra no equivalent; S–M.
- **Planner role enforcement** — ARTEX `agent/planner_role.go`: no Write/Edit/MultiEdit;
  Bash/py_exec/WebFetch/shell only ≤3 probes before any worker ran, then refused;
  Read/LS/Glob/Grep ≤6 per round. Obsidra planner gets DefaultTools; prompt-only discipline.
  S; keep report_finding allowed.
- **Worker projection / task brief / dead ends** — ARTEX `agent/worker_projection.go`,
  `task_brief.go`, `dead_ends.go`: intent-scoped host/fact/finding/capability/frontier view
  instead of full graph overview; open goals/active intents/leases/recent facts/findings;
  exhausted/blocked attempts with blocker and unproven marker. Obsidra workers get full
  overview and no dead-ends. Start with slim task brief + dead ends (S–M); then projection
  behind env flag to compare token/outcome.
- **Structured debrief** — ARTEX `agent/debrief.go`: code-owned DEBRIEF block
  (`FALSIFIED_CLAIMS`, `OBSERVED_DELTAS`, `ADJACENT_PIVOTS`), tolerant parser, secret
  redaction, exchange-ID verification, negation audit; planner sees claims/deltas/pivots;
  next worker sees prior host claims/deltas with unproven markers. Obsidra no debrief.
  M–L; best-effort, never fail run, never treat as proof.
- **Planner no-progress + wait protocol** — ARTEX `agent/planner_progress.go`,
  `db/planner_progress.go`, `server/engine.go`: snapshot fingerprint excluding planner-
  origin writes; states active/waiting/stalled/needs_attention; backoff 30s/5m/30m;
  `report_planning_wait` only accepts real future/paused/blocked intents or blocked facts
  with revisit_condition; retry once for recovery/frontier veto. Obsidra only in-memory
  5s/10s/20s re-wake. L, high for long tasks.
- **Stall escalation** — ARTEX `server/stall_escalation.go`: per-host count of finished
  intents without verified gain since last gain; next worker/planner round uses second
  profile, falls back on failure, does not move task chain; threshold default 2. Obsidra
  has failover/tiers but no no-result escalation. M.
- **Hierarchical budgets** — ARTEX `agent/budget.go`, `server/engine_budget.go`: task/intent/
  planner token/turn/cost budgets, wrap-up margin, restore spend from llm_usage, forced
  wrap-up tool blocks. Obsidra wall-clock/turns only; no token/cost ceiling. L; start
  tokens/turns env-gated.
- **Host ban cooldown + host pressure** — ARTEX `traffic/target_ban.go`,
  `server/target_ban.go`, `agent/host_budget.go`: long Retry-After/10 identical refusals on
  previously working pages; pause work on host, let other hosts run, one GET at expiry;
  per-host decayed spend/yield `mu` advisory. Obsidra only short WAF breaker. M/L.
- **Task shared dir** — ARTEX `agent/shared_dir.go`: `<workDir>/tasks/<taskID>/shared` read/
  write by workers; files are data, not instructions; os.Root confinement. S, immediate
  continuity win for multi-intent tasks.

## 6. Report/product quick wins

- **`auth_select`** — ARTEX `agent/auth_select.go`: 20 recent facts, reserve 70% for
  platform/operator-authenticated facts, cap unverified at 6, backfill older recorded facts;
  cap chains opened only by unverified facts at 3. Obsidra newest-20 facts can be flooded
  by target-controlled text. S/M.
- **CVSS 3.1 parser/score** — ARTEX `cvss/cvss.go`: strict `CVSS:3.1/` parse, all 8 base
  metrics once, canonical string, FIRST score/rating; Obsidra triage only checks
  `strings.Contains(vector,"AV:")`. S.
- **`UnsupportedClaim` + residual section** — ARTEX `report/quality.go:563`,
  `report/report.go:319`: refuse absolute “100% secure/unhackable/fully compliant/
  zero-day without CVE/GHSA/ZDI/VU#” in prose; add `## Untested surface` with
  blocked_missing_auth/untested_at_finish counts. S/M; preserve Obsidra's existing PoE/
  evidence derivation.
- **Systemic config dedup + CanonicalCWE** — ARTEX `agent/finding_systemic.go`,
  `knowledge.CanonicalCWE`; Obsidra lacks; S.
- **`ask_operator`** — ARTEX `server/ask_operator.go`: worker asks operator (screenshot
  ≤10MB), pauses intent, resumes with reply; useful for MFA/OTP in authenticated bug bounty;
  Obsidra only mobile OTP tool. S/M.
- **`diff_identity`, `blind_diff`, AI-surface detector, login lockout guard, recon tracker**
  — see sections above. `blind_diff` boolean/reflection first; timing only after
  `duration_ms` capture (Obsidra exchanges have no duration). AI surface detector from
  `traffic/ai_surface.go`: strong path markers + corroboration, test vectors; M.
- **Do not port** CTF mode/`skip_goal_decomposition`/flag-gap tooling; JEPA world model;
  full sandbox/egress-guard/Helm; ARTEX's whole wire/AuthMatrix stack as-is; SystemOne
  duplicate triage; ARTEX PoE/declarative evidence_quotes; replace Obsidra's RSI/lessons/
  outcome/skills.

## 7. Phased roadmap

**Wave 0 — prerequisites (days)**
1. Task-attributed capture + task-bound evidence; add `duration_ms` at record time for
   future timing/blind-diff.
2. `diff_identity` tool; `auth_select` quotas; `fail-loop guard`; LLM timeout/refusal
   failover + cut-call/interrupted guard; planner role enforcement.

**Wave 1 — cheap recall/precision (1–2 weeks)**
3. Passive signal MVP (CORS/JWT/cookie/source-map/secret/error/reflection) + planner feed.
4. Report-time impact oracle + quote verification hardening + fact self-echo guard +
   duplicate better-proof merge.
5. Recon tracker (catch-all/404-storm/blocked-page) + report `UnsupportedClaim`/residual.
6. CVSS parser, systemic dedup, auto-checkpoint, task shared dir.

**Wave 2 — deterministic depth (2–4 weeks)**
7. Object-flow/access-gap identity attribution; executable AuthMatrix GET/HEAD slice.
8. `batch_probe` + `verify_sqli` + `probe_body_contract`; blind-diff boolean/reflection.
9. Variant sweep + typed capability hops/pairs (tables first).
10. Scoped observation facts + negation audit + blind spots.
11. Login lockout guard; AI-surface detector; auto-checkpoint/debrief/dead-ends/task brief.

**Wave 3 — large architecture (multi-week)**
12. `sourceintel` + `ingest_source_surface` + source leads.
13. WS/SSE recording + transcripts + signals.
14. Proof-gated coverage frontier + blind-spot veto + epochs + residual.
15. `py_exec` inside sandbox; RawHTTP/RaceHTTP; clean-room retest; planner progress/budgets/
    stall escalation/host ban.

## 8. How to know it worked

Use Obsidra's existing task outcome/RSI and a held-out benchmark set; compare:
- findings per task by class and severity, unique routes/actors/methods exercised,
  untested-surface residual, proof verification rate, false-positive/duplicate rate,
  token/cost per finding, wall time, chain depth (multi-step findings), and fresh-flag
  recall where applicable.
- Add regression tests for every ported proof rule: cross-task exchange IDs, credential
  stripping on anon replay, mutation caps/consent, partial-write MaybeSent, callback ack
  not proof, header-trivia quote rejection, compressed body over cap, fact self-echo,
  rejected-finding goal reopen, decoy-only proof refusal, auto-checkpoint redaction.
- Keep every new lead advisory unless a proof gate promotes it; never let a deterministic
  heuristic directly create a finding.
