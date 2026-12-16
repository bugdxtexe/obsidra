# HACKBOT + PortSwigger steals: JS contracts, semantic diff verdicts, kill→pivot

Date: 2026-12-16.

Sources read:

- HACKBOT harvest at `/Users/bugdotexe/heckbot`: `README.md`, `ANALYSIS.md`,
  `CROSSWALK.tsv`, `hb-01`–`hb-12`, and the referenced `source/` implementations.
  The harvest is reference-only with no public license recorded; this pass ports
  mechanisms and re-implements them in Obsidra's Go/skill architecture rather
  than vendoring HACKBOT code or data.
- PortSwigger, *Going Deeper: AI Agents and Pentesting 2026* (10 pp., 918
  respondents). Its usable signal for engineering prioritization is narrow:
  depth/investigation is the most-wanted agent capability, humans still decide
  what counts as a finding, and trust depends on scope/permission controls plus
  a complete action/evidence record. It does not specify algorithms.

## Implemented in this pass

### 1. Deterministic JS → API contract bindings

New `jsanalysis/contracts.go`, wired into `jsanalysis.Analyze` for first-party
and recovered source-map files and persisted in `js_analysis_records.metadata`
as `contracts`, with counts on the record.

For each source-linked endpoint occurrence it emits:

- `http_calls`: evidenced verb and CRUD class; parameterized writes are tagged
  `idor_write`.
- `endpoint_params`: object-reference/property carriers bound to endpoints,
  classified `idor`, `reference`, `pii`, `privileged`, or `enum`, with
  `file:line` provenance. Classification is token-based rather than substring
  based, so `userId`/`account_id`/`objectId` are IDOR carriers while `valid`
  and `provider` are not. Credential-named parameters are excluded.
- `auth_endpoints`: client declarations such as `requiresAuth: !1`,
  `auth: false`, `skipAuth: true`, `allowAnonymous: !0`, and `public: true`
  bound to the nearest endpoint and marked `HIGH` as a lead.
- `hidden_params`: request-object, `URLSearchParams`/`FormData`, route-template
  and query-string property names without values.
- `graphql`: operation names/kinds plus nearby persisted-query SHA-256 hashes
  and `documentId` values.
- `server_actions`: `createServerReference(...)` ids and `Next-Action` ids.
- `tenant_headers`: `X-(Tenant|Organization|Org|Account|Workspace|Company|
  Project)-Id` names.
- `hypotheses`: ranked `UNAUTH`, `BOLA`, `BAC`, `BOPLA`, and `SSRF` leads with
  the exact negative controls still owed. Redirect-shaped names such as `next`,
  `redirect`, `returnUrl`, and `dest` are explicitly not SSRF sinks.

Surfacing:

- `js_pipeline` file output carries contract counts and top hypotheses;
  `js_inventory` repeats top hypotheses for already-analyzed bundles and weighs
  auth/hypothesis density in its priority score.
- Automatic JS-mining planner hints include up to five contract hypotheses plus
  GraphQL/server-action/client-auth counts.
- `skills/js-analysis/SKILL.md` Phase 3f documents the control matrices and the
  rule that client flags prioritize but never prove server authorization.

Important calibration choices, learned from both the corpus and Obsidra tests:

- `auth:!1` and friends are strong leads, not findings.
- `withCredentials:false` and bare `secure:false` are intentionally not treated
  as unauthenticated-endpoint proof.
- Template route placeholders are decoded for detection (`${userId}`), while
  stored endpoints remain URL-safe/redacted.
- Vendor and WAF/bot bundles do not produce contract noise; recovered
  source-map files are scanned per original file without changing the bundle's
  record identity.

### 2. Semantic diff verdicts and kill→pivot guidance

`diff_responses` keeps the existing `authz_signal` contract and now also returns
`semantic_verdict`:

- `IDENTICAL`: same status and body hash/content.
- `DENIED_B`: owner succeeded; the second session/identity was denied or not found.
- `EMPTY_B`: second response is empty or an empty JSON container/string-equivalent.
- `SPA_SHELL_B`: second response is an HTML app shell rather than API data.
- `MASKED_B`: same JSON schema, and every changed second-side value is masked,
  redacted, empty, or null-like.
- `ECHO_B`: second response contains nothing beyond the baseline (JSON subset
  or text-line subset).
- `CROSSED_CANDIDATE`: same-schema different data, or second identity succeeded
  where the first was denied. This is intentionally not named proof: the pair
  alone cannot distinguish a crossing from public-by-design data.
- `DIFFERENT`: none of the above was established.

Kill-shaped verdicts also return `kill_signature`, `pivot_dimensions`, and
`skip_similar`. The implemented signatures are `authorization_holds`,
`empty_response`, `spa_shell`, `masked_data`, `own_data_echo`, and
`same_response`.
`skills/hunting-decision-logic/SKILL.md` now instructs planners/workers to carry
that signature into the decision fact and pivot on the named dimensions rather
than retrying the same payload shape.

## Verification

Focused tests added/passed for this pass:

- `go test ./jsanalysis -count=1`
  - contract binding across endpoints, params, auth flags, GraphQL persisted
    queries, server actions, tenant headers and SSRF-vs-redirect names;
  - identifier classification regression (`valid`/`provider` false positives);
  - redirect-only SSRF exclusion.
- Server JS pipeline/inventory tests with `OBSIDRA_PG_DSN` set to the local
  workbench test database:
  - updated exact count/total expectations for contract fields;
  - `top_hypotheses` contains the seeded BOPLA `role` lead with controls;
  - no secret/body leakage assertion remains intact.
- `diff_responses` tests for `IDENTICAL`, `CROSSED_CANDIDATE`, `DENIED_B`,
  `MASKED_B`, `EMPTY_B`, `ECHO_B`, and `SPA_SHELL_B`, including pivot fields.

A panic found during development (`contractAuth*Re` captured only the flag, not
the value) was fixed by capturing the boolean value and adding the regression
case above. The full repository suite passed with `EXIT:0`
(`/tmp/fulltest-hackbot-steals.log`) during this pass; after the final
relative-endpoint redaction tweak, the targeted `jsanalysis` and server
JS/diff suites were rerun successfully and `go vet ./jsanalysis ./server`
passed.

### Deployment

Committed/pushed as `7e1ed39` (on top of the parallel screenshot-redaction fix
`b588c8e`) and deployed to the research host:

- binary version `7e1ed39`, sha256
  `52081c1fe9ae9fad314eca3a5baf512b3f08383049152980382a2b812c82892d`;
- deploy backup
  `/home/research/obsidra-incoming/obsidra.backup-20261216T065705Z`;
- live health `{"ok":true,"service":"obsidra","version":"7e1ed39"}` with
  running sha256 matching local;
- schema remains at migration 60 (no schema migration in this pass);
- synced skill hashes in `/app/skills` match local for
  `js-analysis` (`58438ab9…`) and `hunting-decision-logic` (`cb055272…`).

Known catalog limitation: existing DB `tools.description` rows for
`js_pipeline`/`diff_responses` still contain the pre-pass text because
`SeedTool` is `ON CONFLICT DO NOTHING`; agent-callable behavior comes from the
deployed code's host-tool definitions. New databases seed the updated
descriptions. A one-shot description refresh migration is a follow-up if the
catalog text must match everywhere.

## Deliberately not copied

- HACKBOT's operator-specific constants: hardcoded canary host, local paths,
  personal paid-report corpus, model seats, title kill lists, class acceptance
  priors, and one-operator saturation thresholds. Obsidra should learn priors
  per program/platform instead of hardcoding another hunter's history.
- Refusal-bypass/guardrail-evasion routing. Depth comes from proof discipline,
  not from asking a less-guarded model to generate the claim.
- The 14-phase wrapper, monolithic goal gate, and transactional skill minting
  as machinery. Obsidra already has Postgres-backed tasks, evidence anchoring,
  triage, scope, guard policy and traffic recording; the portable parts are the
  conversion loops, not the file/JSONL state model.
- HACKBOT's broken or absent pieces were not treated as available: several
  referenced JS tools are mention-only in the harvest, `js_surgery.sh` has a
  non-compiling embedded classifier and a dead unauthenticated branch, and the
  shipped `jsdyn.py` imports absent local modules. Obsidra's existing
  beautify/unpack/LLM deep-RE, chunk reconstruction, source-map recovery and
  lazy-fetch paths remain the implementation base.
- Blind `${bundle}.map` probing as a default. Obsidra already opportunistically
  fetches declared/undeclared first-party maps through authorized capture;
  any broader map probing should be an explicit, scope-gated recon decision
  because corpus sources disagree on the policy.

## Next highest-value follow-ups

1. **Mechanical required-coverage matrix:** derive `(class, method, route)`
   obligations from contract/spec/runtime endpoints and expose missing cells as
   `UNTESTED` debt to the planner, rather than relying on remembered checklists.
2. **Persist kill signatures in the hypothesis ledger:** the diff tool now emits
   the signature/pivot dimensions; the next step is a typed ledger field and a
   novelty check (at least two changed pivot dimensions or new evidence) before
   reopening a killed shape.
3. **Next-lead queue:** score contract hypotheses together with killed shapes,
   host criticality and technique diversification so one saturated host cannot
   consume the queue.
4. **Counted-finding learning loop:** after a verified finding, draft a skill
   with primitive, preconditions, procedure, negative controls, false-positive
   traps, evidence and stopping rule; keep minting asynchronous rather than in
   the commit transaction.
5. **Restriction-only program-policy compiler:** compile program guidelines
   into deny-only capabilities/restrictions hash-bound to the reviewed scope.
   Narrative text must never grant authority.
6. **Retrieval receipt:** record a bounded retrieval packet/hash before a
   hypothesis is promoted from `LEAD`, with zero-result searches recorded too;
   paid history may change a prior and suggest controls, never proof.
