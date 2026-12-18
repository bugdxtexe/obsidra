# Feature Specification: RSI Whole-Agent Reliability and Bug-Finding Recall Audit

**Feature Branch**: `001-rsi-reliability-audit`

**Created**: 2026-12-18

**Status**: Draft

**Input**: User description: "RSI whole-agent reliability and bug-finding recall audit — create an evidence-driven audit-and-fix program for Obsidra's autonomous bug-bounty hunting agent, using the current repository as the source of truth and verifying all documentation, benchmark, and test claims against code and observed behavior."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Evidence-Backed Findings Register (Priority: P1)

An audit owner can open the audit report and see prioritized findings P0–P3. Every finding is independently supported by exact repository locations, reproduction or test evidence, observed versus expected behavior, impact on bug finding or self-improvement, confidence with its basis, fix status, and regression risk. Claims made by documentation, prior audits, benchmarks, and tests are recorded as verified, stale, untested, broken, or unknown instead of being repeated as fact.

**Why this priority**: Remediation and recall claims are unsound until the underlying claims and defects are evidence-backed. This story establishes the trustworthiness of every later conclusion.

**Independent Test**: Review every finding entry against the required evidence schema, then re-run its cited reproduction or test in an isolated environment. Confirm that unsupported claims are not presented as confirmed defects or as passing checks.

**Acceptance Scenarios**:

1. **Given** a significant claim in documentation, code comments, tests, or benchmark material, **When** the claim is reviewed, **Then** the report records its source location, one verification status (`verified`, `stale`, `untested`, `broken`, or `unknown`), and the code, test, or observed behavior that supports that status.
2. **Given** a confirmed defect, **When** it is added to the findings register, **Then** it includes exact repository-relative locations, observed and expected behavior, reproduction or test evidence, impact, confidence and basis, fix status, and regression risk.
3. **Given** an unsupported suspicion or code-reading-only concern, **When** it cannot be reproduced, **Then** it is not reported as a confirmed defect and is explicitly labeled as unverified or code-reading only with its trigger path.
4. **Given** a duplicate observation across lanes or documents, **When** findings are consolidated, **Then** it is recorded once and classified as new, pre-existing residual, regression, or already fixed.

---

### User Story 2 - Ground-Truth Recall and First-Loss Attribution (Priority: P1)

A benchmark owner can determine, for every known ground-truth bug in the repository's benchmark and fixture corpus, whether Obsidra found it and whether Obsidra proved it. Missed bugs identify the first pipeline stage at which the bug was lost and the fixable cause. The scorecard reports recall, precision, and cost or latency using the repository's own metric definitions, and it never invents competitor results.

**Why this priority**: Finding and proving real bugs that a strong competitor could find is the core outcome of the agent. Identifying the first-loss stage is what turns a recall number into actionable engineering work.

**Independent Test**: Walk the complete ground-truth corpus and confirm every bug has an explicit outcome. Recompute scorecard metrics from reported numerators, denominators, corpus version, and cited artifacts. Re-run recorded fixture commands for a sample of found, missed, and not-proved cases.

**Acceptance Scenarios**:

1. **Given** a known ground-truth bug in the corpus, **When** the recall audit is complete, **Then** the report records whether Obsidra found it and whether it proved it, and for every not-found or not-proved bug names the first-loss stage and the fixable cause.
2. **Given** a metric whose numerator, denominator, corpus coverage, or measurement source is unavailable, **When** the scorecard is produced, **Then** the metric is reported as `insufficient_data` or `unknown` with a reason rather than as zero, a pass, or an inferred value.
3. **Given** no recorded, reproducible competitor evidence, **When** competitor comparison is discussed, **Then** competitor results are reported as unknown and are not estimated or invented.
4. **Given** a recall, precision, cost, or latency claim, **When** the claim is made, **Then** it is traceable to a measured benchmark artifact or executed test under the same corpus and metric definitions.

---

### User Story 3 - Safe, Minimal Remediation with Red-to-Green Proof (Priority: P1)

An engineer can trust that every confirmed defect was fixed only after reproduction: a regression test failed before the fix, the smallest coherent fix was applied, and affected checks passed afterward. Tests, fixtures, benchmark thresholds, scoring rules, expected outputs, and checklists are never weakened, skipped, deleted, or retuned to obtain a green result.

**Why this priority**: Symptom suppression and altered yardsticks create false confidence. This story preserves both the reliability of the fixes and the integrity of the evidence used to judge them.

**Independent Test**: For each fixed defect, verify the pre-fix regression test fails on the unfixed tree or evidence-preserving snapshot, the post-fix test passes, affected checks were rerun, and no test or benchmark expectation was improperly changed.

**Acceptance Scenarios**:

1. **Given** discovery work, **When** a defect has not yet been reproduced, **Then** the repository remains read-only and only isolated reproductions or existing tests are run.
2. **Given** a confirmed defect, **When** remediation starts, **Then** a regression test is written first and observed to fail before the production fix is applied.
3. **Given** a completed fix, **When** it is claimed complete, **Then** the regression test passes and affected build, static, unit, database-backed, race, browser/frontend, and benchmark or fixture checks are recorded as passed or explicitly blocked with a reason.
4. **Given** a proposed change to a test, fixture, threshold, scoring rule, expected output, or checklist, **When** the change could make a candidate or suite pass more easily, **Then** it is not applied without a recorded team decision including rationale, old and new values, and an unchanged-baseline comparison.
5. **Given** an environment-blocked check, **When** it cannot run, **Then** it is recorded as blocked or unknown and is never reported as passed.

---

### User Story 4 - Whole-Agent Lane Coverage Ledger (Priority: P2)

An audit reviewer can see every in-scope lane with one coverage status: verified, at-risk, failing, or untested. Each lane points to its evidence and next action. Lanes that cannot be completed are explicitly deferred with an owner, reason, expiry or re-review condition, and exact next step.

**Why this priority**: A green subset of tests cannot support a whole-agent reliability claim. A lane-by-lane ledger exposes omissions and prevents broad conclusions from narrow evidence.

**Independent Test**: Compare the in-scope lane list against the ledger and confirm every lane has a status, evidence link, and owner or next action. Spot-check that verified lanes have current code plus executed evidence and that failing, at-risk, and untested lanes accurately reflect the evidence.

**Acceptance Scenarios**:

1. **Given** the defined audit scope, **When** the coverage ledger is produced, **Then** every bug-finding, RSI/measurement, and platform/test lane appears with exactly one status (`verified`, `at-risk`, `failing`, or `untested`).
2. **Given** a lane with no executed verification, **When** its status is assigned, **Then** it is not marked `verified`; it is recorded as `untested`, `at-risk`, or `failing` according to the evidence.
3. **Given** a lane not completed, **When** it is deferred, **Then** the ledger records the owner, deferral reason, expiry or re-review condition, and exact next command or investigation step.
4. **Given** a smoke test or single positive example, **When** reporting lane health, **Then** the report does not generalize that result into a whole-lane or whole-agent reliability claim.

---

### User Story 5 - Trustworthy RSI Self-Improvement Loops (Priority: P2)

An operator can trust that the RSI measurement and feedback loops do not manufacture confidence or silently weaken their own gates. Benchmark and evaluation, fixtures, candidate evaluation, shadow/promotion/rollback, lessons, skill routing and feedback, memory, Dreamer, knowledge base, legislation, critic and risk tiers, budgets and value-of-information, alerts and schedules, and the surrounding platform surfaces are each verified against current behavior.

**Why this priority**: The self-improvement machinery can amplify false positives and false confidence across tasks. Its gates and measurements must be as trustworthy as the bug-finding pipeline it improves.

**Independent Test**: For each RSI and measurement lane, run targeted tests or isolated fixtures, verify fail-closed evidence gates and honest unavailable-data states, and record any broken, stale, or untested claim as a finding.

**Acceptance Scenarios**:

1. **Given** an RSI or measurement lane in scope, **When** it is audited, **Then** it is marked covered or explicitly deferred and has findings for any verified false confidence, fail-open behavior, or broken feedback path.
2. **Given** an RSI gate claim in documentation or tests, **When** the claim is checked against current code and behavior, **Then** the report records whether the gate holds, is stale, is untested, or is broken.
3. **Given** a demonstration of increased recall or improved learning, **When** the claim is evaluated, **Then** it is supported by measured benchmark evidence or executed tests rather than model self-report, confidence scores, or prose summaries.

---

### User Story 6 - Resumable, Honest Completion (Priority: P3)

A successor can resume the audit from `docs/rsi-debug-report.md` without repeating discovery. The report states what is complete, what remains unknown, which checks are blocked, and the exact next commands. Completion is claimed only when every definition-of-done condition is met or clearly recorded as unmet.

**Why this priority**: This is a long-running brownfield audit. A truthful, resumable record prevents lost work, hidden gaps, and overconfident handoffs.

**Independent Test**: Compare the report against the definition of done, then follow its remaining-work section and next commands as a new owner. Confirm no completion phrase appears for an unmet condition.

**Acceptance Scenarios**:

1. **Given** an interrupted audit, **When** the report is delivered, **Then** it remains resumable with current coverage status, remaining gaps and unknowns, blockers, and exact next commands.
2. **Given** an incomplete audit, **When** completion is reported, **Then** the report explicitly says it is incomplete and does not present the definition of done as satisfied.
3. **Given** a completed audit, **When** the report is accepted, **Then** every definition-of-done condition is supported by recorded evidence or an explicit risk acceptance with owner and expiry.

---

### Edge Cases

- A ground-truth bug label is missing, ambiguous, or cannot be reproduced from the corpus: record it as unknown or untested with the missing evidence, never silently drop it from the denominator.
- A recall or precision metric has a zero or unavailable denominator, missing cost or latency data, or a corpus version mismatch: report `insufficient_data` or `unknown` with a reason; never present it as zero or a pass.
- A database, browser, network, credential, or tool check cannot run because of the environment: record the exact command and blocker as blocked or unknown; do not count it as passed.
- A benchmark threshold, fixture expectation, scoring rule, expected output, or checklist appears wrong: keep it unchanged, record the proposed decision with rationale and old/new values, and wait for a recorded team decision.
- A defect cannot be reproduced in isolation: label it code-reading only with a step-by-step trigger path and do not claim a fix.
- Reproducing a defect would require production data, a live bug-bounty target, or real LLM spend: do not proceed; record the blocker and a safe alternative.
- The audit is interrupted mid-lane: persist the partial report with exact remaining lanes, findings, unknowns, and next commands.
- A test command exits successfully without executing its suite, skips required cases, or runs against an unavailable database: treat it as unexecuted or unknown, not as coverage.
- The same defect is reported by multiple documents or lanes: deduplicate it and record its classification and supporting evidence once.
- A proposed fix changes a gate, API contract, schema behavior, or shared state: preserve existing security and compatibility semantics unless an explicit approved change is recorded with regression coverage.
- A fix introduces a regression in another lane: record it as a new finding and do not claim completion until it is fixed or risk-accepted.
- Documentation conflicts with current behavior or tests: current source plus executed behavior is authoritative, and the documentation claim is recorded as stale or broken.

## Requirements *(mandatory)*

### Functional Requirements

**Evidence and claim verification**

- **FR-001**: The audit MUST record its reviewed repository baseline (snapshot date and revision or content identity if version control metadata is unavailable), scope, exclusions, trust boundaries, and the documents, tests, benchmarks, and code paths reviewed.
- **FR-002**: The audit MUST treat current source code, executed tests, fixtures, and measured benchmark artifacts as authoritative. `README.md`, `docs/ARCHITECTURE.md`, `AUDIT.md`, `docs/rsi-*.md`, `bench/`, and existing tests MUST be treated as claims to verify, not proof.
- **FR-003**: Every significant claim about agent behavior, correctness, safety, recall, precision, benchmark lift, gates, or completion MUST be verified against code and observed behavior and classified as `verified`, `stale`, `untested`, `broken`, or `unknown` with evidence.
- **FR-004**: A claim without code, test, or reproduction evidence MUST NOT be reported as a confirmed defect or as a pass; it MUST be recorded as unverified, hypothesis, or unknown.
- **FR-005**: Findings MUST be classified as new, pre-existing residual, regression, or already fixed, and duplicate observations MUST be consolidated.
- **FR-006**: The report MUST distinguish build and static checks, unit tests, database-backed integration tests, race checks, frontend or browser checks, and benchmark or fixture checks, with the exact command, environment, and result for each.
- **FR-007**: A skipped, blocked, not-run, or unavailable check MUST be recorded as blocked or unknown and MUST NOT be counted as passed; a successful exit code without actual suite execution MUST NOT be treated as coverage.

**Prioritized findings register**

- **FR-008**: The report MUST contain a prioritized findings register ordered P0–P3, where P0 is the most urgent, ordered by demonstrated impact and actionability.
- **FR-009**: Every finding MUST contain exact repository-relative `file:line` or line-range locations with the relevant symbol and execution path; observed versus expected behavior; reproduction or test evidence or a `code-reading only` label with a step-by-step trigger; impact on bug finding or RSI; confidence (`High`, `Medium`, `Low`) with its basis; fix status; and regression risk.
- **FR-010**: Severity MUST follow from demonstrated impact and reachability, not from a defect-class label alone.
- **FR-011**: Every finding MUST have a recorded disposition such as fixed, risk-accepted, deferred, blocked, or not reproduced/unverified. A risk acceptance MUST include a named owner, rationale, expiry or re-review condition, and any mitigation.
- **FR-012**: Any necessary change to a test, fixture, benchmark threshold, scoring rule, expected output, or checklist MUST be recorded as a proposed team decision with rationale, old and new values, and an unchanged-baseline comparison before it is applied.

**Ground-truth recall and scorecard**

- **FR-013**: For every known ground-truth bug in the benchmark and fixture corpus, the report MUST record the bug identity and corpus source, whether Obsidra found it, whether Obsidra proved it, and the evidence for that outcome.
- **FR-014**: For every ground-truth bug that Obsidra did not find or did not prove, the report MUST name the first-loss stage and the fixable cause. First-loss stages are the in-scope pipeline stages: recon, JS analysis, surface/input enumeration, hypotheses/intents, probing, evidence, triage/cold review, retester, and reporting; if none applies, the report MUST state an evidence-backed other or unknown reason.
- **FR-015**: The report MUST NOT invent, estimate, or imply competitor results. Competitor comparisons may appear only when supported by recorded, reproducible evidence; otherwise competitor outcomes MUST be marked unknown or unavailable.
- **FR-016**: The recall scorecard MUST report surface recall, input recall, matrix recall, vulnerability recall, evidence recall, and precision, using the repository's existing metric definitions. It MUST also report cost and latency where available.
- **FR-017**: Every scorecard metric MUST include its corpus version or window, numerator, denominator, measurement source or artifact, and status. Missing or zero-denominator data MUST be recorded as `insufficient_data` or `unknown`, never as zero-filled, passing, or inferred.
- **FR-018**: The scorecard MUST record baseline measurements and any post-fix measurements using comparable corpora and metric definitions. Any claim of recall, precision, cost, or latency improvement MUST cite the measured comparison and MUST not rely on model self-report, confidence scores, or planning prose.
- **FR-019**: Any change to a benchmark threshold, fixture expectation, scoring rule, expected output, or checklist MUST NOT be applied to make a candidate, test, or suite pass; without a recorded team decision it MUST remain unchanged and the proposed change must be reported as blocked or pending.

**Per-lane coverage ledger**

- **FR-020**: The report MUST contain a per-lane coverage ledger covering every in-scope lane: the full bug-finding pipeline (recon, JS analysis, surface/input enumeration, hypotheses/intents, probing, evidence, triage/cold review, retester, reporting); RSI and measurement (benchmark and evaluator, fixtures, candidate evaluation, shadow/promotion/rollback, lessons, skill routing and feedback, memory, Dreamer, knowledge base, legislation, critic and risk tiers, budgets and value-of-information, alerts and schedules); and platform/tests (database transactions, migrations and locking; HTTP, authentication, sessions, CSRF and SSE; schedulers and jobs; frontend and API integration; cleanup paths; build and CI; test and benchmark integrity).
- **FR-021**: Each lane MUST have exactly one coverage status: `verified`, `at-risk`, `failing`, or `untested`. A lane not completed MUST also be explicitly marked deferred with owner, reason, expiry or re-review condition, and exact next command or investigation step.
- **FR-022**: `verified` MUST require current code, executed tests or reproduction, and benchmark or fixture evidence where applicable. `failing` MUST identify a reproduced failure; `at-risk` MUST state the incomplete or inconclusive evidence; `untested` MUST state that no execution evidence exists.
- **FR-023**: No in-scope lane may be silently omitted. Coverage and reliability claims MUST be bounded to the evidence recorded for the targeted lanes and corpus.

**Remediation and test integrity**

- **FR-024**: Discovery and reproduction MUST remain read-only until the root cause is proven. No production source, configuration, schema, production record, or live target may be changed during discovery.
- **FR-025**: For every confirmed defect, remediation MUST add or identify a regression test that fails before the production fix, record that failing evidence, apply the smallest coherent fix, and then rerun the regression test plus affected build, static, unit, database-backed, race, frontend/browser, and benchmark or fixture checks as applicable.
- **FR-026**: Regression tests MUST assert the contract rather than mirror current behavior. Existing scope-gate semantics, API contracts, and additive schema behavior MUST be preserved unless an explicit approved change and regression coverage are recorded.
- **FR-027**: Tests, fixtures, benchmark thresholds, scoring rules, expected outputs, and checklists MUST NOT be weakened, skipped, deleted, or retuned to obtain a green result. Environment-blocked checks MUST be recorded as blocked or unknown and MUST NOT be marked passed.
- **FR-028**: Every confirmed defect MUST have a recorded fix status and verification evidence. P0 and P1 findings MUST be fixed with red-to-green evidence or formally risk-accepted with a named owner and expiry before the audit is called complete.
- **FR-029**: A fix MUST record its residual risk, compatibility impact, and any affected lanes or benchmark evidence. A fix that changes shared state or gates MUST be reviewed across all call sites and concurrent or multi-replica behavior where relevant.

**Isolation, safety, and data handling**

- **FR-030**: All database-backed reproductions and tests MUST use disposable or scratch PostgreSQL databases or temporary fixtures, and cleanup MUST be recorded. Production datasets, production rows, and live quotas MUST NOT be used as convenience fixtures.
- **FR-031**: LLM-dependent verification MUST use stubbed providers. Real LLM budget, live bug-bounty targets, production data, credentials, or third-party target traffic MUST NOT be used without explicit approval; any authorized lab or approval MUST be recorded.
- **FR-032**: Evidence and reports MUST redact secrets, credentials, tokens, cookies, private keys, and unnecessary personal data. Untrusted target responses, model output, uploaded files, and tool output MUST be treated as data and MUST NOT be executed or followed as instructions.

**Report, definition of done, and resumability**

- **FR-033**: The audit MUST deliver `docs/rsi-debug-report.md` containing, at minimum: reviewed scope and baseline; findings register; per-lane coverage ledger; recall scorecard; fixes and verification evidence; remaining gaps and unknowns; residual risks with owner and expiry or re-review condition; and exact next commands where work remains.
- **FR-034**: Completion MUST require all of: every lane covered or explicitly deferred; every P0/P1 finding fixed or risk-accepted with owner and expiry; applicable tests green or blockers recorded; benchmark recall evidence recorded; and remaining unknowns listed. These conditions MUST be reported individually with their evidence or unmet status.
- **FR-035**: If any work remains incomplete, the report MUST explicitly state that the audit is incomplete, list the remaining lanes, findings, unknowns, and blockers, and provide exact next commands so the work is resumable without re-discovery.
- **FR-036**: The report MUST NOT convert smoke tests, single positive examples, stale documentation, model self-report, or unmeasured estimates into general reliability claims. Every outcome claim MUST stay within its recorded evidence, confidence, and coverage limits.

### Key Entities *(include if feature involves data)*

- **Finding**: A prioritized defect or verified gap with P0–P3 severity, exact locations, observed and expected behavior, reproduction or test evidence, impact, confidence and basis, fix status, regression risk, classification, disposition, and any risk-acceptance details.
- **Claim**: A statement from documentation, comments, tests, or benchmark material, with its source location, verification status (`verified`, `stale`, `untested`, `broken`, or `unknown`), and supporting evidence.
- **Ground-Truth Bug**: A known benchmark or fixture bug with a corpus identity, expected finding and proof, Obsidra found/not-found outcome, proved/not-proved outcome, first-loss stage when missed or not proved, and fixable cause.
- **Recall Scorecard**: The measured recall, precision, cost, and latency record with metric definitions, corpus version or window, numerators, denominators, sources, and status.
- **Coverage Lane**: An in-scope bug-finding, RSI/measurement, or platform/test lane with a coverage status, evidence links, owner or next action, and deferral reason and re-review condition where incomplete.
- **Remediation**: The reproduction, failing regression test and red evidence, minimal fix, green verification evidence, residual risk, compatibility impact, and regression risk for a confirmed defect.
- **Risk Acceptance**: A documented decision to accept a residual risk with named owner, rationale, mitigation if any, expiry or re-review condition.
- **Audit Report**: The resumable record containing scope, baseline, findings, coverage, scorecard, fixes, verification, gaps, unknowns, and next commands.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of in-scope lanes appear in the coverage ledger with exactly one permitted status and a recorded owner or next action; 0 in-scope lanes are silently omitted.
- **SC-002**: 100% of P0 and P1 findings have a disposition supported by evidence: fixed with red-to-green proof or risk-accepted with a named owner and expiry; 0 P0/P1 findings lack a disposition.
- **SC-003**: 100% of findings in the register contain every required evidence field, and 100% of significant reviewed claims have a verification status; 0 claims without evidence are presented as verified, confirmed defects, or passes.
- **SC-004**: 100% of known ground-truth bugs in the benchmark and fixture corpus have recorded found and proved outcomes; 100% of missed or not-proved bugs name a first-loss stage and fixable cause; 0 competitor results are invented or implied without evidence.
- **SC-005**: The recall scorecard reports every required recall and precision metric, plus cost and latency where available, with corpus or window, numerator, denominator, source, and status; 0 unavailable or zero-denominator metrics are presented as zero, passing, or inferred.
- **SC-006**: 0 tests, fixtures, benchmark thresholds, scoring rules, expected outputs, or checklists are weakened, skipped, deleted, or retuned to obtain a green result; 100% of environment-blocked checks are reported blocked or unknown and 0 are reported passed.
- **SC-007**: 0 unapproved uses of production data, live bug-bounty targets, or real LLM budget occur; 100% of database and LLM verification runs use disposable PostgreSQL or temporary fixtures and stubbed providers, with cleanup recorded.
- **SC-008**: The report contains the findings register, coverage ledger, recall scorecard, fixes, verification evidence, gaps, unknowns, and exact next commands; if work is incomplete, 100% of remaining items have an owner or blocker and next command, and 0 completion claims are made without the definition of done being supported.
- **SC-009**: 100% of recall, precision, reliability, cost, or latency claims are backed by measured benchmark artifacts or executed tests on the same corpus and metric definitions; 0 general reliability claims are derived from a smoke test or single positive example.

## Assumptions

- The repository's benchmark and fixture corpus and its metric definitions are the intended baseline; if any ground-truth labels, cases, or metric inputs are missing, the gap is recorded explicitly rather than filled with fabricated data or competitor estimates.
- Disposable PostgreSQL databases, isolated fixtures, and stubbed LLM providers are available for verification, or unavailability is recorded as a blocker; no production data, live bug-bounty target, or real LLM spend is authorized by this specification.
- The program operates on the current brownfield repository rather than rebuilding it; any reviewed revision without available version-control metadata is identified by snapshot date and content identity.
- The operator request authorizes minimal fixes after a defect is reproduced with a failing regression test, provided existing scope-gate semantics, API contracts, and additive schema behavior are preserved and no benchmark threshold, fixture, scoring rule, expected output, or checklist is changed without a recorded team decision.
- The coverage vocabulary is fixed to `verified`, `at-risk`, `failing`, and `untested`; deferral is an additional annotation with owner, reason, expiry or re-review condition, and next step, not a fifth coverage status.
- No external competitor results are assumed to exist. Any competitor comparison must come from recorded, reproducible evidence or remain unknown.
- The repository currently has no designated accountable approver role for changes to benchmark thresholds, fixture expectations, scoring rules, or checklists; any such proposed change remains blocked until an authorized owner records the decision.
- The audit may span multiple work sessions; a partial report is acceptable only when it is honest, evidence-backed, and resumable with exact next commands.
