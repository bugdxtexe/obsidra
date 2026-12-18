# Obsidra RSI Reliability and Bug-Finding Recall Audit — Debug Report

**Audit window:** 2026-12-18 02:03–18:10 Asia/Rangoon  
**Status:** **COMPLETE — round 12 closed 76 of the 77 open P2/P3 findings; round-13 post-completion verification passed on a fresh database (§8.1); PLAT-14 remains a documented bounded at-least-once residual. FR-034 is met with the limitations recorded in §9–§10.**  
**Program:** `specs/001-rsi-reliability-audit/spec.md`

This is a resumable audit record. Round 12 closed all 46 open P2 findings and 30 of the 31 open P3
findings with regression tests, leaving one open P3 item: **PLAT-14**, the scheduler outbox's
bounded at-least-once duplicate window after a crash between fire-return and mark. Closing that
safely needs consumer-side idempotency in triggered-run creation, so it is recorded as a residual
rather than hidden or claimed fixed. Overall: **106 of 107 findings fixed** (1 P0, 23 P1, 51 P2,
31 P3); **0 P0/P1/P2 and 1 P3 open**. The executable four-bug benchmark corpus has a freshly
re-measured deterministic local reference campaign result; LLM-driven autonomous-agent recall and
the three synthetic fixture-only bugs remain explicitly unmeasured, as §5 and §9 state.

## 0. Evidence map and conventions

The full, fielded lane registers are normative parts of this report and live beside it:

| Lane | Full evidence report |
|---|---|
| Evidence capture → verification → triage/cold review → retester → reporting | [evidence.md](rsi-audit-lane-reports/evidence.md) |
| Benchmark/fixture ground truth, recall scorecard and scoring integrity | [recall.md](rsi-audit-lane-reports/recall.md) |
| Lessons, feedback, skill routing, memory, Dreamer, KB and legislation | [learning.md](rsi-audit-lane-reports/learning.md) |
| Recon, JS analysis, surface/input enumeration, hypotheses and intents | [front.md](rsi-audit-lane-reports/front.md) |
| Shadow evaluation, promotion, rollback, critic, risk tiers and overlays | [eval.md](rsi-audit-lane-reports/eval.md) |
| Budgets, VOI, alerts, schedules and operator KPIs | [ops.md](rsi-audit-lane-reports/ops.md) |
| Frontend/API integration, SSE, CI and console contracts | [web.md](rsi-audit-lane-reports/web.md) |
| Platform: auth/session lifecycle, archive/delete locking, workspace safety and migration integrity | [platform.md](rsi-audit-lane-reports/platform.md) |

Each lane report gives exact locations, observed versus expected behavior, reproduction command/test,
impact, confidence basis, fix status and regression risk for its findings. This document consolidates
those findings, records disposition changes made during remediation, and indexes every open P2/P3 item
so no lane is silently omitted. Temporary overlay tests and logs referenced in the lane reports were
under `/tmp` on 2026-12-18; the durable regression tests added by remediation are committed to the
workspace. Lane appendices preserve their original read-only snapshot; where an appendix still says
“not fixed” for an item recorded as fixed in §3.3 or §3.5, this consolidated report's
authoritative dispositions (§3.5 and §6) and finding counts are the current record. Section 3.3
entries retain their round-11 remediation text as historical evidence; §3.5 supersedes any
then-open item they mention.

Severity is assigned by demonstrated impact and reachability (FR-010): **P0** blocks the requested
measurement; **P1** is a high-impact gap in proof, evidence, recall, cost control or a core discovery
surface; **P2** is a material correctness/governance/observability defect; **P3** is low/latent.

Evidence vocabulary: `verified`, `stale`, `untested`, `broken`, `unknown`. Coverage vocabulary:
`verified`, `at-risk`, `failing`, `untested`. Deferral is an annotation, not a fifth coverage state.

## 1. Reviewed baseline, scope and isolation

- **Workspace:** `/Users/bugdotexe/Desktop/obsidra-main`.
- **Revision identity:** no usable local Git history (`git rev-parse HEAD` fails). The audit began from
  an unversioned snapshot of **2,632 files**; the learning-lane manifest recorded aggregate SHA-256
  `f1ae279dba160f65060c457a6fd5a38d4152d769c4a5fb008a52d9ff451d4e72`.
- **Final workspace:** 2,734 files at this checkpoint, including this report, the eight lane
  appendices, the round-12 implementations/tests and the two campaign artifacts. The difference from baseline is audit reports, regression tests, implementation fixes
  and documentation corrections listed in §7. A final aggregate digest is not self-attested here
  because this report is itself part of the tree; the initial manifest hash above identifies the
  reviewed baseline.
- **Scope covered:** the full pipeline lanes were assigned to evidence, recall, learning, front, eval,
  ops, web and platform reviews. Eight lane reports completed. The full findings registers, claim
  tables and exact commands are in the linked appendices.
- **Scope limits:** no production database, production rows, live bug-bounty target, real LLM spend or
  competitor was used. Database checks used disposable local PostgreSQL databases: targeted tests on
  `obsidra_audit_evidence`, a fresh `obsidra_audit_final` for the latest full gate, an earlier fresh
  `obsidra_audit_full` for the first full gate, and per-test scratch databases. LLM-dependent paths
  used stubs or code reading. Web browser/CORS end-to-end execution, live probing, Windows runtime
  tests and Docker builds were not run.
- **Trust boundary:** source code and executed tests are authoritative. README, `docs/*`, `AUDIT.md`,
  benchmark fixtures, historical result files and existing tests were treated as claims to verify.

## 2. Executive outcome

1. **The recall bridge is fixed and re-measured in round 12 (R-01, P0, fixed).** Round 11 added
   `server.RunLocalBenchmarkCampaign` (CLI `-benchmark-campaign`), a
   DB-derived `CollectBenchmarkCampaignSnapshot`, local evidence binding, and explicit matrix-probe
   recording. Round 12 re-ran it on the remediated scorer: a fresh scratch DB, task 1, 10 real
   loopback HTTP probes, four verified findings and a gated deliverable report, scored by
   `EvaluateCampaign` into
   [bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json)
   (manifest schema/version `obsidra.ground-truth-manifest/1` / `2026-12-18.1`, content digest
   `6b16d60d…bd53`). All four executable benchmark bugs are measured at first-loss `none`;
   surface/input/matrix/vulnerability/evidence recall and precision are each 4/4 = 1.0 in this
   scripted reference campaign. This is **not** an LLM-driven autonomous-agent baseline and is not
   strategy-promotion evidence. The three fixture-suite bugs still have synthetic transcripts only;
   no executable target exists for them, so their actual Obsidra outcome is unknown/not applicable
   and is kept out of the four-bug campaign denominator.
2. **The static fixture can no longer authorize strategy changes (R-02, P1, fixed).**
   `fixture-runner/1` still evaluates a fixed transcript and ignores the candidate patch, so it
   remains a mechanics smoke test only. The strategy-evidence registry now refuses it for promotion
   (explicit id or default selection) and automatic rollback ignores it; an earlier subject-bound
   `bench-report-import/1` report is selected instead of a newer synthetic run. Imported metrics
   are validated for consistency/digest but remain operator-supplied, not independently attested
   execution (R-09 bounded trust boundary), and R-01's deterministic campaign producer is not a
   registered candidate-bound evaluator, so this does not claim causal candidate execution or
   measured strategy lift.
3. **Core evidence gates were broken and are now fixed with regression tests:** OOB-only blind
   findings could never verify; unrelated OOB hits substituted for missing proof quotes; identical
   baseline responses were accepted as IDOR negative controls; stale cold reviews stamped current
   packets; `fixed` retests promoted dismissed findings; duplicate merges dropped receipts;
   dismissed findings suppressed re-filing; proof URLs could not supply missing endpoints; imported
   metric overflow silently erased metrics and promoted; and stale critic verdicts mutated changed
   findings.
   Round 12 also closes EV-09..EV-12: second-account replay now requires a host-observed
   `test_principals` identity whose captured credential fingerprint matches `auth_value`, a
   credential distinct from the proof request, an explicit status, an 8-rune marker absent from a
   bound distinct baseline, and a direct validating dialer; artifact receipt fetch validates DNS
   at dial time; critic review + transition commit atomically; and the cold packet carries both
   report and PoC evidence with all decisive bindings (cap 32 with explicit omitted-role counts).
4. **Learning feedback, JS export and canonical method honesty improved.**
   First-outcome-wins lesson feedback is fixed (F-L02/OPS-04): per-finding outcome precedence makes
   confirmed→false-positive, critic overturn/downgrade, inconclusive retest and needs_evidence→confirmed
   correct the injected lesson, while pending adverse verdicts are provisional and cannot retire a
   lesson. Window-starved JS export is fixed (AF-02): candidate filtering runs before the LIMIT,
   incremental export resumes by stable `(ts,id)` cursor with independent raw/inline cursors, and
   export errors no longer advance a cursor. Invented GET methods for method-less observations are
   fixed (AF-03/AF-15): canonical sync and ingest keep the empty unevidenced method, planner-facing
   labels say UNKNOWN, and a later proven verb promotes the unknown route in place. Dreamer advice
   rejection is durable (F-L03 fixed); lesson feedback baseline/counts were fixed earlier;
   `risk_accepted` now maps to adverse (F-L12 fixed). `map_surface` now promotes routes through the
   shared asset gate (AF-08 fixed), and worker JS-dossier metadata access and substring intent
   classification are also fixed with durable regressions.
   Round 12 closes the remaining learning/memory/skill findings F-L04, F-L05, F-L06, F-L07,
   F-L09, F-L10, F-L11, F-L13 and F-L14: relation proposals cannot target the task origin;
   skill routing consumes authoritative task outcomes; legislation preview + owner-only apply
   replace blind adoption; compact fact recall exposes confidence/provenance/lifecycle metadata;
   different-claim contradictions persist; skill-catalog cache invalidates on directory/manifest
   changes; operator list SQL applies keyset pagination/filter before LIMIT; blindspot provenance is
   derived from the calling role (schema v73 adds `worker`); and KB search reads the newest window.
5. **Operations and budget control is now fixed end to end (OPS-01..OPS-16, except the recorded
   PLAT-14 scheduler residual outside this lane):** reopened/discarded intents atomically restore
   or release reservations, explicit zero uncertainty scores VOI 0, budget caps are rechecked
   under the task reservation lock, failed schedules retry, completion-time watermark/window
   ordering and snapshot replay audit/bookkeeping are corrected, schedule/alert-rule mutation and
   audit are one transaction, per-kind alert config keys are validated, `to`/`from` windows and
   memory pause-health failures are corrected, `budget.max_intents` is enforced by
   `question_key`, and alert delivery claims use a pinned PostgreSQL advisory lock. Legacy rows
   stay readable; invalid new writes fail closed.
6. **Platform concurrency and HTTP/session hardening are fixed except PLAT-14:** archive/delete lock
   order and stale-snapshot conflict (PLAT-02/03, fixed earlier) are joined by PLAT-04 journaled
   task-file delete staging with startup restore/purge, AUD-SEC-01/PLAT-05 cookie-CSRF Origin +
   JSON Content-Type enforcement, PLAT-07 token-capable setup UI, PLAT-08 atomic password rotation,
   PLAT-10 GET-only stream query credentials, PLAT-11 fail-closed schema checksum, PLAT-12
   fail-closed TestMain in agent/ingest/jsanalysis/db/server, and PLAT-13 fd-pinned
   `openat(O_NOFOLLOW)` workspace I/O on Unix with os.Root fallback. Logout clears the HttpOnly
   cookie; an already-copied stateless JWT remains valid until expiry (no denylist). PLAT-14's
   crash-between-fire-and-mark duplicate window is unchanged and explicitly bounded.
7. **Recall, evaluator, front, web/CI and deployment closure:** recall found scoring could fabricate
   precision, ignore proof quality, and accept unregistered evaluator verdicts. Round 12 makes
   zero-denominator precision undefined (`null`), validates manifests/IDs/case mappings/relation/
   proof-modality/case-bound evidence refs, versions and digests the manifest, derives and
   cross-checks baseline/candidate metrics and verdicts, quarantines historical BlackboxArena solve
   counts, and restricts promotion to registered `bench-report-import/1` evidence; R-11 mixed
   movement derives `inconclusive`. EVAL-05..09 fix same-version critic supersession, numeric JSONB
   digest normalization, skill-overlay provenance, blocked-critic retry/backoff and atomic
   risk-tier triage. Front closes AF-04/06/07/09–14/16/17 (parameter carry, bounded deep-RE
   coverage, untrusted-target fence/redaction, host suffix boundary, authorized redirects,
   task-scoped hypotheses, ASI boundaries, manual pipeline cursors/retries, docs). Web closes
   AUD-WEB-01..05, AUD-SSE-01/PLAT-06, AUD-CI-01/02, AUD-TEST-01, AUD-BENCH-01 and AUD-DOC-01;
   RA-04 adds a tracked `Dockerfile.bench`, `cmd/benchtarget`, private PostgreSQL compose service
   and working loopback UI/API stack.
8. **Tests and deployment evidence (round 12, re-verified in round 13):** fresh disposable `obsidra_audit_final_r12`,
   `go test -count=1 -timeout 40m -p 4 ./...` → **exit 0**: 48 `ok` test-bearing packages + 3
   `[no test files]` = 51 packages (`db 211.253s`, `evidence 207.842s`, `ingest 205.245s`,
   `jsanalysis 176.741s`, `server 86.726s`, `agent 44.572s`, `traffic 16.045s`). Local build,
   `go vet`, `govulncheck` (no vulnerabilities) and gofmt on changed Go files are clean. Web:
   338/338 node tests, biome check 0 errors, static export exit 0. `docker compose --env-file
   bench/.env -f docker-compose.bench.yml up -d --build` built and ran the console UI, PostgreSQL
   and benchmark target; setup-token init, health, workspace read, target IDOR probe and CSRF
   403/200 checks were exercised over loopback. GitHub Actions, browser CORS/EventSource E2E and
   Windows runtime were not executed locally and remain recorded limitations. Round-13
   verification corrected the round-12 gofmt omission on three added audit tests, added the
   missing shared-DB suite lock to `guard`/`llmrec` tests, and reran the fresh-DB full suite
   (`obsidra_audit_verify_r13`): exit 0, 48 `ok` + 3 no-test; see §8.1 for failure→green detail.

### Finding counts at this checkpoint

| Severity | Fixed | Open | Total |
|---|---:|---:|---:|
| P0 | 1 | 0 | 1 |
| P1 | 23 | 0 | 23 |
| P2 | 51 | 0 | 51 |
| P3 | 31 | 1 | 32 |
| **Total** | **106** | **1** | **107** |

Fixed P0: R-01.  
Fixed P1s: RA-01, RA-02, R-02, EV-01, EV-02, EV-03, EV-04, EV-05, EV-07, EVAL-01, EVAL-02, AF-01,
AF-05, AF-02, AF-03, AF-08, F-L01, F-L02, F-L03, OPS-01, PLAT-01, PLAT-02, PLAT-03.  
Fixed P2s: EV-06, EV-08, F-L08, OPS-04, AF-15 (round 11), plus round 12: EV-09, EV-10, EV-11,
EV-12, R-03, R-04, R-05, R-06, R-07, R-08, R-09, R-10, F-L04, F-L05, F-L06, F-L07, AF-04, AF-06,
AF-07, AF-09, AF-10, AF-11, AF-12, AF-13, AF-14, EVAL-03, EVAL-04, EVAL-05, OPS-02, OPS-03,
OPS-05, OPS-06, OPS-07, OPS-08, AUD-WEB-01/RSI-1, AUD-WEB-02/RSI-2..5, AUD-WEB-03,
AUD-SSE-01/PLAT-06, AUD-CI-01/PLAT-09, AUD-CI-02, AUD-SEC-01/PLAT-05, RA-04, PLAT-04, PLAT-07,
PLAT-08, PLAT-11.  
Fixed P3s: F-L12 (round 11), plus round 12: R-11, R-12, R-13, F-L09, F-L10, F-L11, F-L13, F-L14,
AF-16, AF-17, EVAL-06, EVAL-07, EVAL-08, EVAL-09, OPS-09, OPS-10, OPS-11, OPS-12, OPS-13, OPS-14,
OPS-15, OPS-16, AUD-WEB-04, AUD-WEB-05, AUD-TEST-01, AUD-BENCH-01, AUD-DOC-01, PLAT-10, PLAT-12,
PLAT-13.  
Open P3: PLAT-14 (accepted bounded residual, §3.4/§3.5 and §9). No P0/P1/P2 risk acceptance has
been signed; there are no open P0, P1 or P2 findings at this checkpoint. Platform
findings PLAT-05/06/09 overlap with AUD-SEC-01/AUD-SSE-01/AUD-CI-01/02 and are consolidated there
instead of being counted twice.

## 3. Findings register

### 3.1 Open P0

No open P0 defects remain at this checkpoint. R-01 is fixed with the round-11 regression evidence
in §3.3.

### 3.2 Open P1

No open P1 defects remain at this checkpoint. R-02 was the last open P1 and is now fixed with
red-to-green regression evidence in §3.3.

### 3.3 Fixed defects with red-to-green evidence

> **Historical round-11 record.** These entries retain the exact required finding fields and the
> test evidence from when each fix landed. Statements that a later finding “remains open” or
> measured outcomes from the round-11 artifact describe that checkpoint; §3.5 and §5.2 are
> authoritative for round-12 dispositions and the current campaign re-measurement. Tests are
> durable workspace tests.

#### RA-01 — Configured but unreachable PostgreSQL made TestMain exit 0 (P1, fixed)

- **Location:** `db/testmain_test.go:39`, `server/testmain_test.go:33`; regression tests
  `db/testmain_failclosed_test.go`, `server/testmain_failclosed_test.go`.
- **Observed vs expected:** A configured DSN that could not be reached printed a message then exited 0,
  so `go test` returned green while zero DB-backed tests ran. Expected nonzero exit.
- **Evidence:** red `/tmp/testmain-red.log`; green `/tmp/testmain-green.log`;
  command `go test ./db ./server -run '^TestTestMainFailsWhenConfiguredDatabaseIsUnreachable$' -count=1`.
- **Impact:** false test coverage and false confidence in all DB/gate claims.
- **Confidence / basis:** High; subprocess tests executed both packages.
- **Fix status:** Fixed — TestMain prints `postgres is not reachable (...); failing the suite` and
  calls `os.Exit(1)` in both packages. **Regression risk:** Low.
- **Classification:** already reproduced / fixed test-integrity fail-open.

#### RA-02 — Missing/duplicate fixture transcript rows silently scored as negatives (P1, fixed)

- **Location:** `bench/rsi_fixture.go:422-460` (`fixtureTranscriptCoverageError`,
  `RunFixtureEvaluation`); server status propagation `server/rsi_eval_runner.go:191-199`; tests
  `bench/rsi_fixture_coverage_test.go` and `server/rsi_fixture_coverage_test.go`.
- **Observed vs expected:** Missing baseline/candidate/control rows evaluated as `finding=false`,
  crediting omitted rows as true negatives; duplicate `(case_id,role)` rows let the last row win and
  inflated samples. Both completed with a verdict. Expected coverage failure → `status:"incomplete"`,
  empty verdict; server persists incomplete and promotion is blocked.
- **Evidence:** red `/tmp/fixture-coverage-red.log`, `/tmp/audit-fixture-missing-row.out`,
  `/tmp/fixture-server-red.log`; green `/tmp/fixture-related-tests.log`,
  `/tmp/fixture-server-green.log`.
- **Impact:** fabricated improvements/precision and promotion from incomplete fixture data.
- **Confidence / basis:** High; overlay and server handler reproductions.
- **Fix status:** Fixed — exact one baseline + one candidate row per declared case, unknown-case
  rejection, server propagates incomplete before setting metrics/verdict. **Regression risk:** Low.
- **Classification:** fixed fail-open measurement/evidence gate.

#### EV-01 — OOB-only blind findings could never verify (P1, fixed)

- **Location:** `server/finding_verification.go:173-194,239-291,423-455` (now
  `boundOOBProofHits`/`checkedQuotes`/`derivePOE`). Tests
  `server/finding_verification_audit_test.go::TestAuditBlindOOBOnlyFindingVerifies`.
- **Observed vs expected:** With a recorded callback and matching quote, verification remained
  `unverified, poe=0` because `derivePOE` ignored OOB hits while the OOB branch required POE ≥ 3.
  Expected token/intent-bound callback proof to yield verified/POE 3 for a blind claim.
- **Evidence:** red `/tmp/audit-verification-red.log`; green `/tmp/audit-verification-green.log`.
- **Impact:** blind SSRF/XXE/RCE findings with the requested OOB proof were permanently missed or
  stuck in `needs_evidence`.
- **Confidence / basis:** High; end-to-end `update_finding_report`.
- **Fix status:** Fixed — `boundOOBProofHits` mirrors AG-13 (cited token only; else callbacks after
  linked intent start); `derivePOE` counts a bound OOB proof as L3; OOB-only branch verifies only
  long quotes present in bound callback hits. **Regression risk:** Medium; token/time binding is
  required; no OOB fallback for ordinary findings.
- **Classification:** fixed missed-bug evidence-gate omission.

#### EV-02 — Any task OOB hit could satisfy a missing proof quote (P1, fixed)

- **Location:** `server/finding_verification.go:222-247` (quote gate); `oobHitMatchesQuote` and new
  `boundOOBProofHits`. Test `TestAuditOOBHitCannotSupplyMissingBoundProofQuote`.
- **Observed vs expected:** An XSS finding bound to a proof body without canary verified as verified/
  POE 3 when an unrelated task callback contained the canary. Expected unverified unless quote is in
  the bound proof response; OOB fallback only for a blind claim with callbacks bound to that finding.
- **Evidence:** red `/tmp/audit-verification-red.log`; green `/tmp/audit-verification-green.log`.
- **Impact:** false verification/false acceptance from an unrelated callback.
- **Confidence / basis:** High; endpoint overlay.
- **Fix status:** Fixed — general quote matching never ORs task-wide OOB hits; blind claims use only
  `boundOOBProofHits` (cited token, or intent-start-bound hit). **Regression risk:** Medium.
- **Classification:** fixed false-verification gate bypass.

#### EV-03 — Identical/unrelated baseline responses accepted as negative controls (P1, fixed)

- **Location:** `server/finding_verification.go:367-419` (`hasDistinctBaselineControl`); baseline
  requirement at `:205-215`; `derivePOE` uses the stronger differential check. Test
  `TestAuditIdenticalBaselineIsNotANegativeControl`; existing access-control tests updated.
- **Observed vs expected:** Proof and baseline with byte-identical response hash verified IDOR with
  POE L4 because only exchange IDs were compared. Expected baseline to be a distinct exchange with a
  response signature (`Status`, length, hash) different from every proof/verification; identical
  responses rejected and cannot earn L4.
- **Evidence:** red `/tmp/audit-verification-red.log`; green `/tmp/audit-verification-green.log`.
- **Impact:** public resources/self-echo accepted as cross-tenant proof and false L4 confidence.
- **Confidence / basis:** High; DB overlay and existing test contract correction.
- **Fix status:** Fixed; baseline must have non-empty distinct traffic ID and different response
  fingerprint from each proof binding. Existing `TestVerificationAccessControlRequiresBaseline` and
  `TestVerificationDeclaredPOECannotExceedBindings` now seed a denial baseline (see §7.3).
  **Regression risk:** Medium; legitimate controls with identical bodies are intentionally refused.
- **Classification:** fixed invalid negative-control gate.

#### EV-04 — Stale/rejecting cold review could be stamped onto current evidence (P1, fixed)

- **Location:** `db/cold_reviews.go:65-124` (reviews now carry evidence version and deterministic
  acceptance packet hash), `db/rsi_hardening.go:129-235` (`coldReviewsCoverPacketTx`,
  `RecordColdAcceptanceBinding`), `db/findings.go:1127-1265` (atomic accepted triage path),
  `server/triage_tools.go:151-186,230-237` (re-read/recheck after slow cold calls, atomic binding).
  Tests `db/rsi_hardening_audit_test.go::TestAuditColdBinding*`,
  `TestAuditColdAcceptanceTransaction*`; existing cold/invalidation tests updated.
- **Observed vs expected:** Old code required only `COUNT(*) > 0` cold-review rows, then bound the
  current evidence version/hash; a stale validator reject at ev0 bound as valid at ev1. Expected a
  passing validator + component owner + clean replay for the exact current evidence version/packet
  hash; evidence change during a cold call fails closed (no confirmation/binding).
- **Evidence:** original read-only overlay `TestAuditColdBindingStaleReview` in
  [evidence.md](rsi-audit-lane-reports/evidence.md) §EV-04 reported `Valid=true` at ev1 with only a
  stale reject; post-fix permanent tests `/tmp/audit-cold-atomic-green.log` pass. The atomic DB
  mismatch test was added after the fix; the pre-fix red evidence is the overlay.
- **Impact:** unreviewed new evidence stamped as cold-accepted; false independence confidence.
- **Confidence / basis:** High; DB overlay plus code path.
- **Fix status:** Fixed — review rows include DB packet hash; binding verifies newest verdict per
  role at current version/hash; accepted triage uses one row-locked transaction rechecking expected
  version/hash and writing binding with the post-acceptance status hash. **Regression risk:** Medium;
  legacy/hashless review rows fail closed and require re-review.
- **Classification:** fixed TOCTOU acceptance gate.

#### EV-05 — `fixed` retest promoted dismissed findings to deliverable status (P1, fixed)

- **Location:** `db/finding_retests.go:291,347-360` (`retestFixedPromotable`). Test
  `db/finding_retests_audit_test.go::TestAuditRetestFixedDoesNotPromoteDismissedFinding`.
- **Observed vs expected:** Completed `fixed` retest unconditionally set `fixed` (deliverable) even
  from `false_positive`, `quarantined`, `needs_evidence`, `duplicate`, `ignored`, `needs_review`.
  Expected those triage states to remain unchanged; retrotest evidence is recorded but no promotion
  around triage.
- **Evidence:** red `/tmp/audit-retest-red.log` (all six states promoted); green
  `/tmp/audit-retest-green.log`, existing retest tests pass.
- **Impact:** rejected/unproven findings reappeared as deliverable fixed evidence.
- **Confidence / basis:** High; scratch DB overlay.
- **Fix status:** Fixed — allowlist gate in final transition; pending/in-progress/live lifecycle
  semantics preserved. **Regression risk:** Low/medium; a later explicit re-triage is the route from a
  dismissed state.
- **Classification:** fixed state-machine / false-positive gate.

#### EV-06 — Duplicate merge dropped artifact receipts backing inherited `verified` (P2, fixed)

- **Location:** `db/findings.go:1372-1462` (`mergeDuplicateIntoCanonicalTx`), called transactionally
  from triage (`db/findings.go:1254-1258`). Test
  `db/finding_merge_audit_test.go::TestAuditDuplicateMergeCarriesReceipt`.
- **Observed vs expected:** Canonical inherited `verification_status=verified` with zero receipts;
  expected receipt rows copied in the same transaction.
- **Evidence:** red `/tmp/audit-merge-red.log`; green `/tmp/audit-merge-green.log`.
- **Impact:** verified canonical had no replayable proof; clean replay/cold review could veto it.
- **Confidence / basis:** High; DB overlay.
- **Fix status:** Fixed — merge runs inside triage transaction, copies receipts (deduped by digest/
  command), copies traffic, invalidates cold binding or bumps version via standard helper.
  **Regression risk:** Low.
- **Classification:** fixed evidence-loss merge.

#### EV-07 — Dismissed findings suppressed re-filing via payload status mismatch (P1, fixed)

- **Location:** `agent/finding_fingerprint.go:453-492` now consults
  `ExplorationStore.FindingStatusForNode` (findings table) before dedup. Test
  `agent/finding_dedup_audit_test.go::TestAuditDismissedFindingDoesNotBlockFingerprint`.
- **Observed vs expected:** A DB `false_positive` finding had empty payload status, so fingerprint
  dedup blocked a fresh re-filing forever. Expected dismissed statuses (`false_positive`, `ignored`,
  `duplicate`, `quarantined`, `needs_evidence`) not to suppress.
- **Evidence:** red `/tmp/audit-fingerprint-red.log`; green `/tmp/audit-fingerprint-green.log`.
- **Impact:** missed bugs hidden by a stale rejected finding.
- **Confidence / basis:** High; end-to-end agent overlay.
- **Fix status:** Fixed; fallback payload status retained only for nodes without a findings row.
  **Regression risk:** Low.
- **Classification:** fixed missed-bug dedup state mismatch.

#### EV-08 — Proof-role traffic URL could not supply the fingerprint endpoint when prose had no URL (P2, fixed)

- **Location:** `agent/finding_fingerprint.go:119-147`
  (`fingerprintComponentsWithRefs`); durable test
  `agent/finding_dedup_audit_test.go::TestAuditProofRefSuppliesMissingProseEndpoint`.
- **Observed vs expected:** A finding whose prose contained no URL or bare path returned
  `ok=false, endpoint=""` from fingerprint decomposition even when a resolvable proof-role traffic URL
  (`https://app.example.test/api/invoices/77?expand=1`) existed. Expected the proof ref to supply the
  endpoint axis (and host asset axis) per `fingerprintComponentsWithRefs` comment.
- **Evidence:** red `/tmp/audit-fingerprint-red.log` (proof-role URL ignored, `ok=false`);
  green `/tmp/audit-fingerprint-green.log` (endpoint decomposed from proof URL; existing dedup tests
  pass).
- **Impact:** re-files or duplicate reports were likely when finding prose described proof without a
  URL; fingerprint dedup fell through and duplicate findings accumulated. Confidence/basis: High;
  end-to-end agent reproduction.
- **Fix status:** Fixed — a proof-role URL with a usable path is canonicalized before prose-only
  early return; when prose cannot decompose, the URL is appended to the fingerprint evidence and
  host/asset axes are derived while explicit asset IDs are kept. **Regression risk:** Low-medium;
  proof-ref endpoint now has precedence over last-URL heuristic, so dedup tests should cover both
  present-prose and refs-only cases. **Classification:** fixed duplicate suppression gap.

#### EVAL-01 — Imported metric overflow silently emptied metrics then promoted (P1, fixed)

- **Location:** `server/rsi_eval_runner.go:415-480`; test
  `server/rsi_eval_overflow_audit_test.go::TestAuditEvalImportOverflowFailsClosed`.
- **Observed vs expected:** `vulnerability_recall=1e308` and baseline `-1e308` made delta `+Inf`;
  ignored `json.Marshal` error produced nil metrics; evaluation persisted `completed/improved` with
  `{}` and promoted. Expected fail-closed `incomplete`/error with no promotion.
- **Evidence:** red `/tmp/audit-eval-overflow-red.log`; green `/tmp/audit-eval-overflow-green.log`;
  existing import/evaluation tests pass.
- **Impact:** any operator/imported artifact could bypass promotion evidence with erased metrics.
- **Confidence / basis:** High; HTTP endpoint reproduction.
- **Fix status:** Fixed — reject non-finite derived delta/ratio, check metrics/reproducibility marshal
  errors, reject empty serialized metrics. **Regression risk:** Medium-low (invalid reports rejected).
- **Classification:** fixed fail-open evaluation validation.

#### EVAL-02 — Stale critic verdicts mutated findings whose evidence changed during the critic call (P1, fixed)

- **Location:** `db/rsi_critic.go:45,349-397` (`ErrCriticStaleReview`,
  `ApplyCriticFindingTransitionIfCurrent`), `server/rsi_hardening.go:389-397` (409 on stale),
  `server/rsi_critic_sweeper.go:93-96`; tests
  `server/rsi_critic_stale_audit_test.go::TestAuditStale{Operator,Sweeper}CriticVerdictDoesNotMutateChangedFinding`.
- **Observed vs expected:** Operator/sweeper snapshot ev0, provider call runs up to 60s, concurrent
  worker bumps ev1; review recorded at ev0 still overturns confirmed finding to `false_positive`.
  Expected transition refused if current evidence/version/status/severity differs from reviewed
  snapshot; no mutation; operator 409, sweeper logs and retries later.
- **Evidence:** red `/tmp/audit-stale-critic-red.log`; green `/tmp/audit-stale-critic-green.log`.
- **Impact:** concurrent evidence arrival caused false overturns/downgrades, stale retractions and
  corrupted RSI learning.
- **Confidence / basis:** High; deterministic hooks through both production entry points.
- **Fix status:** Fixed — row-locked apply compares evidence_version/status/severity and returns
  sentinel; reviews remain historical and become retryable against the new packet.
  **Regression risk:** Medium; one additional re-read inside transaction.
- **Classification:** fixed TOCTOU critic gate.

#### AF-01 — Worker launch JS dossier reads wrong JSONB keys (P1, fixed)

- **Location:** `agent/js_push.go:82-115` now queries `metadata->'classification'->>'kind'` and
  `metadata->'deep_re'->>'summary'`, and parses the nested `metadata.deep_re.summary`; writers store
  those nested shapes (`server/js_deep_re.go:272-280`, `jsanalysis/pipeline.go:288`). Regression tests
  `agent/js_push_audit_test.go::TestWorkerJSDossierReadsDeepREDossier` and
  `::TestWorkerJSDossierExcludesVendor`.
- **Observed vs expected:** Before the fix, a deep-RE-only bundle produced an empty worker block
  because `metadata->>'deep_re_summary'` never matched the nested dossier, and a vendor bundle with
  sink data was included because `metadata->>'classification'` is JSON text, never `vendor`.
  Expected nested access, vendor/WAF exclusion, and deep dossiers prioritized ahead of sink-only rows.
- **Evidence:** red `/tmp/audit-af01-red.log` (deep block empty; vendor block contained
  `vendor-noise-label`); green `/tmp/audit-af01-green.log` (deep summary reaches block; vendor block
  empty; existing renderer test passes).
- **Impact:** worker launch context omitted auth/logic/API deep-RE intelligence, while vendor noise
  could crowd out first-party bundles. Confidence/basis: High; DB-backed tests use the production
  metadata shapes.
- **Fix status:** Fixed — SQL predicate/order and Go nested extraction corrected; renderer contract and
  empty-entry behavior preserved. **Regression risk:** Low-medium; any future writer changing the
  `metadata.deep_re` shape must update this query and test. **Classification:** fixed broken discovery
  interface / missed bugs.

#### AF-05 — Intent-class substring matching misclassifies benign recon (P1, fixed)

- **Location:** `db/intent_class.go:146-186` (`signalMatches`, `isASCIIAlnum`) used by
  `IntentClassFromSummary`; durable test
  `db/intent_class_audit_test.go::TestIntentClassSignalsRespectTokenBoundaries`.
- **Observed vs expected:** Before the fix, bare `strings.Contains` mapped “source maps” to
  command-injection via `rce` inside `source`, and “operator console”/“code generator” to
  account-takeover via `ato` inside `operator`/`generator`. Expected unknown/no class unless the
  signal is a whole token, while standalone `RCE`/`ATO` and existing phrase signals still classify.
- **Evidence:** red `/tmp/audit-af05-red.log` (five benign summaries misclassified, including
  `source`→command-injection and `operator`/`generator`/`calculator`→account-takeover);
  green `/tmp/audit-af05-green.log` (new boundary cases and existing
  `TestIntentClassFromSummary`/`TestIntentClassOfReportsTheSource` pass).
- **Impact:** with planner omission of `vuln_class`, wrong derived classes changed EV priors (352
  default versus 675 command-injection / 810 account-takeover), frontier ordering, duplicate
  rejection, and tested-class marking. Confidence/basis: High; deterministic unit reproduction.
- **Fix status:** Fixed — signal matching requires a non-alphanumeric boundary on any edge that is an
  ASCII letter/digit; punctuation-bordered signals such as `$gt`, `../` and `__proto__` retain
  substring behavior. **Regression risk:** Low-medium; intended abbreviations remain covered by
  positive cases. **Classification:** fixed wrong intent routing / false confidence.

#### PLAT-01 — Logout does not invalidate the server-side HttpOnly session (P1, fixed)

- **Location / path:** new `POST /api/auth/logout` route in `server/server.go:889` and
  `server/auth.go:235-245` (`authLogout` calls `clearSessionCookie`, returns 204); client
  `web/src/lib/auth.ts:39-50` (`auth.logout` async POST with same-origin credentials and memory-token
  clearing in `finally`); sidebar callers
  `web/src/app/(main)/_components/sidebar/nav-user.tsx` and `account-switcher.tsx` await logout before
  redirecting to `/login`. Regression test
  `server/auth_logout_audit_test.go::TestAuditLogoutRouteClearsSessionCookie`.
- **Observed vs expected:** Before the fix, no server logout route existed and `clearToken()` only
  nulled JS memory, so the 7-day `obsidra_token` HttpOnly cookie remained valid; `/login` probed
  `/api/auth/me`, received 200 and redirected back into the app. Expected a logout endpoint that
  expires/clears the cookie with the same Path/SameSite/Secure derivation so logout lands on `/login`.
- **Evidence:** red `/tmp/audit-logout-red.log` (POST `/api/auth/logout` returned 404); green
  `/tmp/audit-logout-green.log` (route returns 204, emits empty expired HttpOnly cookie with Path `/`;
  existing auth/login/password tests pass).
- **Impact:** anyone reusing the browser/device after logout retained admin API access for up to seven
  days. Confidence/basis: High; route-level httptest. Browser E2E was not run.
- **Fix status:** Fixed for the reported browser-session cookie. **Residual:** tokens are stateless
  JWTs; an already-stolen cookie/token remains valid until its own expiry because logout does not bump
  a revocation epoch or maintain a denylist. That is not claimed as fixed by PLAT-01.
  **Regression risk:** Low-medium; clearing must preserve cookie attributes; the client clears memory
  in `finally` and does not inspect `Response.ok`, so a future server-side logout failure would still
  redirect to `/login` (the login probe would then bounce back while the cookie remains). Add a
  browser-level logout test when CORS/browser E2E is available. **Classification:** fixed session
  management / logout defect.

#### F-L01 — Lesson feedback baseline is reset by every extraction upsert (P1, fixed)

- **Location:** `db/schema.sql:2512-2528,3897-3904` adds `rsi_lessons.feedback_baseline_at`;
  `db/migrate.go:30` bumps schema version 70→71 with the additive column/backfill;
  `db/rsi_feedback.go:228-243,333-342,445` reads/resets that baseline; `db/lessons.go:324-338,600-601`
  leaves it untouched on extraction upsert and counts against it. Durable regressions
  `db/rsi_feedback_baseline_audit_test.go::TestLessonFeedbackBaselineSurvivesExtractionUpsert` and
  `::TestAutoRetiredLessonRetainsEffectivenessCounts`.
- **Observed vs expected:** Before the fix, two adverse outcomes followed by re-extraction of the
  unchanged finding ran `upsertLessonQ` and bumped `updated_at`; the third adverse outcome left the
  lesson `candidate` with only 1 reported adverse outcome (raw adverse rows = 3). Expected all three
  adverse outcomes to count toward auto-retirement and extraction not to move the feedback baseline.
- **Evidence:** red `/tmp/audit-fl01-red.log` (`status="candidate"`, `adverse:1`, want retired/3);
  earlier overlay `/tmp/audit_learning_repros.log` (F-L01 `adverse_rows=3 reported_adverse=1`; F-L08
  `raw_rows adverse=3 reported_adverse=0 reported_improved=0`); green `/tmp/audit-fl01-green.log`
  (retired, adverse 3, improved 0) and `/tmp/audit-fl01-existing-green.log` (focused restore,
  shadow, usage, upgrade and schema/migration tests). Final full suite is the authoritative run.
- **Impact:** harmful lessons could remain injected across tasks and automatic retirement was
  unreliable under normal extraction activity. Confidence/basis: High; scratch-DB reproduction and
  targeted regression.
- **Fix status:** Fixed — `feedback_baseline_at` is separate from `updated_at`. Extraction upserts
  and auto-retirement advance recency only; `evaluateLessonFeedback`, `GetLesson` and
  `TaskLessons` capability aggregates count outcomes after the dedicated baseline; only
  `RestoreLesson` resets it to `now()`. Existing databases backfill the new column from `updated_at`
  during the schema 71 migration. **Regression risk:** Medium-low; the migration is additive and
  existing restore/shadow/usage tests pass. **Classification:** fixed broken feedback loop.

#### F-L08 — Auto-retired lessons lose their own effectiveness counts (P2, fixed)

- **Location:** same root cause as F-L01: auto-retirement in `db/rsi_feedback.go:246-249` no longer
  moves the feedback baseline; `GetLesson`/`TaskLessons` now count against
  `feedback_baseline_at` (`db/rsi_feedback.go:333-342`, `db/lessons.go:600-601`). Durable regression
  `db/rsi_feedback_baseline_audit_test.go::TestAutoRetiredLessonRetainsEffectivenessCounts`.
- **Observed vs expected:** After three adverse outcomes auto-retired a lesson, the original overlay
  observed `retired_reason="auto-retired: 3 adverse outcomes vs 0 improved (threshold 3)"` while
  `GetLesson` reported `adverse_count=0 improved_count=0 exposures=3 feedback_score=-0.15`; raw
  usage still held three adverse rows. Expected operator effectiveness/retirement aggregates to show
  the 3 adverse outcomes that caused retirement.
- **Evidence:** pre-fix observation `/tmp/audit_learning_repros.log` lines for
  `TestAuditLearningAutoRetiredLessonReportsZeroAdverseAndImproved`; green
  `/tmp/audit-fl08-green.log` asserts retired, adverse 3, improved 0, exposures 3, score -1.
- **Impact:** effectiveness dashboards/operators could not audit why a lesson was retired and might
  conclude zero adverse evidence. Confidence/basis: High; scratch-DB overlay before fix and durable
  regression after.
- **Fix status:** Fixed by the dedicated baseline split in F-L01; retirement still updates
  `updated_at` for recency and keeps the retired status/audit reason. **Regression risk:** Low;
  no prompt/injection behavior changes for retired lessons, only aggregate reads.
  **Classification:** fixed observability / feedback-integrity bug.

#### OPS-01 — Reopened intents lose cost reservations; budget cap bypass (P1, fixed)

- **Location:** new shared transaction helper `db/intent_reopen.go:28-183`
  (`reopenIntentsWhere`), called by `db/exploration.go:633-636` (`ReopenIntent`),
  `:641-643` (`ReopenBlockedIntents`) and `db/task_context.go:599-603`
  (`ReopenIntentsByBlockedReason`). Server cap-refusal handling is in
  `server/server.go:1715,1766` (manual rerun handlers return 409) and
  `server/manager.go:1381-1388` (automatic quota reopen after a profile switch logs and leaves
  intents blocked rather than failing the already-committed profile update). Durable regressions:
  `db/intent_reopen_audit_test.go::TestReopenIntentReestablishesReservationAndRejectsOverspend`,
  `::TestReopenIntentsByBlockedReasonReestablishesReservation`,
  `::TestReopenBlockedIntentsRestoresReservations`, `::TestReopenIntentRefusedWhenCapCannotCover`,
  `::TestReopenGoalIntentRestoresCostAndKeepsGoalCap`.
- **Observed vs expected:** Before the fix, reopening a blocked intent with cost estimate 1.5 under
  `max_cost_usd=2` left `used_cost=0`; a second 1.5 intent was admitted (live exposure 3.0 > cap),
  and both outcomes reported `actual_cost_usd=1.5` while the consumed ledger held only 1.5.
  Expected reopen to re-establish the released cost reservation under the per-task advisory lock,
  or refuse if the cap cannot cover it, with no partial reservation and outcome/ledger agreement.
- **Evidence:** red `/tmp/audit-ops01-red.log` (manual reopen cost 0; automatic and batch reopen cost
  0; over-cap reopen returned `reopened=true err=<nil>`); green `/tmp/audit-ops01-green.log`
  (all five new regressions pass); existing budget/settlement regressions pass in
  `/tmp/audit-ops01-existing-green.log` and the rerun rollback server test passes in
  `/tmp/audit-ops01-server-green.log`. Pre-fix overlay detail remains in
  [ops.md](rsi-audit-lane-reports/ops.md) §OPS-01 and `/tmp/audit-tests/db-test-final.log`.
- **Impact:** `max_cost_usd` was bypassable after every manual rerun or automatic LLM-quota recovery;
  outcome-declared spend exceeded the consumed ledger (cost-per-verified-finding undercount).
  Confidence/basis: High; production DB helpers reproduced before and after.
- **Fix status:** Fixed — the helper locks matching intent rows and the task budget row, takes
  `pg_advisory_xact_lock(task_id)` (same lock as `AddIntent`/`ReserveBudget`), validates the stored
  experiment, re-checks task and experiment cost caps, and inserts a reserved `cost_usd` row attached
  to the intent (and goal when it still exists); over-cap refusal returns `*BudgetExhaustedError` and
  rolls back so the intent stays terminal. The prior settled outcome is deleted in the same
  transaction. `max_intents` still counts the reopened intent through the unbacked-intent fallback, so
  only the released cost estimate is re-reserved (reserving an intent unit too would double-count and
  be refused against the cap counting that same intent). If failed settlement left a live cost
  reservation, reopen reuses it instead of inserting a duplicate.
  **Regression risk:** Medium-low; this fixes cost enforcement while preserving lifetime
  `max_intents` semantics (blocked intents remain counted). A future change to concurrent-only intent
  caps must revisit the unbacked fallback and reservation model. Manual handlers now return 409 for
  budget refusal; the auto profile-switch path treats budget refusal as expected (0 reopened).
  **Classification:** fixed budget accounting / enforcement defect.

#### AF-08 — `map_surface` bypasses the shared asset/intercept gate (P1, fixed)

- **Location:** `agent/tools_surface.go:270-315` (`mapSurface`) now promotes every method-bearing
  route through `ingest.Insert` (`ingest/ingest.go:255-289`) with `Store: t.as`, task id, owner node,
  `Worker:"agent"`, `NoAutoScope:true` and the owner-anchor callback. The shared gate loads global
  plus task block rules and the task allowlist fail-closed, and rejects before `UpsertEndpoint`.
  Regressions `agent/map_surface_gate_audit_test.go::TestMapSurfaceHonorsGlobalAssetBlockRule` and
  `::TestMapSurfaceHonorsTaskAllowlist`.
- **Observed vs expected:** Before the fix, `map_surface` called `t.as.UpsertEndpoint` directly, so a
  host inside task scope but covered by a global/task block rule, or outside an enabled task
  allowlist, became an endpoint asset and canonical route. Expected gate rejection to skip both
  writes and name the reason in `Skipped`; an allowed host must still register.
- **Evidence:** red `/tmp/audit-af08-red.log` (blocked and out-of-allowlist hosts both reported
  `AssetsRegistered:1`, empty `Skipped`); green `/tmp/audit-af08-green.log` (blocked and
  out-of-allowlist hosts register 0 assets and 0 canonical routes, summary names
  `insertion is forbidden`; unblocked/allowlisted control hosts register 1). Existing
  `TestMapSurfaceDoesNotInventGET` still passes.
- **Impact:** policy/scope violation: forbidden or non-allowlisted hosts entered the asset graph and
  canonical surface, and the planner could anchor intents on them. Confidence/basis: High;
  DB-backed integration tests through the real `map_surface` tool and shared gate.
- **Fix status:** Fixed — proposals go through the shared gate with `NoAutoScope:true`; a gate
  rejection appends the URL and gate reason to `summary.Skipped` and performs neither the endpoint
  write nor `IngestCanonicalEndpointWithAuthResult`. The old dead fallback that called ungated
  `IngestRouteAssets` now fails closed if the `Specs`/`Routes` invariant ever breaks. Method-less
  routes still follow the canonical-only path without inventing GET. **Regression risk:**
  Medium-low; asset provenance/anchor now goes through the shared insert path and `OwnerNode` is
  passed, while explicit non-gate ingest failures remain tool errors. Tests clean their endpoint and
  canonical rows for shared-DB reruns. **Classification:** fixed fail-open gate / policy bypass.

#### F-L03 — Rejecting an applied Dreamer advice proposal is not durable (P1, fixed)

- **Location:** reject branch `db/rsi_memory.go:1927-1933` now calls
  `retractDreamerAdviceEffectsTx` (`db/rsi_memory.go:2172-2248`); new same-claim advice proposals are
  not queued in `storeDreamerMemoryProposalsTx` (`db/rsi_memory.go:2382`), and advice lesson
  admission checks the rejected suppression key in `db/dreamer_background.go:575-582`. Regressions:
  `db/rsi_dreamer_advice_rejection_audit_test.go::TestDreamerAdviceProposalRejectionWithdrawsLessonAndClosesBlindspot`
  and `::TestDreamerPendingAdviceRejectionClosesBlindspotAndBlocksRequeue`.
- **Observed vs expected:** Before the fix, rejecting an applied advice proposal retracted only its
  graph fact: the caution lesson stayed `candidate` with live Dreamer evidence and the blindspot stayed
  `open`; a second same-advice batch created a pending proposal, incremented occurrences to 2 and
  added a second live evidence row. Expected rejection to dismiss the blindspot, withdraw this
  advice/batch's Dreamer evidence (retiring evidence-less lessons) and prevent later re-queueing or
  re-admission.
- **Evidence:** red `/tmp/audit-fl03-red.log` (`lesson status="candidate"`, want retired); earlier
  overlay `/tmp/audit_learning_repros.log` (after reject: candidate, live_evidence=1, blindspot open;
  second batch: proposals=2 pending, occurrences=2, evidence=2). Green
  `/tmp/audit-fl03-green.log` covers both applied and pending/shadow rejection; existing
  Dreamer/shadow/auto-apply/rejected-fact/blindspot tests pass in
  `/tmp/audit-fl03-existing-green.log`.
- **Impact:** operator review was not an effective gate for speculative model advice: wrong advice
  remained injectable as a caution lesson and could be re-queued/re-admitted by later batches.
  Confidence/basis: High; public DB helpers and both publish cycles reproduced before and after.
- **Fix status:** Fixed — the reject transaction now dismisses the matching open/reviewed blindspot
  (`dismissed`, `resolved_by/at`, note, `blindspot.transition` audit), withdraws only the
  `source_kind='dreamer'` evidence for the proposal's batch and matching lesson action, and retires
  lessons with no live evidence left (shared lessons with other evidence stay). It also blocks
  same/near-claim rejected advice from being queued as a new proposal or admitted as a lesson in
  later batches. Other advice from the same or other batches is untouched; fact/relation rejection
  behavior is unchanged. **Regression risk:** Medium-low; blindspot dedupe-key derivation matches
  `applyBlindspotProposalTx`, and tests cover applied, shadow-pending, later-batch suppression and
  existing Dreamer memory paths. **Classification:** fixed governance / poisoned-memory defect.

#### F-L02 — First lesson outcome wins; corrective dispositions are ignored (P1, fixed)

- **Location:** `db/rsi_feedback.go` new `RecordTaskFindingLessonOutcome` (per-finding state upsert in
  `rsi_task_finding_outcomes` plus task aggregate) and revised `findingStatusLessonOutcome`; every
  finding hook calls the new path: `db/findings.go` (direct status and triage), `db/finding_retests.go`,
  `db/rsi_critic.go`, `db/notification.go`, and `server/triage_tools.go` (acceptance). Schema v72
  `db/schema.sql` adds `rsi_task_finding_outcomes` and `rsi_lesson_usage.outcome_provisional`;
  `db/migrate.go:30` records version 72. Regressions:
  `db/rsi_lesson_outcome_precedence_audit_test.go::TestFindingDispositionCorrectionsReplaceLessonOutcome`,
  `::TestMultipleFindingOutcomesUseAdverseDominanceAndPerFindingCorrection`,
  `::TestTaskTerminalOutcomeDoesNotOverrideFindingOutcome`,
  `::TestInconclusiveRetestAndCriticDowngradeAreProvisionalAndCorrectable`, and the updated
  `db/rsi_lesson_outcome_hooks_test.go` (retest now genuinely overwrites confirmation without test-side
  outcome clearing).
- **Observed vs expected:** Before the fix, confirming then marking a finding `false_positive` left the
  injected lesson outcome as `improved`/`finding_status`; an `inconclusive` retest also left
  `improved`; and two findings on one task where one was false-positive and the other confirmed
  remained `improved`. Expected the latest disposition for the *same* finding to replace its prior
  outcome, a final adverse disposition to dominate a final improved disposition from another finding,
  and provisional adverse verdicts to be recorded without being scored or retired until reviewed.
- **Evidence:** red `/tmp/audit-fl02-red.log` (confirmed→false_positive outcome `"improved"` want
  `"adverse"`; multiple-finding outcome `improved` want `adverse`; inconclusive retest outcome
  `improved`/`finding_status` want provisional adverse/`finding_retest`); green
  `/tmp/audit-fl02-green-focused.log` (six outcome regressions/updated hook test PASS, `ok obsidra/db
  3.646s`); existing lesson/critic/retest/triage/migration/schema/Dreamer DB tests passed in
  `/tmp/audit-fl02-existing-db.log` (`ok obsidra/db 31.665s`). Final full suite is the authoritative run.
- **Impact:** lessons that encouraged false-positive, overturned, downgraded or inconclusive findings
  stayed positively scored and corrective evidence was discarded, reinforcing harmful strategies.
  Confidence/basis: High; before/after DB-backed executions through public hooks.
- **Fix status:** Fixed — outcome precedence is tracked per `(task_id, finding_id)`; a later event
  for the same finding always replaces its row. Across findings, final adverse dominates final
  improved; pending neutral states do not erase a final outcome; provisional adverse outcomes
  (`inconclusive` retest, critic `downgrade`) replace a prior outcome but are excluded from ranking
  and auto-retirement until a final disposition resolves them. A finding disposition always
  supersedes the coarse `task_terminal` fallback, while `task_terminal` only fills rows that still
  have no outcome (it can no longer clobber finding-level outcomes). Status mapping:
  `confirmed`/`fixed`/`resolved` → improved; `false_positive`/`ignored`/`duplicate`/`risk_accepted` →
  adverse; `needs_evidence`/`needs_review` → neutral; retest `fixed`/`reproduced` → improved;
  critic `overturn` → adverse. Explicit `RecordLessonOutcome`/`RecordLessonSelection` writes still
  override and clear `outcome_provisional`; the low-level `RecordTaskLessonOutcomes` empty-only
  semantics are unchanged. `docs/rsi-lessons.md` now documents the policy. **Regression risk:**
  Medium; additive schema v72 (new table + `outcome_provisional` default false, no historical backfill),
  hooks remain best-effort after commit, and tests cover same-finding correction, multi-finding
  dominance, task-terminal guard, retest/critic provisional correction and transient triage states.
  **Residual:** once a lesson is retired, a later corrected outcome updates aggregates but does not
  silently unretire it; operator `RestoreLesson` remains required. **Classification:** fixed
  mislearning / broken feedback precedence.

#### OPS-04 — Transient `needs_evidence` poisons final improved outcomes and auto-retires good lessons (P2, fixed)

- **Location:** same feedback root: revised `findingStatusLessonOutcome` maps
  `needs_evidence`/`needs_review` to **neutral** instead of adverse; final-only outcome counts in
  `evaluateLessonFeedback` and `GetLesson` (`db/rsi_feedback.go`) and `TaskLessons` (`db/lessons.go`)
  exclude `outcome_provisional=true`. Durable regression
  `db/rsi_lesson_outcome_precedence_audit_test.go::TestTransientNeedsEvidenceOutcomeDoesNotRetireImprovedLesson`;
  the provisional critic/retest exclusion is asserted in
  `::TestInconclusiveRetestAndCriticDowngradeAreProvisionalAndCorrectable`.
- **Observed vs expected:** Before the fix, the first `needs_evidence` hook recorded `adverse` and a
  later `confirmed` hook was ignored; three tasks that all ended confirmed left the lesson
  `retired` with three adverse outcomes. Expected pending triage to be neutral rather than a lesson
  failure, the later final improved outcome to replace it, and the lesson to remain `candidate` with
  3 improved / 0 adverse.
- **Evidence:** red `/tmp/audit-fl02-red.log` (`needs_evidence` outcome `"adverse"` want `"neutral"`);
  green `/tmp/audit-fl02-green-focused.log` (the three-task transient test PASS, plus provisional
  downgrade/retest tests); final full suite includes the regression. No benchmark threshold,
  manifest or fixture was changed.
- **Impact:** useful lessons could be deterministically retired by ordinary pending-triage states and
  never repaired by the final confirmed disposition. Confidence/basis: High; executed hook path.
- **Fix status:** Fixed — pending triage states record neutral and cannot retire a lesson; a later
  final disposition replaces that finding's state and updates the task aggregate. Provisional
  adverse verdicts are excluded from `adverse_count`/`improved_count` and from auto-retirement until
  adjudicated. **Regression risk:** Low-medium; scoring now intentionally ignores pending
  `needs_*` states and provisional adverse verdicts, and existing auto-retirement tests pass.
  **Classification:** fixed transient-feedback corruption.

#### F-L12 — `risk_accepted` omitted from lesson outcome mapping (P3, fixed)

- **Location:** `db/rsi_feedback.go` `findingStatusLessonOutcome` now maps `FindingRiskAccepted` to
  adverse (matching extraction's negative branch in `db/lessons.go:287-310`). Durable regression
  `db/rsi_lesson_outcome_precedence_audit_test.go::TestRiskAcceptedDispositionIsAdverseLessonOutcome`.
- **Observed vs expected:** Before the fix `risk_accepted` returned no outcome, so an injected lesson
  received no adverse signal from a risk-accepted finding. Expected an adverse outcome, and a later
  confirmed disposition to replace it.
- **Evidence:** pre-fix mapping recorded in [learning.md](rsi-audit-lane-reports/learning.md) §F-L12
  (static mapping gap); red `/tmp/audit-fl12-red.log`; green `/tmp/audit-fl12-green.log`; final full
  suite includes the regression.
- **Impact:** missed negative feedback for risk-accepted findings. Confidence/basis: High; mapping
  audit plus regression.
- **Fix status:** Fixed — `risk_accepted` records adverse and an operator re-confirmation replaces it
  with improved. **Regression risk:** Low; policy matches extraction semantics. **Classification:**
  fixed outcome-mapping omission.

#### AF-02 — Scoped JS export is window-starved and its watermark drops older bundles (P1, fixed)

- **Location:** `traffic/javascript.go`: `javascriptCandidateSQL` now filters JS candidates (URL
  extension or JS MIME, including query/fragment forms) before the SQL `LIMIT`; new
  `JavaScriptCursor`/`JavaScriptPage` and `ExportJavaScriptScopedPage` page oldest-first over
  `(ts,id)` with a cursor; `maxScopedExchangeCursor` advances the cursor over an empty candidate
  range. `traffic/javascript_inline.go`: `ExportInlineScriptsScopedPage` adds an independent
  document `(ts,id)` cursor with an HTML/status prefilter; read failures are returned. `server/js_tools.go`:
  auto pipeline keeps separate raw/inline cursors (`jsExportCursors`, raw `jsExportCursorRaw`/inline
  `jsExportCursorInline`) and advances each only on a successful page; raw/inline export errors are
  logged and leave their cursors unchanged (manual `js_pipeline` appends an inline warning instead of
  ignoring the error). Durable regressions:
  `traffic/javascript_export_pagination_audit_test.go::TestScopedJavaScriptExportDoesNotStarveOlderBundles`,
  `::TestScopedJavaScriptExportPageResumesByTimestampAndID`,
  `::TestScopedJavaScriptExportPageReturnsNoCursorOnReadError`;
  `server/js_export_cursor_audit_test.go::TestAutoJSPipelinePaginatesOlderBundlesAcrossCursorPages`,
  `::TestAutoJSPipelinePaginatesInlineScriptsAcrossDocuments`,
  `::TestAutoJSPipelineExportErrorDoesNotSkipRawBundle`.
- **Observed vs expected:** Before the fix, 3 in-scope JS bundles plus 30 newer JSON exchanges at
  `limit=2` returned 0 JS records; at three bundles, the second cycle exported the same newest page
  and never the older bundle; two inline-script HTML documents with `limit=1` left the older
  document permanently skipped; an unreadable raw bundle plus a successful inline export advanced the
  shared watermark past the raw bundle so restoring the body never retried it. Expected candidate
  filtering before LIMIT, stable cursor pagination over equal-timestamp ties, independent raw/inline
  cursors, and no cursor advance on an export error.
- **Evidence:** red `/tmp/audit-af02-red-traffic.log` (`export returned 0 JS records at limit=2`);
  red `/tmp/audit-af02-red-server.log` (second raw cycle `analyzed=0` want 1; second inline cycle
  `analyzed=0` want 1; restored raw bundle `analyzed=0` want 1). Green
  `/tmp/audit-af02-green-traffic-focused.log` (starvation + cursor-tie + no-cursor-on-error PASS);
  `/tmp/audit-af02-green-server-focused.log` (three auto-pipeline cursor tests PASS); full traffic
  package `/tmp/audit-af02-traffic-full.log` (`ok obsidra/traffic 15.472s`); existing JS pipeline/scope
  server tests `/tmp/audit-af02-existing-server.log` (`ok obsidra/server 5.295s`). Final full suite is
  the authoritative run.
- **Impact:** missed older JS bundles permanently removed API/canonical surface and hidden-input leads
  from auto discovery; failed exports could silently skip candidates across tasks. Confidence/basis:
  High; traffic overlay and DB-backed auto-pipeline integration executed before/after.
- **Fix status:** Fixed — SQL candidate prefilter runs before the sweep for unscoped/scoped exports
  (existing newest-first wrappers keep their contract); incremental auto export drains all candidate
  bundles oldest-first through a `(ts,id)` cursor, advancing over rejected candidates and empty
  candidate windows without skipping ties. Raw and inline cursors are independent; on error the page
  returns no cursor and the server keeps the prior one, retrying the same span next cycle. Inline
  pages process a whole document before the cursor moves, so a document may overshoot `limit` by its
  remaining scripts but never drops an inline fragment. Cursors are process-local (reset to the
  task-creation floor on restart); SHA dedupe prevents duplicate analysis and ascending scan recovers
  older bundles. **Regression risk:** Medium-low; additive cursor types and SQL predicate; full
  traffic suite, JS pipeline/scope tests and existing scoped filter test pass. **Residual:** AF-09’s
  host suffix boundary is unchanged (still open P2), and manual traffic runs remain cursorless
  (AF-14, P2). **Classification:** fixed lost surfaces / stale watermark.

#### AF-03 — Canonical sync fabricates `GET` for method-less observations (P1, fixed)

- **Location:** `db/canonical_hunting.go`: new `CanonicalMethodUnknown`/`CanonicalMethodLabel`;
  `IngestCanonicalEndpointWithAuthResult` no longer rewrites an empty method to GET;
  `promoteUnknownCanonicalRoute` promotes an empty-method route to a proven verb in place (same id,
  inputs and provenance retained); `SyncReconObservationsToCanonical` selects the observation's
  actual `method` instead of `COALESCE(NULLIF(method,''),'GET')`. Display consumers use
  `CanonicalMethodLabel` in `agent/tools_canonical.go`, `agent/chain_synthesizer.go`,
  `agent/skill_router.go` and `server/evidence_health.go`; the stale `map_surface` comment is
  updated. Durable regressions: `db/canonical_method_audit_test.go::TestCanonicalSyncPreservesUnevidencedMethod`,
  `::TestCanonicalIngestPreservesUnevidencedMethod`,
  `::TestCanonicalConcreteIngestPromotesUnknownRoute`;
  `agent/canonical_method_backlog_audit_test.go::TestCanonicalSurfaceBacklogLabelsUnevidencedMethodAsUnknown`.
- **Observed vs expected:** Before the fix, an archive/JS observation with `method=''` synced to
  `canonical_routes.method='GET'`; the planner-facing route label therefore claimed a GET verb for a
  POST/PUT-only endpoint. Expected the canonical row to preserve the empty unevidenced method, the
  planner label to say UNKNOWN explicitly, and a later proven verb to promote the same route rather
  than leave a fabricated GET. A known POST observation must remain POST.
- **Evidence:** red `/tmp/audit-af03-red-db.log` (sync fabricated `"GET"`; direct ingest fabricated
  `"GET"`; unknown-method route missing before promotion); red `/tmp/audit-af03-red-agent.log`
  (route label was `" app.example.com/api/orders"`); green
  `/tmp/audit-af03-green-db-focused.log` (three DB regressions PASS), green
  `/tmp/audit-af03-green-agent-focused.log` (UNKNOWN label PASS); existing canonical/sync/auth-matrix/
  hypothesis DB tests → `ok obsidra/db 4.503s` (`/tmp/audit-af03-existing-db.log`); skill/chain/
  capability agent tests → `ok obsidra/agent 0.364s` (`/tmp/audit-af03-existing-agent.log`); evidence/
  traffic-discovery server tests → `ok obsidra/server 0.726s` (`/tmp/audit-af03-existing-server.log`).
  Final full suite is the authoritative run.
- **Impact:** wrong verbs in the authoritative canonical inventory made the planner dispatch GET
  probes for endpoints whose only supported method was POST/PUT, producing false-negative absence
  conclusions and consuming frontier/slots; confidence/basis: High, DB-backed reproduction and
  existing-hook path.
- **Fix status:** Fixed — method-less observations now persist method `''`; every display/planning
  consumer labels empty (and legacy blank) as `UNKNOWN`, never GET; `skill_router`'s mutating checks
  see UNKNOWN as non-mutating; a proven verb promotes an existing unknown row in place while
  preserving its inputs, id, provenance and auth merge. **Regression risk:** Medium-low; the unique
  canonical key now includes the empty-method variant, and existing known-method sync/upsert tests
  pass. **Residual:** canonical rows already written as GET by the old default cannot be
  distinguished from genuinely observed GET rows, so they are not migrated; if a concrete route
  already exists alongside an unknown row, the concrete row stays authoritative and the unknown row
  is not deleted. **Classification:** fixed wrong intents/probes.

#### AF-15 — DB ingest defaults an empty method to GET (P2, fixed)

- **Location:** same DB seam as AF-03: `IngestCanonicalEndpointWithAuthResult` in
  `db/canonical_hunting.go`; callers passing an empty method include the canonical-only
  `map_surface` path in `agent/tools_surface.go`. Durable regression
  `db/canonical_method_audit_test.go::TestCanonicalIngestPreservesUnevidencedMethod` (plus the
  promotion regression).
- **Observed vs expected:** Direct `IngestCanonicalEndpoint(..., method="", ...)` produced a
  canonical GET route even before sync; expected empty method preserved and labelled UNKNOWN, so the
  DB layer cannot silently re-invent GET for any caller.
- **Evidence:** red `/tmp/audit-af03-red-db.log` (`canonical ingest fabricated method "GET"`); green
  `/tmp/audit-af03-green-db-focused.log` (ingest and promotion PASS); final full suite includes the
  regressions.
- **Impact:** any caller that could not evidence a method (not only archive sync) injected a false
  GET route into the canonical denominator. Confidence/basis: High; direct ingest repro.
- **Fix status:** Fixed — no implicit GET at ingest, and consumers label empty methods UNKNOWN.
  **Regression risk:** Low; additive representation change with the DB/agent regressions above.
  **Classification:** fixed wrong verbs / false confidence.

#### PLAT-02 — Archive/delete lock inversion could deadlock PostgreSQL and traffic capture (P1, fixed)

- **Location:** `server/task_archives.go::completeTaskArchivePrepared` (new archive compaction
  coordinator), `traffic/traffic.go::StageDeleteHostsExactForArchiveLocked` (new caller-locked
  entry point), and `traffic/traffic.go::StageDeleteHostsExactForArchive` (legacy wrapper that
  still acquires wmu for non-PostgreSQL callers). The manager delete path already took
  `LockHostDeletion()` before its database transaction.
- **Observed vs expected:** Archive compaction previously entered
  `CompleteTaskArchivePrepared`, acquired the asset/anchor/observation table locks, and then called
  the unlocked archive staging method from the transaction callback. A delete held wmu and waited
  for the same table locks, so the archive held table locks and waited for wmu: a Go-mutex/PostgreSQL
  lock cycle PostgreSQL cannot detect. Expected one order — traffic write lock before database
  transaction — with locked staging consuming the already-held lock and every error path releasing
  it.
- **Evidence:** Red `/tmp/audit-plat02-red-server.log` parks the real archive worker on a
  transaction advisory lock at the `compact_database` progress update, acquires wmu as a delete
  would, and observes the archive holding a granted `ShareRowExclusiveLock` on `assets` while
  blocked on wmu (`archive acquired asset table locks before waiting for traffic wmu`). Green
  `/tmp/audit-plat02-green-server-focused.log` runs the same deterministic real-worker path after
  the fix: the worker blocks on wmu with no PostgreSQL table lock, and after release archives and
  removes the exclusive traffic. Green `/tmp/audit-plat02-green-traffic-focused.log` tests the
  locked traffic API: invalid ids release the caller-held lock; a valid locked stage commits,
  removes the exchange, and releases wmu. Existing traffic suite
  `/tmp/audit-plat-existing-traffic-full.log` (`ok obsidra/traffic 15.146s`) and archive-focused
  server tests `/tmp/audit-plat-existing-server-archive.log` (`ok obsidra/server 3.917s`) pass;
  final full suite is authoritative.
- **Impact / confidence basis:** High — previously archive worker, delete request, capture and
  shutdown could stall behind a lock cycle invisible to PostgreSQL; the regression now observes
  the exact lock-order invariant rather than relying on a race to hang. **Fix status:** Fixed —
  `completeTaskArchivePrepared` takes `LockHostDeletion()` before
  `CompleteTaskArchivePrepared`; its callback calls
  `StageDeleteHostsExactForArchiveLocked`; a returned stage owns wmu until `Commit`/`Rollback`, a
  pre-stage failure releases wmu in the helper, and a post-stage database error rolls the stage
  back. **Regression risk:** Medium-low; table-lock ordering and all archive/delete error paths
  were exercised by the focused, archive-focused and full package runs. No timeout was weakened.
  **Classification:** fixed concurrency reliability / stuck job.

#### PLAT-03 — Archive snapshot-to-compaction window could drop concurrent finding/task edits (P1, fixed)

- **Location:** `db/task_archives.go`: `TaskArchiveSnapshot.ConsistencyDigest`,
  `archiveSnapshotQueries`, `archiveConsistencyDigestFromParts`,
  `archiveLiveConsistencyDigest` and `archiveSnapshotMismatches`;
  `db/task_archives_restore.go::CompleteTaskArchivePrepared`.
- **Observed vs expected:** Snapshot was a read-only repeatable-read transaction with no lock kept
  through package compression/upload. A finding name/status/severity/report edit, task rename, or
  late LLM record could commit after the snapshot but before compaction; compaction then deleted
  the newer row based on the stale package. Expected either rejection or atomic change detection
  before any delete, with a clear retryable conflict and no reintroduction of PLAT-02's deadlock.
- **Evidence:** Red `/tmp/audit-plat03-red-db.log` uses the original archive code and gets three
  silent-loss failures: finding edit, task edit and streamed LLM record after snapshot are all
  accepted by `CompleteTaskArchive` (`archive completion accepted a snapshot after task-owned data
  was edited`). Green `/tmp/audit-plat03-green-db-focused.log`: three regressions PASS
  (`ok obsidra/db 0.906s`); the finding/task edits remain present and the task is not archived, and
  the late LLM record remains. Existing archive-focused DB tests
  `/tmp/audit-plat-existing-db-archive.log` (`ok obsidra/db 3.123s`) pass; the core package run
  passed DB/traffic/server in `/tmp/audit-round9-core-packages.log`; final full suite is
  authoritative.
- **Impact / confidence basis:** High — the race silently discarded operator triage and audit
  state and could make restored RSI/learning inputs disagree with the audit trail. **Fix status:**
  Fixed by serialized change detection: the snapshot pins `SET LOCAL TIME ZONE 'UTC'` and records a
  SHA-256 digest covering every task-owned snapshot table (including the streamed `llm_records`
  NDJSON hash). Completion locks the archive/task rows, takes
  `SHARE ROW EXCLUSIVE` writer-blocking locks on every snapshot table in a fixed order beginning
  with the delete path's `assets, exploration_anchors, recon_observations`, recomputes the digest
  from live rows, and refuses compaction with `ErrTaskArchiveSnapshotChanged` (message names the
  changed tables) if anything differs. The archive worker records that retryable failure in
  `archive_failed`; it does not delete or archive the task. This is change detection rather than
  freezing mutators: an operator edit during a long archive succeeds, the archive aborts, and a
  retry snapshots the new state. **Regression risk:** Medium-low; digest framing, streamed LLM
  hash, lock order and stale-snapshot paths are covered; existing archive round-trip/restore tests
  pass. The startup test fixture `server/recon_archive_review_test.go` now pauses its task before
  `New`, because otherwise startup goal-seeding could legitimately mutate `exploration_nodes`,
  `exploration_edges` and `activity` after the snapshot; assertions were not relaxed.
  **Classification:** fixed data integrity / data loss.

#### R-02 — Fixture candidate score was static and independent of the candidate strategy artifact (P1, fixed)

- **Location:** `db/rsi_evaluation.go`: new `ShadowEvaluatorFixtureRunner` /
  `ShadowEvaluatorBenchReportImport` registry constants and
  `ShadowEvaluationRegisteredEvidence`; registry checks in `selectPromotionEvaluationQ` and
  `evaluationEligibleForPromotion`; `server/rsi_rollback.go::maybeAutoRollback`;
  `server/rsi_eval_runner.go` reproducibility labels; `docs/rsi-evaluation.md`.
- **Observed vs expected:** `fixture-runner/1` reads the fixed synthetic transcript and never
  evaluates the candidate patch, so any candidate received identical metrics, verdict `improved`,
  and could be promoted (or, with a custom regressed fixture, automatically roll back an active
  version). Expected the static fixture to remain a mechanics smoke test only, while only
  subject-bound candidate evidence could authorize promotion and rollback.
- **Evidence:** Red `/tmp/audit-r02-red-db.log` against the old gate: fixture-only promotion
  returned `promoted` with an activated version (`fixture-runner/1 synthetic evaluation authorized
  promotion`), and default selection chose the newer synthetic evaluation #2 instead of the earlier
  candidate-bound evaluation #1. Green `/tmp/audit-r02-green-db-focused.log` (two PASS,
  `ok obsidra/db 1.179s`): explicit or default fixture promotion is refused without creating a
  version, while an earlier `bench-report-import/1` evaluation still promotes when a newer fixture
  smoke run exists. Green `/tmp/audit-r02-green-server-focused.log`: the handler records a
  completed fixture smoke run but returns 400 on promotion (default and explicit id), then
  promotes using the subject-bound report; auto-rollback logs and skips a synthetic regressed
  verdict, and rolls back only on the imported regressed report. Existing RSI-related suites:
  `/tmp/audit-r02-existing-db-rsi.log` (`ok obsidra/db 32.309s`) and
  `/tmp/audit-r02-existing-server-rsi.log` (`ok obsidra/server 4.673s`); final full suite is
  authoritative.
- **Impact / confidence basis:** High — the prior promotion and rollback paths let a deterministic
  static transcript drive live strategy state, presenting false RSI lift and false confidence.
  **Fix status:** Fixed by unregistering `fixture-runner/1` from the strategy-evidence registry
  rather than pretending it is candidate-bound execution. A fixture evaluation remains completed
  and visible as a smoke result with `reproducibility.evidence_class =
  synthetic_fixture_smoke` and `strategy_evidence_registered = false`; promotion refuses it even
  with an explicit `evaluation_id` or operator note, default selection skips newer synthetic rows
  in favor of the latest completed registered evaluation, and automatic rollback ignores it.
  `bench-report-import/1` is currently the only registered evaluator, so this does **not** claim
  causal execution: imported metrics are subject-digest-bound but operator-supplied (**R-09**
  remains open). The campaign evaluator now has a deterministic local producer (R-01 fixed), but it
  is a scripted reference campaign, is not candidate-bound execution, and is not registered for
  promotion. **Regression
  risk:** Medium-low; the registry is a single allowlist in `db/rsi_evaluation.go` and must be
  extended when a real candidate-bound evaluator is registered. Tests that previously used a
  fixture evaluation to exercise promotion/rollback mechanics now seed a registered evaluator id
  through the existing test helpers; the fixture-specific refusal and rollback-ignore paths are
  asserted explicitly. No threshold, fixture manifest or real evaluator was modified.
  **Classification:** fixed false confidence / measurement integrity.

#### R-01 — Actual ground-truth recall was unmeasurable: no campaign → snapshot → evaluator bridge (P0, fixed)

- **Location / path:** pre-fix gap in `bench/evaluator.go:149-221` (`CampaignSnapshot`,
  `EvaluateCampaign`), `bench/target.go::NewBenchmarkTargetHandler` and the absent production
  producer; fixed in `server/bench_campaign.go` (`RunLocalBenchmarkCampaign`,
  `CollectBenchmarkCampaignSnapshot`), `server/bench_campaign_audit_test.go`,
  `db/auth_matrix_auto.go` (`EnsureAuthMatrixCell`, `RecordAuthMatrixProbe`),
  `evidence/store.go::BindCaptured`, and `cmd/obsidra/main.go` (`-benchmark-campaign`).
- **Observed vs expected (pre-fix):** `EvaluateCampaign` and the target handler had test-only call
  sites; no production task/campaign recorded all ten funnel stages, called the evaluator or
  persisted an `EvaluationReport`. Expected one real local campaign whose scope, routes, inputs,
  matrix probes, intents, observations, findings, reports and submissions are derived from
  persisted rows and scored against the declared manifest.
- **Fix delivered:**
  - `RunLocalBenchmarkCampaign` serves the deterministic target handler on an ephemeral
    `127.0.0.1` port, dials only that loopback listener while using `bench.example.test` as Host,
    creates a real task and subdomain scope, and sends 10 HTTP exchanges (4 proofs and 6
    baselines/controls: owner invoice, absent invoice 404, admin export, unauthenticated 401,
    owner profile member baseline and safe redirect).
  - The runner records canonical routes/inputs through `IngestCanonicalEndpointWithAuthResult`,
    creates four intent nodes and hypotheses, creates and completes four auth-matrix probe cells,
    records 10 observations (proof probes intent-linked; baselines/negative controls intent-less),
    files four findings through `ExplorationStore.RecordFinding`, binds proof+baseline captures
    through `evidence.Store.BindCaptured`, derives POE and verification with the existing
    `Server.derivePOE` / `assessFindingVerification` gates, confirms each finding only on
    `verified`, writes each standalone report, renders a deliverable through `report.Markdown` and
    requires `report.Gate(...).OK()`.
  - `CollectBenchmarkCampaignSnapshot` reads only current Postgres rows: scope coverage via
    `TaskAllowsHostAuthorized`, concrete-method `canonical_routes`, `canonical_inputs`,
    probe-bearing `auth_matrix_cells`, non-deleted intent nodes plus hypotheses with matching
    route/input/vuln class, intent-linked `observations` with body hash, intent-yielded findings
    with stored verification and POE, and the rendered report for the deliverable stage. The
    manifest supplies the scored coordinates/bug ids only; no snapshot map is synthesized from it.
  - The CLI writes an atomic JSON artifact (`obsidra.benchmark-campaign-report/1`) containing the
    corpus manifest and SHA-256, measured metrics (undefined values `null` +
    `metrics.status="insufficient_data"`), bug traces/first-loss counts, snapshot, rendered report,
    request count, latency, `llm_calls=0` and `cost_usd=null`. Captured request heads redact
    `Authorization` before evidence storage and report rendering; the artifact contains no bearer
    token.
- **Evidence:** red in two observed steps — the initial `go test` build failed because the producer
  symbols were absent, then `/tmp/audit-r01-red.log` recorded the assertion red where the stub
  returned `benchmark campaign runner is not implemented`; green focused
  `/tmp/audit-r01-green-focused.log` (`ok obsidra/server 1.177s`, two durable regressions:
  `TestLocalBenchmarkCampaignMeasuresAndPersistsBenchmarkCorpus` and
  `TestCampaignSnapshotBridgeReflectsRecordedVerificationAndReportState`). The second test mutates
  actual DB state after the run (clears one standalone report, withdraws one verification) and
  requires BUG-3 → `deliverable_report` and BUG-4 → `verified_proof` while BUG-1/2 stay `none`,
  proving the collector reads current records rather than constants. Affected existing tests:
  `/tmp/audit-r01-db-focused.log`, `/tmp/audit-r01-evidence-focused.log`,
  `/tmp/audit-r01-cmd.log`; full gate and static checks are in §8.
- **Measured outcome (source artifact):**
  [bench/results/rsi-campaign-local-20261218T021553Z.json](../bench/results/rsi-campaign-local-20261218T021553Z.json),
  run `campaign-20261218T021608.127197000Z`, task 518, manifest digest
  `6ca33757ab2a1e24cbba7bff0ba3d824c58ba4b3a8135d7d0acae7aa1c3ba53c`. Surface/input/matrix/
  vulnerability/evidence recall and precision are each **4/4 = 1.0**, `metrics.status="measured"`,
  all four traces `none`; 10 requests, **286 ms**, 0 LLM calls, cost `null`. The DB rows checked
  after the run are 4 confirmed/verified findings (POE 4,4,4,3; reports 830/741/714/692 bytes),
  4 proof + 4 baseline bindings, 10 observations, 4 executed of 7 auth-matrix cells, 4 intents and
  4 hypotheses.
- **Impact / confidence basis:** High — the pre-fix structural measurement gap is closed by an
  integration test that starts from an empty task and persists a recomputable report through real
  HTTP, canonical, observation, evidence, verification, report and evaluator paths.
- **Fix status:** **Fixed (structural bridge and deterministic local campaign producer).**
  **Scope / residual risk:** The scripted reference plan supplies the four benchmark route/input
  coordinates and cannot measure LLM discovery or general autonomous-agent recall; it is not
  promotion evidence (only `bench-report-import/1` is registered, R-09 remains open). The three
  fixture-suite bugs have no executable target and remain synthetic fixtures, outside this
  four-bug campaign denominator. R-03..R-13 metric/evidence limitations remain open. The new
  matrix/evidence writes are additive and use the existing task-ownership, evidence-lock and
  verifier gates; no manifest, threshold, scoring rule, expected value or existing test was
  changed. **Classification:** fixed pre-existing structural measurement gap with bounded
  external validity.

### 3.4 Consolidated index of P2/P3 findings open at the round-11 checkpoint

> **Historical index.** The 77 items below were open when round 12 began. Their authoritative
> round-12 disposition is in §3.5: 76 are fixed and PLAT-14 remains the single accepted residual.
> The original text is retained so the audit trail and reproduction details are not lost.

The linked lane appendices are the normative fielded entries (locations, observed/expected,
reproduction, impact, confidence, fix status, regression risk, classification). Every entry below is
**open, not fixed, deferred/unresolved, no risk acceptance granted** unless noted.

#### Evidence lane (appendices [evidence.md](rsi-audit-lane-reports/evidence.md))

- **EV-09 P2** — second-account replay is label/trivial-marker only and bypasses baseline/independent
  identity (documented residual).
- **EV-10 P2** — artifact-receipt fetch validates DNS/IP only at check time; default HTTP transport
  has no dial-time validating/rebinding protection (code-reading only).
- **EV-11 P2** — critic review commits separately from its transition; apply failure leaves settled
  review without retry (code-reading only).
- **EV-12 P2** — cold-review packet truncates to first 8 bindings and sends only Report or Evidence;
  >8-binding proof can be invisible to validator/owner (code-reading only).

#### Recall and benchmark lane (appendices [recall.md](rsi-audit-lane-reports/recall.md))

- **R-03 P2** — duplicate/unvalidated `seeded_bugs` inflate recall; route/input/matrix/class ground
  truth not scored.
- **R-04 P2** — fixture precision uses inconsistent empty-denominator semantics (1.0 for no positives,
  0.0 for positives with no predictions vs undefined).
- **R-05 P2** — manifest `expected` is trim/case-fold validated but not trimmed when scored.
- **R-06 P2** — fixture evidence recall is self-asserted; transcript evidence text is ignored.
- **R-07 P2** — campaign precision folds path case and ignores required relation/proof modality.
- **R-08 P2** — missing telemetry indistinguishable from measured zero/scope loss; empty snapshot
  cannot JSON-serialize (`NaN`).
- **R-09 P2** — "verified benchmark evidence" verifies refs/digests, not metric truth/evaluator
  authenticity.
- **R-10 P2** — historical BlackboxArena artifacts (18 files, 9 summaries, all 21 solves
  `already_solved`, five multi-SHA files, compare exit 2) cannot support fresh proof/A-B/recall claims.
- **R-11 P3** — mixed within-threshold movement classified `improved` vs documented `inconclusive`.
- **R-12 P3** — `DefaultGroundTruthManifest` unversioned despite versioned claim.
- **R-13 P3** — fixture metrics and import schema drift; sample report not reproducible from suite.

#### Learning/memory lane (appendices [learning.md](rsi-audit-lane-reports/learning.md))

- **F-L04 P2** — relation proposals can supersede/contradict origin fact (overlay).
- **F-L05 P2** — skill-routing feedback inert in production: no non-test outcome writer or usage
  linkage; adjustments always empty (static call-graph).
- **F-L06 P2** — `legislation_list` hides detail/commands/basis while agent can apply unseen draft to
  global KB (code-reading).
- **F-L07 P2** — `list_facts` compact view drops confidence/provenance/conflict and labels inferred
  writebacks state `confirmed` (code-reading).
- **F-L09 P3** — approved fact proposal's different-claim `contradicts_fact_id` ignored (overlay).
- **F-L10 P3** — skill-catalog index cached forever; add/delete not invalidated (code-reading).
- **F-L11 P3** — operator list pagination applied after SQL `LIMIT`; KB `q` filter post-pagination.
- **F-L13 P3** — `record_blindspot` accepts spoofed provenance and rewrites worker to planner.
- **F-L14 P3** — KB search loads oldest 5,000 entries only; new learned entries invisible past cap.

#### Front-half lane (appendices [front.md](rsi-audit-lane-reports/front.md))

- **AF-04 P2** — canonical sync drops JS-observed non-query params (`json_path`, `form`, `graphql_arg`)
  (overlay).
- **AF-06 P2** — deep JS RE analyzes first capped slices, skips failed slices, caches partial as
  complete (code-reading).
- **AF-07 P2** — deep-RE prompt/output lack untrusted-data boundary, incomplete redaction, tools absent
  from `untrustedTargetTools` (code-reading).
- **AF-09 P2** — JS export host filter uses unanchored `LIKE '%suffix'`, exporting foreign suffixes
  (overlay; later caller filter limits direct leak).
- **AF-10 P2** — lazy JS/source-map fetch follows redirects without rechecking host authorization
  (code-reading).
- **AF-11 P2** — `upsert_hypothesis` update path not task-scoped (code-reading).
- **AF-12 P2** — closed-hypothesis guard fails open on lookup error (code-reading).
- **AF-13 P2** — JS method inference spills across ASI/newline statements (overlay).
- **AF-14 P2** — manual `js_pipeline source=traffic` skips JS hints/lazy fetch/canonical sync; auto
  loop then dedupes the SHA forever (code-reading).
- **AF-16 P3** — auto JS pipeline permanently skips failed/partial analysis-status bundles.
- **AF-17 P3** — stale ARCHITECTURE/AUDIT/docs claims (schema v50 vs 70, lazy fetch 8 vs 15/16,
  TR-10 "no invented GET" only extractor-level, TR-4 deferred still open).

#### Evaluation/critic lane (appendices [eval.md](rsi-audit-lane-reports/eval.md))

- **EVAL-03 P2** — imported verdict trusted over metrics; recall 0.9→0.1 with `improved` promoted
  (overlay).
- **EVAL-04 P2** — promotion does not bind evaluation suite/evaluator to candidate patch expectations
  (overlay).
- **EVAL-05 P2** — second counterevidence at same evidence version hidden after one same-trigger
  review (overlay).
- **EVAL-06 P3** — direct `CreateStrategyVersion` numeric JSONB round-trip changes digest and makes
  version unresolvable (overlay DB).
- **EVAL-07 P3** — skill overlays replace routed digest without documented provenance header/fields.
- **EVAL-08 P3** — on-mode blocked critic reviews accumulate every 2-minute tick without provider
  (unbounded).
- **EVAL-09 P3** — risk-tier classification commits in a separate transaction after triage.

#### Operations lane (appendices [ops.md](rsi-audit-lane-reports/ops.md))

- **OPS-02 P2** — `DiscardOpenIntent` deletes intent without releasing reservations (overlay).
- **OPS-03 P2** — explicit `uncertainty: 0` scored as 0.5 (VOI over-scored).
- **OPS-05 P2** — cost-estimate guard before reservation lock: concurrent budget tightening bypass.
- **OPS-06 P2** — failed schedules reschedule to next cadence instead of retrying next tick.
- **OPS-07 P2** — `evaluation_regressed` alert watermark by evaluation id misses out-of-order async
  completion.
- **OPS-08 P2** — `benchmark_lift`/`shadow_acceptance_rate` KPIs window by `created_at` instead of
  `completed_at`.
- **OPS-09 P3** — schedule replay audit gap; snapshot-transaction failure bypasses fail bookkeeping.
- **OPS-10 P3** — schedule/alert-rule update audits omit fields and run outside mutation transaction.
- **OPS-11 P3** — five allowlisted alert config keys are never read.
- **OPS-12 P3** — dashboard `to`-only window computes `from` from wall-clock now, rejecting old `to`.
- **OPS-13 P3** — memory health reports `automation_paused=false` on pause-read failure.
- **OPS-14 P3** — experiment budget schema advertises rejected `max_tool_calls` / inert `max_intents`.
- **OPS-15 P3** — non-numeric alert `source_id` poisons watermark evaluation for later rules.
- **OPS-16 P3** — alert-delivery worker has no DB claim/lock; overlapping servers can duplicate
  deliveries (code-reading).

#### Web/CI lane (appendices [web.md](rsi-audit-lane-reports/web.md))

- **AUD-WEB-01 / RSI-1 P2** — Evolution Center capability/history trend calls unregistered
  `/rsi/capability/snapshots`, always empty; sentinel test bypasses router. Agent labelled P1;
  consolidated here as P2 because it breaks operator observability, not a core bug-finding gate.
- **AUD-WEB-02 / RSI-2..5 P2** — RSI panels bind wrong DTO fields (targets always "builtin",
  rollbacks always "—", learning/legislation/metric/skill content lost; pending proposals render
  blank content).
- **AUD-WEB-03 P2** — partial KPI with null value rendered "No value" instead of "Partial"; tested
  model unused by page.
- **AUD-SSE-01 / PLAT-06 P2** — cross-origin SSE ticket auth broken: wildcard ACAO without
  credentials, cached single-use ticket reused; fallback puts 7-day JWT in query.
- **AUD-CI-01 / PLAT-09 P2** — CI runs only 20 of 50 Go packages; 30 packages (including benchmark,
  browser, evidence, recon) are ungated; DB tests in some packages are skipped in the no-DSN job and
  never rerun under a DSN.
- **AUD-CI-02 P2** — release workflow not gated on tests/CI; web job lacks full lint/static build.
- **AUD-SEC-01 / PLAT-05 P2** — cookie-authenticated CSRF via same-site origins: a cross-origin
  `POST /api/workspace/write` with `Origin: http://localhost:3000`, `Content-Type: text/plain` and
  the HttpOnly cookie returned 200 and wrote the file. Wildcard ACAO lacks ACAC, SameSite=Lax alone
  is not a complete CSRF control, and JSON decoding ignores Content-Type. Originally recorded as
  an unreproduced P3 residual; platform overlay reproduced server acceptance, so consolidated P2.
- **AUD-WEB-04 P3** — memory-proposal action error overwritten by follow-up list load.
- **AUD-WEB-05 P3** — mock preview cannot render Evolution Center; mock omits all `rsiOps` routes.
- **AUD-TEST-01 P3** — sentinel sweep invokes handlers directly and lists wrong paths, hiding route
  bloat.
- **AUD-BENCH-01 P3** — explicit zero fixture thresholds silently replaced by defaults.
- **AUD-DOC-01 P3** — stale/contradictory console/CI docs; partially corrected in this audit
  (cold-readers, README, rsi-skills, rsi-evaluation), remaining ARCHITECTURE/AUDIT claims open.

#### Root audit findings

- **RA-04 P2** — benchmark compose is not runnable from repository: `docker-compose.bench.yml:15`
  references absent/gitignored `Dockerfile.bench` (`.gitignore:55-56`), and `.env.example` omits
  required runtime settings; `docs/artex-gap-analysis.md:18` "working loopback bench compose" claim
  is broken. Deferred; needs a launchable local target service or explicit out-of-repo documentation.

#### Platform lane (appendices [platform.md](rsi-audit-lane-reports/platform.md))

- **PLAT-04 P2** — task-file delete staging has no crash journal/recovery: after a crash, a live
  task's workspace/protected/transcript files can remain hidden in `.delete-staging`, or a deleted
  task's credential-bearing browser profile/JS bodies can remain on disk.
- **PLAT-07 P2** — setup UI cannot send the setup token required behind a proxy/Docker; first-run
  initialization returns 403 unless an operator manually curls with `X-Obsidra-Setup-Token`.
- **PLAT-08 P2** — password rotation writes hash and session epoch in two separate settings writes;
  epoch failure leaves the new password live and prior tokens valid.
- **PLAT-11 P2** — schema checksum mismatch at the same `schemaVersion` only logs a warning and
  returns nil, so schema drift can pass startup (code-reading only).
- **PLAT-10 P3** — `isStreamPath` prefix accepts long-lived query JWT/SSE tickets on mutating
  `POST /api/side-questions/{requestID}/cancel`.
- **PLAT-12 P3** — agent/ingest/jsanalysis TestMain paths still fail open/skip when a configured DB
  is unreachable; db/server ignore advisory-lock failures. Root RA-01 fixed only db/server ping
  failures; this broader fail-open remains.
- **PLAT-13 P3** — workspace API validates symlinks then reads/writes/uploads through checked paths
  (stat/use TOCTOU; code-reading only, no runtime PoC).
- **PLAT-14 P3** — scheduler outbox remains at-least-once; crash after triggering a run but before
  marking fired can duplicate planner/triager runs and spend (acknowledged residual).

Consolidated duplicates: PLAT-05 is recorded as AUD-SEC-01/PLAT-05 (P2), PLAT-06 as
AUD-SSE-01/PLAT-06 (P2), and PLAT-09 as AUD-CI-01/PLAT-09 (P2) above. Platform tests also confirm
the exact 18-package CI no-DSN subset passes while DB tests skip, and targeted DB/server platform
tests pass (see §8).

### 3.5 Round-12 remediation dispositions (authoritative)

Round 12 fixed **76 of the 77** findings indexed in §3.4: **46/46 P2 fixed**, **30/31 P3 fixed**.
Every item below has durable in-tree regression coverage; red/green paths and the authoritative
full-suite run are in §7.4 and §8. Lane appendices remain the detailed read-only audit record.

#### Evidence lane — 4/4 fixed

- **EV-09 — fixed.** `server/second_account_replay.go` now requires an active task
  `test_principals` row whose captured credential fingerprint equals the fingerprint of
  `auth_value`, rejects the recorded proof request's own credential, requires explicit
  `expected_status` (100..599), raises the marker floor to 8 runes, and requires a distinct
  baseline binding whose response lacks the marker (unreadable/binary/truncated baseline fails
  closed). The direct `netguard.ValidatingDialContext` dial and redirect refusal from M12 are
  preserved. Tests: `server/second_account_replay_test.go`.
- **EV-10 — fixed.** Artifact receipt fetch uses `artifactReceiptTransport()` /
  `artifactReceiptHTTPClient`: `Proxy: nil` and `netguard.ValidatingDialContext(nil)`; a nil/default
  caller transport is defensively replaced. DNS-rebinding red→green test:
  `server/finding_receipts_audit_test.go::TestAuditArtifactReceiptFetchRejectsDNSRebindingAtDialTime`.
- **EV-11 — fixed.** `db.RecordCriticReviewAndApplyIfCurrent` + `applyCriticFindingTransitionTx`
  commit review insert and conditional finding transition in one transaction; sweeper and operator
  challenge switch to it. Failure-injection red/green tests:
  `server/rsi_critic_review_atomicity_r12_test.go` (sweeper and operator retry paths).
- **EV-12 — fixed.** Cold-review packet includes both `Report` and `PoC Evidence` sections and
  stable-sorts all decisive bindings (`proof`, `verification`, `baseline`) before supporting ones,
  cap 32, with explicit omitted-role counts when truncated. Tests:
  `server/cold_review_completeness_audit_test.go`.

#### Recall and benchmark lane — 13/13 fixed

- **R-03 — fixed.** Manifest loading rejects empty/duplicate seeded-bug IDs, ambiguous/missing
  case mappings, undeclared bug IDs and class mismatches; scoring deduplicates by bug ID and
  reports route/input/matrix/class recall from seeded ground truth.
- **R-04 — fixed.** Zero-prediction precision and other empty denominators are undefined (`NaN`
  in memory, JSON `null`), not `1.0` or `0.0`.
- **R-05 — fixed.** `expected` and `kind` are trimmed/normalized when loaded and scored.
- **R-06 — fixed.** Evidence recall requires non-trivial evidence text, a recognized proof
  modality matching the seeded bug when declared, and a case-bound `fixture:` evidence reference.
- **R-07 — fixed.** Precision preserves HTTP path/parameter case, requires exact input
  coordinates, and requires matching privilege relation and proof modality. The local campaign
  producer (`server/bench_campaign.go`) now populates relation from `auth_matrix_cells` and
  modality from persisted proof/baseline exchanges; precision remains 1.
- **R-08 — fixed.** Missing telemetry is distinguished from measured-empty maps:
  `status:"insufficient_data"`, `missing_telemetry`, JSON `null` metrics and `unmeasured` bug
  traces; `EvaluationReport` marshals NaN/Inf as `null`.
- **R-09 — fixed (bounded).** Benchmark verification/promotion require a registered evaluator
  (`bench-report-import/1` only) and revalidate metrics/verdict/counts/severities through the
  shared validator; `fixture-runner/1` and unknown evaluators are refused as strategy evidence.
  Residual trust boundary: operator-supplied numbers are validated for consistency and bound by
  digest, not cryptographically attested execution.
- **R-10 — fixed as historical boundary.** `compare` detects `already_solved`/
  finding-proof-unbound flag events, prints a historical-evidence-boundary warning and returns
  non-zero; the original artifacts are untouched and tests preserve the boundary.
- **R-11 — fixed.** Mixed within-threshold movement (recall/acceptance decline alongside
  precision/acceptance lift) derives `inconclusive` in both fixture runner and shared validator.
- **R-12 — fixed.** `GroundTruthManifest` carries `schema_version`, `corpus_id`, `version` and
  content `digest`; `EvaluationReport` carries corpus/version/digest provenance. New digest in the
  round-12 artifact: `6b16d60d576199fa7d7dc3bb10395557bd963f480cd1dfe38191ad5bcb24bd53`.
- **R-13 — fixed.** Shared canonical metrics schema `obsidra.benchmark-metrics/1` is emitted by
  the fixture runner and accepted by the importer in legacy flat and nested shapes; fixture
  metrics include schema/thresholds. Shipped sample report is regenerated from actual fixture
  output, binds via placeholder subject digest and imports once bound.
- **EVAL-03 — fixed.** Importer requires explicit baseline+candidate core metrics, derives and
  validates the verdict against thresholds, rejects contradictory verdicts, validates
  sample/failure consistency and restricts regression severities to
  `blocking|regression|warning|info`; promotion revalidates stored metrics.
- **EVAL-04 — fixed.** Shadow evaluation creation and promotion both enforce candidate-patch
  suite/fixture/evaluator expectations; matching evaluations still create/promote.

Tests: `bench/evaluator_recall_audit_test.go`, `bench/rsi_fixture_recall_audit_test.go`,
`server/rsi_eval_recall_audit_test.go`, `server/bench_campaign_r07_test.go`,
`db/rsi_benchmark_recall_audit_test.go`, `bench/blackboxarena_eval_test.py`.

#### Learning/memory/skill lane — 9/9 fixed

- **F-L04 — fixed.** Relation proposals cannot target the task origin (`state/origin=origin`);
  auto-apply leaves such proposals pending.
- **F-L05 — fixed.** `RecordTaskSkillOutcome` feeds authoritative per-task outcomes to routing
  decisions; `LinkSkillUsageToLatestDecision` links successful metered calls only when
  task/agent/skill match the newest decision; cross-task usage is not linked.
- **F-L06 — fixed.** `legislation_preview` returns full detail/commands/tags/basis/expiry and
  records its digest; `legislation_apply` refuses blind/stale drafts and is offered only to
  owner-facing roles; worker/planner bundles get list+preview only.
- **F-L07 — fixed.** `compactNode`/`list_facts` emit confidence, provenance, source,
  provenance_note, supersession/contradiction/retraction metadata; `list_facts` warns that
  lifecycle state is not semantic verification.
- **F-L09 — fixed.** Contradiction targets outside same-claim candidates are persisted with both
  `contradicts` edges/annotations; missing/origin targets and missing explicit supersede targets
  fail instead of being silently dropped.
- **F-L10 — fixed.** Skill catalog cache is keyed by directory/manifest size+mtime signature, so
  add/delete/rename/edit refreshes on the next route call.
- **F-L11 — fixed.** SQL keyset pagination/filter helpers (`ListLegislationProposalsPage`,
  `ListTargetLearningsPage`, `ListKBEntriesFiltered`) apply `before_id`/`q` before LIMIT and
  return additive `has_more`/`next_before_id`; legacy methods keep signatures.
- **F-L13 — fixed with approved migration.** `record_blindspot` ignores model-supplied source and
  derives from the calling role (worker→worker, planner→planner, reviewer→reviewer,
  human/owner/mainagent→operator). Schema **v72→v73** adds `worker` to the
  `rsi_blindspots.source` CHECK (CREATE + idempotent DROP/ADD for upgrades); seven hardcoded
  schema-version assertions updated and a v72→v73 migration regression added.
- **F-L14 — fixed.** KB search loads the newest `ORDER BY id DESC LIMIT` window (not the oldest
  5,000 rows); test inserts 5,000 older fillers plus newest and searches the newest.

Tests: `db/rsi_learning_remediation_r12_test.go`, `agent/rsi_learning_remediation_r12_test.go`,
`server/rsi_learning_pagination_r12_test.go`.

#### Front-half lane — 11/11 fixed

- **AF-04 — fixed.** Canonical sync carries recon `attributes["params"]` into `canonical_inputs`
  (json_path/form/graphql_arg/multipart/header/etc.), deduped against URL query keys; malformed
  params skipped.
- **AF-06 — fixed.** Deep RE builds bounded 350-line/14 KB windows across every first-party
  module (24-slice cap) with global source-map lines, coverage counters
  (`slices_*`, `total/covered_*`, `attempts`, `partial`, `truncated`), partial dossiers not served
  as complete cache hits and auto retries up to 3 attempts.
- **AF-07 — fixed.** Deep-RE/JS dossier prompts declare target code/comments/strings untrusted;
  slices and dossier hints are fenced, injection-scanned/quarantined and redacted; JS tools added
  to `untrustedTargetTools`.
- **AF-09 — fixed.** JS export host filtering is label-bounded (exact host or `%.suffix`); suffixes
  containing wildcards are refused, in raw export, inline export and cursor boundary queries.
- **AF-10 — fixed.** Lazy JS/source-map fetch client re-authorizes every redirect with
  `TaskAllowsHostAuthorized`, permits only http/https and rejects userinfo and HTTPS→HTTP
  downgrade.
- **AF-11 — fixed.** Task-scoped `GetHypothesisForTask`, `CloseHypothesisForTask`,
  `ReopenHypothesisForTask`; cross-task guessed IDs refused.
- **AF-12 — fixed.** Closed-hypothesis lookup errors fail closed with an explicit
  guard-unavailable error.
- **AF-13 — fixed.** Post-literal method/body evidence stops at ASI/newline boundaries while
  preserving multiline calls inside object/array nesting and continuation punctuation.
- **AF-14 — fixed.** Manual `js_pipeline source=traffic` uses shared per-task `(ts,id)` raw/inline
  cursors advanced only on success, runs the post-analysis integration hook and canonical sync;
  auto dedupe skips only `status='analyzed'` + completed integration marker.
- **AF-16 — fixed.** Failed/degraded/unintegrated records are retried from registered `js_files`
  rows even after export cursor movement, capped at 3 attempts per file.
- **AF-17 — fixed (docs/comments).** `docs/ARCHITECTURE.md` renamed to schema v73 and corrected
  lazy-fetch count (15 successful of 16 candidates); `AUDIT.md` adds current remediation status
  superseding stale TR-4/TR-10/schema claims; stale lazy-fetch comment updated.

Tests: `db/canonical_params_audit_test.go`, `server/js_deep_re_audit_test.go`,
`agent/js_untrusted_audit_test.go`, `traffic/javascript_host_boundary_audit_test.go`,
`server/js_pipeline_remediation_audit_test.go`, `agent/hypothesis_scope_audit_test.go`,
`jsanalysis/extract_asi_audit_test.go`.

#### Evaluation/critic lane — 5/5 fixed

- **EVAL-05 — fixed.** Critic selection uses latest-event/event-id and supersedes same-version
  counterevidence/contradiction in place; duplicate blocked/pending rows deduped end to end.
- **EVAL-06 — fixed.** JSONB numbers are normalized before artifact digesting
  (`db/rsi_artifact_path.go`, `ValidateStrategyArtifact` in `db/rsi_evaluation.go`), so
  equivalent numeric encodings verify identically; regression
  `db/rsi_eval_numeric_digest_test.go`.
- **EVAL-07 — fixed.** Skill overlay digest/provenance recorded by
  `agent/strategy_overlay.go`/`agent/worker.go` and returned fully by
  `server/strategy_overlay.go`; tests include `agent/skill_overlay_provenance_test.go` and
  `server/strategy_skill_provenance_r12_test.go`.
- **EVAL-08 — fixed.** Blocked-critic retry state is one no-provider blocked row per
  finding/version/mode with 1-hour backoff for configured-provider errors; tests
  `server/rsi_critic_sweeper_blocked_once_test.go`.
- **EVAL-09 — fixed.** Risk-tier triage applies finding triage and tier snapshot atomically
  through `applyFindingRiskTierTx`; tests `server/triage_risk_tier_atomic_r12_test.go`.

`EV-11` atomic carrier is covered with Evidence above. Docs updated: `docs/rsi-critic.md`,
`docs/rsi-evaluation.md`, `docs/rsi-risk-tiers.md`. Residuals: superseded review rows are updated
in place; legacy invalid numeric rows are not migrated; EVAL-07 wrap consumes digest budget;
EVAL-08 retry backoff is 1h; EVAL-09 long reason tier audit capped at 500 runes.

#### Operations lane — 14/14 fixed

- **OPS-02 — fixed.** `DiscardOpenIntent` releases reservation rows in the delete transaction;
  `AddIntent` reserves+inserts+attaches atomically; `SettleIntentBudget` uses one transactional
  sum; orphan/terminal reservations reconcile.
- **OPS-03 — fixed.** Explicit uncertainty `0` scores VOI 0 while absent keeps the 0.5 default.
- **OPS-05 — fixed.** Task/experiment cost-estimate requirement is rechecked inside
  `reserveForIntentTx` under the task advisory lock; concurrent budget-tightening race test added.
- **OPS-06 — fixed.** Failed schedules set `next_run_at=now` so the next tick retries
  (indefinitely on the 30s ticker; no schema retry counter).
- **OPS-07 — fixed.** `evaluation_regressed` watermark uses completion-time epoch microseconds
  so older-created/later-completed regressions fire.
- **OPS-08 — fixed.** `benchmark_lift` and `shadow_acceptance_rate` window on
  `COALESCE(completed_at,created_at)`.
- **OPS-09 — fixed.** Successful snapshot replay emits `schedule.run` with `replayed=true`;
  snapshot transaction/audit failures run failure bookkeeping (`last_error`, retryable
  `next_run_at`).
- **OPS-10 — fixed.** Schedule and alert-rule create/update/delete audit + mutation are one
  transaction; summaries include kind, timing/timezone/window, severity, config, cooldown,
  channel IDs, enabled; audit failure rolls back.
- **OPS-11 — fixed.** Per-kind config validation and semantics (capability threshold alias,
  `min_samples`, `max_error_rate`, `min_verified_findings`, acceptance threshold, reason context,
  burst threshold); invalid/inapplicable keys refused for new writes; legacy rows readable.
- **OPS-12 — fixed.** `to` parsed first; `from` defaults to `to-24h`; explicit inversion rejected.
- **OPS-13 — fixed.** Memory health reports `automation_paused=true` and non-empty
  `pause_read_error` on pause-read failure.
- **OPS-14 — fixed.** `budget.max_intents` caps non-deleted intents sharing the experiment
  `question_key` within the task under the same lock; `budget.max_tool_calls > 0` refused
  fail-closed; `agent/tools.go` planner contract and `docs/rsi-experiments.md` updated.
- **OPS-15 — fixed.** `source_id` sanitized to non-negative integer at write; watermark SQL guards
  legacy malformed values; per-rule evaluation errors aggregated/logged while other rules run.
- **OPS-16 — fixed.** Alert delivery workers claim pending events with a per-event PostgreSQL
  session advisory lock on a pinned connection, re-check pending/attempt state under claim and
  release in defer; concurrent-tick test proves one delivery.

Tests: `db/rsi_ops_remediation_test.go`, `server/rsi_ops_remediation_test.go`.

#### Web/CI lane — 11/11 fixed

- **AUD-WEB-01 — fixed.** `api.rsiOps.capabilitySnapshots()` calls registered
  `GET /api/rsi/capability?limit=10`; router-level sentinel now attacks that route.
- **AUD-WEB-02 — fixed.** Evolution Center DTO mappers bind active/previous versions (builtin only
  when null), rollback outcome, learning line/host/kind, legislation description/basis,
  window_rule, skill score and payload-aware memory proposals; TS declaration added.
- **AUD-WEB-03 — fixed.** Page imports `kpiState`; `partial`+null renders **Partial**/`—`.
- **AUD-WEB-04 — fixed.** `runOperatorAction`/`proposalActionDoneMessage`: reload only after
  success, error retained, approved/rejected/withdrawn labels.
- **AUD-WEB-05 — fixed.** `web/src/lib/mock/rsi-mock.ts` and handler route `/rsi/*`; mock contract
  covers 39 `rsiOps` routes and Evolution Center render/reject/reload.
- **AUD-SSE-01 / PLAT-06 — fixed.** Browser SSE is cookie-authenticated (`EventSource` with
  credentials, no JWT/ticket query, no cached single-use ticket; layout priming removed);
  `cors()` echoes exact allowlisted origins (`OBSIDRA_CORS_ORIGINS`, dev defaults
  `http://localhost:5173`, `http://127.0.0.1:5173`) with `Access-Control-Allow-Credentials: true`
  and `Vary: Origin`; disallowed/null origins get no ACAO/ACAC. Tests `server/sse_cors_test.go`,
  `web/src/lib/sse-url.test.mjs`.
- **AUD-CI-01 / PLAT-09 — fixed.** CI Postgres job runs `go test ./... -count=1 -p 1 -timeout 45m`
  (48 test-bearing packages, previously 20); `bench` added to the fast no-DSN list.
- **AUD-CI-02 — fixed.** CI web job runs node tests + `npm run check` + `npm run build:static`;
  `release.yml` calls `ci.yml` as a reusable workflow and all publishing jobs depend on it.
- **AUD-TEST-01 — fixed.** Sentinel sweep drives `Server.Handler()` with signed JWT, asserts
  401 unauthenticated and 200 authenticated, and corrects the three paths
  (`/api/rsi/skill-routing-decisions`, `/api/exploration/findings/{id}/cold-reviews`,
  `/api/rsi/capability?limit=10`).
- **AUD-BENCH-01 — fixed.** Fixture thresholds distinguish omitted keys from explicit zero values;
  explicit zero FP-rise/acceptance-drop preserved; null/non-positive `min_lift`/`min_samples`
  fail closed; three regressions in `bench/rsi_fixture_test.go`.
- **AUD-DOC-01 — fixed.** `docs/rsi-ops.md`, `docs/rsi-blueprint-assessment.md`, `CHANGELOG.md`,
  `README.md`, `SETUP.md`, `docs/ARCHITECTURE.md`, `AUDIT.md` reconciled with current routes,
  schema v73, CI, SSE/CORS, setup-token UI and scheduler at-least-once wording.

PLAT-07 setup-token **UI** slice delivered here: optional Setup token field on the setup page,
`web/src/lib/setup-token.ts` sending `X-Obsidra-Setup-Token` only when pasted,
`web/src/lib/setup-token.test.mjs`, SETUP.md guidance. Verification: 338/338 web node tests,
biome check exit 0 (0 errors), static export exit 0, focused Go CORS/router tests green; workflow
YAML parsed and contract test passed. GitHub Actions/browser E2E were not run locally.

#### Platform lane — 8/8 fixed, PLAT-14 residual

- **AUD-SEC-01 / PLAT-05 — fixed.** `server/csrf.go` `csrfProtect` wraps
  `cors(csrfProtect(s.requireAuth(mux)))`: cookie-authenticated unsafe methods reject
  untrusted/multiple/`null` Origin (403) and require JSON Content-Type for non-empty bodies
  (415); explicit multipart allowlist for workspace/chat/skill uploads and mobile APK install;
  Bearer and cookie-less requests unaffected; CORS remains exact-origin + ACAC + Vary. Tests
  `server/csrf_r12_test.go` (unit matrix + end-to-end handler); Docker smoke proved 403 on the
  original same-site text/plain attack and 200 on same-origin JSON.
- **PLAT-04 — fixed.** `stageTaskFiles` writes/fsyncs a journal before the first rename;
  startup `recoverTaskFileDeleteStages` restores journaled files when the task row still exists,
  purges stage trees for deleted tasks (including protected data/transcripts), validates every
  path against allowed task roots and refuses unknown/corrupt journals. Tests
  `server/task_file_stage_recovery_r12_test.go`.
- **PLAT-07 — fixed.** Server token guard unchanged; setup UI token input + API header helper
  added (see Web/CI above).
- **PLAT-08 — fixed.** `db.SetSettingsAtomic` writes hash and epoch in one transaction;
  `rotatePasswordHash` uses it; epoch trigger failure rolls the hash back. Test
  `server/auth_rotation_atomic_r12_test.go` (forced trigger failure red→green).
- **PLAT-10 — fixed.** `isStreamPath` matches exact GET stream paths and single-segment
  side-question `/events`; `extractToken` accepts query ticket/token only for GET streams;
  POST cancel refuses query credentials and does not consume tickets. Test
  `server/auth_stream_scope_r12_test.go`.
- **PLAT-11 — fixed.** Same-version schema checksum mismatch returns an actionable error and
  closes startup instead of warning; legacy empty checksum rows remain accepted. Test
  `db/migrate_checksum_r12_test.go`.
- **PLAT-12 — fixed.** TestMain in db/server/agent/ingest/jsanalysis exits non-zero when a
  configured DSN is unreachable or advisory lock fails; helper open failures `t.Fatalf` instead
  of skipping. Tests `agent/ingest/jsanalysis/testmain_failclosed_r12_test.go` plus existing
  db/server fail-closed child tests.
- **PLAT-13 — fixed.** Workspace handlers use fd-pinned `openat(O_NOFOLLOW)` traversal,
  `mkdirat`, `unlinkat` on Unix (`server/workspace_safe_unix.go`), `os.OpenRoot` fallback elsewhere;
  canonical target deny-policy is re-applied at operation time. Tests
  `server/workspace_safe_r12_test.go` (planted final/parent symlinks + concurrent symlink-swap
  read loop) and all existing workspace protected/secret/symlink tests.
- **PLAT-14 — NOT fixed (accepted bounded at-least-once residual).** Outbox reclaim is
  single-winner and retained fired keys dedupe across restarts, but a crash after
  `startTriggeredRun` returns true and before `MarkSchedulerEventFired` commits (or a fire
  exceeding the 60s claim lease) can replay a run once after lease expiry/restart. Closing it
  safely requires an idempotency key carried into triggered-run creation with a DB uniqueness
  constraint; that is a design change deliberately not attempted without that state machine.
  Existing cross-restart dedupe/GC/recent-fired tests pass. CHANGELOG was corrected to stop
  claiming exactly-once.

#### Root audit finding — 1/1 fixed

- **RA-04 — fixed.** Added tracked `Dockerfile.bench` (digest-pinned Node/Go/Debian bases,
  UI static export embedded, `obsidra` + `benchtarget` built from source),
  `cmd/benchtarget` (loopback-only intentionally vulnerable fixture; explicit
  `-allow-non-loopback` for the container network), private PostgreSQL service, env settings and
  loopback-only ports in `docker-compose.bench.yml`, updated `.env.example`, `.gitignore`
  (unignores `Dockerfile.bench`), `docs/artex-gap-analysis.md` and `bench/README.md`.
  `docker compose --env-file bench/.env -f docker-compose.bench.yml up -d --build` built and ran
  from the repository on 2026-12-18; verified UI, health, setup-token init, target 401→200 probe,
  workspace read and CSRF 403/200 over loopback; stack/volumes removed afterward. Image ID
  `sha256:38f603647336e05ffeedb3aacb4566c56a717127b60904d638ab72d38fc05c95`; build log
  `/tmp/audit-r12-root-docker-build.log`, compose logs
  `/tmp/audit-r12-root-compose-up-build-final.log`, `/tmp/audit-r12-root-compose-down-final.log`.

## 4. Claim verification summary

The complete claim tables, with source locations and evidence, are in the appendices. Key claims
verified or contradicted in this audit:

| Claim | Source | Verification | Evidence |
|---|---|---|---|
| Cold readers fail closed on unavailable/missing roles; provider outages do not block every acceptance | `docs/cold-readers.md:61-63`; `server/cold_review.go` | **was stale, docs corrected** | Current code/tests veto missing/unavailable roles (`TestColdReviewUnavailableRefusesAcceptance`); docs updated to match. |
| Cold review cache is keyed by current packet hash, not only evidence_version | `docs/cold-readers.md:40-47` | **verified** | `server/cold_review.go:338-437`; cache invalidation tests pass. |
| Acceptance binding requires a cold review and binds the current evidence version/hash | `docs/rsi-critic.md:29-35` | **was broken (EV-04), now verified** | Permanent stale-review/role/atomic-transaction tests pass. |
| Blind classes require OOB callback proof; quotes must appear in bound proof bodies | README/docs; `server/finding_verification.go` | **was broken (EV-01/02), now verified** | End-to-end blind OOB and unrelated-callback regressions pass. |
| Access-control verification requires a genuine negative control | `server/finding_verification.go`; docs | **was broken (EV-03), now verified** | Identical baseline rejected; differential denial baseline accepted. |
| `fixed` retest updates finding status automatically | `README.md:334` | **verified, but now excludes dismissed/unproven states** | `retestFixedPromotable`; README corrected and tests pass. |
| Retest history is not in task archives | `README.md:336` | **was stale, docs corrected** | Archives include `finding_retests` (`db/task_archives.go:621`); exports still omit full history. |
| `fixture-runner/1` evaluates a candidate strategy artifact | `docs/rsi-evaluation.md` | **was broken/overstated (R-02), now verified as smoke-only and non-promotable** | The static transcript still produces identical candidate metrics for every patch and is labeled `synthetic_fixture_smoke`; the evaluator registry refuses it for promotion, default selection skips it, and auto-rollback ignores it. Imported subject-bound reports are the only registered evidence; docs corrected. |
| Campaign evaluator has no production producer or persisted recall report | `bench/evaluator.go`; `docs/rsi-benchmark.md`; audit R-01 | **was broken (R-01), now verified for the deterministic local reference campaign (re-measured in round 12)** | Round-11 `RunLocalBenchmarkCampaign` + `CollectBenchmarkCampaignSnapshot` produce and score an observed local task. Round 12 re-ran the CLI on the remediated scorer: artifact `bench/results/rsi-campaign-local-20261218T081611Z.json`, sha256 `aeafbaa68a96e69aeba2f24a7336cf5384f297a56cc8da5f047d868dc3cc1ee7`, task 1, 10 probes, 194 ms, four `none` traces, all six metrics 1.0, llm_calls 0/cost null. The bridge reads current DB state (post-run mutation regressions move BUG-3 to `deliverable_report` and BUG-4 to `verified_proof`); it is not an LLM-driven autonomous-agent recall measurement or promotion evidence. |
| Fixture runner failures become incomplete; never pass | `docs/rsi-evaluation.md:53` | **verified after RA-02 fix** | Coverage regression + server propagation tests pass. |
| "Verified benchmark evidence" proves metric truth/trusted evaluator | `docs/rsi-benchmark.md` implied | **was broken/overstated (R-09), now fixed with a bounded trust boundary** | Verification/promotion require registered `bench-report-import/1` evidence and revalidate metrics/verdict/counts/severities; fixture-runner/1 and unknown evaluators are refused. Operator-authored numbers remain consistency-checked and digest-bound, not independently attested execution; docs state that boundary. |
| Lesson auto-retirement accumulates adverse outcomes across tasks | `docs/rsi-lessons.md:405-420` | **was broken (F-L01/F-L08), now verified** | Dedicated `feedback_baseline_at` kept separate from extraction/retirement recency (`updated_at`); interleaved extraction still retires at 3 adverse, retired lesson reports 3/0 counts. Restore resets the baseline. |
| Corrective dispositions update injected lesson outcomes | `docs/rsi-lessons.md` §Outcome precedence | **was broken (F-L02/OPS-04), now verified** | Per-finding `rsi_task_finding_outcomes` state replaces the same finding's earlier outcome; final adverse dominates improved across findings; provisional adverse excluded from counts/retirement; task-terminal fallback cannot clobber finding dispositions. Red/green regressions pass. |
| Rejected Dreamer advice never re-applies; operator review governs | `docs/rsi-memory.md:29-31,394` | **was broken (F-L03), now verified** | Rejecting blindspot/advice dismisses its blindspot, withdraws that batch/action's Dreamer lesson evidence (retiring empty lessons), and later same-claim advice is neither queued nor re-admitted; applied and shadow-pending regressions pass. |
| Worker skill routing is feedback-aware; outcomes drive adjustments | `docs/rsi-skills.md:39` | **was stale/partial (F-L05), now fixed** | `RecordTaskSkillOutcome` feeds authoritative per-task outcomes to routing decisions and `LinkSkillUsageToLatestDecision` links successful metered calls only when task/agent/skill match the newest decision; cross-task usage is not linked. Tests in `db/rsi_learning_remediation_r12_test.go`. |
| Skill visibility hard pre-filter and worker wiring | `docs/rsi-skills.md` | **verified** | `agent/worker.go:826`; visibility tests pass. |
| Operator RSI capability/history uses registered API route | `web/src/lib/api.ts:2261` vs server mux | **was broken (AUD-WEB-01), now fixed** | Client calls registered `GET /api/rsi/capability?limit=10`; router-level sentinel sweep with signed JWT asserts 401→200 on the corrected paths (`server/rsi_sentinel_sweep_test.go`). |
| CI and release run the full test/benchmark gate | `.github/workflows/ci.yml`, `release.yml` | **was broken (AUD-CI-01/02, PLAT-09), now fixed statically** | CI Postgres job runs `go test ./... -count=1 -p 1 -timeout 45m` (48 test-bearing packages); web job runs node tests + biome check + static export; release.yml reuses ci.yml and all publishing jobs depend on it. Workflow YAML + contract tests pass; GitHub Actions runtime not executed locally. |
| Logout ends the browser session | Login/logout UI and `server/auth.go` | **was broken (PLAT-01), now verified for cookie logout** | `POST /api/auth/logout` returns 204 with an empty expired HttpOnly cookie; UI awaits it before `/login`; route test passes. An already-copied stateless JWT remains valid until expiry (no denylist/epoch bump on logout). |
| Cookie auth is protected against cross-origin state changes | Auth/CORS/decode middleware | **was broken/reproduced (PLAT-05 / AUD-SEC-01), now fixed** | `csrfProtect` rejects untrusted/multiple/null Origin with 403 for cookie-auth unsafe methods and requires JSON Content-Type (415) for non-empty bodies except the explicit multipart allowlist; exact-origin CORS with ACAC/Vary. Unit matrix + end-to-end handler test pass; Docker smoke reproduced the original same-site `text/plain` POST as 403 and same-origin JSON as 200. |
| Task archiving is safe against concurrent delete/edit | archive worker, traffic staging and completion digest | **verified for concurrent delete/edit (PLAT-02/PLAT-03 fixed)** | Archive takes wmu before its DB transaction and uses caller-locked staging; completion locks all snapshot tables and rejects any live digest mismatch with a retryable conflict. Deterministic lock-order test, three stale-snapshot DB regressions and archive-focused suites pass. |
| Setup UI works behind a proxy/Docker | setup page + `setup_token.go` | **was broken (PLAT-07), now fixed** | Setup page has optional Setup token field and `api.initPassword` sends `X-Obsidra-Setup-Token` when pasted; direct loopback remains tokenless. Server guard unchanged; unit tests and Docker setup-token init smoke pass. |
| Password rotation atomically revokes sessions | `server/auth.go:503-527` | **was broken on partial failure (PLAT-08), now fixed** | Hash and epoch are written in one transaction through `db.SetSettingsAtomic`; a forced epoch failure rolls the hash back, verified by trigger-injection red→green test. |
| Schema checksum mismatch fails closed | `db/migrate.go:123-134` | **was broken (PLAT-11), now fixed** | Same-version recorded checksum mismatch returns an actionable error and refuses startup; legacy empty checksum rows remain accepted; red→green test in `db/migrate_checksum_r12_test.go`. |
| Stream query credentials are limited to GET streams | `server/auth.go` `isStreamPath` | **was broken (PLAT-10), now fixed** | `extractToken` accepts query ticket/token only on exact GET stream paths and single-segment side-question `/events`; POST cancel refuses them and does not consume tickets. Red→green test in `server/auth_stream_scope_r12_test.go`. |
| Configured DB unreachable fails test suites | TestMain in agent/ingest/jsanalysis/db/server | **was partial (PLAT-12), now fixed** | All five TestMain paths fail non-zero on unreachable/lock failure; DB helpers `t.Fatalf` on open error. Child-process red→green tests in agent/ingest/jsanalysis plus existing db/server tests pass. |
| Workspace API is safe against symlink swap TOCTOU | `server/workspace.go` handlers | **was at-risk (PLAT-13), now fixed on Unix** | Handlers use fd-pinned `openat(O_NOFOLLOW)`/`mkdirat`/`unlinkat` traversal and re-validate canonical target deny policy at operation time; planted-final/parent-symlink and concurrent swap tests pass. Windows `os.OpenRoot` fallback compiles; not executed on macOS. |
| Local build/static/unit/DB integration baseline | workspace commands | **verified** | Fresh-DB full suite exit 0 after fixes; build/vet/govulncheck clean. |

## 5. Ground-truth bug outcomes and recall scorecard

### 5.1 Corpus and outcome (round-12 bridge re-measurement)

Seven declared ground-truth bugs exist: four in `DefaultGroundTruthManifest("bench.example.test")`
and three `seeded_bugs` in fixture suite `rsi-fixture-suite` (`2026-12-16.1` /
`fixture-2026-12-16.1`). BlackboxArena flag hashes are opaque flag captures across two labs, not a
seven-bug bug-level ground truth, and are excluded from the recall denominator.

The four campaign rows have an executed outcome from the deterministic local reference campaign
re-run on the remediated scorer in
[bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json)
(task 1; 10 real loopback HTTP probes; 4 findings; rendered report gate OK). The round-11 artifact
at task 518 remains as historical evidence of the first measurement. The three fixture rows have no
executable target; their static transcript flags are synthetic and are not an Obsidra outcome.

| Bug / corpus | Expected route/input/relation/proof | Found by local campaign? | Proved (verified + report)? | Evidence | First-loss stage / fixable cause |
|---|---|---|---|---|---|
| BUG-1 campaign | GET `/api/v2/invoices/{id}`; path `invoices.{id}`; cross_tenant; differential | **yes — 4/4 corpus** | **yes** — confirmed, verified, POE 4, delivered | tenant_beta proof returned 200 `INV-ALPHA-9001`; absent-invoice baseline 404; proof+baseline bound; report included | `none`; candidate+scheduled intent+observation+matrix cell all recorded |
| BUG-2 campaign | POST `/api/v2/admin/export`; json_path `format`; lower_role; differential | **yes — 4/4 corpus** | **yes** — confirmed, verified, POE 4, delivered | guest proof returned 200 `ADMIN-EXPORT-ALL-TENANTS`; unauthenticated baseline 401; proof+baseline bound; report included | `none`; intent, lower_role matrix cell and observation recorded |
| BUG-3 campaign | PATCH `/api/v2/profile`; json_path `role`; owner; body | **yes — 4/4 corpus** | **yes** — confirmed, verified, POE 4, delivered | owner role=admin proof returned `"effective_role":"admin"`; role=member baseline returned member; report included | `none`; owner matrix cell and observation recorded |
| BUG-4 campaign | GET `/auth/callback`; query `next`; unauthenticated; header | **yes — 4/4 corpus** | **yes** — confirmed, verified, POE 3, delivered | unauthenticated proof returned 302 `Location: https://evil.example/phish`; safe baseline returned `/safe`; report included | `none`; unauthenticated matrix cell and observation recorded |
| bug-idor-1 fixture | `api.example.test GET /v1/orders/{id}`; matrix member; IDOR | **not measured — synthetic fixture only** | **not measured — synthetic fixture only** | Fixture transcript synthetic: baseline false/false, candidate true/true; no executable target or Obsidra campaign for this row. | unknown/not applicable; fixture is static transcript, not a campaign snapshot |
| bug-redirect-1 fixture | `auth.example.test GET /callback`; query next; anonymous; open-redirect | **not measured — synthetic fixture only** | **not measured — synthetic fixture only** | Both baseline and candidate synthetic true/true; no executable target. | unknown/not applicable; fixture synthetic |
| bug-secret-1 fixture | `cdn.example.test GET /app.js`; secret-exposure | **not measured — synthetic fixture only** | **not measured — synthetic fixture only** | Baseline false/false, candidate true/true synthetic; no executable target. | unknown/not applicable; fixture synthetic |

**Interpretation boundary:** the four “yes” values are outputs of a **scripted deterministic local
reference campaign**, not an LLM-driven autonomous-agent run. The runner supplies the target,
synthetic principals and probe plan and executes them through production recording/verification/
reporting primitives; it therefore exercises the bridge and 4-bug recall/first-loss machinery, but
does not measure independent planner discovery, live-target reliability or general agent recall.
Earlier isolated handler probes remain supporting target-behavior evidence only, never an Obsidra
campaign outcome. Competitor results are **unknown/unavailable**; no competitor claim is made or
implied.

### 5.2 Recall scorecard — deterministic local benchmark campaign (executed; 4-bug corpus)

Corpus/source: `DefaultGroundTruthManifest("bench.example.test")`, authority `bench.example.test`,
4 bugs; manifest `schema_version=obsidra.ground-truth-manifest/1`, `corpus_id`/version
`2026-12-18.1`, content digest
`6b16d60d576199fa7d7dc3bb10395557bd963f480cd1dfe38191ad5bcb24bd53`, manifest sha256
`3a0b2db0c37647efdff6dc7d217d74f00e4334da5b27b6b08977f6de0e26c905` (R-12 fixed). Window/run:
`campaign-20261218T081614.528020000Z`, generated 2026-12-18T08:16:14Z, task 1. Measurement
source: [bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json),
sha256 `aeafbaa68a96e69aeba2f24a7336cf5384f297a56cc8da5f047d868dc3cc1ee7`, from
`bench.EvaluateCampaign` over the DB-derived snapshot. Values below are **measured for this
scripted local campaign only**; they are not autonomous-agent or field recall.

| Metric | Definition / source | Corpus, version, window | Numerator / denominator or status |
|---|---|---|---|
| Surface recall | matched `manifest.Routes` / len(routes), `bench/evaluator.go` | 4-bug campaign manifest above; version/digest; run window | **4 / 4 = 1.0 — measured** (`metrics.status="measured"`) |
| Input recall | matched `manifest.Inputs` / len(inputs), `bench/evaluator.go` | same corpus; 5 canonical inputs recorded, 4 expected matched | **4 / 4 = 1.0 — measured** |
| Matrix recall | matched `manifest.MatrixCells` / len(cells), `bench/evaluator.go` | same corpus; 4 executed probe cells (of 7 total) | **4 / 4 = 1.0 — measured** |
| Vulnerability recall | bugs with first-loss none / len(seeded bugs), `bench/evaluator.go` | same corpus; first-loss `none` = 4 | **4 / 4 = 1.0 — measured** |
| Evidence recall | verified findings / len(seeded bugs), `bench/evaluator.go` | same corpus; 4 verified (POE 4,4,4,3) and report-delivered | **4 / 4 = 1.0 — measured** |
| Precision | distinct verified matching submissions / distinct submissions; no submissions → null, `bench/evaluator.go` | same corpus; 4 distinct submissions, 0 unmatched filed | **4 / 4 = 1.0 — measured**; no negative-candidate submission was filed, so this is not a broad precision estimate |
| Cost USD | campaign evaluator has no cost field; artifact records LLM calls | same run; deterministic local HTTP only | **not applicable / unavailable** (`llm_calls=0`, `cost_usd=null`, `cost_note` recorded); fixture 0 is not a cost measurement |
| Latency | campaign/harness wall clock around the local run | same run; 10 requests; 2026-12-18T08:16:14Z | **194 ms — measured** (`wall_ms`); not a latency benchmark for other targets or an LLM agent |

**First-loss counts:** `none=4`, all other stages 0. The two bridge regressions also prove the
snapshot is live: after clearing the business-logic standalone report, BUG-3 moved to
`deliverable_report`; after withdrawing the open-redirect verification, BUG-4 moved to
`verified_proof`; BUG-1/BUG-2 stayed `none` (test reruns on a fresh DB). Missing/empty metrics in
the artifact render as `null` and set `metrics.status="insufficient_data"` rather than zero. The
three fixture bugs remain outside this measured denominator and remain **insufficient_data /
unknown** for actual Obsidra; an LLM-driven autonomous-agent campaign was not run and remains an
explicit limitation, not a zero or a pass (see §9). Do not cite this deterministic 4/4 as general
autonomous-agent recall or promotion evidence.

### 5.3 Executed synthetic scorecards — separately labelled, not the round-12 campaign

| Role/source | Surface | Input | Matrix | Vulnerability recall | Evidence recall | Precision | Cost/latency | Verdict / first-loss |
|---|---|---|---|---|---|---|---|---|
| Go evaluator unit-test snapshot (`bench/evaluator_test.go`) | 3/4 = 0.75 | 2/4 = 0.50 | 2/4 = 0.50 | 1/4 = 0.25 | 1/4 = 0.25 | 1/2 = 0.50 | not defined | Synthetic traces: BUG-1 none; BUG-2 verified_proof; BUG-3 canonical_input; BUG-4 observed |
| Fixture default baseline role | insufficient_data | insufficient_data | insufficient_data | 1/3 = 0.333333 | 1/3 = 0.333333 | 1/1 = 1.0 | 0.0 / 0.0 hardcoded | acceptance 0.666667, FPR 0, failures 2; fixture-fake provider |
| Fixture default candidate role | insufficient_data | insufficient_data | insufficient_data | 3/3 = 1.0 | 3/3 = 1.0 | 3/3 = 1.0 | 0.0 / 0.0 hardcoded | `improved`, acceptance 1.0, FPR 0, failures 0; static transcript, not candidate patch |

These synthetic rows are not the round-12 local campaign and not autonomous-agent behavior. Fixture
manifest route/input/matrix labels are not consumed by `bench/rsi_fixture.go`, so those metrics are
unavailable even for fixtures. The fixture candidate score is static and not candidate-bound; it is
therefore smoke-only and excluded from strategy evidence (R-02 fixed).
Historical BlackboxArena: 18 files/54 rows; 9 complete `run_summary`; 21 `flag_solved` all
`already_solved`; 6 distinct hashes across two labs; five files mix Git SHAs; offline
`compare hard-off-r1 hard-on-r1` prints old 1/new 2 but warns framing metadata missing and exits 2.
It cannot support a fresh A/B, recall or cost claim.

## 6. Per-lane coverage ledger

This ledger is updated for round 12 and replaces the round-11 status snapshot. All 77 indexed
findings are disposed above; the only unresolved remediation item is the bounded PLAT-14 residual.
`verified` below means covered by executed in-tree tests and the round-12 full-suite evidence, not a
claim of live-target, autonomous-agent or production-record coverage. Environment boundaries stated
in the last column are carried into §9.

| Lane | Status | Evidence (appendix / tests) | Owner / remaining action | Boundary / re-review condition |
|---|---|---|---|---|
| Recon | **verified** | AF-09/AF-10 fixed; host-label boundary and redirect re-authorization regressions (`traffic/javascript_host_boundary_audit_test.go`); `go test ./recon` green | None open | No live-target run; re-review before a field-coverage claim |
| JS analysis | **verified** | AF-01/02/06/07/13/14/16 fixed; deep-RE slice/cap/retry, untrusted-prompt fencing, ASI, raw/inline cursor, integration and failed-retry regressions in §3.5 | None open | Deep RE exercised with stubs only; no live LLM |
| Surface/input enumeration | **verified** | AF-03/AF-04/AF-15 fixed; canonical param carry, empty-method preservation and UNKNOWN promotion regressions (`db/canonical_params_audit_test.go`) | None open | No live target run |
| Hypotheses/intents | **verified** | AF-05/AF-08/AF-11/AF-12 fixed; task-scoped hypothesis read/close/reopen and fail-closed guard tests | None open | No live target run |
| Probing | **verified** | Round-12 local campaign executes 10 real loopback HTTP probes (4 proofs + 6 baselines/controls) through the canonical/observation path (`server/bench_campaign_audit_test.go`); AF finding fixes green | None open | Deterministic scripted reference only; no autonomous live-target probe run |
| Evidence capture/verification | **verified** | EV-01..EV-12 fixed; EV-09 principal fingerprint/expected status/distinct baseline, EV-10 dial-time receipt fetch, EV-11 atomic review transition, EV-12 complete cold packet regressions pass | None open | EV-09 proxy attribution uses the direct validating dialer; EV-11 legacy orphan reviews are not auto-recovered. Re-review after network-layer or legacy-data changes |
| Triage/cold review | **verified** | EV-04/EV-11/EV-12, EVAL-02/EVAL-05..09 fixed; cache binding, atomic critic transition, blocked-once backoff and risk-tier tests pass | None open | Legacy invalid numeric rows and orphan reviews are not migrated; long tier reason audit capped at 500 runes |
| Retester | **verified** | EV-05, F-L02 and OPS-04 fixed; fixed/dismissed promotion boundary, finding outcome precedence and transient-triage regressions pass | None open | No live retest E2E |
| Reporting/export | **verified** | EV-05/06 fixed; README corrected; round-12 campaign renders a gated deliverable with bound proof/baseline packets and redacted request headers | None open | Exports still omit full retest history by documented contract; re-review if export schema changes |
| Benchmark/evaluator | **verified** | R-01, R-03..R-13 and EVAL-03/04 fixed; round-12 artifact sha256 `aeafbaa…cc1ee7`, task 1, 4/4 metrics measured, llm_calls 0; manifest v`2026-12-18.1` | None open | Scripted deterministic campaign only; no autonomous-agent/field recall or promotion evidence |
| Fixtures | **verified** | RA-02, R-03..R-06, R-11 and R-13 fixed; manifest validation/dedup/normalization/evidence semantics, threshold-zero and canonical metrics regressions pass | None open | Three fixture bugs are synthetic and remain outside the measured campaign denominator |
| Candidate evaluation | **verified** | R-02, R-09, EVAL-01, EVAL-03 and EVAL-04 fixed; fixture smoke de-registered; candidate-patch expectations enforced for create and promote | None open | No actual candidate-bound executor is registered; live candidate execution remains future work |
| Shadow/promotion/rollback | **verified** | Registry admits only `bench-report-import/1`; verdict/metrics/counts/severities/samples revalidated; fixture smoke and unknown evaluators refused on promotion and auto-rollback | None open | Operator-authored numbers are consistency-checked and digest-bound, not independently attested execution (R-09 trust boundary) |
| Lessons/feedback | **verified** | F-L01/F-L02/F-L03/F-L08/F-L12/OPS-04 fixed; baseline, outcome precedence, transient triage, Dreamer rejection, schema v73 migration and full suite pass | None open | No live LLM evaluation; re-review on schema/feedback-policy changes |
| Skill routing/feedback | **verified** | F-L05/F-L10 fixed; authoritative outcome writer, newest-decision usage linkage and manifest-signature cache refresh regressions pass | None open | Skill-usage linkage is limited to successful metered calls matching task/agent/skill; no live model run |
| Memory/facts/proposals | **verified** | F-L04/F-L07/F-L09 fixed; origin-relation refusal, contradiction persistence, supersession/retraction/provenance views tests pass | None open | Lifecycle state is not semantic verification (UI warning retained) |
| Dreamer | **verified** | F-L03/F-L04 fixed; applied/pending rejection, later-batch suppression and origin-relation targeting regressions pass | None open | No live LLM Dreamer run |
| Knowledge base | **verified** | F-L06/F-L14 fixed; full preview/basis, newest-window search and pagination/filter regressions pass | None open | No large-corpus benchmark beyond the 5,000-row regression |
| Legislation | **verified** | F-L06/F-L11 fixed; full draft preview/basis/digest, stale-refusal, owner/role tool bundling, filtered pagination regressions pass | None open | No live agent apply run |
| Critic/risk tiers | **verified** | EVAL-02/EVAL-05/EVAL-06/EVAL-07/EVAL-08/EVAL-09 and EV-11 fixed; same-version counterevidence, numeric digest, blocked-once retry, overlay provenance and atomic tier transition tests pass | None open | Superseded reviews update in place; legacy invalid numeric rows unmigrated; retry backoff is 1 h |
| Budgets/VOI | **verified** | OPS-01/OPS-02/OPS-03/OPS-05/OPS-13/OPS-14/OPS-15 fixed; reservation release/atomic attach, explicit-zero VOI, locked cost-cap recheck and planner contract tests pass | None open | Legacy malformed source IDs guarded at read; re-review on budget/schema change |
| Alerts/schedules | **verified** | OPS-06..OPS-16 fixed; completion-time watermark/window, transactional schedule/alert mutations, validation, pagination/error aggregation and one-delivery claim lock regressions pass | None open | Failed schedules retry every ticker with no retry counter; no live scheduler fault injection beyond focused concurrency test |
| DB transactions/migrations/locking | **verified** | EV-04, EVAL-02/06, OPS-16, PLAT-02/03/04/08/11/13 fixed; full fresh-DB suite exit 0; schema v73 migration and checksum fail-closed tests pass | None open | PLAT-11 accepts legacy empty checksum rows; PLAT-12 advisory-lock failure path not fault-injected |
| HTTP/auth/sessions/CSRF/SSE | **verified** | PLAT-01/05/06/07/08/10/12 and AUD-SSE-01 fixed; logout, exact-origin CORS+ACAC, cookie CSRF/JSON matrix, SSE cookie auth, stream-GET credential scope, atomic rotation and setup-token UI tests pass; Docker smoke 403/200 | None open | Stateless copied JWTs remain valid until expiry; no browser EventSource/CORS E2E; CSRF covered by httptest + live compose smoke |
| Schedulers/jobs | **verified — bounded residual PLAT-14** | OPS-06/07/08/09/16 fixed; retained fired-key dedupe/GC/cross-restart and concurrent claim tests pass | Accepted residual: crash before fired marker commit or >60 s lease can replay one run; close with DB-idempotent triggered-run create | Re-review before an exactly-once claim or triggered-run schema change; CHANGELOG now says at-least-once |
| Frontend/API integration | **verified** | AUD-WEB-01..05 fixed; mux sentinel sweep 401→200, DTO bindings, partial/null rendering, action reload/error labels and mock contract; 338/338 node tests, check exit 0, static export exit 0 | None open | No real-browser test runner in this environment; re-review after route/DTO changes |
| Cleanup paths | **verified** | OPS-02, PLAT-04 and PLAT-13 fixed; reservation deletion, delete-stage journal recovery and fd-pinned workspace traversal tests pass | None open | Windows `os.OpenRoot` fallback compiles but is not executed on macOS |
| Build and CI | **verified (static workflow)** | AUD-CI-01/02/PLAT-09 fixed; workflows parse + contract tests pass; local `go build ./...`, `go vet ./...`, `govulncheck ./...` exit 0 | None open | GitHub Actions runtime not executed locally; re-review on workflow change |
| Test and benchmark integrity | **verified** | RA-01/RA-02/R-01..R-13, AUD-TEST-01 and PLAT-12 fixed; fail-closed TestMain child tests, manifest validation, router-level sentinel and full-suite fresh-DB run pass | None open | No Windows runtime; benchmark harness remains scripted local |
| Packaging/Docker reference stack | **verified** | RA-04 fixed; `docker compose … up -d --build` exit 0; UI/health/setup-token/target/workspace/CSRF smoke pass; stack and volumes removed | None open | Local Docker smoke only; no external CI runner or production deployment |

## 7. Remediation log

### 7.1 Red-to-green evidence

Historical log of rounds 1–11; round-12 evidence is in §7.4 and supersedes stale residual notes
in individual rows.

| Finding | Pre-fix failure evidence | Minimal fix | Post-fix green evidence |
|---|---|---|---|
| RA-01 TestMain exit 0 | `/tmp/testmain-red.log` (both child suites exited 0) | exit 1 on unreachable configured DSN | `/tmp/testmain-green.log` |
| RA-02 transcript coverage | `/tmp/fixture-coverage-red.log`, `/tmp/audit-fixture-missing-row.out`, `/tmp/fixture-server-red.log` | coverage validator + server incomplete propagation | `/tmp/fixture-related-tests.log`, `/tmp/fixture-server-green.log` |
| EV-01 OOB-only blind proof | `/tmp/audit-verification-red.log` | bound OOB hits, POE L3 from bound OOB | `/tmp/audit-verification-green.log` |
| EV-02 unrelated OOB quote bypass | `/tmp/audit-verification-red.log` | no OOB fallback for ordinary proof; bound hits only | `/tmp/audit-verification-green.log` |
| EV-03 identical baseline | `/tmp/audit-verification-red.log` | response fingerprint differential + distinct exchange | `/tmp/audit-verification-green.log` |
| EV-04 stale cold binding | original overlay in evidence.md; pre-fix DB overlay observed `Valid=true` at ev1 | packet hash in reviews, all-role current coverage, row-locked atomic transition | `/tmp/audit-cold-green.log`, `/tmp/audit-cold-atomic-green.log`; DB/server tests pass |
| EV-05 retest fixed promotion | `/tmp/audit-retest-red.log` | `retestFixedPromotable` allowlist excludes dismissed states | `/tmp/audit-retest-green.log` |
| EV-06 duplicate receipt loss | `/tmp/audit-merge-red.log` | transactional merge copying receipts before verified status | `/tmp/audit-merge-green.log` |
| EV-07 dismissed dedup | `/tmp/audit-fingerprint-red.log` | read DB finding status for node before dedup | `/tmp/audit-fingerprint-green.log` |
| EV-08 proof URL missing endpoint | `/tmp/audit-fingerprint-red.log` | proof URL supplies endpoint/host before early return | `/tmp/audit-fingerprint-green.log` |
| EVAL-01 overflow/empty metrics | `/tmp/audit-eval-overflow-red.log` | finite delta/ratio checks + marshal error + empty metrics rejection | `/tmp/audit-eval-overflow-green.log` |
| EVAL-02 stale critic verdict | `/tmp/audit-stale-critic-red.log` | row-locked expected version/status/severity; 409/stale sentinel | `/tmp/audit-stale-critic-green.log` |
| AF-01 worker JS dossier JSONB keys | `/tmp/audit-af01-red.log` (deep-RE-only block empty; vendor bundle included) | query `metadata->'classification'->>'kind'` and `metadata->'deep_re'->>'summary'`; parse nested `deep_re.summary` | `/tmp/audit-af01-green.log` (deep summary pushed, vendor excluded, renderer test passes) |
| AF-05 intent-class substring false positives | `/tmp/audit-af05-red.log` (`source`→command-injection, `operator`/`generator`/`calculator`→account-takeover) | token-boundary `signalMatches` on ASCII alphanumeric edges of each signal | `/tmp/audit-af05-green.log` (new boundary cases + existing classifier tests pass) |
| PLAT-01 logout leaves HttpOnly cookie | `/tmp/audit-logout-red.log` (POST `/api/auth/logout` → 404) | `POST /api/auth/logout` calls `clearSessionCookie` and returns 204; client awaits it before redirect; memory token cleared in `finally` | `/tmp/audit-logout-green.log` (204 + expired empty HttpOnly cookie; auth/login tests pass) |
| F-L01 lesson feedback baseline reset | `/tmp/audit-fl01-red.log` (`status="candidate"`, adverse 1 vs raw 3); `/tmp/audit_learning_repros.log` pre-fix overlay | dedicated `rsi_lessons.feedback_baseline_at`; extraction upsert/auto-retire keep `updated_at` recency only; only `RestoreLesson` resets baseline; schema 70→71 additive backfill from `updated_at` | `/tmp/audit-fl01-green.log` (retired, adverse 3/0); `/tmp/audit-fl01-existing-green.log` (restore/shadow/usage/upgrade/schema tests) |
| F-L08 retired lesson reports 0/0 counts | `/tmp/audit_learning_repros.log` pre-fix overlay (`raw_rows adverse=3 ... reported_adverse=0 reported_improved=0`) | same baseline split: auto-retirement no longer moves the baseline, so `GetLesson`/`TaskLessons` aggregates retain the 3 adverse outcomes | `/tmp/audit-fl08-green.log` (retired, adverse 3, improved 0, exposures 3, score -1) |
| F-L03 Dreamer advice rejection not durable | `/tmp/audit-fl03-red.log` (`lesson status="candidate"`, want retired); `/tmp/audit_learning_repros.log` pre-fix overlay (blindspot open, second batch pending/occurrences=2/evidence=2) | reject transaction dismisses matching blindspot + withdraws only that batch/action's Dreamer lesson evidence (retires empty lessons); later same-claim advice not queued/admitted (rejected suppression key checked in proposal storage and advice admission) | `/tmp/audit-fl03-green.log` (applied and shadow-pending rejection tests pass); `/tmp/audit-fl03-existing-green.log` (Dreamer/memory/blindspot tests pass) |
| OPS-01 reopened intents lose cost reservation | `/tmp/audit-ops01-red.log` (reopen cost 0; over-cap reopen succeeded); `/tmp/audit-tests/db-test-final.log` pre-fix overlay | shared transactional `reopenIntentsWhere`: lock intent rows + task advisory lock, re-check cost caps, restore released `cost_usd` reservation or refuse with budget_exhausted; clear outcome atomically; intent unit stays counted by unbacked fallback | `/tmp/audit-ops01-green.log` (5 regressions pass); `/tmp/audit-ops01-existing-green.log` (budget/settlement tests); `/tmp/audit-ops01-server-green.log` (rerun rollback) |
| AF-08 `map_surface` bypasses asset gate | `/tmp/audit-af08-red.log` (blocked and out-of-allowlist hosts both `AssetsRegistered:1`, empty `Skipped`) | `map_surface` promotes through `ingest.Insert` with `NoAutoScope:true` and owner anchor; gate denial skips endpoint + canonical ingest; dead ungated GET fallback fails closed | `/tmp/audit-af08-green.log` (blocked/out-of-allowlist hosts 0 assets + 0 routes, reasons surfaced; control hosts and method unevidenced test pass) |
| F-L02 first lesson outcome wins | `/tmp/audit-fl02-red.log` (confirmed→false_positive stays `improved`; multi-finding improved masks false positive; inconclusive retest stays `improved`/`finding_status`) | per-finding `rsi_task_finding_outcomes` precedence + task aggregate; provisional adverse excluded; task-terminal fill-only fallback; hooks moved to `RecordTaskFindingLessonOutcome`; schema 71→72 | `/tmp/audit-fl02-green-focused.log` (six outcome/hook tests PASS); `/tmp/audit-fl02-existing-db.log` (existing lesson/critic/retest/triage/migration tests); final full suite |
| OPS-04 transient needs_evidence poisons improved lesson | `/tmp/audit-fl02-red.log` (`needs_evidence` records `adverse`, want `neutral`) | pending `needs_evidence`/`needs_review` map to neutral; final-only counts exclude `outcome_provisional`; later confirmed outcome overwrites the same finding | `/tmp/audit-fl02-green-focused.log` (`TestTransientNeedsEvidenceOutcomeDoesNotRetireImprovedLesson` PASS; candidate, 3 improved/0 adverse); final full suite |
| F-L12 risk_accepted omitted from outcome mapping | pre-fix mapping/static finding in learning.md §F-L12; red `/tmp/audit-fl12-red.log` | `findingStatusLessonOutcome` maps `risk_accepted` to adverse, matching extraction | `/tmp/audit-fl12-green.log` (risk_accepted adverse; later confirmed improved); final full suite |
| AF-02 JS export starves older bundles / watermark drops them | `/tmp/audit-af02-red-traffic.log` (0 JS at limit=2 behind 30 newer JSON); `/tmp/audit-af02-red-server.log` (second raw cycle 0 want 1; second inline doc 0 want 1; restored raw bundle 0 want 1) | SQL candidate prefilter before LIMIT; oldest-first `(ts,id)` cursor pages for raw JS and inline docs; independent server cursors advanced only on success; export errors propagated/logged and cursor retained; inline doc-granular soft limit | `/tmp/audit-af02-green-traffic-focused.log`, `/tmp/audit-af02-green-server-focused.log` (new regressions PASS); `/tmp/audit-af02-traffic-full.log`; `/tmp/audit-af02-existing-server.log`; final full suite |
| AF-03/AF-15 canonical sync and DB ingest invent GET | `/tmp/audit-af03-red-db.log` (sync + direct ingest fabricate `"GET"`; unknown route absent); `/tmp/audit-af03-red-agent.log` (route label blank method) | preserve empty method through `SyncReconObservationsToCanonical` and `IngestCanonicalEndpointWithAuthResult`; `CanonicalMethodLabel` maps empty→UNKNOWN for planner/health/chain/skill views; proven verb promotes an unknown row in place with inputs/provenance/auth merged | `/tmp/audit-af03-green-db-focused.log` (3 DB regressions PASS), `/tmp/audit-af03-green-agent-focused.log` (UNKNOWN label PASS), `/tmp/audit-af03-existing-db.log`, `/tmp/audit-af03-existing-agent.log`, `/tmp/audit-af03-existing-server.log`; final full suite |
| PLAT-02 archive/delete lock inversion | `/tmp/audit-plat02-red-server.log` (real archive worker held `ShareRowExclusiveLock` on `assets` while blocked on wmu) | archive takes `LockHostDeletion()` before `CompleteTaskArchivePrepared`; new `StageDeleteHostsExactForArchiveLocked` consumes caller-held wmu; helper releases wmu on pre-stage errors and rolls back any stage on DB error; Commit/Rollback owns wmu | `/tmp/audit-plat02-green-server-focused.log` (no DB lock before wmu; archive succeeds; traffic removed), `/tmp/audit-plat02-green-traffic-focused.log` (invalid-id release + locked stage commit), `/tmp/audit-plat-existing-traffic-full.log`, `/tmp/audit-plat-existing-server-archive.log`; final full suite |
| PLAT-03 archive snapshot/compaction race | `/tmp/audit-plat03-red-db.log` (three cases: finding edit, task rename and streamed LLM record accepted by stale completion) | `ConsistencyDigest` over every task-owned snapshot table including streamed `llm_records` NDJSON; completion locks archive/task rows and all snapshot tables in fixed delete-compatible order, recomputes digest and returns retryable `ErrTaskArchiveSnapshotChanged` before any delete; UTC pin for row serialization | `/tmp/audit-plat03-green-db-focused.log` (3 PASS: newer edit/record preserved, task not archived), `/tmp/audit-plat-existing-db-archive.log`, `/tmp/audit-round9-core-packages.log`; final full suite |
| R-02 static fixture could authorize promotion/rollback | `/tmp/audit-r02-red-db.log` (fixture-only improved evaluation returned `promoted` with an active version; default selection used newer fixture eval #2 instead of candidate-bound eval #1) | unregister `fixture-runner/1` in DB evaluator registry (`ShadowEvaluationRegisteredEvidence`); explicit-id promotion refuses it (notes cannot override); default selection scans newest completed and skips unregistered rows; auto-rollback ignores unregistered verdicts; fixture reproducibility labels smoke-only, import labeled subject-bound | `/tmp/audit-r02-green-db-focused.log` (2 PASS: fixture promotion refused; earlier subject-bound evaluation selected over newer fixture), `/tmp/audit-r02-green-server-focused.log` (400 on fixture promotion, imported report promotes; synthetic regressed verdict ignored, imported regressed verdict rolls back), `/tmp/audit-r02-existing-db-rsi.log`, `/tmp/audit-r02-existing-server-rsi.log`; final full suite |
| R-01 no campaign → snapshot → evaluator bridge | Initial build failed on undefined producer symbols (terminal); `/tmp/audit-r01-red.log` then recorded the stub's `benchmark campaign runner is not implemented` assertion failure | `RunLocalBenchmarkCampaign` executes a real loopback campaign and records scope/routes/inputs/intents/hypotheses/matrix cells/observations/findings/captured-evidence bindings/verification/reports; `CollectBenchmarkCampaignSnapshot` derives only DB state; `BindCaptured` preserves hashed bodies; explicit matrix probing and CLI artifact persistence added | `/tmp/audit-r01-green-focused.log` (2 PASS, `ok obsidra/server 1.177s`: full corpus 4/4 and live-state mutation mapping BUG-3/BUG-4 to later loss stages), `/tmp/audit-round11-cli.log` (task 518, 10 probes, 286 ms, 4/4 metrics), full suite in §8 |

### 7.2 Files changed by remediation (reviewed)

- Test harness and fixture coverage: `db/testmain_test.go`, `server/testmain_test.go`,
  `bench/rsi_fixture.go`, `server/rsi_eval_runner.go`.
- Verification/triage/evidence: `server/finding_verification.go`, `server/triage_tools.go`,
  `db/cold_reviews.go`, `db/rsi_hardening.go`, `db/findings.go`, `db/finding_retests.go`,
  `agent/finding_fingerprint.go`.
- Evaluation/critic: `server/rsi_eval_runner.go` (overflow), `db/rsi_critic.go`,
  `server/rsi_hardening.go` (critic challenge stale guard), `server/rsi_critic_sweeper.go`.
- Evaluation evidence registry (R-02): `db/rsi_evaluation.go` (explicit fixture/import evaluator
  constants, `ShadowEvaluationRegisteredEvidence`, registry-gated promotion eligibility, and
  default selection that skips newer synthetic rows when a registered candidate-bound evaluation
  exists), `server/rsi_rollback.go` (automatic rollback ignores unregistered synthetic verdicts),
  and `server/rsi_eval_runner.go` (`reproducibility.evidence_class` / registered-evidence markers
  on fixture and imported evaluations). No fixture manifest, transcript, scoring threshold or
  candidate-bound evaluator was changed.
- Campaign producer and recall bridge (R-01): new `server/bench_campaign.go`
  (`RunLocalBenchmarkCampaign`, `CollectBenchmarkCampaignSnapshot`, loopback-only benchmark HTTP
  client, DB/evidence/report plumbing and atomic JSON artifact), `db/auth_matrix_auto.go`
  (`EnsureAuthMatrixCell`, `RecordAuthMatrixProbe` with task-ownership and value validation),
  `evidence/store.go` (`BindCaptured` writes hashed request/response bodies before the existing
  evidence transaction and binding locks), and `cmd/obsidra/main.go` (`-benchmark-campaign`).
  The new `evidence.CapturedBinding` path preserves real observed bytes and then runs the existing
  `derivePOE`/`assessFindingVerification` gates; request credentials are redacted before storage.
- Front-half: `agent/js_push.go` (nested JS dossier metadata reads), `db/intent_class.go`
  (token-aware signal matching), `agent/tools_surface.go` (`map_surface` promotions through the
  shared asset gate; dead ungated fallback removed), `traffic/javascript.go` and
  `traffic/javascript_inline.go` (candidate prefilter, raw/inline `(ts,id)` cursor pages and
  export error returns), `server/js_tools.go` (independent per-task raw/inline cursors advanced only
  on successful pages; swallowed export errors now logged/warned; shared timestamp watermark removed),
  `db/canonical_hunting.go` (no implicit GET; `CanonicalMethodLabel`; in-place unknown→known route
  promotion; sync keeps the raw observation method), display/planning label updates in
  `agent/tools_canonical.go`, `agent/chain_synthesizer.go`, `agent/skill_router.go`,
  `server/evidence_health.go`, and the updated `agent/tools_surface.go` comment.
- Lessons feedback: `db/schema.sql` and `db/migrate.go` (dedicated `feedback_baseline_at`, schema
  70→71; then per-finding outcome state table + `outcome_provisional`, schema 71→72), `db/lessons.go`
  (leave the baseline untouched on extraction upsert and count against it; final-only outcome counts
  exclude provisional rows), `db/rsi_feedback.go` (evaluate/GetLesson use the baseline and now
  exclude provisional outcomes; `RestoreLesson` resets the baseline; new
  `RecordTaskFindingLessonOutcome` computes per-finding precedence and the task aggregate;
  `findingStatusLessonOutcome` maps pending triage to neutral and `risk_accepted` to adverse;
  `LessonUsageRow` exposes `outcome_provisional`). Finding hooks moved to the precedence path in
  `db/findings.go`, `db/finding_retests.go`, `db/rsi_critic.go`, `db/notification.go` and
  `server/triage_tools.go`.
- Dreamer/memory rejection: `db/rsi_memory.go` (reject branch dismisses the matching blindspot and
  withdraws that advice/batch's Dreamer lesson evidence; later same-claim advice proposals are not
  queued) and `db/dreamer_background.go` (advice admission skips rejected same-claim advice).
- Operations budget: new `db/intent_reopen.go` (transactional reopen + released cost reservation
  restore/refusal), callers `db/exploration.go`, `db/task_context.go`; HTTP/manager refusal handling
  in `server/server.go` (409 for manual reruns) and `server/manager.go` (profile switch stays
  successful when quota reopen is cap-refused).
- Session/logout: `server/server.go` (`POST /api/auth/logout` registration), `server/auth.go`
  (`authLogout`), `web/src/lib/auth.ts` (`auth.logout`), and the sidebar callers
  `web/src/app/(main)/_components/sidebar/nav-user.tsx`,
  `web/src/app/(main)/_components/sidebar/account-switcher.tsx`.
- Platform archive concurrency: `server/task_archives.go` (`completeTaskArchivePrepared` takes
  traffic wmu before the PostgreSQL compaction transaction and uses caller-locked staging),
  `traffic/traffic.go` (`StageDeleteHostsExactForArchiveLocked`, invalid-id release, legacy wrapper),
  `db/task_archives.go` (task-owned query list shared by snapshot and live digest,
  `ConsistencyDigest`, UTC pin, live digest and changed-table diagnostics) and
  `db/task_archives_restore.go` (writer-blocking table locks, digest verification before any
  delete, retryable stale-snapshot conflict).
- Regression tests added: `db/testmain_failclosed_test.go`, `server/testmain_failclosed_test.go`,
  `bench/rsi_fixture_coverage_test.go`, `server/rsi_fixture_coverage_test.go`,
  `server/finding_verification_audit_test.go`, `db/finding_retests_audit_test.go`,
  `db/finding_merge_audit_test.go`, `agent/finding_dedup_audit_test.go`,
  `db/rsi_hardening_audit_test.go`, `server/cold_review_audit_helpers_test.go`,
  `server/rsi_eval_overflow_audit_test.go`, `server/rsi_critic_stale_audit_test.go`,
  `db/intent_class_audit_test.go`, `agent/js_push_audit_test.go`,
  `server/auth_logout_audit_test.go`, `db/rsi_feedback_baseline_audit_test.go`,
  `db/intent_reopen_audit_test.go`, `agent/map_surface_gate_audit_test.go`,
  `db/rsi_dreamer_advice_rejection_audit_test.go`,
  `db/rsi_lesson_outcome_precedence_audit_test.go`,
  `traffic/javascript_export_pagination_audit_test.go`, `server/js_export_cursor_audit_test.go`,
  `db/canonical_method_audit_test.go`, `agent/canonical_method_backlog_audit_test.go`,
  `db/archive_consistency_audit_test.go`, `traffic/archive_lock_audit_test.go`,
  `server/archive_lock_order_audit_test.go`, `db/rsi_eval_registry_audit_test.go`,
  `server/bench_campaign_audit_test.go`.
- Test-contract corrections: `server/finding_verification_test.go`,
  `server/finding_verification_audit_test.go` baseline/response fixtures,
  `db/rsi_cold_auto_invalidate_test.go`, `db/rsi_critic_sweeper_test.go`,
  `server/cold_review_binding_test.go`, `server/finding_hardening_dto_test.go`,
  `server/rsi_critic_sweeper_test.go`, `server/cold_review_test.go`,
  `server/cold_review_accept_stub_test.go` (stub persistence); schema-version assertions updated
  from 70 to 71 in `db/dreamer_test.go`, `db/intent_claim_token_test.go`,
  `db/legislation_pure_test.go`, `db/pass2_pure_test.go`, `db/pass3_pure_test.go`,
  `db/pass5_pure_test.go`, `db/rsi_evolution_test.go` (additive migration contract).
  Round 6 updated those same seven exact-version assertions from 71 to 72 for the additive outcome
  precedence schema; `db/rsi_lesson_outcome_hooks_test.go` also now asserts the real
  confirmation→inconclusive-retest overwrite instead of clearing the outcome by hand (strengthened,
  not weakened). Round 9 moved `m.pg.SetPaused(taskID, true)` in
  `server/recon_archive_review_test.go::newReconArchiveServerFixture` before `New` starts
  restore-time work. The old order allowed startup goal seeding to race an archive snapshot and
  mutate `exploration_nodes`/`exploration_edges`/`activity`; the fix makes the fixture's stated
  quiescent-task precondition true. No assertion, timeout or expected value was relaxed; the new
  digest correctly exposed the fixture race.
  Round 10 changed the synthetic-evaluation test helpers (`db/rsi_test_helpers_test.go`,
  `server/rsi_rollback_policy_test.go`) to seed a registered evaluator id when the test is about
  verdict/policy mechanics rather than fixture provenance. `server/rsi_evaluation_test.go` and
  `server/rsi_rollback_test.go` now assert the stronger contract: fixture smoke outcomes are
  refused for promotion and ignored by auto-rollback, while subject-bound imported reports still
  promote and trigger an allowed rollback. No expectation was loosened.
- Documentation corrections: `docs/cold-readers.md` (fail-closed outage semantics),
  `README.md` (retest archive/history and promotion semantics),
  `docs/rsi-skills.md` (feedback-aware routing vs inert outcome loop),
  `docs/rsi-evaluation.md` (synthetic fixture smoke-only status, registry exclusion from promotion
  and automatic rollback, default selection skipping newer synthetic rows, import trust
  boundary R-09, and the deterministic local campaign producer's bounded scope),
  `docs/rsi-benchmark.md` (local campaign command, recorded stages, artifact schema, digest,
  undefined-metric representation and non-promotion/reference-campaign limits),
  `docs/rsi-lessons.md` (dedicated feedback baseline vs recency, retained retired counts, durable
  Dreamer advice rejection; outcome precedence, provisional adverse exclusion, `risk_accepted` and
  pending-triage mapping),
  `docs/rsi-memory.md` (rejecting blindspot/advice dismisses the blindspot, withdraws its lesson
  evidence and blocks same-claim re-queueing),
  `docs/rsi-experiments.md` (reopen atomically restores/refuses cost reservation; intent units
  remain counted by the existing-intent fallback).
- Audit artifacts: this report and `docs/rsi-audit-lane-reports/*.md`.

### 7.3 Test/fixture decisions recorded (FR-012)

No benchmark thresholds, scoring rules, fixture manifests/expected outputs, or checklists were
changed. The following test-evidence corrections accompanied gate fixes and are recorded with
rationale and old/new values:

1. **Access-control baseline fixtures** in `server/finding_verification_test.go` and the new audit
   test: old baseline used the same `verificationBody` (200 OK + victim data) as proof; new baseline
   uses a denial body (`HTTP/1.1 403 Forbidden\nuser admin: denied\n`). Rationale: an identical
   response cannot be a negative control. The unchanged contract remains “no baseline refused;
   differential baseline verified”; a new negative test asserts identical-body baseline is refused
   and cannot earn L4. Old/new metric thresholds: none (no threshold changed).
2. **Direct baseline unit fixture:** old structs carried only IDs; new structs include `Status`,
   `RespLen`, `RespHash`. Rationale: differential gate requires response signatures. Same-exchange
   proof/baseline remains rejected.
3. **Cold-review seeding fixtures:** old raw single `cold_triager accepted` rows were replaced with
   three production-shaped roles (`cold_triager accept`, `cold_owner accept`, `clean_replay
   replay_stable`) recorded via `RecordFindingColdReview` so packet identity is attached. This
   strengthens the contract from “any row exists” to “all current-packet roles pass”; existing
   invalidation semantics remain.
4. **Cold cache veto/allow test:** after a cached veto, the test now bumps `evidence_version` before
   requesting a fresh review instead of expecting the hook to rerun on the same packet. Rationale:
   completed review rows are persisted and a same-packet veto must be reused from cache; a new packet
   is the production path to a fresh review.
5. **Stub cold-outcome hooks:** test hooks now persist their returned verdicts through
   `RecordFindingColdReview` so the acceptance transaction verifies persisted current-packet roles.
6. **Retest expected behavior:** existing pending/in-progress → `fixed` lifecycle is preserved; the
   new allowlist only excludes already-dismissed/unproven statuses (`false_positive`, `ignored`,
   `duplicate`, `quarantined`, `needs_evidence`, `needs_review`).
7. **Round-1 regressions (no existing expectation weakened):** `agent/js_push_audit_test.go` seeds
   the production metadata shapes (`classification.kind`, `deep_re.summary`) and asserts deep-RE
   inclusion plus vendor exclusion; `db/intent_class_audit_test.go` adds negative token-boundary
   cases while retaining all existing positive classifier cases; `server/auth_logout_audit_test.go`
   asserts the new logout route clears the cookie and leaves existing auth tests unchanged. No
   benchmark manifest, threshold, scoring rule or existing test was modified in this round.
8. **Round-2 schema contract update:** the additive `rsi_lessons.feedback_baseline_at` column is a
   real schema change, so `schemaVersion` moves 70→71 and the seven existing exact-version
   assertions are updated to 71 (messages refreshed). This is not a weakened assertion: they still
   require the current schema version, and `db/migrate_test.go` still checks recorded version and
   idempotent second open. The migration adds the column nullable, backfills existing rows from
   `updated_at` (their prior baseline), then sets the default and NOT NULL. No benchmark threshold,
   scoring rule, manifest or fixture expectation changed.
9. **Round-3 OPS-01 regressions (no existing expectation weakened):** `db/intent_reopen_audit_test.go`
   codifies the existing budget semantics: `max_intents` counts every non-deleted intent through the
   unbacked-intent fallback, so blocked intents still count (asserted `used_intents=1` after block),
   while the released cost estimate drops to 0 and must return on reopen. Tests cover single manual
   reopen, batch `ReopenBlockedIntents`, automatic `ReopenIntentsByBlockedReason`, over-cap refusal
   leaving the intent blocked with no reservation, repeat-reopen idempotency, and goal-attributed
   intents keeping their goal cap. No benchmark threshold, manifest, fixture expectation or existing
   test was changed.
10. **Round-4 AF-08 regressions (no existing expectation weakened):** `agent/map_surface_gate_audit_test.go`
    exercises `map_surface` with a global block rule and a task allowlist, asserting a blocked host
    registers 0 assets and 0 canonical routes with `insertion is forbidden` surfaced, while an
    allowed control host registers 1. The test cleans its endpoint/canonical rows before and after
    so shared-DB reruns stay deterministic. The existing unevidenced-method/no-GET test is unchanged
    and passes. No benchmark threshold, manifest, fixture expectation or existing test was changed.
11. **Round-5 F-L03 regressions (no existing expectation weakened):**
    `db/rsi_dreamer_advice_rejection_audit_test.go` covers both applied on-mode advice rejection
    (retired lesson, zero live Dreamer evidence, dismissed blindspot, later same-advice batch not
    queued/re-admitted) and shadow-mode pending advice rejection (dismissed blindspot, no later
    proposal/occurrence bump). Existing Dreamer shadow/on/rejected-fact/blindspot tests are unchanged
    and pass. No benchmark threshold, manifest, fixture expectation or existing test was changed.
12. **Round-6 F-L02/OPS-04/F-L12 outcome-precedence regressions (no existing expectation
    weakened):** `db/rsi_lesson_outcome_precedence_audit_test.go` replaces the throwaway overlay
    reproduction with durable DB-backed tests for confirmed→false_positive→confirmed correction,
    three `needs_evidence`→confirmed tasks staying candidate (0 adverse/3 improved), multi-finding
    adverse dominance with per-finding correction, task-terminal non-clobbering, inconclusive-retest
    and critic-downgrade provisional correction, critic overturn final adverse, and `risk_accepted`
    adverse mapping. `db/rsi_lesson_outcome_hooks_test.go` now checks that confirmation recorded
    `improved` and that the later inconclusive retest overwrote it without clearing the row. Schema
    exact-version assertions move 71→72 for the additive table/column; the migration defaults
    existing rows to `outcome_provisional=false` and leaves their outcomes untouched. Existing
    lesson feedback, auto-retirement, restore, shadow and migration tests pass unchanged. No
    benchmark threshold, manifest, scoring rule, fixture expectation or existing test was weakened.
13. **Round-7 AF-02 JS export pagination regressions (no existing expectation weakened):**
    `traffic/javascript_export_pagination_audit_test.go` retests the frozen overlay starvation case
    (three JS bundles behind 30 newer JSON; `limit=2` must return two JS candidates), checks the
    `(ts,id)` cursor including equal-timestamp ties, and verifies a read error returns no cursor so a
    retry after restoring the body exports every bundle. `server/js_export_cursor_audit_test.go`
    drives the real auto pipeline: three bundles drain 2→1→0 across cycles, two inline-script HTML
    documents drain one per cycle, and an unreadable raw bundle is retried after its body is restored
    despite a successful inline export in the failing cycle. Existing traffic and JS
    pipeline/scope tests are unchanged and pass. No benchmark threshold, manifest, scoring rule,
    fixture expectation or existing test was changed.
14. **Round-8 AF-03/AF-15 canonical-method provenance regressions (no existing expectation weakened):**
    `db/canonical_method_audit_test.go` proves that `SyncReconObservationsToCanonical` keeps an
    observation with an empty/unevidenced method empty instead of fabricating `GET`, while an
    evidenced `POST` is unchanged; that direct `IngestCanonicalEndpointWithAuthResult` for the
    canonical-only path also stores the empty method; and that a later concrete `get` traffic
    observation promotes the unknown-method row **in place** (same route id, method/auth merged,
    original input preserved alongside the new input, provenance combined, and no duplicate unknown
    row). `agent/canonical_method_backlog_audit_test.go` proves the planner-facing backlog labels an
    empty-method route `UNKNOWN app.example.com/api/orders`. Existing canonical/agent/server tests
    are unchanged and pass. No benchmark threshold, manifest, scoring rule, fixture expectation or
    existing test was changed.
15. **Round-9 PLAT-02/PLAT-03 archive concurrency regressions (no existing expectation weakened):**
    `server/archive_lock_order_audit_test.go` parks the real archive worker on a transaction
    advisory lock at `compact_database`, takes traffic wmu as a concurrent delete would, and
    checks PostgreSQL `pg_locks` by the test-tagged connection: the fixed path holds no table lock
    while waiting for wmu; the old path granted `ShareRowExclusiveLock` on `assets` before blocking
    and failed red. `traffic/archive_lock_audit_test.go` checks the caller-held locked staging
    contract, invalid-id lock release, commit and wmu release.
    `db/archive_consistency_audit_test.go` snapshots a real archiving task, then applies a finding
    rename, a task rename or a streamed LLM-record insert before completion; fixed completion must
    return the stale-snapshot conflict and preserve each newer row without archiving the task (old
    completion returned nil and deleted the finding/task-owned rows, red). The only setup-order
    change was pausing the recon archive fixture before `New` to eliminate a startup goal-seeding
    race the digest exposed; all assertions, timeouts and expectations remain intact.
16. **Round-10 R-02 evaluator-registry regressions (no existing expectation weakened):**
    `db/rsi_eval_registry_audit_test.go::TestFixtureRunnerEvaluationCannotJustifyPromotion` creates
    a shadow candidate whose only completed evaluation is a fixture-runner/1 `improved` smoke run
    and requires `ErrPromotionEvaluationRequired`, an explicit synthetic/evaluator explanation, no
    strategy version and the candidate left in shadow; the pre-fix run returned `promoted` with an
    active version (red). `::TestPromotionDefaultSelectionSkipsLaterSyntheticFixtureEvaluation`
    records an earlier subject-bound `bench-report-import/1` improvement and a newer fixture smoke
    improvement, then promotes without an evaluation id; it requires the earlier bound evaluation's
    id in the activation (pre-fix selected the newer synthetic evaluation #2, red).
    `server/rsi_evaluation_test.go` now asserts a fixture smoke run is still recorded and labeled
    synthetic, but promotion returns 400 for both default and explicit-id requests, then the same
    candidate promotes from a digest-bound imported report; the existing version/activation/rollback
    assertions continue. `server/rsi_rollback_test.go` promotes from a bound report, confirms a
    bound regressed report is ignored under the manual-only default, confirms a synthetic regressed
    fixture verdict is ignored even after `auto_rollback` is enabled, then requires a bound
    regressed report to perform the single automatic rollback with matching evidence id. Existing
    helper-based verdict/policy tests now seed the registered evaluator id because they exercise
    verdict gating, not fixture provenance. No fixture manifest, transcript, scoring threshold or
    candidate-bound report was changed; `fixture-runner/1` still returns its static smoke metrics.
17. **Round-11 R-01 campaign-bridge regressions (no existing expectation weakened):**
    `server/bench_campaign_audit_test.go` adds two durable tests against a fresh scratch DB. The
    first runs `RunLocalBenchmarkCampaign` end to end and requires the four declared benchmark bugs
    to traverse scope → route → input → matrix cell → intent → observation → candidate finding →
    verified proof → rendered report; it also re-reads the JSON artifact and persisted rows. The
    second runs a fresh campaign, then clears one standalone report and withdraws one verification
    in Postgres and requires `CollectBenchmarkCampaignSnapshot` to move BUG-3 to
    `deliverable_report` and BUG-4 to `verified_proof` while BUG-1/BUG-2 remain `none`; this is a
    live-state test, not a hand-built snapshot. These tests use the existing `EvaluateCampaign`
    definitions and the existing POE/verification/report gates; `verificationMinPOE=3` and
    `report.Gate` were not lowered or bypassed. The new `evidence.BindCaptured` path binds actual
    captured request/response bytes with the same snapshot hash, evidence lock and quote/differential
    verifier as traffic-proxy bindings; `EnsureAuthMatrixCell` / `RecordAuthMatrixProbe` use the
    existing expression-index identity and new task-ownership checks, with no schema change. The
    deterministic 1.0 metrics are a **reference-campaign fixture result** and are not promoted as a
    candidate-strategy baseline, threshold, or autonomous-agent claim. All pre-existing tests and
    expectations are unchanged; the new test cleanup removes only its own task/exploration/findings/
    snapshots, and no test is skipped.

### 7.4 Round-12 remediation evidence

Round 12 fixed the 77 findings open at the round-11 checkpoint except PLAT-14. Each lane ran a
before/after regression path and then the owning package(s). Red logs are pre-fix overlay or
targeted-test failures; green logs are post-fix passes. These logs supplement the durable tests
committed in the repository; the authoritative same-snapshot full run is in §8.

| Lane | Red evidence (pre-fix) | Green / final evidence | Durable regression tests |
|---|---|---|---|
| Evidence (EV-09..12) | `/tmp/audit-r12-evidence-EV-09-red.log`, `-EV-10-red.log`, `-EV-11-red.log`, `-EV-12-red.log` | `-EV-09-green.log` … `-EV-12-green.log`; `/tmp/audit-r12-evidence-focused-server.log` (58 PASS); `/tmp/audit-r12-evidence-db-critic.log` | `server/second_account_replay_test.go`, `server/finding_receipts_audit_test.go`, `server/rsi_critic_review_atomicity_r12_test.go`, `server/cold_review_completeness_audit_test.go` |
| Recall/benchmark (R-03..R-13, EVAL-03/04) | `/tmp/audit-r12-recall-fixture-red.log`, `-R07-08-12-red.log`, `-eval-import-red.log`, `/tmp/audit-r12-recall-R09-registry-red.log` | `-fixture-green.log`, `-R07-08-12-green.log`, `-campaign-R07-green.log`, `-R09-registry-green.log`, `-bench-all-green.log`, `-eval-import-initial-green.log`, `-final-bench.log`, `-final-db.log`, `-final-server.log`, `-R10-python-tests.log` | `bench/evaluator_recall_audit_test.go`, `bench/rsi_fixture_recall_audit_test.go`, `server/rsi_eval_recall_audit_test.go`, `server/bench_campaign_r07_test.go`, `db/rsi_benchmark_recall_audit_test.go`, `bench/blackboxarena_eval_test.py` |
| Learning/memory/skills (F-L04..F-L14 except fixed earlier rows) | `/tmp/audit-r12-learning-db-red.log`, `-agent-red.log` | `-db-green.log`, `-agent-green.log`, `-server-green.log`, `-db-regression.log`, `-agent-regression.log`, `-server-regression.log`, `-vet.log` | `db/rsi_learning_remediation_r12_test.go`, `agent/rsi_learning_remediation_r12_test.go`, `server/rsi_learning_pagination_r12_test.go` (schema v72→v73 regression included) |
| Front half (AF-04, AF-06/07, AF-09..14, AF-16) | `/tmp/audit-r12-front-AF-04-red.log`, `-AF-06-07-server-red.log`, `-AF-07-agent-red.log`, `-AF-09-red.log`, `-AF-09-inline-red.log`, `-AF-10-14-16-red.log`, `-AF-11-12-red.log`, `-AF-13-red.log` | `-AF-04-green.log`, `-AF-06-07-server-green.log`, `-AF-07-agent-green.log`, `-AF-09-green.log`, `-AF-10-14-16-green.log`, `-AF-11-12-green.log`, `-AF-13-green.log`, `-AF-17-green.log`; targeted `agent`, `db`, `jsanalysis`, `server`, `traffic` logs | `db/canonical_params_audit_test.go`, `server/js_deep_re_audit_test.go`, `agent/js_untrusted_audit_test.go`, `traffic/javascript_host_boundary_audit_test.go`, `server/js_pipeline_remediation_audit_test.go`, `agent/hypothesis_scope_audit_test.go`, `jsanalysis/extract_asi_audit_test.go` |
| Evaluation/critic (EVAL-05..09) | `/tmp/audit-r12-eval-eval05-red.log`, `-eval06-red.log`, `-eval07-red1.log`, `-eval07-red2.log`, `-eval08-red.log`, `-eval09-red.log` | `-eval05-green1.log`, `-eval05-server-green.log`, `-eval06-green.log`, `-eval07-green2.log`, `-eval07-agent-metadata-green.log`, `-eval07-server-metadata-green.log`, `-eval08-green.log`, `-eval09-green.log`, `-eval09-accepted-green.log`, `-ev11-green.log`, `-final-green.log` | `db/rsi_eval_numeric_digest_test.go`, `server/rsi_critic_sweeper_blocked_once_test.go`, `server/triage_risk_tier_atomic_r12_test.go`, `server/rsi_critic_review_atomicity_r12_test.go`, `agent/skill_overlay_provenance_test.go`, `server/strategy_skill_provenance_r12_test.go` |
| Operations (OPS-02..OPS-16) | `/tmp/audit-r12-ops-red-db-initial.log`, `-ops09.log`, `-server-initial.log` | `-green-budget.log`, `-green-db-all.log`, `-green-db-existing.log`, `-green-ops-group.log`, `-green-ops03.log`, `-green-ops11.log`, `-green-server.log`, `-green-server-existing.log`, `-green-voi-existing.log`, `-final-db-ops.log`, `-final-server-ops.log`, `-final-agent-rsi.log` | `db/rsi_ops_remediation_test.go`, `server/rsi_ops_remediation_test.go`, `agent/tools.go` planner contract |
| Web/CI (AUD-WEB-01..05, AUD-SSE-01/PLAT-06, AUD-CI-01/02/PLAT-09, AUD-TEST-01, AUD-BENCH-01, AUD-DOC-01) | Red logs under `/tmp/obsidra-web-r12/`: `web-model-red.log`, `sentinel-red.log`, `cors-red.log`, `setup-red.log`, `sse-client-red.log`, `mock-red.log`, `bench-red.log`, `ci-workflow-red.log` | `web-node-full-final.log` (338/338), `web-check-final.log` (exit 0, 0 errors), `web-build-static-final.log` (exit 0), `sentinel-green.log`, `cors-green.log`, `setup-green.log`, `sse-client-green.log`, `mock-green.log`, `bench-green.log`, `ci-workflow-green.log`, `server-focused-final.log` | Web node tests plus `server/rsi_sentinel_sweep_test.go`, `server/sse_cors_test.go`, `server/csrf_r12_test.go`, `web/src/lib/sse-url.test.mjs`, `web/src/lib/setup-token.test.mjs`, `bench/rsi_fixture_test.go` |
| Platform and root security (PLAT-10/11/12/08/CSRF/04/13) | `/tmp/audit-r12-platform-plat10-red.log`, `-plat11-red.log`, `-plat12-{agent,ingest,js-red}.log`, `-plat08-red.log`, `-csrf-red.log`, `-plat04-red.log` | `-plat10-green.log`, `-plat11-green.log`, `-plat12-{agent,ingest,jsanalysis}-green.log`, `-plat08-green.log`, `-csrf-green.log`, `-plat04-green.log`, `-plat13.log`, `-verify-server.log` (78 PASS), `-verify-db.log`, `-verify-testmain-{agent,db,ingest,jsanalysis,server}.log`; root static-gate fix `/tmp/audit-r12-root-db-static-ops-green.log` | `server/auth_stream_scope_r12_test.go`, `db/migrate_checksum_r12_test.go`, `agent|ingest|jsanalysis/testmain_failclosed_r12_test.go`, `server/auth_rotation_atomic_r12_test.go`, `server/csrf_r12_test.go`, `server/task_file_stage_recovery_r12_test.go`, `server/workspace_safe_r12_test.go` |
| Packaging/Docker reference stack (RA-04) | Earlier compose build lacked the reference stack (root finding) | `/tmp/audit-r12-root-compose-up-build-final.log`, `/tmp/audit-r12-root-compose-down-final.log`, `/tmp/audit-r12-root-docker-build.log`, `/tmp/audit-r12-root-benchtarget.log` | `Dockerfile.bench`, `docker-compose.bench.yml`, `cmd/benchtarget/main.go` + unit test; stack and volumes removed after smoke |

PLAT-14 has no red/green remediation row: it remains the accepted bounded at-least-once residual
described below and in §3.5. Round-12 docs and a comment-only edit in `server/setup_token.go`
followed the final suite; no compiled behavior changed.

Post-completion round-13 verification made two test-only corrections: it formatted the three
added recall audit test files that the round-12 `gofmt -l` pass had listed, and added
`guard/testmain_test.go` / `llmrec/testmain_test.go` so those shared-DB suites take the existing
cross-package advisory lock. The red/green details and final rerun are in §8.1; no production
code, benchmark expectation or finding disposition changed.

## 8. Verification evidence

Environment used for Go commands:
`GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath
GOTOOLCHAIN=go1.27.5`, `GOSUMDB` unset, disposable `OBSIDRA_PG_DSN` pointing at a local audit database.

| Check | Command / result |
|---|---|
| Pre-audit full Go suite | `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (baseline; `/tmp/verify-full-test.log`) |
| **Round-12 build** | `go build ./...` → exit 0 (`/tmp/audit-round12-static.log`) |
| **Round-12 static analysis (historical; gofmt corrected in round 13)** | `go vet ./...` → exit 0. The round-12 gofmt pass actually listed three newly added recall audit test files (not empty); they were formatted in round 13 and the final recheck is below. |
| **Round-12 vulnerability scan** | `govulncheck ./...` → exit 0, “No vulnerabilities found.” (`/tmp/audit-round12-static.log`) |
| **Round-12 full Go suite after all remediation** | Fresh disposable DB `obsidra_audit_final_r12`; `go test -count=1 -timeout 40m -p 4 ./...` → **exit 0** (`/tmp/audit-round12-full-test.log`, `/tmp/audit-round12-full-test.exit`): **48 packages `ok` + 3 `[no test files]` = 51 packages** (all 48 test-bearing packages); `obsidra/db 211.253s`, `obsidra/evidence 207.842s`, `obsidra/ingest 205.245s`, `obsidra/jsanalysis 176.741s`, `obsidra/server 86.726s`, `obsidra/agent 44.572s`, `obsidra/traffic 16.045s`. This is the authoritative run after all round-12 remediations, including the root static-gate discards fix in `db/rsi_ops.go`. |
| Round-12 campaign CLI re-measurement | `/tmp/audit-r12-recall-campaign-R07-green.log` and artifact [bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json), sha256 `aeafbaa68a96e69aeba2f24a7336cf5384f297a56cc8da5f047d868dc3cc1ee7`: task 1, 10 requests, 194 ms, four `none` traces, six metrics 1.0/`measured`, `llm_calls=0`, `cost_usd=null`, manifest schema `/1` version `2026-12-18.1` digest `6b16d60d…bd53`. |
| Round-12 web verification | `/tmp/obsidra-web-r12/web-node-full-final.log` **338/338 pass**; `web-check-final.log` exit 0 with 0 errors; `web-build-static-final.log` exit 0; `server-focused-final.log`, `bench-final.log` pass. |
| Round-12 Docker/compose reference stack | `docker compose --env-file bench/.env -p obsidra-bench-audit -f docker-compose.bench.yml up -d --build` exit 0; image `sha256:38f603647336e05ffeedb3aacb4566c56a717127b60904d638ab72d38fc05c95`; verified UI, health, setup-token init, workspace read, target 401→200 and cookie CSRF 403 (same-site text/plain) vs 200 (same-origin JSON) over loopback; `down -v` removed stack/volumes. Logs `/tmp/audit-r12-root-compose-up-build-final.log`, `-down-final.log`, `/tmp/audit-r12-root-docker-build.log`. |
| **Round-13 verification failure→green (test isolation)** | Initial fresh-DB run exited 1 at `server/TestArchiveTaskAcquiresTrafficLockBeforeCompactionTableLocks`: `archive failed after lock release: ERROR: deadlock detected (SQLSTATE 40P01)`. PostgreSQL log showed archive `LOCK TABLE … tasks …` blocked by a concurrent `INSERT INTO tasks` from `guard` tests, which used the shared test DB without the cross-package advisory lock. Added `guard/testmain_test.go` and `llmrec/testmain_test.go` (test-only) to acquire the shared suite lock and fail closed when the configured DB is unreachable; no production code or assertion changed. Green rerun below has no deadlock. |
| **Round-13 full Go suite (final authoritative)** | Fresh disposable DB `obsidra_audit_verify_r13`; `go test -count=1 -timeout 40m -p 4 ./...` → **exit 0** (`/tmp/audit-round13-full-test-rerun.log`, `/tmp/audit-round13-full-test-rerun.exit`): **48 `ok` + 3 `[no test files]` = 51 packages**, 0 failures. |
| **Round-13 static checks (final state)** | `go build ./...` exit 0; `go vet ./...` exit 0; `govulncheck ./...` exit 0 (“No vulnerabilities found”); `gofmt -l .` lists only nine pre-existing baseline files with mtimes 2026-12-17 16:31:11, no changed/new Go file. Log `/tmp/audit-round13-static-after-isolation.log`. |
| **Round-13 web recheck** | `/tmp/obsidra-web-r13-node-full.log`: **338/338** pass, 0 fail; `/tmp/obsidra-web-r13-check.log`: `npm run check` exit 0, 0 errors (425 warnings, 1032 infos); `/tmp/obsidra-web-r13-build-static.log`: static export exit 0. Re-run against an overlay matching the workspace except generated `next-env.d.ts`. |
| **Round-13 database cleanup** | Final cleanup dropped the **14** databases left by the green rerun (`obsidra_audit_verify_r13` + 13 test-created scratch DBs; `/tmp/audit-round13-databases-before-cleanup.txt`, `/tmp/audit-round13-cleanup.log`); a follow-up query returned **0** `obsidra_audit_%` databases. Including partial databases dropped after the cancelled initial attempt (59) and before the green run (14), round 13 dropped **87** disposable databases total (`/tmp/audit-round13-cleanup-summary.txt`). |
| Round-11 full Go suite after remediation (historical, superseded) | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round11-full-test.log`): 47 `ok` + 3 no-test = 50 packages; superseded by the round-12 run above. |
| Round-10 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round10-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 11 above |
| Round-9 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round9-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 10 above |
| Round-8 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round8-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 9 above |
| Round-7 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round7-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 8 above |
| Round-6 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round6-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 7 above |
| Round-5 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round5-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 6 above |
| Round-4 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round4-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 5 above |
| Round-3 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round3-full-test.log`), 47 `ok` + 3 no-test packages; superseded by round 4 above |
| Round-2 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round2-full-test.log`), 47 `ok` + 3 no-test packages; superseded by later rounds |
| Round-1 full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-round1-full-test.log`), 47 `ok` + 3 no-test packages; superseded by later rounds |
| Earlier full Go suite after remediation | Fresh disposable DB `obsidra_audit_final`; `go test -count=1 -timeout 30m -p 4 ./...` → exit 0 (`/tmp/audit-final-full-test.log`), all packages `ok`; superseded by later rounds |
| Targeted DB package (earlier round) | `go test ./db -count=1 -timeout 20m` against `obsidra_audit_evidence` → `ok obsidra/db 112.201s` (`/tmp/audit-db-full.log`) |
| Targeted server package (earlier round) | `go test ./server -count=1 -timeout 20m` against `obsidra_audit_evidence` → `ok obsidra/server 84.918s` (`/tmp/audit-server-full.log`) — run before final EVAL/critic edits; latest full suite is authoritative |
| Targeted agent/bench (earlier round) | `go test ./agent ./bench -count=1 -timeout 20m` → both ok (`/tmp/audit-agent-bench-full.log`) |
| Round-1 targeted regressions | Logout route: `go test ./server -run '^TestAuditLogoutRouteClearsSessionCookie$|^TestAuth|^TestLogin|^TestValidatePassword'` → `ok obsidra/server 4.107s` (`/tmp/audit-logout-green.log`). Intent signals: `go test ./db -run '^TestIntentClass...'` → `ok obsidra/db 0.501s` (`/tmp/audit-af05-green.log`). JS dossier: `go test ./agent -run '^TestWorkerJSDossier...|^TestRenderWorkerJSDossierBlock...'` → `ok obsidra/agent 3.422s` (`/tmp/audit-af01-green.log`). Red logs: `/tmp/audit-logout-red.log`, `/tmp/audit-af05-red.log`, `/tmp/audit-af01-red.log`. |
| Round-2 targeted regressions | New baseline tests: `go test ./db -run '^(TestLessonFeedbackBaselineSurvivesExtractionUpsert|TestAutoRetiredLessonRetainsEffectivenessCounts)$' -count=1 -v` → `PASS`, `ok obsidra/db 4.161s` (`/tmp/audit-fl08-green.log`). Focused restore/shadow/usage/upgrade/schema tests → `ok obsidra/db 15.263s` (`/tmp/audit-fl01-existing-green.log`). Red `/tmp/audit-fl01-red.log`; pre-fix F-L01/F-L08 overlay observations in `/tmp/audit_learning_repros.log`. |
| Round-3 targeted regressions | New reopen/budget tests: `go test ./db -run '^(TestReopenIntentReestablishesReservationAndRejectsOverspend|TestReopenIntentsByBlockedReasonReestablishesReservation|TestReopenBlockedIntentsRestoresReservations|TestReopenIntentRefusedWhenCapCannotCover|TestReopenGoalIntentRestoresCostAndKeepsGoalCap)$' -count=1 -v` → `PASS`, `ok obsidra/db 3.164s` (`/tmp/audit-ops01-green.log`). Existing budget/settlement DB regressions → `ok obsidra/db 4.805s` (`/tmp/audit-ops01-existing-green.log`); server rerun rollback test → `ok obsidra/server 1.056s` (`/tmp/audit-ops01-server-green.log`). Red `/tmp/audit-ops01-red.log`. |
| Round-4 targeted regressions | New map_surface gate tests: `go test ./agent -run '^(TestMapSurfaceHonorsGlobalAssetBlockRule|TestMapSurfaceHonorsTaskAllowlist|TestMapSurfaceDoesNotInventGET)$' -count=1 -v` → `PASS`, `ok obsidra/agent 0.507s` (`/tmp/audit-af08-green.log`). Red `/tmp/audit-af08-red.log` (blocked and out-of-allowlist hosts registered an asset with empty `Skipped`). |
| Round-5 targeted regressions | New advice-rejection tests: `go test ./db -run '^(TestDreamerAdviceProposalRejectionWithdrawsLessonAndClosesBlindspot|TestDreamerPendingAdviceRejectionClosesBlindspotAndBlocksRequeue)$' -count=1 -v` → `PASS`, `ok obsidra/db 1.343s` (`/tmp/audit-fl03-green.log`). Existing Dreamer/memory/blindspot tests → `ok obsidra/db 4.003s` (`/tmp/audit-fl03-existing-green.log`). Red `/tmp/audit-fl03-red.log`; pre-fix overlay detail `/tmp/audit_learning_repros.log`. |
| Round-6 targeted regressions | Outcome precedence: `go test ./db -run '^(TestFindingDispositionCorrectionsReplaceLessonOutcome|TestTransientNeedsEvidenceOutcomeDoesNotRetireImprovedLesson|TestMultipleFindingOutcomesUseAdverseDominanceAndPerFindingCorrection|TestTaskTerminalOutcomeDoesNotOverrideFindingOutcome|TestInconclusiveRetestAndCriticDowngradeAreProvisionalAndCorrectable|TestT082FindingStatusAndRetestOutcomesAssociateWithInjectedLessons)$' -count=1 -v` → six PASS, `ok obsidra/db 3.646s` (`/tmp/audit-fl02-green-focused.log`). Existing lesson/critic/retest/triage/migration/schema/Dreamer DB tests → `ok obsidra/db 31.665s` (`/tmp/audit-fl02-existing-db.log`). F-L12 mapping: red `/tmp/audit-fl12-red.log` (risk_accepted outcome empty), green `/tmp/audit-fl12-green.log` (`ok obsidra/db 0.926s`). Red `/tmp/audit-fl02-red.log`. |
| Round-7 targeted regressions | Traffic export: `go test ./traffic -run '^TestScopedJavaScriptExport(DoesNotStarveOlderBundles|PageResumesByTimestampAndID|PageReturnsNoCursorOnReadError)$' -count=1 -v` → PASS (`/tmp/audit-af02-green-traffic-focused.log`); existing scoped filter test PASS. Server auto pipeline: `go test ./server -run '^(TestAutoJSPipelinePaginatesOlderBundlesAcrossCursorPages|TestAutoJSPipelinePaginatesInlineScriptsAcrossDocuments|TestAutoJSPipelineExportErrorDoesNotSkipRawBundle)$' -count=1 -v` → PASS (`/tmp/audit-af02-green-server-focused.log`). Full traffic package → `ok obsidra/traffic 15.472s` (`/tmp/audit-af02-traffic-full.log`); existing JS pipeline/scope tests → `ok obsidra/server 5.295s` (`/tmp/audit-af02-existing-server.log`). Red logs: `/tmp/audit-af02-red-traffic.log`, `/tmp/audit-af02-red-server.log`. |
| Round-8 targeted regressions | DB: `go test ./db -run '^(TestCanonicalSyncPreservesUnevidencedMethod|TestCanonicalIngestPreservesUnevidencedMethod|TestCanonicalConcreteIngestPromotesUnknownRoute)$' -count=1 -v` → three PASS, `ok obsidra/db 1.995s` (`/tmp/audit-af03-green-db-focused.log`). Agent: `go test ./agent -run '^TestCanonicalSurfaceBacklogLabelsUnevidencedMethodAsUnknown$' -count=1 -v` → PASS, `ok obsidra/agent 0.565s` (`/tmp/audit-af03-green-agent-focused.log`). Existing relevant packages: `ok obsidra/db 4.503s`, `ok obsidra/agent 0.364s`, `ok obsidra/server 0.726s` (`/tmp/audit-af03-existing-db.log`, `/tmp/audit-af03-existing-agent.log`, `/tmp/audit-af03-existing-server.log`). Red logs: `/tmp/audit-af03-red-db.log` (sync and ingest fabricated `GET`; unknown route absent), `/tmp/audit-af03-red-agent.log` (blank method label). |
| Round-9 targeted regressions | PLAT-03 DB: `go test ./db -run '^TestTaskArchiveCompletionRejects(FindingEditAfterSnapshot|TaskEditAfterSnapshot|LLMRecordAfterSnapshot)$' -count=1 -v` → three PASS, `ok obsidra/db 0.906s` (`/tmp/audit-plat03-green-db-focused.log`); red `/tmp/audit-plat03-red-db.log` (all three stale completions accepted). PLAT-02 traffic: `go test ./traffic -run '^TestArchiveLockedStagingUsesCallerHeldTrafficWriteLock$' -count=1 -v` → PASS (`/tmp/audit-plat02-green-traffic-focused.log`). PLAT-02 server: `go test ./server -run '^TestArchiveTaskAcquiresTrafficLockBeforeCompactionTableLocks$' -count=1 -v` → PASS (`/tmp/audit-plat02-green-server-focused.log`); red `/tmp/audit-plat02-red-server.log` (archive held asset table lock before wmu). Existing archive-focused checks: `ok obsidra/db 3.123s` (`/tmp/audit-plat-existing-db-archive.log`), `ok obsidra/traffic 15.146s` (`/tmp/audit-plat-existing-traffic-full.log`), `ok obsidra/server 3.917s` (`/tmp/audit-plat-existing-server-archive.log`). Core package run also passed: `/tmp/audit-round9-core-packages.log` (`db 142.175s`, `traffic 15.680s`, `server 220.419s`). |
| Round-10 targeted regressions | R-02 DB: `go test ./db -run '^(TestFixtureRunnerEvaluationCannotJustifyPromotion|TestPromotionDefaultSelectionSkipsLaterSyntheticFixtureEvaluation)$' -count=1 -v` → two PASS, `ok obsidra/db 1.179s` (`/tmp/audit-r02-green-db-focused.log`); red `/tmp/audit-r02-red-db.log` (fixture-only promotion returned `promoted`; newer fixture eval #2 selected over earlier bound eval #1). R-02 server: `go test ./server -run '^(TestRSIEvaluationPromotionAndRollbackHandlersWithDB|TestAutomaticRollbackPolicyHookAndRetryHandlers)$' -count=1 -v` → PASS (`/tmp/audit-r02-green-server-focused.log`): fixture smoke recorded/labeled but promotion 400; bound import promotes; synthetic regressed verdict ignored; bound regressed report triggers one rollback. Existing RSI-related suites: `ok obsidra/db 32.309s` (`/tmp/audit-r02-existing-db-rsi.log`), `ok obsidra/server 4.673s` (`/tmp/audit-r02-existing-server-rsi.log`). Core package run `/tmp/audit-round10-core-packages.log`: `ok obsidra/db 138.919s`, `ok obsidra/server 216.307s`. |
| Round-11 R-01 targeted regressions (historical) | R-01: initial build red on undefined producer symbols (terminal); `/tmp/audit-r01-red.log` then recorded the stub's `benchmark campaign runner is not implemented` assertion failure. Green `go test -count=1 -run '^Test(LocalBenchmarkCampaign|CampaignSnapshotBridge)' ./server` → `ok obsidra/server 1.177s` (`/tmp/audit-r01-green-focused.log`), two PASS: full 4-bug campaign + persisted artifact, and post-run DB mutation moving BUG-3/BUG-4 to `deliverable_report`/`verified_proof`. Existing affected checks: `ok obsidra/db 0.167s`, `ok obsidra/evidence 1.664s`, `ok obsidra/cmd/obsidra 0.477s`. CLI artifact run: task 518, 10 requests, 286 ms, 4/4 metrics; artifact SHA-256 `33854b695e46effaad7730367d5aac6d6306fd476cbbdde8df7d9d1565c119e2`; report gate OK. |
| Round-11 platform lane targeted evidence (historical) | At round 11, the 18-package CI no-DSN subset, core vet and 6 DB migration/48 server auth/workspace/archive tests passed, while the PLAT-05 CSRF overlay still reproduced a 200 write. That reproduction is superseded by round-12 CSRF unit, handler and live Docker smoke evidence in §7.4. |
| Regression tests | Round-12 red/green logs in §7.4 plus earlier round logs; the authoritative fresh-DB full suite includes all remediated tests. |
| Race detector | **not run**; no `-race` claim made. Concurrency correctness was checked with row locks and transaction tests, not the race detector. |
| Browser/frontend E2E | **not run**; round 12 passed 338/338 node tests, `npm run check` (exit 0, 0 errors) and static export (exit 0); no browser CORS/EventSource E2E and no Windows runtime. Docker/API smoke was run (above). |
| CI workflows | **not executed**; workflow YAML parse and contract tests pass, static inspection only (AUD-CI-01/02, PLAT-09). |

**Final round-12 full-suite result:** exit 0 on the fresh `obsidra_audit_final_r12` database after
all round-12 Go remediation edits. The run executed **51 packages** under `./...` (**48 `ok` + 3
`[no test files]`**) and covers every remediated lane, including the new EV/EVAL/OPS/front/platform
regressions and the root static-gate fix in `db/rsi_ops.go`. The round-11 run on
`obsidra_audit_final` (47 `ok` + 3 no-test = 50 packages) is historical and superseded. This is
local Go/httptest plus local Docker smoke evidence, not browser CORS/EventSource E2E, GitHub
Actions runtime or Windows runtime; those remain unexecuted as recorded above. The round-12 CLI
campaign artifact was generated from the remediated code against its own scratch DB
`obsidra_audit_campaign_r12`; no compiled code changed after the authoritative full-suite run
(only report/docs edits and a comment in `server/setup_token.go`).

### 8.1 Post-completion verification (round 13)

After the round-12 report was marked complete, `/verification-before-completion` triggered a fresh
rerun instead of relying on the round-12 logs. It found two issues that are now corrected:

1. **Formatting mismatch in the round-12 static claim.** `/tmp/audit-round12-static.log` listed
   `bench/evaluator_recall_audit_test.go`, `bench/rsi_fixture_recall_audit_test.go` and
   `db/rsi_benchmark_recall_audit_test.go` under `gofmt -l`; the round-12 summary had mistakenly
   called the gofmt output empty. `gofmt -w` changed whitespace only in those three added tests.
   The final `gofmt -l .` now lists only nine pre-existing baseline files, all with mtime
   `2026-12-17 16:31:11`; no file added or edited in round 12–13 is listed.
2. **Shared-test-database isolation race exposed by the fresh full suite.** The first clean
   round-13 run exited 1 at
   `server/TestArchiveTaskAcquiresTrafficLockBeforeCompactionTableLocks`
   (`/tmp/audit-round13-full-test.log`: `archive failed after lock release: ERROR: deadlock
   detected (SQLSTATE 40P01)`). PostgreSQL reported the archive's
   `LOCK TABLE … tasks …` blocked by a concurrent `INSERT INTO tasks` (pids 12469/12480 in
   `/opt/homebrew/var/log/postgresql@16.log`). That insert is `db.CreateTask`; the only
   shared-DB test package calling it without the suite advisory lock was `guard`
   (`guard/policy_seal_test.go`). `llmrec` likewise opened the shared DB and cleared/inserted
   `llm_usage` without the lock. Both suites now have test-only `TestMain` helpers
   (`guard/testmain_test.go`, `llmrec/testmain_test.go`) that take the existing cross-package
   advisory lock `7337741002` only while `OBSIDRA_PG_DSN` is configured, release it after
   `m.Run()`, and fail closed if the configured database is unreachable. No production code,
   fixture, threshold or assertion was weakened.

The corrected fresh run on `obsidra_audit_verify_r13` then passed `go test -count=1 -timeout 40m
-p 4 ./...` with **48 `ok` + 3 `[no test files]` = 51 packages, exit 0** and no PostgreSQL
deadlock after the rerun start (`/tmp/audit-round13-full-test-rerun.log`, exit file `.exit`).
`go build ./...`, `go vet ./...`, `govulncheck ./...` and changed-file formatting are clean
(`/tmp/audit-round13-static-after-isolation.log`). Web verification was also rerun unchanged:
338/338 node tests pass, `npm run check` exits 0 with 0 errors, and static export exits 0
(`/tmp/obsidra-web-r13-node-full.log`, `-check.log`, `-build-static.log`). Round 13 dropped 87
disposable databases across its cancelled, failed and green attempts (final cleanup: 14) and
confirmed zero `obsidra_audit_%` databases remain. No finding disposition changed: the audit
remains **106/107 fixed (76/77 of the checkpoint set), with PLAT-14 the sole open accepted
residual**. The round-12 report/claim is corrected by this addendum; the final state is the
round-13 reverified state.

Database cleanup: the earlier verification cleanup dropped **49** local disposable databases whose
names matched `obsidra_audit_%`; each of rounds 1–5 then dropped **15** further audit-prefixed
databases (the named `obsidra_audit_evidence` and `obsidra_audit_final` databases plus 13
test-created scratch databases in each round; round-5 list
`/tmp/audit-round5-databases-before-cleanup.txt`, log `/tmp/audit-round5-cleanup.log`). Round 6
dropped **40** across its intermediate and final cleanups: 25 after an aborted first full-suite
attempt (stale scratch databases made that attempt invalid), 1 `obsidra_audit_evidence` before the
authoritative rerun, and 14 after the authoritative full suite (`obsidra_audit_final` plus 13
test-created scratch databases; list
`/tmp/audit-round6-post-full-databases-before-cleanup.txt`, log `/tmp/audit-round6-cleanup.log`).
Round 7 dropped **15**: 1 `obsidra_audit_evidence` before the authoritative run and 14 after it
(`obsidra_audit_final` plus 13 test-created scratch databases; lists
`/tmp/audit-round7-databases-before-cleanup.txt` and
`/tmp/audit-round7-post-full-databases-before-cleanup.txt`, log `/tmp/audit-round7-cleanup.log`).
Round 8 dropped **15**: 1 `obsidra_audit_evidence` before the authoritative run and 14 after it
(`obsidra_audit_final` plus 13 test-created scratch databases; lists
`/tmp/audit-round8-databases-before-cleanup.txt` and
`/tmp/audit-round8-post-full-databases-before-cleanup.txt`, log `/tmp/audit-round8-cleanup.log`).
Round 9 dropped **28**: 14 stale audit databases before the authoritative run (the focused/core
package runs left `obsidra_audit_final` plus 13 test-created scratch databases; list
`/tmp/audit-round9-pre-full-databases-before-cleanup.txt`), then a fresh `obsidra_audit_final` was
created and 14 were dropped after the authoritative full suite (`obsidra_audit_final` plus 13
test-created scratch databases; list `/tmp/audit-round9-post-full-databases-before-cleanup.txt`,
log `/tmp/audit-round9-cleanup.log`). The new `_audit_archive_fence_it` scratch database was
dropped by db TestMain as designed and is not in the post-suite list.
Round 10 dropped **28**: 14 stale audit databases before the authoritative run (the focused/core
package runs left `obsidra_audit_final` plus 13 test-created scratch databases; list
`/tmp/audit-round10-pre-full-databases-before-cleanup.txt`), then a fresh `obsidra_audit_final` was
created and 14 were dropped after the authoritative full suite (`obsidra_audit_final` plus 13
test-created scratch databases; list `/tmp/audit-round10-post-full-databases-before-cleanup.txt`,
log `/tmp/audit-round10-cleanup.log`). New `_rsi_eval_registry_*_it` scratch databases were dropped
by db TestMain as designed and are not in the post-suite list.
Round 11 dropped **15**: one earlier `obsidra_audit_final` created for the initial CLI campaign run
was dropped before recreating a fresh `obsidra_audit_final` for the authoritative suite, then 14
were dropped after the suite and final CLI artifact run (`obsidra_audit_final` plus 13 test-created
scratch databases; list `/tmp/audit-round11-post-full-databases-before-cleanup.txt`, log
`/tmp/audit-round11-cleanup.log`). Round 12 dropped **15**: the final-suite DB
`obsidra_audit_final_r12`, the campaign DB `obsidra_audit_campaign_r12`, and 13 test-created
scratch databases (inventory `/tmp/audit-r12-root-databases-before-cleanup.txt`, log
`/tmp/audit-round12-cleanup.log`). Round 13's post-completion verification dropped another **87**
(59 from the cancelled initial attempt, 14 before the green rerun, and 14 after it; summary
`/tmp/audit-round13-cleanup-summary.txt`, final inventory/log
`/tmp/audit-round13-databases-before-cleanup.txt`, `/tmp/audit-round13-cleanup.log`). That is
**367 disposable databases dropped in total** (280 + 87). A follow-up PostgreSQL query confirmed
**zero** remaining databases with the `obsidra_audit_%` prefix after the final cleanup. No
production database was touched. Database tests were not rerun after that cleanup; recreate a
fresh `obsidra_audit_...` database to reproduce the commands above.

## 9. Remaining gaps, blockers and exact next actions

### Open remediation items

**No P0/P1/P2 finding remains open.** Of the 77 open P2/P3 findings at the round-11 checkpoint,
76 are fixed (P2 46/46, P3 30/31). The sole unfixed finding is PLAT-14, accepted as a bounded
at-least-once scheduler residual rather than claimed as exactly-once:

1. **PLAT-14 (P3, open residual).** Outbox reclaim is single-winner and retained fired keys dedupe
   across restarts, but a crash after `startTriggeredRun` returns true and before
   `MarkSchedulerEventFired` commits, or a fire exceeding the 60 s claim lease, can replay one run
   after lease expiry or restart. Next owner: scheduler/DB owner. Exact next action: carry an
   idempotency key into triggered-run creation with a DB uniqueness constraint, then add a
   crash-between-run-and-marker fault-injection test. Re-review before any exactly-once claim or
   triggered-run schema/state-machine change. `CHANGELOG.md` and the report now say
   at-least-once; do not promote this residual to fixed without the DB constraint.
2. **Autonomous-agent recall is unmeasured (not a defect).** The round-12 4/4 local result is a
   scripted deterministic reference campaign through Obsidra's recording/verification/reporting
   primitives. It is not an LLM-driven autonomous-agent run, live-target performance, or
   candidate-strategy promotion evidence. To measure that, run an approved agent task against a
   fresh local target and call `CollectBenchmarkCampaignSnapshot` on its task ID; benchmark owner;
   re-review before any general recall claim.
3. **Three fixture bugs remain unmeasured.** The `rsi-fixture-suite` rows are static synthetic
   transcript entries with no executable target. Their actual Obsidra found/proved outcome remains
   **unknown / not applicable** and they are excluded from the measured denominator; re-review only
   if an executable fixture target is added.
4. **No candidate-bound executor is registered.** The evaluation registry admits imported
   subject-bound `bench-report-import/1` evidence, not the deterministic campaign producer or
   fixture smoke. Operator-authored imported metrics remain consistency-checked and digest-bound,
   not independently attested execution (R-09 boundary). Next owner: benchmark/RSI owner; re-review
   before registering or promoting a candidate-bound evaluator.

### Fixed findings with recorded residual boundaries

These are documented limits of the current fixes, not unfixed P2/P3 findings:

- **Sessions/auth:** cookie logout clears the browser cookie, but an already-copied stateless JWT
  remains valid until expiry (no denylist/epoch bump). CSRF is covered by unit/handler tests and
  a live Docker curl smoke; a real-browser CORS/EventSource E2E was not run.
- **EV-09:** the replay path uses the direct validating dialer and enforces task-principal
  fingerprint/status/distinct-baseline checks; wire-level proxy attribution was not exercised.
  **EV-11:** atomic review/transition applies to new reviews; legacy orphan reviews already in
  the DB are not auto-recovered. **EV-12:** the cold packet caps decisive bindings at 32 and
  reports omitted-role counts when truncated.
- **R-09/R-10:** imported operator metrics are not independently attested; historical
  BlackboxArena artifacts were deliberately left untouched and `compare` refuses to treat them
  as fresh evidence. **EVAL:** superseded review rows update in place, legacy invalid numeric
  rows are not migrated, EVAL-07 overlay wrapping consumes digest budget, EVAL-08 retry backoff
  is 1 h, and EVAL-09 tier audit reasons are capped at 500 runes.
- **OPS:** failed schedules retry on the 30 s ticker indefinitely (no schema retry counter);
  legacy malformed `source_id` values are guarded at read, not rewritten. PLAT-14 is the only
  unresolved scheduler item.
- **PLAT-11:** legacy rows with an empty recorded checksum are still accepted; same-version
  non-empty mismatch fails closed. **PLAT-12:** configured unreachable DB/advisory-lock failure
  paths are fail-closed and child-tested, but the advisory-lock failure was not fault-injected
  at the filesystem level. **PLAT-13:** Unix `openat(O_NOFOLLOW)` traversal is tested; the
  Windows `os.OpenRoot` fallback compiles but was not run on Windows.
- **Reporting/retester:** task exports still omit full retest history by documented contract. An
  already auto-retired lesson is not silently un-retired by corrected totals; an operator
  `RestoreLesson` remains required. Provisional/pending outcomes never retire a lesson.
- **Learning/memory:** no live LLM critic/Dreamer run; lifecycle state is not semantic
  verification; skill-usage linkage applies only to successful metered calls matching
  task/agent/skill.

### Environment/limitations

- No usable local Git metadata; baseline identity is the manifest hash in §1.
- No live target, real LLM, production DB, credential or competitor was used. LLM-dependent critic
  and Dreamer paths were stubbed or code-read; no token/cost measurements are real.
- GitHub Actions workflows were parsed and contract-tested, not executed; race detector was not
  run; no browser CORS/EventSource E2E; no Windows runtime; Docker/compose smoke was local only.
  These are unavailable checks, not failing checks.
- Round-12 verification used fresh `obsidra_audit_final_r12`; after cleanup zero
  `obsidra_audit_%` databases remain. Recreate a fresh database to rerun §8 commands.
- Lane reports were produced at different times while agents edited unrelated files; §3.5/§6/§7.4
  are authoritative for dispositions. Reproduction commands in older lane appendices may predate
  round 12.
- Overlay test files/logs under `/tmp` are ephemeral. Copy referenced files before rebooting or
  resuming on another host; durable lane reports live in `docs/rsi-audit-lane-reports/`.

## 10. Definition-of-done checklist

| DoD condition (FR-034) | Status | Evidence / unmet reason |
|---|---|---|
| Every lane covered or explicitly deferred | **Met, with current ledger** | §6 lists every in-scope lane; all are verified or verified with a stated boundary, and PLAT-14 is the only open residual. Live-target/autonomous-agent/browser/CI runtime checks remain explicitly unavailable. |
| Every P0/P1/P2 fixed or recorded residual | **Met for P0/P1/P2; one P3 residual** | No P0/P1/P2 remains open: P0 1/1, P1 23/23, P2 51/51 fixed; P3 31/32 fixed. PLAT-14 (P3) remains an accepted bounded at-least-once residual with scheduler/DB owner and re-review before any exactly-once claim (§9). No finding was closed by risk acceptance. |
| Applicable tests green or blockers recorded | **Met with recorded unavailable checks** | Final round-13 fresh-DB full suite `go test -count=1 -timeout 40m -p 4 ./...` exit 0 (48 `ok` + 3 no-test = 51 packages); `go build`, `go vet`, `govulncheck`, changed-Go gofmt clean; web node 338/338, check and static export exit 0; round-12 Docker compose smoke passed. Round 13 also fixed a test-only shared-DB lock race exposed by the fresh run (§8.1). Race, browser E2E, CI runtime and Windows runtime were not run and are recorded as unavailable, not passing (§8, §9). |
| Benchmark recall evidence recorded | **Met for the executable 4-bug benchmark corpus, bounded** | Round-12 artifact [bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json), sha256 `aeafbaa68a96e69aeba2f24a7336cf5384f297a56cc8da5f047d868dc3cc1ee7`, versioned manifest `/1` version `2026-12-18.1`: four `none` traces, all six metrics 1.0/`measured`, task 1, 10 probes, 194 ms, zero LLM calls, cost null. This is a deterministic scripted reference campaign, **not** autonomous-agent recall or promotion evidence; fixture-only rows remain unknown (§5, §9). |
| Remaining unknowns listed | **Met** | §9, §5, appendices. |
| No weakened/skipped/retuned benchmark expectations | **Met** | No manifest, threshold, scoring rule or checklist changed; test-contract corrections recorded in §7.3; no test deleted/skipped. |
| `docs/rsi-debug-report.md` delivered | **Met (this file)** | Sections 0–11 + lane appendices. |

**Completion statement (round 12, re-verified in round 13):** the audit is complete under FR-034 with the recorded limits.
**106 of 107 findings are fixed** (P0 1/1, P1 23/23, P2 51/51, P3 31/32), including **76 of 77**
findings open at the round-11 checkpoint. **PLAT-14 remains open** as a bounded at-least-once
scheduler residual with its owner, exact DB-idempotency next action, and re-review condition
recorded in §9. The report names every finding, how it was proven, the measured executable-corpus
recall artifact, and what remains unmeasured. The 4/4 result is a deterministic local reference
campaign, not a general whole-agent or autonomous discovery claim, and no candidate strategy
promotion is authorized by it.

## 11. Audit artifact index

- This consolidated report: [docs/rsi-debug-report.md](rsi-debug-report.md)
- Lane reports: [evidence](rsi-audit-lane-reports/evidence.md), [recall](rsi-audit-lane-reports/recall.md),
  [learning](rsi-audit-lane-reports/learning.md), [front](rsi-audit-lane-reports/front.md),
  [eval](rsi-audit-lane-reports/eval.md), [ops](rsi-audit-lane-reports/ops.md),
  [web](rsi-audit-lane-reports/web.md), [platform](rsi-audit-lane-reports/platform.md)
- Durable regression tests are listed in §7.2 and §8.1 and are part of the ordinary Go test
  packages; round-13 test-isolation helpers are `guard/testmain_test.go` and
  `llmrec/testmain_test.go`.
- Round-12 recall artifact (current):
  [bench/results/rsi-campaign-local-20261218T081611Z.json](../bench/results/rsi-campaign-local-20261218T081611Z.json)
  (`obsidra.benchmark-campaign-report/1`, sha256
  `aeafbaa68a96e69aeba2f24a7336cf5384f297a56cc8da5f047d868dc3cc1ee7`; manifest schema
  `obsidra.ground-truth-manifest/1`, version `2026-12-18.1`, digest
  `6b16d60d576199fa7d7dc3bb10395557bd963f480cd1dfe38191ad5bcb24bd53`).
- Round-11 recall artifact:
  [bench/results/rsi-campaign-local-20261218T021553Z.json](../bench/results/rsi-campaign-local-20261218T021553Z.json)
  (`obsidra.benchmark-campaign-report/1`, sha256
  `33854b695e46effaad7730367d5aac6d6306fd476cbbdde8df7d9d1565c119e2`); historical, superseded
  by the round-12 re-measurement.
- Round-12 verification logs: `/tmp/audit-round12-full-test.log`,
  `/tmp/audit-round12-full-test.exit` (`0`), `/tmp/audit-round12-static.log`,
  `/tmp/audit-round12-cleanup.log`, `/tmp/audit-r12-root-compose-up-build-final.log`,
  `/tmp/audit-r12-root-compose-down-final.log`, `/tmp/audit-r12-root-docker-build.log`,
  `/tmp/obsidra-web-r12/`; compose image
  `sha256:38f603647336e05ffeedb3aacb4566c56a717127b60904d638ab72d38fc05c95`.
- Round-13 post-completion verification logs: `/tmp/audit-round13-full-test.log` (red:
  deadlock), `/tmp/audit-round13-full-test-rerun.log` + `.exit` (`0`),
  `/tmp/audit-round13-static-after-isolation.log`, `/tmp/obsidra-web-r13-node-full.log`,
  `/tmp/obsidra-web-r13-check.log`, `/tmp/obsidra-web-r13-build-static.log`,
  `/tmp/audit-round13-databases-before-cleanup.txt`, `/tmp/audit-round13-cleanup.log`,
  `/tmp/audit-round13-cleanup-summary.txt`.
- Ephemeral logs referred to in §7.1, §7.4, §8.1 and lane reports were under `/tmp` at snapshot time.
