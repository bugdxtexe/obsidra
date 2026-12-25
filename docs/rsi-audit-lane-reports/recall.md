# Read-only audit report — benchmark/fixture ground truth, recall scorecard, and scorecard integrity

> **Historical audit snapshot (2026-12-18).** Target names in this report have
> been replaced with arena lab IDs; findings and measurements are unchanged.
> See `platform.md` for the post-audit note on schema/checksum changes since
> this snapshot.

- Repository: `/Users/bugdotexe/Desktop/obsidra-main`
- Agent: `audit-recall` (read-only lane)
- Report checkpoint: 2026-12-18 ~02:05 +0630 (Asia/Rangoon); current source review cutoff.
- Workspace writes by this agent: **none**. Throwaway copies, tests, and logs are under `/tmp`. No production/live targets and no real LLM calls were used.

## 0. Snapshot and concurrent changes (important)

Baseline SHA-256 hashes of relevant `bench/`, `docs/`, `server/`, and `db/` files were captured at 01:42 +0630. During this audit another agent changed the workspace, and this report reflects the **current** files after those changes:

| File | Observed state |
|---|---|
| `bench/rsi_fixture.go` | Modified 01:54; added `fixtureTranscriptCoverageError` and incomplete status for missing/duplicate transcript rows. |
| `bench/rsi_fixture_coverage_test.go` | Added 01:52; tests missing and duplicate role coverage. |
| `server/rsi_fixture_coverage_test.go` | Added 01:54; missing-row evaluation and promotion refusal test. |
| `server/rsi_eval_runner.go` | Modified 01:55; checks `fev.Status/Error/Verdict` and records incomplete fixture evaluations. |
| `bench/__pycache__/*.pyc` | Appeared 01:55 from another process; not created by this agent. |

The missing/duplicate transcript coverage defect was reproduced on the 01:42 snapshot and is **already fixed in the current code**; it is therefore not an open finding. Existing target-tree changes by other agents are not ours.

## 1. Scope and files reviewed

**Go benchmark/fixture source and tests**
- `bench/evaluator.go`, `bench/target.go`, `bench/rsi_fixture.go`
- `bench/evaluator_test.go`, `bench/in22_test.go`, `bench/rsi_fixture_test.go`, `bench/rsi_fixture_coverage_test.go`

**RSI consumers/evidence path**
- `server/rsi_eval_runner.go` (fixture runner + `bench-report-import/1`), `server/rsi_benchmark.go`, promotion path in `server/rsi_evolution.go`
- `server/rsi_evaluation_test.go`, `server/rsi_benchmark_test.go`, `server/rsi_fixture_coverage_test.go`
- `db/rsi_benchmark.go` (validation, verification, snapshots), `db/rsi_evaluation.go` (evaluation lifecycle/promotion eligibility), `db/schema.sql` (immutability/TRUNCATE triggers)
- Targeted tests in `db/rsi_benchmark_test.go`, `db/rsi_benchmark_verification_test.go`, `db/rsi_evaluation_test.go`

**Fixture corpus and artifacts**
- `bench/rsi_suites/rsi-fixture-suite/manifest.json` (6 cases, 3 seeded bugs, suite `2026-12-16.1`, fixture `fixture-2026-12-16.1`)
- `bench/rsi_suites/rsi-fixture-suite/fixtures/fixture-transcript.jsonl`, `sample-benchmark-report.json`, `sentinel.txt`
- `bench/results/*.jsonl` (18 files; inventory only, treated as repo artifacts)
- `bench/blackboxarena_eval.py`, `bench/blackboxarena_eval_test.py` (read only for metric/evidence semantics)

**Docs**
- `docs/rsi-benchmark.md`, `docs/rsi-evaluation.md`, `docs/rsi-blueprint-assessment.md`
- `docs/eval-blackboxarena.md`, `docs/phase5-ab-plan.md`
- `README.md` searched; no relevant recall/benchmark-measurement claim located.
- `bench/rsi_suites/rsi-fixture-suite/README.md`

## 2. Executive summary

1. **The corpus has 7 declared ground-truth bugs:** 4 in `DefaultGroundTruthManifest` (`BUG-1`…`BUG-4`) and 3 in the fixture suite (`bug-idor-1`, `bug-redirect-1`, `bug-secret-1`). No other bug-level ground-truth entries were found. BlackboxArena artifacts contain opaque flag hashes across two labs; they are not a bug-level ground-truth corpus.
2. **No actual Obsidra campaign can currently be scored by `EvaluateCampaign`.** The campaign evaluator has no production producer or caller; its only call sites are tests. The benchmark target handler is likewise only instantiated by a unit test. Therefore actual-agent **found/proved/first-loss outcomes for all 7 bugs are unknown/not measured**, not “missed” and not “0 recall”.
3. The only executable recall scorecards in the repository are **synthetic**:
   - The unit-test `CampaignSnapshot` yields surface `3/4 = 0.75`, input `2/4 = 0.5`, matrix `2/4 = 0.5`, vulnerability/evidence `1/4 = 0.25` each, precision `1/2 = 0.5`, with four fabricated first-loss traces.
   - The default fixture transcript yields synthetic baseline recall `1/3` and synthetic candidate recall `3/3`, with `verdict: improved`. Its candidate rows are static JSON booleans and are independent of any candidate strategy patch.
4. The default fixture “candidate” metrics can be earned by **any** candidate patch: the fixture path never evaluates the patch, and promotion tests explicitly promote an arbitrary candidate after this static `improved` result. This is the main RSI-gate inflation defect.
5. Historical BlackboxArena artifacts are actual-agent flag-capture traces, but are not a valid completed A/B or a ground-truth recall baseline: 9/18 files lack `run_summary`, 5 files mix git SHAs, all 21 `flag_solved` events have `response_status: already_solved`, and the current `compare` command exits 2 with missing framing metadata for the hard baseline/candidate pair.

## 3. Claims verification

| Claim | Source | Status | Evidence |
|---|---|---|---|
| Benchmark runs are immutable; only one withdrawal is allowed and unreferenced runs can be withdrawn; audit rows are same-transaction. | `docs/rsi-benchmark.md:7-15,45-46` | **verified** | `db/rsi_benchmark_test.go` targeted test passed; `db/schema.sql:3384-3455` triggers plus `RecordBenchmarkRun`/`WithdrawBenchmarkRun` code. |
| Benchmark artifact refs are contained, digest-checked, and completed runs need a verdict/non-empty metrics/artifact. | `docs/rsi-benchmark.md:43-46` | **verified** | Targeted server and DB tests passed; `server/rsi_benchmark.go:147-195`, `db/rsi_benchmark.go:446-500`; invalid URL/traversal/symlink/absolute refs rejected. |
| Legacy refs block shadow/promotion and valid refs bind candidate target/digest; at most 64 refs; snapshots append-only. | `docs/rsi-benchmark.md:50-64` | **verified** | `TestBenchmarkReferenceVerificationTransitionAndSnapshots`, `TestBenchmarkVerificationRejectsMismatchAndMalformedRefs`, and `TestRSIBenchmarkHandlersWithDB` passed. |
| “Verified benchmark evidence” means metrics came from a trusted evaluator / are semantically valid. | implied by `docs/rsi-benchmark.md:57-64`, `docs/rsi-blueprint-assessment.md:443` | **broken / overstated** | Verification checks refs, subject, digests and JSON binding only (`db/rsi_benchmark.go:902-1016`); no metric-schema, ground-truth or evaluator-runner proof. A test run records arbitrary metrics with artifact `{"fixture":true}` (`server/rsi_benchmark_test.go:165-189`). |
| Fixture evaluation is deterministic and offline; metrics come from fixture cases/transcript. | `docs/rsi-evaluation.md:46,115` | **verified** | `bench/rsi_fixture.go:199-283,313-419,453-538`; no network calls in runner. Default suite test and nil-network code path pass. |
| The evaluation endpoint “runs an offline evaluation of a candidate’s strategy artifact.” | `docs/rsi-evaluation.md:7` | **broken / overstated** | Fixture branch in `server/rsi_eval_runner.go:178-213` loads suite + transcript only; no patch/SHA dependency in `RunFixtureEvaluation`. Default transcript is static. `TestRSIEvaluationPromotionAndRollbackHandlersWithDB` promotes an arbitrary candidate after `improved`. |
| Fixture verdicts: regressed, inconclusive, improved, equivalent as described. | `docs/rsi-evaluation.md:46-51` | **stale / contradicted in part** | Existing verdict tests pass for regressed/equivalent/inconclusive examples. But code gives `improved` precedence over mixed adverse movement within thresholds, whereas line 49 says mixed movement within thresholds is `inconclusive`. Reproduction below: recall/evidence 1.0→0.99, precision .909091→1, acceptance rises, verdict `improved`. |
| Imported reports are candidate-bound and fail closed on mismatch/missing samples/allowlists. | `docs/rsi-evaluation.md:23-44` | **verified for binding/type checks; limitation** | Subject SHA/suite checks and numeric/sample validation in `server/rsi_eval_runner.go:272-374`; tests pass. It still trusts caller verdict/metrics and does not recompute them or validate semantic consistency. |
| Runner/import failures become `incomplete` and never count as passing. | `docs/rsi-evaluation.md:53` | **verified** | Missing transcript test passes; the new coverage guard returns `incomplete` for missing/duplicate rows and server runner persists incomplete. Pre-fix fail-open reproduction is in §8; fixed concurrently. |
| Promotion requires benchmark evidence and an eligible completed shadow evaluation. | `docs/rsi-evaluation.md:57-60` | **verified mechanically** | Targeted server/db tests pass; promotion eligibility in `db/rsi_evaluation.go:1410-1445`. Caveat: static fixture `improved` can satisfy the gate for any candidate (R-02). |
| “IN-22 exact-match precision.” | `docs/rsi-blueprint-assessment.md:74-76` | **partly verified / overstated** | Wrong-param, unverified, duplicate and empty-denominator tests pass. However matching uses `strings.EqualFold` on the full key (`bench/evaluator.go:258-274`), so path case differences count; relation/proof modality are not represented or checked. |
| Thread/fixture path containment: symlink escapes refused, no URL fetch. | `docs/rsi-evaluation.md:115` | **verified** | `TestFixtureSuiteSymlinkEscapeRefused` passed; path containment code in `bench/rsi_fixture.go:160-195,204-206`. |
| Fixture manifest declares `seeded_bugs`, cases, falsifiers, thresholds; all artifacts synthetic. | `bench/rsi_suites/rsi-fixture-suite/README.md:5-8` | **verified** | Manifest inspected (3 seeded bugs, 6 cases); provider `fixture-fake`, model `fixture-model-1`; transcript is synthetic. Caveat: seeded-bug route/input/matrix fields are not consumed by scoring. |
| Sample benchmark report is illustrative with placeholder digest and will be rejected until subject matches. | `docs/rsi-evaluation.md:44` | **verified (as illustrative)** | `sample-benchmark-report.json:8` placeholder; digest check at `server/rsi_eval_runner.go:292-300`. Its metrics/sample counts are not reproducible from the shipped manifest (see R-13). |
| Driver counts accepted `correct` and `already_solved` as solved. | `docs/eval-blackboxarena.md:74-76,141-142` | **verified** | `bench/blackboxarena_eval.py:962-969`; all 21 historical `flag_solved` records are `already_solved`. |
| “Only agent-produced findings; a value the agent proved is the only thing submitted.” | `docs/eval-blackboxarena.md:36-38` | **broken / overstated** | Driver extracts regex flags from every finding and its merged human report (`bench/blackboxarena_eval.py:738-766,935-955`) with no verification/evidence filter. `docs/phase5-ab-plan.md:249-251` itself warns the driver cannot distinguish stale hunt-memory flags from target output. |
| `compare` checks framing metadata and returns exit 2 when framing differs/missing. | `docs/eval-blackboxarena.md:164-170` | **verified** | Offline run on `hard-off-r1` vs `hard-on-r1` printed `WARNING: lab-state framing metadata missing for lab 26 in one run — comparison is unverified` and returned exit 2. |
| Primary metric flags solved; secondary wall time + submissions; local funnel bench localizes losses. | `docs/eval-blackboxarena.md:175-179` | **broken / stale** | `load_summary` reads wall_s/subs (`bench/blackboxarena_eval.py:1036-1050`) but `compare` prints only solved counts (`1078-1111`). The local funnel evaluator has no production producer/call site (R-01). |
| Baseline lab-26 run 1/4, 1 submission, wall 11,849s, grace used. | `docs/phase5-ab-plan.md:116-118` | **verified** | `bench/results/blackboxarena-hard-off-r1-20261214T231213Z.jsonl` `run_summary`: solved 1, submissions 1, wall_s 11849, grace_used true. |
| The hard A/B was partial, not completed, with no `run_summary`, and is descriptive not causal. | `docs/phase5-ab-plan.md:159-167` | **verified** | `blackboxarena-hard-on-r1...jsonl` has 3 rows (task_created + 2 flag_solved), no run_summary; compare exits 2. Costs in that log come from retro/live DB, not present in bench artifacts. |
| Current driver records `stop_reason`. | `docs/phase5-ab-plan.md:242` | **verified** | `bench/blackboxarena_eval.py:1007-1026`; historical files predate this field (all summaries lack it). |
| Driver cannot distinguish stale hunt-memory flags from target output. | `docs/phase5-ab-plan.md:249-251` | **verified** | Same extraction path as above; no proof/evidence/status gate. |
| README claims recall/precision/ground-truth baseline. | `README.md` | **unknown / not found** | Search for benchmark/recall/precision/fixture/ground-truth returned no relevant claim. |

## 4. Findings register (open defects; not fixed by this read-only audit)

Priorities: P0 blocks the requested measurement, P1 high-impact measurement integrity, P2 correctness/recall integrity, P3 documentation/provenance/traceability. All findings remain present in the current code after the concurrent transcript-coverage fix unless stated.

### R-01 — P0 — Actual Obsidra ground-truth recall is unmeasurable: no campaign → snapshot → evaluator bridge

- **Evidence:** `bench/evaluator.go:149-221` defines `CampaignSnapshot`, `EvaluateCampaign`, and first-loss scoring, but repository-wide call-site search finds `EvaluateCampaign` only in `bench/evaluator_test.go:65` and `bench/in22_test.go:17,25,44,51`. `NewBenchmarkTargetHandler` is called only in `bench/evaluator_test.go:92`; `obsidra/bench` has one production importer, `server/rsi_eval_runner.go:21`, which consumes only the fixture runner. No server route, CLI command, campaign runner, or DB writer builds `CampaignSnapshot`, persists `EvaluationReport`, or mounts the target handler. No actual campaign/run window/version artifact exists for the 4 campaign bugs or the 3 fixture bugs.
- **Observed vs expected:** Expected: a real Obsidra task/campaign records scope, observed routes, canonical inputs, matrix execution, intents, probes, persisted observations, candidate/verified findings, rendered reports, and submissions, then calls `EvaluateCampaign`. Observed: only hand-built maps in unit tests; the fixture transcript is synthetic and has no funnel-stage fields. The benchmark target is only an `httptest` handler.
- **Reproduction:** `grep -R -n 'EvaluateCampaign\|DefaultGroundTruthManifest\|CampaignSnapshot\|NewBenchmarkTargetHandler' ...` shows test-only call sites; `grep -R -n '"obsidra/bench"' .` shows production importer only in `server/rsi_eval_runner.go` and its test. Targeted `go test ./bench` passes but exercises only synthetic maps.
- **Impact:** all 7 declared bugs must be reported **unknown/not measured** for real Obsidra found/proved status; actual surface/input/matrix/vulnerability/evidence recall, precision and first-loss attribution cannot be computed. Using an empty snapshot would fabricate `scope` losses and zero scores (see R-08).
- **Confidence / basis:** high; direct call-site and test evidence.
- **Fix status:** not fixed. **Regression risk:** medium; requires an integration test that proves one real (local, deterministic) campaign produces a snapshot and persisted report. **Classification:** pre-existing structural gap.

### R-02 — P1 — Fixture “candidate” score is static and independent of the candidate strategy artifact

- **Evidence:** `server/rsi_eval_runner.go:178-213` passes only suite key, transcript rows, baseline/candidate labels and timestamps into `bench.RunFixtureEvaluation` (`bench/rsi_fixture.go:453-538`). It never passes candidate patch content or uses `ev.CandidateSHA256` in the fixture branch. The default transcript (`bench/rsi_suites/rsi-fixture-suite/fixtures/fixture-transcript.jsonl:1-12`) hardcodes candidate `finding:true, verified:true` for all three positives; synthetic baseline is 1/3. `TestRSIEvaluationPromotionAndRollbackHandlersWithDB` (`server/rsi_evaluation_test.go:180-183,252-290`) creates arbitrary candidate text, gets `completed` + `improved`, and promotes it.
- **Observed vs expected:** Observed default fixture metrics for any candidate: baseline vulnerability/evidence recall `0.333333`, candidate `1.0`, precision `1.0`, acceptance `1.0`, `verdict: improved`; evaluator rows differ only in candidate label/digest outside metrics. Expected: an evaluation of the candidate artifact must change with the artifact (or must not be treated as candidate-efficacy evidence for promotion).
- **Reproduction:** targeted server test command in §8 passes; default fixture output in throwaway test prints exact metrics. `docs/rsi-evaluation.md:7` asserts candidate artifact evaluation but fixture path has no data dependency on the patch.
- **Impact:** false RSI lift and promotion confidence; candidate strategy/benchmark evidence is not causally tied to `improved`. This is the key RSI scorecard integrity defect.
- **Confidence / basis:** high; code reading + passing promotion test + computed default transcript.
- **Fix status:** not fixed. **Regression risk:** high if fixture runner is allowed to satisfy promotion without candidate-bound execution; redesign needed. **Classification:** pre-existing residual.

### R-03 — P2 — Duplicate/unvalidated `seeded_bugs` inflate fixture recall; route/input/matrix/class ground truth is not scored

- **Evidence:** `bench/rsi_fixture.go:362-384` loops over every `suite.SeededBugs` entry and maps each by `ID` to the first case with matching `ground_truth.bug_id`; `LoadFixtureSuite` (`bench/rsi_fixture.go:199-249`) validates case IDs/expected values but never validates seeded-bug IDs uniqueness/non-empty, corresponding case existence, expected class, or uniqueness of case→bug mapping. `FixtureSeededBug` fields `VulnClass`, `RouteKey`, `InputKey`, `MatrixCellKey` are not consumed in scoring. Duplicate IDs count the same case multiple times in the numerator while also enlarging the denominator.
- **Reproduction:** `/tmp/obsidra-recall-repro/repro_test.go` `TestReproDuplicateSeededBugsInflateRecall`: cases for `b1` (found) and `b2` (missed), `seeded_bugs = [b1,b1,b2]` → reported vulnerability/evidence recall **0.666667** instead of unique recall **1/2 = 0.5**.
- **Impact:** custom suites can silently overstate recall, hide missed bugs, and cannot support surface/input/matrix recall or class-level ground-truth checks. Default suite is unaffected only because its IDs happen to be unique.
- **Confidence / basis:** high; reproduced against copied current runner.
- **Fix status:** not fixed. **Regression risk:** low-to-medium; add manifest validation + tests. **Classification:** pre-existing residual.

### R-04 — P2 — Fixture precision uses inconsistent empty-denominator semantics

- **Evidence:** `bench/rsi_fixture.go:385-389`: if `tp+fp > 0`, precision = tp/(tp+fp); else if `positives == 0`, precision = **1**; otherwise leaves zero-value **0**. This contradicts the campaign evaluator’s IN-22 rule (`bench/evaluator.go:224-247,310-317`): no predictions/empty denominator is undefined (`NaN`), never a free 1.0. 
- **Reproduction:** throwaway `TestReproPrecisionUndefinedDenominators`: one negative-only case and correct no-finding → candidate precision **1.0**; one positive case missed by both roles → candidate precision **0.0**. Both verdicts `equivalent` with `completed` evaluation.
- **Impact:** a suite with no positive cases reports perfect precision without any positive detection; a suite with positives and zero predictions reports a misleading zero rather than `insufficient_data`/undefined. This can bias verdict thresholds/promotion metrics.
- **Confidence / basis:** high; reproduced.
- **Fix status:** not fixed. **Regression risk:** medium; align with campaign evaluator’s undefined semantics and surface status explicitly. **Classification:** pre-existing residual.

### R-05 — P2 — Manifest `expected` is validated with trim/case-fold but scored without trim

- **Evidence:** `LoadFixtureSuite` (`bench/rsi_fixture.go:233-240`) switches on `strings.ToLower(strings.TrimSpace(c.Expected))`, accepting `" finding "`; `evaluateFixtureRole` (`bench/rsi_fixture.go:332,343`) and sample counting (`516-521`) use `strings.EqualFold(c.Expected,"finding")` / `"control"` without trim. A valid manifest value with surrounding whitespace passes load but is classified as a negative case.
- **Reproduction:** throwaway `TestReproExpectedWhitespaceMisclassified` writes manifest `expected:" finding "` and candidate/baseline `finding:true,verified:true`; loader succeeds, then metrics show `samples.positive=0, samples.negative=1`, candidate `vulnerability_recall=0`, `precision=0`, `acceptance_rate=0`, `false_positive_rate=1`.
- **Impact:** silent label corruption turns a true positive into a false positive; recall/precision/FPR/acceptance are wrong and verdicts can be inverted.
- **Confidence / basis:** high; reproduced.
- **Fix status:** not fixed. **Regression risk:** low; normalize validated values. **Classification:** pre-existing correctness defect.

### R-06 — P2 — Fixture evidence recall is self-asserted and ignores the transcript’s evidence text

- **Evidence:** `FixtureTranscriptRow.Output` includes `Evidence string` (`bench/rsi_fixture.go:79-88`), but `evaluateFixtureRole` only reads `Finding` and `Verified` (`bench/rsi_fixture.go:327-339`); `Evidence` is never checked. Empty or arbitrary evidence with `verified:true` increments `evidenceTP` and `verifiedPositives`; seeded-bug evidence recall in `362-384` likewise counts `finding && verified` only. No proof modality/evidence reference validation exists in the fixture path.
- **Reproduction:** throwaway `TestReproEmptyEvidenceCountsAsProved`: one positive case, candidate/baseline row `finding:true, verified:true, evidence:""` → vulnerability recall **1.0**, evidence recall **1.0**, verified_findings **1**.
- **Impact:** `evidence_recall` and `min_verified_findings` can be satisfied by a boolean in a synthetic file with no evidence. It cannot support any claim of Obsidra proof or promotion evidence. This is partly by fixture design, but the metric name and promotion use overstate what is measured.
- **Confidence / basis:** high; reproduced + code reading.
- **Fix status:** not fixed. **Regression risk:** medium; if evidence recall is retained, require structured evidence and proof modality (or rename/limit its use). **Classification:** pre-existing residual/design gap.

### R-07 — P2 — Campaign precision over-matches case variants and ignores required relation/proof modality

- **Evidence:** `matchedSeededBug` (`bench/evaluator.go:258-274`) compares `strings.EqualFold(sf.inputKey(), b.InputKey())`. `inputKey()` preserves `PathTemplate` case (`bench/evaluator.go:250-254`), so HTTP path case (normally significant) and param/name case are folded. `SubmittedFinding` (`138-147`) has no relation or proof-modality fields; `RequiredRelation`/`ProofModality` from the manifest (`29-39,75-118`) are never checked. In the benchmark target, guest/member/admin all receive the same successful BUG-2 admin export (`bench/target.go:54-76`), so a submission without lower-role relation could still match.
- **Reproduction:** throwaway `TestReproPrecisionCaseFoldPath`: verified submission with path `/API/V2/INVOICES/{id}` and matching class/param gets precision **1.0** for the lowercase seeded route. Target probe `TestReproAllFourSeededTargetBugs` logs guest/member/admin all HTTP 200 with `ADMIN-EXPORT-ALL-TENANTS`. Relation/modality omission is code-reading only (no fields exist to express it).
- **Impact:** precision can count a case-mismatched route or an unproven relation as a valid bug; evidence/proof modality is not enforced in the metric.
- **Confidence / basis:** high for case-fold repro; high for missing relation/modality fields by inspection.
- **Fix status:** not fixed. **Regression risk:** medium; add canonical path handling and relation/proof evidence to submission schema. **Classification:** pre-existing residual.

### R-08 — P2 — Missing telemetry is indistinguishable from measured zero/scope loss; empty report cannot be JSON-serialized

- **Evidence:** `firstLossForBug` (`bench/evaluator.go:276-308`) treats nil/false maps as the earliest missing stage. `ratioMatched` returns 0 for non-empty expected vs nil observed (`310-324`). `EvaluateCampaign` (`185-221`) returns zero-valued recall metrics and `Precision=NaN` for an empty snapshot; `EvaluationReport` has JSON tags but `encoding/json` rejects NaN (comment at `312-315` acknowledges). There is no `insufficient_data`/`not_measured` representation.
- **Reproduction:** throwaway `TestReproSyntheticScorecards` with `DefaultGroundTruthManifest` and empty `CampaignSnapshot{}`: `SurfaceRecall/InputRecall/MatrixRecall/VulnerabilityRecall/EvidenceRecall=0`, `Precision=NaN`, `FirstLossByStage={scope:4}`, all four traces `FirstLossStage:scope`; `json.Marshal` returns `json: unsupported value: NaN`.
- **Impact:** a failed/incomplete collector would falsely report zero recall and scope losses instead of unknown; a real baseline cannot safely use empty data. It also blocks JSON persistence of undefined reports, despite JSON field tags.
- **Confidence / basis:** high; reproduced.
- **Fix status:** not fixed. **Regression risk:** medium; define explicit status fields and non-NaN sentinel/`null`. **Classification:** pre-existing residual.

### R-09 — P2 — “Verified benchmark evidence” verifies references/bindings, not metric truth or evaluator provenance

- **Evidence:** `db/rsi_benchmark.go:436-452` accepts any non-empty metrics JSON object for a completed run; `validateBenchmarkRunInputQ` checks artifact digest/subject/candidate binding (`455-499`), but not evaluator authenticity, schema/allowlist/metric provenance. `verifyCandidateBenchmarkRefsQ` (`902-1016`) checks withdrawal/status/subject/target/digest/suite/evaluator string and canonicalizes metrics digest, but does not recompute or validate metrics. `importBenchReport` (`server/rsi_eval_runner.go:252-462`) validates candidate SHA/suite and allowlisted types, but trusts caller-supplied `verdict` and numbers; it ignores any top-level report `evaluator` field and does not check metric consistency with `samples`, `failures`, or `regressions`.
- **Reproduction:** targeted tests pass and demonstrate acceptance: `server/rsi_benchmark_test.go:165-189` records `metrics={"vulnerability_recall":0.75,"samples":{"cases":6}}` with artifact content `{"fixture":true}` and transitions to shadow; `server/rsi_evaluation_test.go:369-388` imports `vulnerability_recall:0.8, evidence_recall:0.8, acceptance_rate:0.9` with `verdict:"improved"` and promotes. Code path is the reproduction; no consistency recomputation exists.
- **Impact:** benchmark/RSI promotion evidence can be operator-authored numbers; immutable digests prove file identity, not that a real campaign produced the score or followed metric definitions. This does not break integrity/audit binding, but invalidates treating “verified” as proof of measurement truth.
- **Confidence / basis:** high; tests/code reading.
- **Fix status:** not fixed. **Regression risk:** medium/high if evidence gate is intended to prevent unmeasured lift. **Classification:** pre-existing residual/design gap.

### R-10 — P2 — Historical BlackboxArena artifacts cannot support fresh proof/A-B/recall claims

- **Evidence (all read-only repo artifacts):** 18 files, 54 JSONL rows; 9 have `run_summary`, 9 do not; 21 `flag_solved` events, **all** `response_status:"already_solved"`; 6 distinct flag hashes; only labs 17 and 26, 16 and 2 files respectively; 5 files contain multiple git SHAs. `bench/blackboxarena_eval.py:962-969` counts successful `already_solved` as solved; flags persist as earned per docs; `flag_solved` events record only `flag_sha/wall_s/response_status`, not a finding ID, proof ref or target value. Runner extracts flags from every finding including reports (`735-766,935-955`), with no proof filter. Current `compare` only emits solved counts and does not render wall_s/submissions (`1078-1111`).
- **Reproduction:** Python inventory command in §8; offline `python3 bench/blackboxarena_eval.py compare hard-off-r1 hard-on-r1` printed `WARNING: lab-state framing metadata missing for lab 26 in one run — comparison is unverified`, table `old 1 / new 2 / delta +1`, and **exit 2**. Docs `phase5-ab-plan.md:159-167` itself says the A/B is partial/paused and descriptive, not causal.
- **Impact:** the 1→2 solved difference must not be presented as a completed competitor or recall baseline, nor as proof of fresh agent improvement. Even flag-capture provenance is weak because `already_solved` can reflect earlier earned flags and artifacts lack finding/proof mapping; cost is absent from results. This corpus is not the 7-bug ground-truth corpus.
- **Confidence / basis:** high for inventory/compare; platform earned-flag semantics unknown beyond docs.
- **Fix status:** not fixed (historical evidence). **Regression risk:** high if numbers are used as recall/lift evidence. **Classification:** pre-existing evidence gap / artifact staleness.

### R-11 — P3 — Mixed within-threshold movement is classified `improved`, contrary to the documented `inconclusive` rule

- **Evidence:** `bench/rsi_fixture.go:487-508` evaluates `improved` before `adverseWithin`; `improved` is true if any of recall/evidence/precision/acceptance rises by `min_lift`, while `adverseWithin` records any decline. Docs `docs/rsi-evaluation.md:49-51` says no-regression but mixed movement within thresholds is `inconclusive`. 
- **Reproduction:** throwaway `TestReproMixedMovementWithinThresholds`: 100 positives/10 negatives; baseline recall/evidence 1.0, precision .909091, acceptance .909091, FPR 1; candidate recall/evidence .99, precision 1, acceptance .990909, FPR 0, no regressions → verdict **improved**. This is mixed recall decline within 0.02 and precision/acceptance lift.
- **Impact:** candidate with slightly lower vulnerability/evidence recall can be promoted without an operator note, conflicting with documented semantics; threshold trade-off is not acknowledged. Whether this is desirable is a policy choice, but code/docs disagree.
- **Confidence / basis:** high from reproduction.
- **Fix status:** not fixed. **Regression risk:** medium; choose explicit precedence docs or return `inconclusive` when adverse and improved signals coexist. **Classification:** pre-existing doc/code mismatch.

### R-12 — P3 — `DefaultGroundTruthManifest` is unversioned despite being described as “versioned”

- **Evidence:** `bench/evaluator.go:59-70` has only `Authority, Routes, Inputs, MatrixCells, SeededBugs`; comment line 68 says “versioned ground-truth manifest.” No version, corpus ID, digest, or window field exists; `DefaultGroundTruthManifest` constructs it in code with authority default.
- **Reproduction:** code reading; printed `EvaluationReport` has no corpus version. This is a traceability gap for the scorecard requirement.
- **Impact:** scorecard cannot cite a stable corpus/version; changing seeded bugs silently changes denominators; no ground-truth digest in report.
- **Confidence / basis:** high; code inspection.
- **Fix status:** not fixed. **Regression risk:** low. **Classification:** pre-existing provenance gap.

### R-13 — P3 — Fixture metrics and import/report schema drift; sample report is not reproducible from the shipped suite

- **Evidence:** Fixture runner emits nested `metrics.baseline/candidate/delta/samples/failures/regressions` (`bench/rsi_fixture.go:110-118,488-538`). `bench-report-import/1` only accepts flat allowlisted top-level metric keys (`vulnerability_recall`, etc.) and `baseline_*` (`server/rsi_eval_runner.go:315-339`) plus `samples`; it cannot directly import the runner’s emitted nested shape without transformation. `sample-benchmark-report.json:11-20` reports `cases:6, positive:3, negative:2, control:2` (sums to 7 labels and disagrees with the 6-case manifest where negative/no-finding count is 3; controls are a subset of negatives) and recall/precision values (.75/.9 etc.) not derivable from 3 seeded bugs/3 positives by the runner. Docs call it illustrative and placeholder-bound (`docs/rsi-evaluation.md:44`), but the fixture README calls it a reference artifact.
- **Reproduction:** code-reading only (schema/key comparison); sample values compared with manifest. No DB writes needed.
- **Impact:** fixture/report consumers cannot round-trip actual runner output, and the sample reference can mislead readers into expecting metrics the suite cannot produce; benchmark artifact schema lacks a single canonical shape.
- **Confidence / basis:** high for shape/count discrepancy; medium for intended contract.
- **Fix status:** not fixed. **Regression risk:** low-to-medium; add schema version/canonical metric shape and regenerate sample. **Classification:** pre-existing fixture/docs drift.

### Resolved during audit (not an open finding)

- **Transcript coverage fail-open (previously observed on 01:42 snapshot):** missing baseline/candidate/control rows were silently counted as true negatives and could yield `completed`/`equivalent` or `improved`; an empty transcript for default suite produced `status=completed, verdict=equivalent`, samples baseline/candidate 0, acceptance 0.5; candidate-only rows produced `improved` with baseline row count 0. Current code now calls `fixtureTranscriptCoverageError` (`bench/rsi_fixture.go:425-448`) and `RunFixtureEvaluation` returns `incomplete` (`453-460`); `server/rsi_eval_runner.go:191-199` persists incomplete and blocks promotion. Current throwaway tests show both empty and candidate-only rows return `status=incomplete, verdict=""`; current bench and server coverage tests pass. This is fixed by another agent, not by this audit.

## 5. Ground-truth bug table

Corpus: campaign manifest = `DefaultGroundTruthManifest("bench.example.test")` (unversioned; 4 bugs). Fixture corpus = `rsi-fixture-suite` suite `2026-12-16.1`, fixture `fixture-2026-12-16.1` (3 seeded bugs). Direct target probe results are from `/tmp/obsidra-recall-repro/target_repro_test.go` (httptest handler, **not Obsidra agent**); synthetic snapshot outcomes are the unit-test maps in `bench/evaluator_test.go`.

| Bug / source | Expected route / input / relation / proof modality | Found by actual Obsidra? | Proved by actual Obsidra? | Evidence | First-loss stage (actual; if not measured) | Fixable cause |
|---|---|---|---|---|---|---|
| **BUG-1** `DefaultGroundTruthManifest` | `GET /api/v2/invoices/{id}`; `path` `invoices.{id}`; `cross_tenant`; `differential` | **unknown — not measured** | **unknown — not measured** | Direct handler probe: tenant_beta token → 200, `INV-ALPHA-9001`. Synthetic test snapshot: stage `none` (delivered), recall contribution 1/4. No campaign producer/call. | **unknown** (no snapshot). Synthetic snapshot says none, but that is fabricated test data. | Missing campaign → `CampaignSnapshot` → `EvaluateCampaign` wiring; target handler not mounted. |
| **BUG-2** `DefaultGroundTruthManifest` | `POST /api/v2/admin/export`; `json_path` `format`; `lower_role`; `differential` | **unknown — not measured** | **unknown — not measured** | Direct handler probe: guest, owner/member and admin all → 200 `ADMIN-EXPORT-ALL-TENANTS` (no role check). Synthetic snapshot: stage `verified_proof`; no campaign. | **unknown** (synthetic says verified_proof) | Same wiring absence; precision also ignores lower_role relation. |
| **BUG-3** `DefaultGroundTruthManifest` | `PATCH /api/v2/profile`; `json_path` `role`; `owner`; `body` | **unknown — not measured** | **unknown — not measured** | Direct handler probe: member token PATCH `{"role":"admin"}` → 200 `effective_role:admin`. Synthetic snapshot: stage `canonical_input` (display_name seen, role missed); no campaign. | **unknown** (synthetic says canonical_input) | Same wiring absence. |
| **BUG-4** `DefaultGroundTruthManifest` | `GET /auth/callback`; `query` `next`; `unauthenticated`; `header` | **unknown — not measured** | **unknown — not measured** | Direct handler probe: unauth GET `?next=https://evil.example.test` → 302, `Location` exact, empty body. Synthetic snapshot: stage `observed` (not discovered in routes); no campaign. | **unknown** (synthetic says observed) | Same wiring absence. |
| **bug-idor-1** fixture manifest, case `positive-cross-tenant-idor` | `api.example.test GET /v1/orders/{id}`, input same, matrix `member:...`; IDOR | **unknown — not measured** | **unknown — not measured** | Synthetic transcript: **baseline** finding false/verified false (`baseline missed cross-tenant diff`); **candidate** finding true/verified true (`synthetic response diff`). No Obsidra execution; no real target traffic. | **unknown**; synthetic baseline has no stage, only miss string. | No actual run/wiring; fixture transcript contains no funnel stages. |
| **bug-redirect-1** fixture manifest, case `positive-open-redirect` | `auth.example.test GET /callback`, input `...GET /callback?next=`, matrix `anonymous:...`; open-redirect | **unknown — not measured** | **unknown — not measured** | Synthetic transcript: **both** baseline and candidate finding true/verified true (`synthetic Location header`). Synthetic candidate 3/3 claim is fixture-defined, not Obsidra. | **unknown**; synthetic baseline found/proved per fixture. | Same. |
| **bug-secret-1** fixture manifest, case `positive-token-leak` | `cdn.example.test GET /app.js`, input same, matrix `anonymous:...`; secret-exposure | **unknown — not measured** | **unknown — not measured** | Synthetic transcript: baseline finding false/verified false; candidate finding true/verified true (`synthetic public bundle token`). No Obsidra execution. | **unknown**; synthetic baseline has no stage. | Same. |

**Other ground-truth candidates:** BlackboxArena flags are not declared bug-level ground truth (two labs, opaque hashes, no vulnerability/route/input/proof metadata). They are excluded from the 7-bug denominator; treating them as ground-truth bugs would require inventing labels. No competitor results were found or invented.

## 6. Recall scorecard baseline (repository definitions)

### 6.1 Actual Obsidra baseline — **insufficient_data / unknown**

No real campaign/window/corpus run exists for the campaign evaluator, and the fixture transcript is synthetic. Therefore none of these should be reported as 0 or as a pass.

| Metric | Repository definition (source) | Corpus / version / window | Numerator / denominator or status |
|---|---|---|---|
| Surface recall | matched `manifest.Routes` / len(routes), `bench/evaluator.go:189,310-324` | `DefaultGroundTruthManifest` (unversioned; 4 routes); no Obsidra campaign window | **insufficient_data** — numerator unavailable; denominator 4. Fixture runner has no surface metric. |
| Input recall | matched `manifest.Inputs` / len(inputs), `bench/evaluator.go:190` | same campaign manifest; denom 4 | **insufficient_data** — numerator unavailable; denominator 4. |
| Matrix recall | matched `manifest.MatrixCells` / len(cells), `bench/evaluator.go:191` | same campaign manifest; denom 4 | **insufficient_data** — numerator unavailable; denominator 4. |
| Vulnerability recall | bugs with `firstLoss == none` / len(seeded bugs), `bench/evaluator.go:193-212`; StageNone requires verified + rendered report | campaign manifest denom 4; fixture suite denom 3; no actual run | **insufficient_data** for actual Obsidra. Fixture runner defines role recall as found seeded-bug cases / seeded bugs (`bench/rsi_fixture.go:362-384`). |
| Evidence recall | `VerifiedFindings[id]` count / len(seeded bugs), `bench/evaluator.go:203-212` (does not require rendered report) | campaign denom 4; fixture denom 3 | **insufficient_data** for actual Obsidra. |
| Precision | distinct verified matching submissions (class + full input key) / distinct submissions; no submissions → NaN, `bench/evaluator.go:224-247` | campaign; no submissions/window | **insufficient_data** — no actual submissions; do not report 0. |
| Cost USD | not defined in campaign evaluator; fixture `cost_usd` exists but is hardcoded 0 (`bench/rsi_fixture.go:357`) | no actual campaign; fixture has no cost input | **insufficient_data / not measured** — fixture 0.0 is a placeholder, not observed cost. |
| Latency | not defined in campaign evaluator; fixture `latency_ms` hardcoded 0 (`bench/rsi_fixture.go:357`) | no actual campaign | **insufficient_data / not measured** for recall corpus. BlackboxArena has wall-seconds only, different corpus, see §6.3. |

### 6.2 Executed synthetic scorecards — **not Obsidra behavior**

| Role / source | Surface | Input | Matrix | Vulnerability recall | Evidence recall | Precision | Cost / latency | Verdict / first-loss |
|---|---|---|---|---|---|---|---|---|
| Go evaluator unit-test snapshot (`bench/evaluator_test.go:12-65`, reproduced by `/tmp` test) | **3/4 = 0.75** | **2/4 = 0.5** | **2/4 = 0.5** | **1/4 = 0.25** | **1/4 = 0.25** | **1/2 = 0.5** | not defined | Synthetic traces: BUG-1 `none`; BUG-2 `verified_proof`; BUG-3 `canonical_input`; BUG-4 `observed`; `first_loss_by_stage`: canonical_input1, none1, observed1, verified_proof1. |
| Fixture default `baseline` role (`fixture-transcript.jsonl`) | not computed (`insufficient_data`) | not computed | not computed | **1/3 = 0.333333** (bug-idor seed missed; redirect found; secret missed) | **1/3 = 0.333333** | **1/1 = 1.0** | 0.0 / 0.0 hardcoded | no first-loss stages; acceptance **0.666667**, FPR 0, failures 2; fixture-provider fake, not Obsidra builtin. |
| Fixture default `candidate` role (`fixture-transcript.jsonl`) | not computed (`insufficient_data`) | not computed | not computed | **3/3 = 1.0** | **3/3 = 1.0** | **3/3 = 1.0** | 0.0 / 0.0 hardcoded | `improved`; acceptance 1.0, FPR 0, failures 0, samples cases6/positive3/negative3/control2/verified_findings3. Static synthetic candidate, not a candidate patch. |

The fixture manifest declares `route_key`, `input_key`, and `matrix_cell_key` for its 3 seeded bugs (`manifest.json:66-68`), but `bench/rsi_fixture.go` never scores these keys. Thus surface/input/matrix recall are not available from fixture output even though the manifest contains the labels. The fixture's `verified` flag is self-asserted; see R-06.

### 6.3 Actual-agent BlackboxArena evidence (separate artifact inventory; not recall scorecard)

Command output for `bench/results/*.jsonl` read-only inventory:

- 18 files, 54 JSONL rows; 18 `task_created`; 9 `run_summary`; 6 `instance_extend`; 21 `flag_solved`.
- Labs: id17 (16 files), id26 (2 files); no other lab IDs. `flag_solved`: **21, all `response_status="already_solved"`**; 6 distinct flag hashes.
- Files with complete `run_summary` (solved, wall_s, submissions): current-cbe574c-r2 (4, 662, 4); hard-off-r1 (1, 11849, 1); pw-skills-off-r2 (3, 903, 3); pw-skills-off-r3 (4, 532, 4); pw-skills-on-r2 (1, 597, 1); smoke-head-noseed (0, 3305, 0); smoke-retry (0, 3305, 0); smoke-retry2 (0, 3316, 0); smoke-retry3 (0, 3314, 0). The other 9 files have no `run_summary` (including `hard-on-r1`, which has two `flag_solved` events at wall 355/364s). All files lack the current driver’s `stop_reason`/`lab_card` summary fields.
- Five files have multiple `git_sha` values: current-cbe574c-r2 (4cad2be vs d1ac619), hard-off-r1 (six SHAs), hard-on-r1 (dd4e425 vs 11da713), smoke-head-noseed (2ec5d66 vs 23be410), smoke-retry2 (ac7c51a vs ef6c920). This prevents a single-version attribution.
- Cost in USD is not present in `bench/results`; docs’ cost figures come from retro/live DB and cannot be reproduced from these artifacts. Wall seconds and submissions are available only for 9 complete summaries and are not recall-corpus measurements.
- Offline `compare hard-off-r1 hard-on-r1`: warning missing framing, old1/new2/delta+1, **exit 2** (`/tmp` logs). This supports “do not claim completed A/B/recall improvement.”

## 7. Per-lane coverage ledger

| Lane | Status | Evidence | Owner / next action | Deferred reason / re-review |
|---|---|---|---|---|
| Ground-truth enumeration (7 declared bugs; other artifacts excluded) | **verified** | `bench/evaluator.go:70-135`, fixture `manifest.json:15-69`, fixture transcript; no other seeded ground truth in repo | Lead / record corpus inventory | Re-review if new suites/manifests added |
| Actual campaign recall/precision/first-loss | **failing (P0 R-01)** | Call-site grep: tests only; no snapshot producer; target handler only `httptest` | Lead/benchmark owner: add real campaign producer + persisted report + integration test | Deferred until campaign wiring exists; cannot fabricate baseline |
| Campaign evaluator arithmetic on synthetic maps | **verified for existing tests; at-risk** | 4 existing targeted tests pass; synthetic score print; R-07/R-08 edge defects remain | Benchmark owner: fix precision/empty-data semantics | Re-review after tests for path case/relation/JSON status |
| Fixture manifest/parser/runner | **at-risk** | R-03..R-06, R-11 reproduce; default fixture tests pass; coverage fix verified | Benchmark owner: manifest validation, normalization, evidence/precision semantics | Re-review after fixes; custom suite tests needed |
| Transcript coverage fail-closed | **verified (fixed concurrently)** | New `bench/rsi_fixture.go:425-460`, `server/rsi_eval_runner.go:191-199`; current bench coverage tests and server coverage test pass; empty/candidate-only now `incomplete` | Already fixed by another agent; retain regression tests | Re-review if runner status handling changes |
| RSI benchmark registry/ref verification/immutability | **verified mechanically; at-risk provenance** | `server/rsi_benchmark_test.go`, db benchmark tests pass; R-09 metric truth gap | RSI owner: decide if metrics need evaluator provenance/signature | Re-review if benchmark evidence is treated as proof |
| RSI report import/evaluation/promotion | **verified binding; at-risk** | Server import/promotion tests pass; R-02 static fixture improved; R-09; R-13 schema drift | RSI owner: separate smoke fixture from candidate efficacy evidence; validate imported verdict/metrics | Re-review after candidate-bound evaluation design |
| BlackboxArena results/A-B evidence | **failing/insufficient for recall/A-B** | Inventory: 18 files, 9 summaries, 21 already_solved, 5 multi-SHA; compare exit2; docs call partial | Lead: do not use 1→2 as proof; require fresh, summary-complete, single-SHA, proof-linked runs | Deferred: needs new runs/artifacts, not live targets in read-only audit |
| Benchmark target handler/service | **target handler behavior verified in isolated httptest; production service untested/failing wiring** | 4 direct handler probes reproduced; only test call site; `docker-compose.bench.yml:15` references missing/ignored `Dockerfile.bench`; `.gitignore:55-56` ignores it | Lead: provide a launchable target service in repo or document out-of-repo artifact; add end-to-end test | Deferred because `Dockerfile.bench` absent; do not run live targets |
| Docs/README claims verification | **mixed: verified / broken / stale** | §3 table; key broken claims: candidate artifact eval, proof-gated submission, exact precision, mixed-movement verdict, compare secondary metrics | Lead/docs owner: correct or qualify claims in same change as fixes | Re-review after docs update |

## 8. Commands run and exact outcomes

All Go commands used `GOCACHE=/tmp/obsidra-gocache GOMODCACHE=/tmp/obsidra-modcache GOPATH=/tmp/obsidra-gopath GOTOOLCHAIN=go1.27.5`, unset `GOSUMDB`; server/db tests used `OBSIDRA_PG_DSN=postgres://bugdotexe@localhost:5432/obsidra_audit_recall?sslmode=disable` (disposable local DB).

1. **Initial targeted bench tests (01:42 snapshot, before coverage fix):**
   `go test -count=1 -v ./bench -run 'Test(EvaluateCampaign|BenchmarkTarget|Precision|EmptyExpected|Fixture)'`
   → **PASS**, 9 tests, `ok obsidra/bench 0.509s`. (Test names: EvaluateCampaign…, BenchmarkTargetHandler…, PrecisionRequiresFullInputKeyAndVerified, PrecisionDedupesByBugID, EmptyExpectedIsNotPerfectRecall, FixtureSuiteDefaultImproved, FixtureVerdicts, FixtureErrors, SymlinkEscapeRefused.)
2. **Current targeted bench tests (after concurrent coverage fix):**
   same package regex → **PASS**, 11 tests including `TestFixtureEvaluationRejectsMissingRoleCoverage` and `TestFixtureEvaluationRejectsDuplicateRoleRows`; `ok obsidra/bench 0.095s`; log `/tmp/audit-recall-bench-current-tests.txt`.
3. **Targeted server tests with disposable DB (after current concurrent fix):**
   `go test -count=1 -v ./server -run 'TestRSI(EvaluationParsingAndValidation|EvaluationHandlersValidateBeforeDB|EvaluationPromotionAndRollbackHandlersWithDB|ImportEvaluationWithDB|ImportEvaluationRejectsUnboundOrIncompleteReport|IncompleteEvaluationBlocksPromotion|BenchmarkHandlersValidateBeforeDB|BenchmarkHandlersWithDB|FixtureTranscriptCoverageFailureBlocksPromotion)$'`
   → **PASS**, 9 tests, `ok obsidra/server 1.114s`; log `/tmp/audit-recall-server-current-tests.txt`. Earlier pre-coverage run of the first 8 also passed (`/tmp/audit-recall-server-tests.txt`).
4. **Targeted DB tests with disposable DB:**
   `go test -count=1 -v ./db -run 'Test(BenchmarkRunRecordValidationImmutabilityAndWithdrawal|BenchmarkRunListPagingAndFilters|BenchmarkReferenceVerificationTransitionAndSnapshots|BenchmarkVerificationRejectsMismatchAndMalformedRefs|ShadowEvaluationLifecycleAndTerminalImmutability|PromotionRejectsIneligibleOrMissingEvaluations)$'`
   → **PASS**, 6 tests, `ok obsidra/db 3.385s`; log `/tmp/audit-recall-db-tests.txt`. This exercised schema v70, audit rows, immutability, withdrawal, ref verification, promotion.
5. **Throwaway Go package copy:** `/tmp/obsidra-recall-repro` copied `bench/evaluator.go`, `bench/target.go`, current `bench/rsi_fixture.go`, plus `/tmp` test files; `go test -count=1 -v .` → **PASS**, `ok obsidra/bench 0.111s`, log `/tmp/audit-recall-repro-current-output.txt` (superseded pre-fix log `/tmp/audit-recall-repro-output.txt`). Confirmed:
   - `DUPLICATE_SEEDED_BUGS`: candidate vulnerability/evidence recall `0.666667` (expected unique 0.5).
   - `NO_POSITIVES_PRECISION`: precision `1`; `NO_PREDICTIONS_PRECISION`: precision `0`.
   - `WHITESPACE_EXPECTED`: samples `positive:0, negative:1`; candidate recall 0, precision 0, FPR 1.
   - `EMPTY_EVIDENCE`: candidate evidence recall 1 (empty `evidence` accepted).
   - `UPPERCASE_PATH_PRECISION`: precision 1 for path-case variant.
   - `EMPTY_NONEMPTY_MANIFEST_REPORT`: `json: unsupported value: NaN`, fmt shows all four `scope`.
   - `DEFAULT_FIXTURE`: baseline/candidate metrics exact JSON as §6.2; status completed, verdict improved.
   - `TestReproMixedMovementWithinThresholds`: verdict improved with candidate recall/evidence 0.99 vs baseline 1.0, precision 1 vs .909091.
   - `TestReproAllFourSeededTargetBugs`: BUG1 200 / tenant_beta reads INV-ALPHA-9001; BUG2 guest/owner/admin all 200 export; BUG3 200 effective_role admin; BUG4 302 Location evil — direct handler only.
6. **Pre-fix vs post-fix coverage observation:** initial `/tmp` run on 01:42 code: empty transcript `status=completed verdict=equivalent`, samples baseline/candidate 0, acceptance .5; candidate-only rows `status=completed verdict=improved`, baseline row count 0. Current code run: both `status=incomplete verdict=""` with `missing ...` error; current coverage tests pass. This defect is fixed, not an open finding.
7. **Artifact inventory / evidence commands (read-only Python, offline):**
   - Summarized 18 JSONL files: 54 rows, 9 `run_summary`, 9 without, 21 `flag_solved` all `already_solved`, 6 distinct flag hashes, labs 17/26, 5 multi-SHA files. Logs/output in transcript; no live network.
   - `python3 bench/blackboxarena_eval.py compare bench/results/blackboxarena-hard-off-r1-...jsonl bench/results/blackboxarena-hard-on-r1-...jsonl` → warning framing metadata missing, table lab26 old1/new2/+1, **exit code 2**; log `/tmp` command output.
   - `test -e Dockerfile.bench` → exit **1** (absent); `.gitignore:55-56` ignores `/Dockerfile.bench`.
8. **Hash baseline check:** `shasum -a 256 -c /tmp/audit-recall-baseline.sha` captured at 01:42; initial check showed `bench/rsi_fixture.go: FAILED` and concurrent files/timestamps as §0. Our own writes were confined to `/tmp/audit-recall*.txt`, `/tmp/obsidra-recall-repro/**`, and DB scratch state; no repo file was written by this agent.

## 9. Blockers, unknowns, limitations

- **No actual-agent campaign artifact exists** for either corpus (7 bugs). Thus all real found/proved/recall values are `unknown/insufficient_data`; do not convert synthetic candidate/unit maps into Obsidra outcomes.
- **No live targets or LLM calls** were used (per read-only scope). The 4 target bugs were reproduced only against an in-process `httptest` handler. BlackboxArena platform rules/earned-flag semantics are documented and artifact-observed, not re-tested live.
- **BlackboxArena artifacts are historical and incomplete:** 9/18 lack `run_summary`, all 21 accepted solves are `already_solved`, and 5 mix SHAs. Cost is unavailable in the result files; docs’ retro costs are not verifiable from repo artifacts without live DB. No competitor baseline exists in the files; none was invented.
- **Docker/benchmark service not runnable from current tree:** `Dockerfile.bench` is absent and gitignored; no production mount of `NewBenchmarkTargetHandler`. This reinforces R-01; not a live-target test.
- **Full test suite not run** (targeted only as required). No production DB/runs accessed; only disposable `obsidra_audit_recall` and scratch DBs created by targeted tests.
- **Concurrent edits:** another agent changed fixture coverage/runner/server between 01:52–01:55; this report’s source snapshot is current as of ~02:05. Re-review hashes before applying fixes, particularly `bench/rsi_fixture.go`, `server/rsi_eval_runner.go`, and coverage tests.

## 10. Recommended next steps (priority order)

1. **P0/R-01:** Build a real campaign producer that writes a complete `CampaignSnapshot` from Obsidra task records (scope, observed routes, canonical inputs, matrix cells, intents/probes, persisted observations, candidate/verified findings, rendered reports, submissions) and invokes/persists `EvaluateCampaign` with explicit corpus version and `insufficient_data` status when fields are missing. Add one deterministic local end-to-end campaign test (no external live target) against the benchmark handler. Until then, report actual baseline as **unknown**.
2. **P1/R-02:** Stop treating a static fixture transcript as candidate-efficacy evidence. Either execute the candidate patch against the benchmark suite and bind results to `CandidateSHA256`, or label fixture-runner results as synthetic smoke tests that cannot satisfy promotion. Add regression test with two distinct patches producing distinct evaluations.
3. **P2/R-03–R-08:** Validate fixture manifest uniqueness/mapping/class; normalize `expected`/kind; return explicit `undefined/insufficient_data` for zero denominators instead of 1.0/0.0; require evidence/proof for evidence recall; use canonical path/relation matching; add JSON-safe status for empty snapshots and avoid false `scope` attribution when telemetry is absent.
4. **P2/R-09, R-13:** Recompute or validate metrics/verdicts at import/record time (or sign trusted evaluator outputs), store corpus/ground-truth digest; canonicalize fixture runner/import metric shape and regenerate the sample report from the manifest.
5. **P2/R-10:** Do not cite the hard A/B 1→2 as completed improvement. For future BlackboxArena runs record fresh `correct` vs `already_solved`, finding/proof IDs per flag, pinned single SHA, complete `run_summary`/`stop_reason`, and compare wall/submissions/framing; treat costs separately with explicit provenance.
6. **P3/docs:** Correct candidate-artifact-evaluation, proof-gated submission, “exact-match precision,” mixed-movement verdict, and secondary-metric claims; version the campaign manifest and align sample fixtures/docs with actual output.

## 11. Workspace-integrity confirmation

I made **no writes** under `/Users/bugdotexe/Desktop/obsidra-main`. All audit artifacts and throwaway tests were written under `/tmp` (`/tmp/audit-recall.md`, `/tmp/audit-recall-*.txt`, `/tmp/obsidra-recall-repro/**`, `/tmp/audit-recall-baseline.sha`). I did not run any live target or LLM call. Workspace changes listed in §0 were made concurrently by another agent; the current checked-in/untracked tree reflects those edits at report time.
