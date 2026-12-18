package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
)

var rsiSynthEvalSeq int64

func rsiPromotedForPolicy(t *testing.T, s *Server, pg *db.DB, prefix, target, root string) (int64, int64) {
	t.Helper()
	ctx := context.Background()
	cid, _ := rsiServerFixture(t, s, pg, prefix, target, root)
	ev, err := pg.CreateShadowEvaluation(ctx, db.ShadowEvaluationInput{
		CandidateID: cid, Evaluator: db.ShadowEvaluatorBenchReportImport, SuiteKey: "rsi-fixture-suite", SuiteVersion: "1", FixtureVersion: "fx", BaselineVersion: "builtin", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create eval: %v", err)
	}
	done, err := pg.CompleteShadowEvaluation(ctx, ev.ID, db.ShadowEvalCompleted, db.BenchmarkVerdictImproved,
		json.RawMessage(recallJSON(t, recallBenchmarkMetricsValid())),
		json.RawMessage(`{"evaluator_version":"bench-report-import/1"}`), "", "operator")
	if err != nil {
		t.Fatalf("complete eval: %v", err)
	}
	res, err := pg.TransitionStrategyCandidateWithOptions(ctx, cid, db.CandidateStatusPromoted, "operator", "fixture promote", db.CandidateTransitionOptions{EvaluationID: done.ID})
	if err != nil || res.Activation == nil || res.Activation.VersionID == nil {
		t.Fatalf("promote: %v %+v", err, res)
	}
	active, err := pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active == nil {
		t.Fatalf("active after promote: %+v err=%v", active, err)
	}
	return cid, active.ID
}

func rsiSetAutoPolicy(t *testing.T, pg *db.DB, target, policy string) {
	t.Helper()
	if _, err := pg.SetRollbackPolicy(context.Background(), target, json.RawMessage(policy), "operator", "fixture policy"); err != nil {
		t.Fatalf("set policy %s: %v", policy, err)
	}
}

func rsiSynthEval(cid int64, verdict, metrics string, completed *time.Time) db.ShadowEvaluation {
	return db.ShadowEvaluation{
		ID: atomic.AddInt64(&rsiSynthEvalSeq, 1), CandidateID: cid, Evaluator: db.ShadowEvaluatorBenchReportImport, Status: db.ShadowEvalCompleted,
		Verdict: verdict, Metrics: json.RawMessage(metrics), CompletedAt: completed,
	}
}

func rsiPolicyActiveAndRollbacks(t *testing.T, pg *db.DB, target string, wantActive int64) []db.StrategyRollback {
	t.Helper()
	active, err := pg.ResolveActiveStrategy(context.Background(), target)
	if err != nil {
		t.Fatalf("resolve active: %v", err)
	}
	if wantActive == 0 {
		if active != nil {
			t.Fatalf("active = %+v, want builtin nil", active)
		}
	} else if active == nil || active.ID != wantActive {
		t.Fatalf("active = %+v, want %d", active, wantActive)
	}
	rbs, _, err := pg.ListStrategyRollbacks(context.Background(), target, 20, 0)
	if err != nil {
		t.Fatalf("list rollbacks: %v", err)
	}
	return rbs
}

func TestAutoRollbackPolicyGatesFailClosedAndEnforceAllKeys(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	now := time.Now().UTC()
	old := now.Add(-2 * time.Hour)

	type sub struct {
		name       string
		policy     string
		verdict    string
		metrics    string
		completed  *time.Time
		wantRolled bool
	}
	subs := []sub{
		{"missing samples fails closed", `{"auto_rollback":true,"min_samples":5}`, "regressed", `{"samples":{},"regressions":[{"metric":"control:c1","severity":"blocking"}]}`, &now, false},
		{"zero cases fails closed", `{"auto_rollback":true,"min_samples":3}`, "regressed", `{"samples":{"cases":0}}`, &now, false},
		{"string cases fails closed", `{"auto_rollback":true,"min_samples":3}`, "regressed", `{"samples":{"cases":"5"}}`, &now, false},
		{"malformed metrics fails closed", `{"auto_rollback":true,"min_samples":3}`, "regressed", `{"samples":`, &now, false},
		{"below min samples", `{"auto_rollback":true,"min_samples":5}`, "regressed", `{"samples":{"cases":2}}`, &now, false},
		{"blocked verdict never rolls back", `{"auto_rollback":true,"min_samples":2}`, "blocked", `{"samples":{"cases":5}}`, &now, false},
		{"outside evaluation window", `{"auto_rollback":true,"min_samples":2,"evaluation_window_hours":1}`, "regressed", `{"samples":{"cases":5}}`, &old, false},
		{"missing verified findings fails closed", `{"auto_rollback":true,"min_samples":2,"min_verified_findings":2}`, "regressed", `{"samples":{"cases":5},"candidate":{"acceptance_rate":0.5}}`, &now, false},
		{"verified findings below threshold", `{"auto_rollback":true,"min_samples":2,"min_verified_findings":2}`, "regressed", `{"samples":{"cases":5,"verified_findings":1}}`, &now, false},
		{"max error rate satisfied", `{"auto_rollback":true,"min_samples":2,"max_error_rate":0.1}`, "improved", `{"samples":{"cases":4},"failures":{"candidate":0},"candidate":{"acceptance_rate":1}}`, &now, false},
		{"max error rate breached", `{"auto_rollback":true,"min_samples":2,"max_error_rate":0.1}`, "improved", `{"samples":{"cases":4},"failures":{"candidate":2},"candidate":{"acceptance_rate":0.5}}`, &now, true},
		{"recent window regressed breaches", `{"auto_rollback":true,"min_samples":2,"evaluation_window_hours":1}`, "regressed", `{"samples":{"cases":5}}`, &now, true},
		{"verified findings threshold met", `{"auto_rollback":true,"min_samples":2,"min_verified_findings":2}`, "regressed", `{"samples":{"cases":5,"verified_findings":2}}`, &now, true},
	}
	for i, tc := range subs {
		t.Run(tc.name, func(t *testing.T) {
			prefix := fmt.Sprintf("rsipol%d_%d", time.Now().UnixNano(), i)
			target := "tool-guidance:" + prefix
			cid, versionID := rsiPromotedForPolicy(t, s, pg, prefix, target, root)
			rsiSetAutoPolicy(t, pg, target, tc.policy)
			ev := rsiSynthEval(cid, tc.verdict, tc.metrics, tc.completed)
			s.maybeAutoRollback(ctx, target, ev)
			rbs := rsiPolicyActiveAndRollbacks(t, pg, target, func() int64 {
				if tc.wantRolled {
					return 0
				}
				return versionID
			}())
			if tc.wantRolled {
				if len(rbs) != 1 || rbs[0].Outcome != db.RollbackOutcomeSucceeded || rbs[0].Trigger != db.RollbackTriggerAutomatic {
					t.Fatalf("rollbacks = %+v, want one succeeded automatic", rbs)
				}
				var evInfo struct {
					EvaluationID int64 `json:"evaluation_id"`
				}
				if err := json.Unmarshal(rbs[0].Evidence, &evInfo); err != nil || evInfo.EvaluationID != ev.ID {
					t.Fatalf("rollback evidence = %s err=%v, want evaluation_id %d", rbs[0].Evidence, err, ev.ID)
				}
			} else if len(rbs) != 0 {
				t.Fatalf("unexpected rollbacks = %+v", rbs)
			}
		})
	}
}

func TestAutoRollbackConcurrentIdempotentAndStaleExpectationSafe(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("rsirac%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, versionID := rsiPromotedForPolicy(t, s, pg, prefix, target, root)
	rsiSetAutoPolicy(t, pg, target, `{"auto_rollback":true,"min_samples":2}`)
	now := time.Now().UTC()
	ev := rsiSynthEval(cid, "regressed", `{"samples":{"cases":4}}`, &now)

	const workers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s.maybeAutoRollback(ctx, target, ev)
		}()
	}
	close(start)
	wg.Wait()
	rbs := rsiPolicyActiveAndRollbacks(t, pg, target, 0)
	if len(rbs) != 1 || rbs[0].Outcome != db.RollbackOutcomeSucceeded || rbs[0].Trigger != db.RollbackTriggerAutomatic {
		t.Fatalf("concurrent auto-rollback rows = %+v, want exactly one succeeded", rbs)
	}
	// Replaying the same evaluation cannot roll back a further/unrelated version.
	s.maybeAutoRollback(ctx, target, ev)
	if again := rsiPolicyActiveAndRollbacks(t, pg, target, 0); len(again) != 1 {
		t.Fatalf("replayed evaluation appended rollbacks: %+v", again)
	}
	// Promotion/rollback serialization: after a fresh promotion, a stale
	// expectation targeting the old active version is refused and leaves the
	// new active version untouched.
	prefix2 := fmt.Sprintf("rsistale%d", time.Now().UnixNano())
	target2 := "tool-guidance:" + prefix2
	cid2, _ := rsiPromotedForPolicy(t, s, pg, prefix2, target2, root)
	active, err := pg.ResolveActiveStrategy(ctx, target2)
	if err != nil || active == nil {
		t.Fatalf("resolve active2: %v", err)
	}
	staleID := active.ID + 999999
	_, _, _, rerr := pg.RollbackTargetExpected(ctx, target2, db.RollbackTriggerOperator, "operator", "stale expectation", map[string]any{}, db.RollbackExpectation{RequireActive: true, ActiveVersionID: &staleID})
	if rerr == nil {
		t.Fatal("stale expectation rollback must be refused")
	}
	active2, _ := pg.ResolveActiveStrategy(ctx, target2)
	if active2 == nil || active2.ID != active.ID || active2.CandidateID == nil || *active2.CandidateID != cid2 {
		t.Fatalf("stale rollback moved active pointer: %+v", active2)
	}
	_ = versionID
}

func TestRollbackRetryHandlerPreValidatesReasonAndIncludesFailedRow(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("rsiret%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	_, _ = rsiPromotedForPolicy(t, s, pg, prefix, target, root)
	// Seed a failed rollback row matching current target state (active=version, previous=nil)
	// then break expectation by changing previous to a different-target version so a
	// retry fails verification and must surface the new failed row.
	active, _ := pg.ResolveActiveStrategy(ctx, target)
	otherVer, err := pg.CreateStrategyVersion(ctx, db.StrategyVersionInput{Target: "worker-prompt", VersionLabel: "retry-other-" + prefix, Artifact: json.RawMessage(`{"kind":"prompt","text":"other"}`), CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	var failedID int64
	if err := pg.QueryRowContext(ctx, `INSERT INTO rsi_strategy_rollbacks(target,from_version_id,to_version_id,trigger,reason,evidence,actor,outcome,error,completed_at)
VALUES($1,$2,NULL,'operator','simulated failure','{}','operator','failed','simulated',now()) RETURNING id`, target, active.ID).Scan(&failedID); err != nil {
		t.Fatal(err)
	}
	// Target previous is nil, matching old.ToVersionID; retry will succeed (v -> builtin).
	// For failure-surfacing path, first test over-long reason is 400 before DB.
	longReason := strings.Repeat("x", 2001)
	rec := rsiMemoryCall(s.rsiRollbackRetry, http.MethodPost, fmt.Sprintf("/api/rsi/rollbacks/%d/retry", failedID), `{"reason":"`+longReason+`"}`, map[string]string{"id": fmt.Sprint(failedID)})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("overlong retry reason = %d, want 400", rec.Code)
	}
	// Now corrupt target previous to make retry verification fail; retry must
	// return 409 including the new failed rollback row.
	if _, err := pg.ExecContext(ctx, `UPDATE rsi_strategy_targets SET previous_version_id=$1 WHERE target=$2`, otherVer.ID, target); err != nil {
		t.Fatal(err)
	}
	// Re-seed failed row matching corrupted previous so expectation pin matches;
	// alternatively the original failed row expects previous=nil and will be
	// refused as target-changed before verification. Use RollbackExpectation
	// through DB to create a verification-failed row for the corrupted state:
	rbFail, _, _, rerr := pg.RollbackTarget(ctx, target, db.RollbackTriggerOperator, "operator", "corrupt previous", nil)
	if rerr == nil || rbFail.Outcome != db.RollbackOutcomeFailed {
		t.Fatalf("seed verification failure = %+v err=%v", rbFail, rerr)
	}
	// Retrying the new failed row with the corrupted state would also fail; we
	// need verification to fail and handler to include the row. Reuse the new
	// failed row directly: target matches from/to (from=active, to=corrupt other),
	// so retry re-runs verification and fails verification again.
	rec = rsiMemoryCall(s.rsiRollbackRetry, http.MethodPost, fmt.Sprintf("/api/rsi/rollbacks/%d/retry", rbFail.ID), `{"reason":"retry corrupt"}`, map[string]string{"id": fmt.Sprint(rbFail.ID)})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"rollback"`) || !strings.Contains(rec.Body.String(), `"outcome":"failed"`) {
		t.Fatalf("retry verification failure = %d body=%s", rec.Code, rec.Body.String())
	}
	_ = httptest.NewRecorder
}

func TestAutoRollbackMinVerifiedFindingsViaImportedReport(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("rsiimpminvf%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, versionID := rsiPromotedForPolicy(t, s, pg, prefix, target, root)
	rsiSetAutoPolicy(t, pg, target, `{"auto_rollback":true,"min_samples":2,"min_verified_findings":2}`)
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	regressed := recallRegressedMetrics()
	regressed["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6, "verified_findings": 3}
	report := fmt.Sprintf(`{"schema":"obsidra.bench-report/1","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1","subject_kind":"candidate","subject_version":"v1","subject_sha256":%q,"verdict":"regressed","metrics":%s}`, digest, recallJSON(t, regressed))
	if err := os.WriteFile(filepath.Join(root, "regressed-vf.json"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := rsiMemoryCall(s.rsiEvaluationCreate, http.MethodPost, fmt.Sprintf("/api/rsi/candidates/%d/evaluations", cid),
		`{"evaluator":"bench-report-import/1","report_ref":"regressed-vf.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"verdict":"regressed"`) {
		t.Fatalf("imported regressed evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	// min_samples 2 and verified_findings 3 >= 2 are satisfied via API-produced
	// metrics, so the regressed evaluation triggers the automatic rollback.
	rbs := rsiPolicyActiveAndRollbacks(t, pg, target, 0)
	if len(rbs) != 1 || rbs[0].Outcome != db.RollbackOutcomeSucceeded || rbs[0].Trigger != db.RollbackTriggerAutomatic || rbs[0].FromVersionID == nil || *rbs[0].FromVersionID != versionID {
		t.Fatalf("auto rollback via imported verified_findings = %+v", rbs)
	}
	// A regressed imported report WITHOUT verified_findings under the same policy
	// must fail closed (no rollback); promote again then import it.
	prefix2 := fmt.Sprintf("rsiimpminvf2%d", time.Now().UnixNano())
	target2 := "tool-guidance:" + prefix2
	cid2, version2 := rsiPromotedForPolicy(t, s, pg, prefix2, target2, root)
	rsiSetAutoPolicy(t, pg, target2, `{"auto_rollback":true,"min_samples":2,"min_verified_findings":2}`)
	cand2, _ := pg.GetStrategyCandidate(ctx, cid2)
	digest2, _ := db.StrategyArtifactDigest(cand2.Patch)
	regressed2 := recallRegressedMetrics()
	regressed2["samples"] = map[string]any{"cases": 6, "positive": 3, "negative": 3, "control": 2, "baseline": 6, "candidate": 6}
	report2 := fmt.Sprintf(`{"schema":"obsidra.bench-report/1","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1","subject_kind":"candidate","subject_version":"v1","subject_sha256":%q,"verdict":"regressed","metrics":%s}`, digest2, recallJSON(t, regressed2))
	if err := os.WriteFile(filepath.Join(root, "regressed-novf.json"), []byte(report2), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = rsiMemoryCall(s.rsiEvaluationCreate, http.MethodPost, fmt.Sprintf("/api/rsi/candidates/%d/evaluations", cid2),
		`{"evaluator":"bench-report-import/1","report_ref":"regressed-novf.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`,
		map[string]string{"id": fmt.Sprint(cid2)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("imported regressed no-vf evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	rbs2 := rsiPolicyActiveAndRollbacks(t, pg, target2, version2)
	if len(rbs2) != 0 {
		t.Fatalf("missing verified_findings must fail closed, got rollbacks %+v", rbs2)
	}
}

// Imported reports may express cost via the allowlisted cost_ratio metric
// instead of an absolute cost_usd pair. The auto-rollback threshold is defined
// on delta.cost_ratio, so the importer must carry that value into delta.
func TestAutoRollbackMaxCostRatioViaImportedReport(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	root := t.TempDir()
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	prefix := fmt.Sprintf("rsiimpcostratio%d", time.Now().UnixNano())
	target := "tool-guidance:" + prefix
	cid, versionID := rsiPromotedForPolicy(t, s, pg, prefix, target, root)
	rsiSetAutoPolicy(t, pg, target, `{"auto_rollback":true,"max_cost_ratio":2}`)
	cand, err := pg.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := db.StrategyArtifactDigest(cand.Patch)
	if err != nil {
		t.Fatal(err)
	}
	costMetrics := recallImprovedMetrics()
	costMetrics["cost_ratio"] = 5
	report := fmt.Sprintf(`{"schema":"obsidra.bench-report/1","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","evaluator":"bench-report-import/1","subject_kind":"candidate","subject_version":"v1","subject_sha256":%q,"verdict":"improved","metrics":%s}`, digest, recallJSON(t, costMetrics))
	if err := os.WriteFile(filepath.Join(root, "cost-ratio.json"), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := rsiMemoryCall(s.rsiEvaluationCreate, http.MethodPost, fmt.Sprintf("/api/rsi/candidates/%d/evaluations", cid),
		`{"evaluator":"bench-report-import/1","report_ref":"cost-ratio.json","suite_key":"rsi-fixture-suite","suite_version":"1.0","fixture_version":"fx-1.0","async":false}`,
		map[string]string{"id": fmt.Sprint(cid)})
	if rec.Code != http.StatusCreated {
		t.Fatalf("imported cost_ratio evaluation = %d body=%s", rec.Code, rec.Body.String())
	}
	rbs := rsiPolicyActiveAndRollbacks(t, pg, target, 0)
	if len(rbs) != 1 || rbs[0].Outcome != db.RollbackOutcomeSucceeded || rbs[0].Trigger != db.RollbackTriggerAutomatic || rbs[0].FromVersionID == nil || *rbs[0].FromVersionID != versionID {
		t.Fatalf("auto rollback via imported cost_ratio = %+v", rbs)
	}
}
