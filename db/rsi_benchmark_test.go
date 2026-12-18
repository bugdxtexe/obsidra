package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestBenchmarkRunRecordValidationImmutabilityAndWithdrawal(t *testing.T) {
	d := openScratchDB(t, "_rsi_benchmark_record_it")
	ctx := context.Background()
	root := rsiTestArtifactRoot(t)

	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "bench-run-candidate", Target: "planner-prompt", Hypothesis: "benchmark run validation", CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := StrategyArtifactDigest(c.Patch)
	if err != nil {
		t.Fatal(err)
	}
	ref, sha := rsiWriteTestArtifact(t, root, "reports/run.json", `{"fixture":true}`)
	valid := BenchmarkRunInput{
		RunKey: "bench:record-2026-12-16-001", Target: "planner-prompt", SubjectKind: BenchmarkSubjectCandidate,
		CandidateID: &cid, SubjectVersion: "candidate-v1", SubjectSHA256: digest,
		Evaluator: "fixture-runner/1", SuiteKey: "rsi-fixture-suite", SuiteVersion: "2026-12-16.1",
		FixtureVersion: "fixture-2026-12-16.1", BaselineVersion: "builtin",
		Metrics: rsiValidBenchmarkMetricsJSON(t, BenchmarkVerdictImproved), ResultSummary: "improved",
		Verdict: BenchmarkVerdictImproved, Status: BenchmarkStatusCompleted,
		ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "operator",
	}

	mutate := func(fn func(*BenchmarkRunInput)) BenchmarkRunInput {
		in := valid
		fn(&in)
		return in
	}
	badInputs := []BenchmarkRunInput{
		mutate(func(in *BenchmarkRunInput) { in.RunKey = "x" }),
		mutate(func(in *BenchmarkRunInput) { in.RunKey = "has space" }),
		mutate(func(in *BenchmarkRunInput) { in.RunKey = "bad/key" }),
		mutate(func(in *BenchmarkRunInput) { in.Target = "" }),
		mutate(func(in *BenchmarkRunInput) { in.SubjectKind = "bogus" }),
		mutate(func(in *BenchmarkRunInput) { in.SubjectSHA256 = "not-a-digest" }),
		mutate(func(in *BenchmarkRunInput) { in.SubjectSHA256 = strings.Repeat("a", 64) }),
		mutate(func(in *BenchmarkRunInput) { in.Status = "bogus" }),
		mutate(func(in *BenchmarkRunInput) { in.Status = BenchmarkStatusCompleted; in.Verdict = "" }),
		mutate(func(in *BenchmarkRunInput) { in.Verdict = "bogus" }),
		mutate(func(in *BenchmarkRunInput) { in.Metrics = json.RawMessage(`[1]`) }),
		mutate(func(in *BenchmarkRunInput) { in.Metrics = nil }),
		mutate(func(in *BenchmarkRunInput) { in.ArtifactRef = "https://example.test/run.json" }),
		mutate(func(in *BenchmarkRunInput) { in.ArtifactRef = "../escape.json" }),
		mutate(func(in *BenchmarkRunInput) { in.ArtifactSHA256 = "" }),
		mutate(func(in *BenchmarkRunInput) { in.ArtifactSHA256 = strings.Repeat("0", 64) }),
		mutate(func(in *BenchmarkRunInput) { in.CreatedBy = "" }),
		mutate(func(in *BenchmarkRunInput) { in.CandidateID = nil }),
		mutate(func(in *BenchmarkRunInput) { in.CandidateID = ptrInt64(99999999) }),
		mutate(func(in *BenchmarkRunInput) { in.Target = "worker-prompt" }),
		mutate(func(in *BenchmarkRunInput) { in.Status = BenchmarkStatusFailed; in.ArtifactRef = ""; in.Verdict = "" }),
	}
	for i, in := range badInputs {
		if _, err := d.RecordBenchmarkRun(ctx, in); !errors.Is(err, ErrInvalidBenchmarkRun) {
			t.Fatalf("bad input #%d accepted or wrong error: err=%v", i, err)
		}
	}

	run, err := d.RecordBenchmarkRun(ctx, valid)
	if err != nil {
		t.Fatalf("record valid run: %v", err)
	}
	if run.ID == 0 || run.RunKey != valid.RunKey || run.Status != BenchmarkStatusCompleted || run.SubjectSHA256 != digest {
		t.Fatalf("recorded run = %+v", run)
	}
	// Duplicate run_key is a conflict.
	if _, err := d.RecordBenchmarkRun(ctx, valid); !errors.Is(err, ErrBenchmarkRunExists) {
		t.Fatalf("duplicate run_key err = %v, want ErrBenchmarkRunExists", err)
	}
	// Audit row was written in the same transaction.
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "benchmark_run", ObjectID: valid.RunKey})
	if err != nil || len(rows) != 1 || rows[0].Action != "benchmark.record" || rows[0].Actor != "operator" {
		t.Fatalf("benchmark record audit rows = %+v err=%v", rows, err)
	}

	// Immutable content: direct UPDATE and DELETE are rejected by the DB trigger.
	if _, err := d.Exec(`UPDATE rsi_benchmark_runs SET result_summary='tampered' WHERE run_key=$1`, valid.RunKey); err == nil {
		t.Fatal("UPDATE benchmark run content must be rejected")
	}
	if _, err := d.Exec(`DELETE FROM rsi_benchmark_runs WHERE run_key=$1`, valid.RunKey); err == nil {
		t.Fatal("DELETE benchmark run must be rejected")
	}
	if _, err := d.Exec(`TRUNCATE rsi_benchmark_runs`); err == nil {
		t.Fatal("TRUNCATE rsi_benchmark_runs must be rejected by trigger")
	}

	// Withdrawal requires a reason and succeeds for an unreferenced run.
	if _, err := d.WithdrawBenchmarkRun(ctx, valid.RunKey, "operator", " "); !errors.Is(err, ErrInvalidBenchmarkRun) {
		t.Fatalf("withdraw without reason err = %v, want ErrInvalidBenchmarkRun", err)
	}
	withdrawn, err := d.WithdrawBenchmarkRun(ctx, valid.RunKey, "operator", "recorded wrong fixture")
	if err != nil || withdrawn.WithdrawnAt == nil || withdrawn.WithdrawnBy != "operator" || withdrawn.WithdrawReason != "recorded wrong fixture" {
		t.Fatalf("withdraw = %+v err=%v", withdrawn, err)
	}
	// A withdrawn run is immutable (content + repeat withdrawal refused).
	if _, err := d.Exec(`UPDATE rsi_benchmark_runs SET result_summary='tampered' WHERE run_key=$1`, valid.RunKey); err == nil {
		t.Fatal("UPDATE withdrawn benchmark run must be rejected")
	}
	if _, err := d.WithdrawBenchmarkRun(ctx, valid.RunKey, "operator", "again"); !errors.Is(err, ErrBenchmarkRunImmutable) {
		t.Fatalf("second withdraw err = %v, want ErrBenchmarkRunImmutable", err)
	}
	if _, err := d.WithdrawBenchmarkRun(ctx, "missing:run", "operator", "reason"); !errors.Is(err, ErrBenchmarkRunNotFound) {
		t.Fatalf("missing withdraw err = %v, want ErrBenchmarkRunNotFound", err)
	}
	// Audit row for withdrawal.
	rows, _, err = d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "benchmark_run", ObjectID: valid.RunKey})
	if err != nil || len(rows) != 2 || rows[0].Action != "benchmark.withdraw" {
		t.Fatalf("withdraw audit rows = %+v err=%v", rows, err)
	}
}

func TestBenchmarkRunListPagingAndFilters(t *testing.T) {
	d := openScratchDB(t, "_rsi_benchmark_list_it")
	ctx := context.Background()
	root := rsiTestArtifactRoot(t)
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "list-candidate", Target: "worker-prompt", Hypothesis: "list test", CreatedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	c, _ := d.GetStrategyCandidate(ctx, cid)
	digest, _ := StrategyArtifactDigest(c.Patch)
	mk := func(key, suite string) BenchmarkRun {
		ref, sha := rsiWriteTestArtifact(t, root, "reports/"+strings.ReplaceAll(key, "/", "_")+".json", `{"k":"`+key+`"}`)
		run, err := d.RecordBenchmarkRun(ctx, BenchmarkRunInput{
			RunKey: key, Target: "worker-prompt", SubjectKind: BenchmarkSubjectCandidate, CandidateID: &cid,
			SubjectVersion: "v1", SubjectSHA256: digest, Evaluator: ShadowEvaluatorBenchReportImport,
			SuiteKey: suite, SuiteVersion: "1", FixtureVersion: "fx1", Metrics: rsiValidBenchmarkMetricsJSON(t, BenchmarkVerdictEquivalent),
			ResultSummary: "ok", Verdict: BenchmarkVerdictEquivalent, Status: BenchmarkStatusCompleted,
			ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "op",
		})
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	r1 := mk("suite-a:run-1", "suite-a")
	r2 := mk("suite-a:run-2", "suite-a")
	r3 := mk("suite-b:run-1", "suite-b")
	list, hasMore, err := d.ListBenchmarkRuns(ctx, BenchmarkRunFilter{}, 2, 0)
	if err != nil || len(list) != 2 || !hasMore || list[0].ID != r3.ID || list[1].ID != r2.ID {
		t.Fatalf("list newest first: %+v hasMore=%v err=%v", list, hasMore, err)
	}
	list, hasMore, err = d.ListBenchmarkRuns(ctx, BenchmarkRunFilter{}, 2, r2.ID)
	if err != nil || len(list) != 1 || hasMore || list[0].ID != r1.ID {
		t.Fatalf("before cursor: %+v hasMore=%v err=%v", list, hasMore, err)
	}
	list, _, err = d.ListBenchmarkRuns(ctx, BenchmarkRunFilter{SuiteKey: "suite-a"}, 10, 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("suite filter: %+v err=%v", list, err)
	}
	list, _, err = d.ListBenchmarkRuns(ctx, BenchmarkRunFilter{CandidateID: &cid}, 10, 0)
	if err != nil || len(list) != 3 {
		t.Fatalf("candidate filter: %+v err=%v", list, err)
	}
}

func TestBenchmarkReferenceVerificationTransitionAndSnapshots(t *testing.T) {
	d := openScratchDB(t, "_rsi_benchmark_verify_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "verify-candidate", Target: "planner-prompt", Hypothesis: "verification", CreatedBy: "operator",
		Patch: json.RawMessage(`{"kind":"prompt","text":"fixture patch"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", "selected"); err != nil {
		t.Fatal(err)
	}

	// 1. Legacy-shaped ref is flagged and refused.
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`[{"evaluator":"blackboxarena","score":0.42}]`), "legacy"); err != nil {
		t.Fatal(err)
	}
	c, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if c.BenchmarkEvidence == nil || c.BenchmarkEvidence.Verified || len(c.BenchmarkEvidence.Refs) != 1 || c.BenchmarkEvidence.Refs[0].Status != "legacy_unverified" {
		t.Fatalf("legacy evidence = %+v", c.BenchmarkEvidence)
	}
	err = d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "legacy ref")
	if !errors.Is(err, ErrBenchmarkEvidenceRequired) || !strings.Contains(err.Error(), "legacy") {
		t.Fatalf("legacy shadow err = %v, want ErrBenchmarkEvidenceRequired mentioning legacy", err)
	}
	rows, _ := d.ListStrategyCandidates(ctx, "", 10)
	if len(rows) != 1 || rows[0].Status != CandidateStatusBenchmarked {
		t.Fatalf("refused shadow changed status: %+v", rows)
	}

	// 2. Unknown run key.
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["missing:run-key"]`), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", ""); !errors.Is(err, ErrBenchmarkEvidenceRequired) || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown ref err = %v", err)
	}

	// 3. Valid candidate run recorded with artifact root; ref passes.
	run := rsiRecordTestBenchmarkRun(t, d, cid, "bench:verify-1")

	// 4. Expected digest mismatch refused.
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`[{"run_key":"bench:verify-1","expected_digest":"`+strings.Repeat("f", 64)+`"}]`), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", ""); !errors.Is(err, ErrBenchmarkEvidenceRequired) || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected_digest mismatch err = %v", err)
	}

	// 5. Valid ref succeeds and freezes a resolved evidence snapshot.
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["bench:verify-1"]`), "fixture run"); err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "verified evidence"); err != nil {
		t.Fatalf("shadow with verified ref: %v", err)
	}
	var snapshotCount int
	if err := d.QueryRow(`SELECT count(*) FROM rsi_candidate_evidence_snapshots WHERE candidate_id=$1 AND transition='shadow'`, cid).Scan(&snapshotCount); err != nil || snapshotCount != 1 {
		t.Fatalf("shadow evidence snapshots = %d err=%v, want 1", snapshotCount, err)
	}
	c, _ = d.GetStrategyCandidate(ctx, cid)
	if c.BenchmarkEvidence == nil || !c.BenchmarkEvidence.Verified || len(c.BenchmarkEvidence.Refs) != 1 || c.BenchmarkEvidence.Refs[0].Status != "verified" || c.BenchmarkEvidence.Refs[0].RunID != run.ID {
		t.Fatalf("verified candidate evidence = %+v", c.BenchmarkEvidence)
	}
	snaps, err := d.ListCandidateEvidenceSnapshots(ctx, cid)
	if err != nil || len(snaps) != 1 || snaps[0].Transition != "shadow" || len(snaps[0].RefsDigest) != 64 || snaps[0].VerifiedBy != "operator" {
		t.Fatalf("snapshots = %+v err=%v", snaps, err)
	}
	var resolved []ResolvedBenchmarkRef
	if err := json.Unmarshal(snaps[0].ResolvedRefs, &resolved); err != nil || len(resolved) != 1 || resolved[0].RunKey != "bench:verify-1" || resolved[0].MetricsDigest == "" || resolved[0].ArtifactSHA256 != run.ArtifactSHA256 {
		t.Fatalf("resolved refs = %+v err=%v", resolved, err)
	}
	// Evidence snapshot is append-only.
	if _, err := d.Exec(`UPDATE rsi_candidate_evidence_snapshots SET refs_digest=$2 WHERE candidate_id=$1`, cid, strings.Repeat("0", 64)); err == nil {
		t.Fatal("UPDATE evidence snapshot must be rejected")
	}
	if _, err := d.Exec(`DELETE FROM rsi_candidate_evidence_snapshots WHERE candidate_id=$1`, cid); err == nil {
		t.Fatal("DELETE evidence snapshot must be rejected")
	}

	// 6. Referenced run cannot be withdrawn (service and trigger) and cannot be deleted.
	if _, err := d.WithdrawBenchmarkRun(ctx, "bench:verify-1", "operator", "try while shadowed"); !errors.Is(err, ErrBenchmarkRunReferenced) {
		t.Fatalf("withdraw referenced run err = %v, want ErrBenchmarkRunReferenced", err)
	}
	if _, err := d.Exec(`UPDATE rsi_benchmark_runs SET withdrawn_at=now(), withdrawn_by='x', withdraw_reason='y' WHERE run_key='bench:verify-1'`); err == nil {
		t.Fatal("trigger must reject withdrawing a referenced run")
	}

	// 7. Promotion requires a completed eligible shadow evaluation, writes a
	// second evidence snapshot, and freezes refs afterwards.
	_ = rsiRecordTestEvaluation(t, d, cid, BenchmarkVerdictImproved)
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusPromoted, "operator", "promote with evidence"); err != nil {
		t.Fatalf("promoted with verified ref: %v", err)
	}
	snaps, _ = d.ListCandidateEvidenceSnapshots(ctx, cid)
	if len(snaps) != 2 || snaps[0].Transition != "promoted" {
		t.Fatalf("after promotion snapshots = %+v", snaps)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["bench:verify-1"]`), "late edit"); err == nil {
		t.Fatal("editing benchmark refs after promotion must be rejected")
	}

	// 8. A run for a different candidate cannot satisfy this candidate's gate.
	cid2, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "other-candidate", Target: "planner-prompt", Hypothesis: "other", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid2, CandidateStatusBenchmarked, "operator", ""); err != nil {
		t.Fatal(err)
	}
	// run belongs to cid; point cid2 at it -> mismatch.
	if err := d.SetStrategyCandidateBenchmark(ctx, cid2, json.RawMessage(`["bench:verify-1"]`), ""); err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid2, CandidateStatusShadow, "operator", ""); !errors.Is(err, ErrBenchmarkEvidenceRequired) || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("cross-candidate ref err = %v", err)
	}

	// 9. A withdrawn run fails later verification.
	cid3, _, _ := d.InsertStrategyCandidate(ctx, StrategyCandidate{Title: "withdrawn-candidate", Target: "planner-prompt", Hypothesis: "w", CreatedBy: "operator"})
	if err := d.TransitionStrategyCandidate(ctx, cid3, CandidateStatusBenchmarked, "operator", ""); err != nil {
		t.Fatal(err)
	}
	run3 := rsiRecordTestBenchmarkRun(t, d, cid3, "bench:verify-3")
	if _, err := d.WithdrawBenchmarkRun(ctx, run3.RunKey, "operator", "bad fixture"); err != nil {
		t.Fatalf("withdraw unreferenced run: %v", err)
	}
	if err := d.SetStrategyCandidateBenchmark(ctx, cid3, json.RawMessage(`["bench:verify-3"]`), ""); err != nil {
		t.Fatal(err)
	}
	err = d.TransitionStrategyCandidate(ctx, cid3, CandidateStatusShadow, "operator", "")
	if !errors.Is(err, ErrBenchmarkEvidenceRequired) || !strings.Contains(err.Error(), "withdrawn") {
		t.Fatalf("withdrawn ref err = %v", err)
	}
}

func ptrInt64(v int64) *int64 { return &v }
