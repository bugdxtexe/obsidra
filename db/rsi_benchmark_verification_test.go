package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBenchmarkVerificationRejectsMismatchAndMalformedRefs(t *testing.T) {
	d := openScratchDB(t, "_rsi_bench_verify_edge_it")
	ctx := context.Background()
	root := rsiTestArtifactRoot(t)

	newBenchmarked := func(title, patch string) int64 {
		cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
			Title: title, Target: "planner-prompt", Hypothesis: "verify edge fixture",
			Patch: json.RawMessage(patch), CreatedBy: "operator",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", ""); err != nil {
			t.Fatal(err)
		}
		return cid
	}
	verify := func(cid int64, refs string) BenchmarkVerification {
		t.Helper()
		if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(refs), "edge refs"); err != nil {
			t.Fatalf("set refs %s: %v", refs, err)
		}
		c, err := d.GetStrategyCandidate(ctx, cid)
		if err != nil {
			t.Fatal(err)
		}
		verif, err := d.VerifyCandidateBenchmarkRefs(ctx, c)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if verif.Evidence.Verified {
			t.Fatalf("refs %s unexpectedly verified", refs)
		}
		return verif
	}
	hasReason := func(verif BenchmarkVerification, want string) bool {
		for _, e := range verif.Errors {
			if strings.Contains(e, want) {
				return true
			}
		}
		return false
	}

	// Non-candidate run referenced by a candidate.
	cidA := newBenchmarked("non-candidate-ref", `{"kind":"prompt","text":"candidate A"}`)
	ref, sha := rsiWriteTestArtifact(t, root, "reports/other.json", `{"other":true}`)
	otherRun, err := d.RecordBenchmarkRun(ctx, BenchmarkRunInput{
		RunKey: "bench:edge-other", Target: "planner-prompt", SubjectKind: BenchmarkSubjectOther,
		SubjectVersion: "v1", SubjectSHA256: strings.Repeat("c", 64), Evaluator: "fixture-runner/1",
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "1", FixtureVersion: "fx",
		Metrics: json.RawMessage(`{"samples":{"cases":1}}`), ResultSummary: "other run",
		Verdict: BenchmarkVerdictImproved, Status: BenchmarkStatusCompleted,
		ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record other run: %v", err)
	}
	if verif := verify(cidA, `["`+otherRun.RunKey+`"]`); !hasReason(verif, "not this candidate") {
		t.Fatalf("non-candidate reason = %+v", verif.Errors)
	}
	if err := d.TransitionStrategyCandidate(ctx, cidA, CandidateStatusShadow, "operator", ""); !errors.Is(err, ErrBenchmarkEvidenceRequired) {
		t.Fatalf("shadow with non-candidate ref err = %v", err)
	}

	// Target mismatch: run belongs to the candidate when recorded, then the
	// candidate target is changed out from under the evidence.
	patchB := `{"kind":"prompt","text":"candidate B"}`
	cidB := newBenchmarked("target-mismatch", patchB)
	runB := rsiRecordTestBenchmarkRun(t, d, cidB, "bench:edge-target")
	if _, err := d.Exec(`UPDATE rsi_strategy_candidates SET target='worker-prompt' WHERE id=$1`, cidB); err != nil {
		t.Fatal(err)
	}
	if verif := verify(cidB, `["`+runB.RunKey+`"]`); !hasReason(verif, "does not match candidate target") {
		t.Fatalf("target mismatch reason = %+v", verif.Errors)
	}

	// Suite/evaluator expectation mismatch declared in the candidate patch.
	patchC := `{"kind":"prompt","text":"candidate C","suite_key":"rsi-fixture-suite","suite_version":"1","fixture_version":"fx","evaluator":"fixture-runner/1"}`
	cidC := newBenchmarked("suite-mismatch", patchC)
	candC, _ := d.GetStrategyCandidate(ctx, cidC)
	digestC, _ := StrategyArtifactDigest(candC.Patch)
	runC, err := d.RecordBenchmarkRun(ctx, BenchmarkRunInput{
		RunKey: "bench:edge-suite", Target: "planner-prompt", SubjectKind: BenchmarkSubjectCandidate, CandidateID: &cidC,
		SubjectVersion: "v1", SubjectSHA256: digestC, Evaluator: "fixture-runner/1",
		SuiteKey: "other-suite", SuiteVersion: "1", FixtureVersion: "fx",
		Metrics: json.RawMessage(`{"samples":{"cases":1}}`), ResultSummary: "suite mismatch",
		Verdict: BenchmarkVerdictImproved, Status: BenchmarkStatusCompleted,
		ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record suite-mismatch run: %v", err)
	}
	if verif := verify(cidC, `["`+runC.RunKey+`"]`); !hasReason(verif, "suite_key") {
		t.Fatalf("suite mismatch reason = %+v", verif.Errors)
	}
	runCEval, err := d.RecordBenchmarkRun(ctx, BenchmarkRunInput{
		RunKey: "bench:edge-evaluator", Target: "planner-prompt", SubjectKind: BenchmarkSubjectCandidate, CandidateID: &cidC,
		SubjectVersion: "v1", SubjectSHA256: digestC, Evaluator: "other-runner/1",
		SuiteKey: "rsi-fixture-suite", SuiteVersion: "1", FixtureVersion: "fx",
		Metrics: json.RawMessage(`{"samples":{"cases":1}}`), ResultSummary: "evaluator mismatch",
		Verdict: BenchmarkVerdictImproved, Status: BenchmarkStatusCompleted,
		ArtifactRef: ref, ArtifactSHA256: sha, CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record evaluator-mismatch run: %v", err)
	}
	if verif := verify(cidC, `["`+runCEval.RunKey+`"]`); !hasReason(verif, "evaluator") {
		t.Fatalf("evaluator mismatch reason = %+v", verif.Errors)
	}

	// Malformed ref shapes.
	cidD := newBenchmarked("malformed-refs", `{"kind":"prompt","text":"candidate D"}`)
	for _, refs := range []string{`[1]`, `[{}]`, `[{"run_key":123}]`, `[{"run_key":"x","expected_digest":"bad"}]`} {
		verif := verify(cidD, refs)
		if len(verif.Errors) == 0 {
			t.Fatalf("malformed refs %s reported no error", refs)
		}
	}

	// Too many refs (>64) are rejected before resolution.
	many := make([]string, benchmarkRefsMax+1)
	for i := range many {
		many[i] = `"bench:edge-many-` + string(rune('a'+i%26)) + `"`
	}
	verifMany := verify(cidD, "["+strings.Join(many, ",")+"]")
	if !hasReason(verifMany, "too many benchmark references") {
		t.Fatalf("too-many refs reason = %+v", verifMany.Errors)
	}
}

func TestBenchmarkWithdrawalTransitionRaceIsSerialized(t *testing.T) {
	d := openScratchDB(t, "_rsi_bench_race_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "race-candidate", Target: "planner-prompt", Hypothesis: "withdrawal race",
		Patch: json.RawMessage(`{"kind":"prompt","text":"race prompt"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", ""); err != nil {
		t.Fatal(err)
	}
	run := rsiRecordTestBenchmarkRun(t, d, cid, "bench:race-withdraw")
	if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), "race refs"); err != nil {
		t.Fatal(err)
	}

	// Hold the audit table lock so both transactions complete their
	// verification/mutation work and block just before audit append/commit.
	// Without the FOR SHARE run lock in the transition path, both succeed and
	// leave a shadow candidate + snapshot referencing a withdrawn run.
	holder, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback() //nolint:errcheck
	if _, err := holder.ExecContext(ctx, `LOCK TABLE rsi_audit_log IN EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock audit table: %v", err)
	}

	var wg sync.WaitGroup
	var shadowErr, withdrawErr error
	start := make(chan struct{})
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		shadowErr = d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", "race shadow")
	}()
	go func() {
		defer wg.Done()
		<-start
		// Give the transition a small head start so both attempt the critical
		// section; the audit lock still holds both before commit.
		time.Sleep(20 * time.Millisecond)
		_, withdrawErr = d.WithdrawBenchmarkRun(ctx, run.RunKey, "operator", "race withdraw")
	}()
	close(start)
	time.Sleep(250 * time.Millisecond)
	if err := holder.Rollback(); err != nil {
		t.Fatalf("release audit lock: %v", err)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("race transactions did not finish")
	}

	// At least one side must fail; the referenced run may never end up both
	// withdrawn and frozen in a shadow snapshot.
	if shadowErr == nil && withdrawErr == nil {
		t.Fatalf("both transition and withdrawal succeeded (TOCTOU): run=%+v", run)
	}
	cand, err := d.GetStrategyCandidate(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	afterRun, err := d.GetBenchmarkRun(ctx, run.RunKey)
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := d.ListCandidateEvidenceSnapshots(ctx, cid)
	if err != nil {
		t.Fatal(err)
	}
	if shadowErr == nil {
		// Shadow won: withdrawal must have been refused and the run stays valid.
		if !errors.Is(withdrawErr, ErrBenchmarkRunReferenced) {
			t.Fatalf("shadow won but withdraw err = %v, want ErrBenchmarkRunReferenced", withdrawErr)
		}
		if afterRun.WithdrawnAt != nil {
			t.Fatalf("shadow succeeded with withdrawn run: %+v", afterRun)
		}
		if cand.Status != CandidateStatusShadow || len(snaps) != 1 {
			t.Fatalf("shadow state: status=%s snaps=%d", cand.Status, len(snaps))
		}
	} else {
		// Withdrawal won: transition must have refused and no snapshot exists.
		if withdrawErr != nil {
			t.Fatalf("both sides failed: shadowErr=%v withdrawErr=%v", shadowErr, withdrawErr)
		}
		if afterRun.WithdrawnAt == nil {
			t.Fatal("withdraw succeeded but run is not withdrawn")
		}
		if cand.Status != CandidateStatusBenchmarked || len(snaps) != 0 {
			t.Fatalf("withdrawal state: status=%s snaps=%d", cand.Status, len(snaps))
		}
		if !errors.Is(shadowErr, ErrBenchmarkEvidenceRequired) {
			t.Fatalf("withdraw won but shadow err = %v, want ErrBenchmarkEvidenceRequired", shadowErr)
		}
	}
}
