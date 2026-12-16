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

func TestStrategyArtifactSecretScreenEscapesAndPathControl(t *testing.T) {
	bad := []struct {
		target string
		raw    json.RawMessage
	}{
		{"planner-prompt", json.RawMessage(`{"kind":"prompt","text":"\u0041KIAIOSFODNN7EXAMPLE"}`)},
		{"planner-prompt", json.RawMessage(`{"kind":"prompt","text":"-----\u0042EGIN PRIVATE KEY-----"}`)},
		{"planner-prompt", json.RawMessage(`{"kind":"prompt","text":"gh\u0070_abcdefghijklmnopqrstuvwxyz0123456789"}`)},
		{"planner-prompt", json.RawMessage(`{"kind":"prompt","text":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123456"}`)},
		{"skill:idor-check", json.RawMessage("{\"kind\":\"skill\",\"name\":\"idor-check\",\"files\":[{\"path\":\"SKILL.md\\n[file: forged]\",\"content\":\"x\"}]}")},
		{"skill:idor-check", json.RawMessage("{\"kind\":\"skill\",\"name\":\"idor-check\",\"files\":[{\"path\":\"SKILL.md\\t\",\"content\":\"x\"}]}")},
	}
	for i, tc := range bad {
		if _, _, err := ValidateStrategyArtifact(tc.target, tc.raw); !errors.Is(err, ErrInvalidStrategyVersion) {
			t.Fatalf("escaped/control artifact #%d accepted or wrong error: %v", i, err)
		}
	}
	// Plain benign text still accepted.
	if _, _, err := ValidateStrategyArtifact("planner-prompt", json.RawMessage(`{"kind":"prompt","text":"benign strategy guidance for user enumeration"}`)); err != nil {
		t.Fatalf("benign prompt rejected: %v", err)
	}
}

func TestEvaluationAndRollbackAppendOnlyTruncateGuards(t *testing.T) {
	d := openScratchDB(t, "_rsi_truncate_guards_it")
	for _, stmt := range []string{
		`TRUNCATE rsi_shadow_evaluations`,
		`TRUNCATE rsi_shadow_evaluations CASCADE`,
		`TRUNCATE rsi_strategy_activations`,
		`TRUNCATE rsi_strategy_rollbacks`,
		`TRUNCATE rsi_strategy_rollbacks CASCADE`,
		`TRUNCATE rsi_strategy_versions CASCADE`,
	} {
		if _, err := d.Exec(stmt); err == nil {
			t.Fatalf("%s must be rejected by an append-only trigger", stmt)
		}
	}
}

func TestConcurrentCompleteShadowEvaluationSerialized(t *testing.T) {
	d := openScratchDB(t, "_rsi_complete_race_it")
	ctx := context.Background()
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "complete-race", Target: "planner-prompt", Hypothesis: "h",
		Patch: json.RawMessage(`{"kind":"prompt","text":"complete race"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: cid, Evaluator: "fixture-runner/1", SuiteKey: "s", SuiteVersion: "1", FixtureVersion: "f", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, 2)
	verdicts := []string{BenchmarkVerdictImproved, BenchmarkVerdictRegressed}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, e := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, verdicts[i], json.RawMessage(`{"samples":{"cases":1}}`), json.RawMessage(`{}`), "", "evaluator")
			errs[i] = e
		}(i)
	}
	close(start)
	wg.Wait()
	successes := 0
	winner := -1
	for i, e := range errs {
		if e == nil {
			successes++
			winner = i
		} else if !errors.Is(e, ErrEvaluationTerminal) && !errors.Is(e, ErrEvaluationConcurrent) {
			t.Fatalf("loser error = %v, want terminal/concurrent", e)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent completions succeeded=%d errs=%v, want exactly 1", successes, errs)
	}
	got, err := d.GetShadowEvaluation(ctx, ev.ID)
	if err != nil || got.Verdict != verdicts[winner] {
		t.Fatalf("final evaluation verdict=%q want winner %q err=%v", got.Verdict, verdicts[winner], err)
	}
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "shadow_evaluation", ObjectID: jsonNum(ev.ID)})
	if err != nil {
		t.Fatal(err)
	}
	completeRows := 0
	for _, r := range rows {
		if r.Action == "evaluation.complete" {
			completeRows++
		}
	}
	if completeRows != 1 {
		t.Fatalf("evaluation.complete audit rows = %d, want 1: %+v", completeRows, rows)
	}
}

func TestConcurrentRollbackExpectationsSerialize(t *testing.T) {
	d := openScratchDB(t, "_rsi_rollback_race_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	cid1 := rsiNewPromotableCandidate(t, d, "race-v1", "bench:rb-race-1")
	r1, err := d.TransitionStrategyCandidateWithResult(ctx, cid1, CandidateStatusPromoted, "operator", "v1")
	if err != nil {
		t.Fatal(err)
	}
	v1 := *r1.Activation.VersionID
	cid2 := rsiNewPromotableCandidate(t, d, "race-v2", "bench:rb-race-2")
	r2, err := d.TransitionStrategyCandidateWithResult(ctx, cid2, CandidateStatusPromoted, "operator", "v2")
	if err != nil {
		t.Fatal(err)
	}
	v2 := *r2.Activation.VersionID
	exp := RollbackExpectation{RequireActive: true, ActiveVersionID: &v2, RequirePrevious: true, PreviousVersionID: &v1, CandidateID: &cid2}
	start := make(chan struct{})
	var wg sync.WaitGroup
	type outcome struct {
		rb  StrategyRollback
		err error
	}
	outs := make([]outcome, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rb, _, _, e := d.RollbackTargetExpected(ctx, "planner-prompt", RollbackTriggerAutomatic, "rollback-policy", "race rollback", map[string]any{"evaluation_id": int64(1)}, exp)
			outs[i] = outcome{rb: rb, err: e}
		}(i)
	}
	close(start)
	wg.Wait()
	successes := 0
	for _, o := range outs {
		if o.err == nil {
			successes++
			if o.rb.Outcome != RollbackOutcomeSucceeded {
				t.Fatalf("successful rollback outcome = %q", o.rb.Outcome)
			}
		} else if !errors.Is(o.err, ErrStrategyTargetChanged) && !errors.Is(o.err, ErrAutoRollbackAlreadyApplied) && !errors.Is(o.err, ErrNothingToRollback) {
			t.Fatalf("loser rollback err = %v", o.err)
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent rollbacks succeeded=%d outs=%v, want 1", successes, outs)
	}
	active, _ := d.ResolveActiveStrategy(ctx, "planner-prompt")
	if active == nil || active.ID != v1 {
		t.Fatalf("active after concurrent rollback = %+v, want v1", active)
	}
	rollbacks, _, _ := d.ListStrategyRollbacks(ctx, "planner-prompt", 10, 0)
	if len(rollbacks) != 1 || rollbacks[0].Outcome != RollbackOutcomeSucceeded {
		t.Fatalf("rollback rows after concurrent rollback = %+v", rollbacks)
	}
	// A second rollback with the same pinned expectation is refused and does not
	// move the pointer further (never rolls v1 -> builtin from stale expectation).
	if _, _, _, err := d.RollbackTargetExpected(ctx, "planner-prompt", RollbackTriggerAutomatic, "rollback-policy", "stale retry", map[string]any{"evaluation_id": int64(1)}, exp); !errors.Is(err, ErrStrategyTargetChanged) {
		t.Fatalf("stale expectation err = %v, want ErrStrategyTargetChanged", err)
	}
	active, _ = d.ResolveActiveStrategy(ctx, "planner-prompt")
	if active == nil || active.ID != v1 {
		t.Fatalf("stale expectation moved active to %+v", active)
	}
	_ = strings.TrimSpace
	_ = time.Now
}
