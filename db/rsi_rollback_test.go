package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRollbackPolicyValidationAndStorage(t *testing.T) {
	d := openScratchDB(t, "_rsi_rollback_policy_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	// Empty policy allowed (manual-only), unknown keys and negatives refused.
	if _, _, err := NormalizeRollbackPolicy(json.RawMessage(`{}`)); err != nil {
		t.Fatalf("empty policy: %v", err)
	}
	for _, bad := range []json.RawMessage{
		json.RawMessage(`[]`),
		json.RawMessage(`{"bogus_key":1}`),
		json.RawMessage(`{"min_samples":-1}`),
		json.RawMessage(`{"max_acceptance_regression":-0.1}`),
	} {
		if _, _, err := NormalizeRollbackPolicy(bad); err == nil {
			t.Fatalf("bad policy %s accepted", bad)
		}
	}
	if _, err := d.SetRollbackPolicy(ctx, "bogus-target", json.RawMessage(`{}`), "operator", ""); !errors.Is(err, ErrInvalidRollback) {
		t.Fatalf("bogus target err = %v", err)
	}
	if _, err := d.SetRollbackPolicy(ctx, "planner-prompt", json.RawMessage(`{"bogus":1}`), "operator", ""); !errors.Is(err, ErrInvalidRollback) {
		t.Fatalf("unknown policy key err = %v", err)
	}
	if _, err := d.SetRollbackPolicy(ctx, "planner-prompt", json.RawMessage(`{}`), "", ""); !errors.Is(err, ErrInvalidRollback) {
		t.Fatalf("missing actor err = %v", err)
	}
	target, err := d.SetRollbackPolicy(ctx, "planner-prompt",
		json.RawMessage(`{"auto_rollback":true,"min_samples":6,"max_acceptance_regression":0.05,"evaluation_window_hours":24,"min_verified_findings":3}`),
		"operator", "enable auto rollback for fixture")
	if err != nil {
		t.Fatalf("set policy: %v", err)
	}
	if target.Target != "planner-prompt" || target.ActiveVersionID != nil || target.PreviousVersionID != nil || target.UpdatedBy != "operator" {
		t.Fatalf("target after policy = %+v", target)
	}
	var pol RollbackPolicy
	if err := json.Unmarshal(target.RollbackPolicy, &pol); err != nil || !pol.AutoRollback || pol.MinSamples != 6 || pol.MaxAcceptanceRegression != 0.05 || pol.EvaluationWindowHours != 24 || pol.MinVerifiedFindings != 3 {
		t.Fatalf("stored policy = %s err=%v", target.RollbackPolicy, err)
	}
	// Replacing the policy preserves active/previous pointers and audits.
	_, _ = d.SetRollbackPolicy(ctx, "planner-prompt", json.RawMessage(`{"auto_rollback":false}`), "operator-2", "disable")
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "strategy_target"})
	if err != nil || len(rows) != 2 || rows[0].Actor != "operator-2" || rows[0].Action != "strategy_target.rollback_policy.set" {
		t.Fatalf("policy audit rows = %+v err=%v", rows, err)
	}
	listed, err := d.ListStrategyTargets(ctx)
	if err != nil || len(listed) != 1 || listed[0].Target != "planner-prompt" {
		t.Fatalf("list targets = %+v err=%v", listed, err)
	}
}

func TestRollbackOperatorRestoresKnownGoodAndBuiltin(t *testing.T) {
	d := openScratchDB(t, "_rsi_rollback_operator_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	cid1 := rsiNewPromotableCandidate(t, d, "rollback-candidate-1", "bench:rollback-1")
	r1, err := d.TransitionStrategyCandidateWithResult(ctx, cid1, CandidateStatusPromoted, "operator", "promote v1")
	if err != nil {
		t.Fatalf("promote v1: %v", err)
	}
	v1 := *r1.Activation.VersionID
	cid2 := rsiNewPromotableCandidate(t, d, "rollback-candidate-2", "bench:rollback-2")
	r2, err := d.TransitionStrategyCandidateWithResult(ctx, cid2, CandidateStatusPromoted, "operator", "promote v2")
	if err != nil {
		t.Fatalf("promote v2: %v", err)
	}
	v2 := *r2.Activation.VersionID
	if v1 == v2 {
		t.Fatal("two promotions produced the same version id")
	}
	active, err := d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active == nil || active.ID != v2 {
		t.Fatalf("active before rollback = %+v err=%v", active, err)
	}

	// Operator rollback restores previous known-good v1.
	rb, target, act, err := d.RollbackTarget(ctx, "planner-prompt", RollbackTriggerOperator, "operator", "revert to known good", map[string]any{"note": "operator rollback"})
	if err != nil {
		t.Fatalf("operator rollback: %v", err)
	}
	if rb.Outcome != RollbackOutcomeSucceeded || rb.Trigger != RollbackTriggerOperator || rb.FromVersionID == nil || *rb.FromVersionID != v2 || rb.ToVersionID == nil || *rb.ToVersionID != v1 || !strings.Contains(string(rb.Evidence), "operator rollback") {
		t.Fatalf("rollback row = %+v evidence=%s", rb, rb.Evidence)
	}
	if act == nil || act.Action != StrategyActionRollback || act.VersionID == nil || *act.VersionID != v1 || act.RollbackID == nil || *act.RollbackID != rb.ID {
		t.Fatalf("rollback activation = %+v", act)
	}
	if target.ActiveVersionID == nil || *target.ActiveVersionID != v1 || target.PreviousVersionID != nil {
		t.Fatalf("target after first rollback (v1's own previous was builtin) = %+v", target)
	}
	active, err = d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active == nil || active.ID != v1 {
		t.Fatalf("active after first rollback = %+v err=%v", active, err)
	}
	// A second rollback goes to builtin (previous was NULL originally).
	rb2, target2, act2, err := d.RollbackTarget(ctx, "planner-prompt", RollbackTriggerOperator, "operator", "rollback to builtin", nil)
	if err != nil {
		t.Fatalf("second rollback: %v", err)
	}
	if rb2.Outcome != RollbackOutcomeSucceeded || rb2.ToVersionID != nil || rb2.FromVersionID == nil || *rb2.FromVersionID != v1 {
		t.Fatalf("second rollback row = %+v", rb2)
	}
	if act2 == nil || act2.VersionID != nil || act2.PreviousVersionID == nil || *act2.PreviousVersionID != v1 {
		t.Fatalf("second rollback activation = %+v", act2)
	}
	if target2.ActiveVersionID != nil || target2.PreviousVersionID != nil {
		t.Fatalf("target after second rollback (builtin) = %+v", target2)
	}
	active, err = d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active != nil {
		t.Fatalf("active after builtin rollback = %+v err=%v, want nil", active, err)
	}
	// Nothing left to roll back.
	if _, _, _, err := d.RollbackTarget(ctx, "planner-prompt", RollbackTriggerOperator, "operator", "nothing", nil); !errors.Is(err, ErrNothingToRollback) {
		t.Fatalf("rollback with no active err = %v, want ErrNothingToRollback", err)
	}
	// Rollback provenance list newest first.
	rollbacks, _, err := d.ListStrategyRollbacks(ctx, "planner-prompt", 10, 0)
	if err != nil || len(rollbacks) != 2 || rollbacks[0].ID != rb2.ID || rollbacks[1].ID != rb.ID {
		t.Fatalf("rollback list = %+v err=%v", rollbacks, err)
	}
	acts, err := d.ListStrategyActivations(ctx, "planner-prompt", 10)
	if err != nil || len(acts) != 4 {
		t.Fatalf("activations = %+v err=%v", acts, err)
	}
}

func TestRollbackVerificationFailureIsSafeAndRetryable(t *testing.T) {
	d := openScratchDB(t, "_rsi_rollback_failure_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	cid := rsiNewPromotableCandidate(t, d, "rollback-failure-candidate", "bench:rollback-failure-1")
	res, err := d.TransitionStrategyCandidateWithResult(ctx, cid, CandidateStatusPromoted, "operator", "promote")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	v1 := *res.Activation.VersionID

	// Corrupt the target's previous pointer to a version belonging to a different
	// target (possible only via direct SQL / corruption). Rollback must refuse,
	// leave the active pointer unchanged, and record a failed rollback row.
	otherVer, err := d.CreateStrategyVersion(ctx, StrategyVersionInput{
		Target: "worker-prompt", VersionLabel: "other-target-version",
		Artifact: json.RawMessage(`{"kind":"prompt","text":"other target artifact"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatalf("create other-target version: %v", err)
	}
	if _, err := d.Exec(`UPDATE rsi_strategy_targets SET previous_version_id=$2 WHERE target=$1`, "planner-prompt", otherVer.ID); err != nil {
		t.Fatal(err)
	}
	failedRB, target, act, err := d.RollbackTarget(ctx, "planner-prompt", RollbackTriggerOperator, "operator", "rollback with corrupt target", map[string]any{"note": "failure test"})
	if !errors.Is(err, ErrRollbackVerification) {
		t.Fatalf("corrupt rollback err = %v, want ErrRollbackVerification", err)
	}
	if act != nil {
		t.Fatalf("failed rollback must not create activation: %+v", act)
	}
	if failedRB.Outcome != RollbackOutcomeFailed || failedRB.Error == "" || failedRB.CompletedAt == nil {
		t.Fatalf("failed rollback row = %+v", failedRB)
	}
	if target.ActiveVersionID == nil || *target.ActiveVersionID != v1 {
		t.Fatalf("active pointer changed by failed rollback: %+v", target)
	}
	active, err := d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active == nil || active.ID != v1 {
		t.Fatalf("active after failed rollback = %+v err=%v", active, err)
	}
	// Only the failed rollback row exists; no activation was appended.
	rollbacks, _, _ := d.ListStrategyRollbacks(ctx, "planner-prompt", 10, 0)
	if len(rollbacks) != 1 || rollbacks[0].Outcome != RollbackOutcomeFailed {
		t.Fatalf("rollbacks after failure = %+v", rollbacks)
	}
	acts, _ := d.ListStrategyActivations(ctx, "planner-prompt", 10)
	for _, a := range acts {
		if a.Action == StrategyActionRollback {
			t.Fatalf("failed rollback appended activation: %+v", a)
		}
	}

	// Repair the target and retry the failed rollback: a new successful row is
	// created while the failed row remains in history.
	if _, err := d.Exec(`UPDATE rsi_strategy_targets SET previous_version_id=NULL WHERE target=$1`, "planner-prompt"); err != nil {
		t.Fatal(err)
	}
	retried, err := d.RetryRollback(ctx, failedRB.ID, "operator", "retry after repair")
	if err != nil {
		t.Fatalf("retry rollback: %v", err)
	}
	if retried.ID == failedRB.ID || retried.Outcome != RollbackOutcomeSucceeded || retried.ToVersionID != nil || retried.FromVersionID == nil || *retried.FromVersionID != v1 {
		t.Fatalf("retried rollback = %+v", retried)
	}
	if !strings.Contains(string(retried.Evidence), "retry_of") {
		t.Fatalf("retry evidence missing retry_of: %s", retried.Evidence)
	}
	active, err = d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active != nil {
		t.Fatalf("active after retry = %+v err=%v, want builtin", active, err)
	}
	rollbacks, _, _ = d.ListStrategyRollbacks(ctx, "planner-prompt", 10, 0)
	if len(rollbacks) != 2 || rollbacks[0].Outcome != RollbackOutcomeSucceeded || rollbacks[1].Outcome != RollbackOutcomeFailed {
		t.Fatalf("rollback history after retry = %+v", rollbacks)
	}
	// Retrying a succeeded or missing rollback is refused.
	if _, err := d.RetryRollback(ctx, retried.ID, "operator", "again"); !errors.Is(err, ErrInvalidRollback) {
		t.Fatalf("retry succeeded rollback err = %v", err)
	}
	if _, err := d.RetryRollback(ctx, 99999999, "operator", "missing"); !errors.Is(err, ErrRollbackNotFound) {
		t.Fatalf("retry missing rollback err = %v", err)
	}
}
