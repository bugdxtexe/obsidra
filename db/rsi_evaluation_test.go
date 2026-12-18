package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestShadowEvaluationLifecycleAndTerminalImmutability(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_lifecycle_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "eval-lifecycle", Target: "planner-prompt", Hypothesis: "h",
		Patch: json.RawMessage(`{"kind":"prompt","text":"fixture prompt"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: 99999999, Evaluator: "fixture-runner/1", SuiteKey: "s", SuiteVersion: "1", FixtureVersion: "f", CreatedBy: "operator"}); !errors.Is(err, ErrInvalidEvaluation) {
		t.Fatalf("missing candidate err = %v, want ErrInvalidEvaluation", err)
	}
	if _, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: cid, Evaluator: "", SuiteKey: "s", SuiteVersion: "1", FixtureVersion: "f", CreatedBy: "operator"}); !errors.Is(err, ErrInvalidEvaluation) {
		t.Fatal("missing evaluator must be rejected")
	}
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: cid, Evaluator: "fixture-runner/1", SuiteKey: "rsi-fixture-suite", SuiteVersion: "1", FixtureVersion: "fx1", CreatedBy: "operator"})
	if err != nil {
		t.Fatalf("create evaluation: %v", err)
	}
	if ev.Status != ShadowEvalPending || ev.Target != "planner-prompt" || ev.CandidateSHA256 == "" || ev.StartedAt == nil || ev.CompletedAt != nil {
		t.Fatalf("pending evaluation = %+v", ev)
	}
	// Invalid completion inputs.
	for _, bad := range []struct{ status, verdict string }{
		{"bogus", "improved"}, {"completed", ""}, {"failed", "improved"}, {"completed", "bogus"},
	} {
		if _, err := d.CompleteShadowEvaluation(ctx, ev.ID, bad.status, bad.verdict, json.RawMessage(`{}`), json.RawMessage(`{}`), "x", "operator"); !errors.Is(err, ErrInvalidEvaluation) {
			t.Fatalf("complete %+v err = %v, want ErrInvalidEvaluation", bad, err)
		}
	}
	if _, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, BenchmarkVerdictImproved, json.RawMessage(`[]`), json.RawMessage(`{}`), "", "operator"); !errors.Is(err, ErrInvalidEvaluation) {
		t.Fatal("non-object metrics must be rejected")
	}
	done, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, BenchmarkVerdictImproved,
		json.RawMessage(`{"baseline":{"acceptance_rate":0.5},"candidate":{"acceptance_rate":0.8},"samples":{"cases":6},"regressions":[]}`),
		json.RawMessage(`{"evaluator_version":"fixture-runner/1"}`), "", "operator")
	if err != nil {
		t.Fatalf("complete evaluation: %v", err)
	}
	if done.Status != ShadowEvalCompleted || done.Verdict != BenchmarkVerdictImproved || done.CompletedAt == nil {
		t.Fatalf("completed evaluation = %+v", done)
	}
	// Terminal rows are immutable: a second completion and direct UPDATE both fail.
	if _, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalFailed, "", json.RawMessage(`{}`), json.RawMessage(`{}`), "x", "operator"); !errors.Is(err, ErrEvaluationTerminal) {
		t.Fatalf("second completion err = %v, want ErrEvaluationTerminal", err)
	}
	if _, err := d.Exec(`UPDATE rsi_shadow_evaluations SET verdict='regressed' WHERE id=$1`, ev.ID); err == nil {
		t.Fatal("terminal evaluation UPDATE must be rejected by trigger")
	}
	if _, err := d.Exec(`DELETE FROM rsi_shadow_evaluations WHERE id=$1`, ev.ID); err == nil {
		t.Fatal("evaluation DELETE must be rejected by trigger")
	}
	// Audit trail has create + complete rows.
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{ObjectKind: "shadow_evaluation", ObjectID: jsonNum(ev.ID)})
	if err != nil || len(rows) != 2 || rows[0].Action != "evaluation.complete" || rows[1].Action != "evaluation.create" {
		t.Fatalf("evaluation audit rows = %+v err=%v", rows, err)
	}
	// List filters and paging.
	ev2, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: cid, Evaluator: "fixture-runner/1", SuiteKey: "s", SuiteVersion: "1", FixtureVersion: "f", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	list, hasMore, err := d.ListShadowEvaluations(ctx, ShadowEvaluationFilter{CandidateID: cid}, 1, 0)
	if err != nil || len(list) != 1 || list[0].ID != ev2.ID || !hasMore {
		t.Fatalf("list pending newest: %+v hasMore=%v err=%v", list, hasMore, err)
	}
	list, _, err = d.ListShadowEvaluations(ctx, ShadowEvaluationFilter{CandidateID: cid, Status: ShadowEvalCompleted}, 10, 0)
	if err != nil || len(list) != 1 || list[0].ID != ev.ID {
		t.Fatalf("list completed filter: %+v err=%v", list, err)
	}
	if _, _, err := d.ListShadowEvaluations(ctx, ShadowEvaluationFilter{Status: "bogus"}, 10, 0); err == nil {
		t.Fatal("unknown status filter must error")
	}
	if _, err := d.GetShadowEvaluation(ctx, 99999999); !errors.Is(err, ErrEvaluationNotFound) {
		t.Fatalf("missing evaluation err = %v", err)
	}
}

func jsonNum(v int64) string { return strings.TrimSpace(string(mustJSON(v))) }

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestStrategyArtifactValidation(t *testing.T) {
	// Valid prompt artifacts.
	for _, target := range []string{"planner-prompt", "worker-prompt", "tool-guidance:report_finding"} {
		raw := json.RawMessage(`{"kind":"prompt","text":"benign strategy text"}`)
		if target == "tool-guidance:report_finding" {
			raw = json.RawMessage(`{"kind":"tool-guidance","text":"benign guidance"}`)
		}
		got, digest, err := ValidateStrategyArtifact(target, raw)
		if err != nil || len(got) == 0 || len(digest) != 64 {
			t.Fatalf("valid %s artifact: digest=%q err=%v", target, digest, err)
		}
	}
	badPrompt := []json.RawMessage{
		json.RawMessage(`{}`),
		json.RawMessage(`{"text":""}`),
		json.RawMessage(`{"text":"x","kind":"skill"}`),
		json.RawMessage(`[]`),
		json.RawMessage(`{"text":"contains AKIAIOSFODNN7EXAMPLE secret"}`),
		json.RawMessage(`{"text":"-----BEGIN PRIVATE KEY-----\nabc"}`),
		json.RawMessage(`{"text":"` + strings.Repeat("x", strategyArtifactPromptMax+10) + `"}`),
	}
	for i, raw := range badPrompt {
		if _, _, err := ValidateStrategyArtifact("planner-prompt", raw); !errors.Is(err, ErrInvalidStrategyVersion) {
			t.Fatalf("bad prompt artifact #%d err = %v, want ErrInvalidStrategyVersion", i, err)
		}
	}
	// Skill artifacts: name must match target, paths safe, files non-empty.
	validSkill := json.RawMessage(`{"kind":"skill","name":"idor-check","files":[{"path":"SKILL.md","content":"steps"},{"path":"scripts/check.py","content":"print(1)"}]}`)
	if _, digest, err := ValidateStrategyArtifact("skill:idor-check", validSkill); err != nil || len(digest) != 64 {
		t.Fatalf("valid skill artifact: %v", err)
	}
	badSkill := []struct {
		target string
		raw    json.RawMessage
	}{
		{"skill:idor-check", json.RawMessage(`{"kind":"skill","name":"other","files":[{"path":"SKILL.md","content":"x"}]}`)},
		{"skill:idor-check", json.RawMessage(`{"kind":"skill","name":"idor-check","files":[]}`)},
		{"skill:idor-check", json.RawMessage(`{"kind":"skill","name":"idor-check","files":[{"path":"../escape.md","content":"x"}]}`)},
		{"skill:idor-check", json.RawMessage(`{"kind":"skill","name":"idor-check","files":[{"path":"/abs.md","content":"x"}]}`)},
		{"skill:idor-check", json.RawMessage(`{"kind":"skill","name":"idor-check","files":[{"path":"a.md","content":"x"},{"path":"a.md","content":"y"}]}`)},
		{"skill:bad name", validSkill},
		{"unknown-target", json.RawMessage(`{"text":"x"}`)},
	}
	for i, tc := range badSkill {
		if _, _, err := ValidateStrategyArtifact(tc.target, tc.raw); !errors.Is(err, ErrInvalidStrategyVersion) {
			t.Fatalf("bad skill #%d err = %v, want ErrInvalidStrategyVersion", i, err)
		}
	}
}

func TestStrategyPromotionCreatesVersionActivationAndTarget(t *testing.T) {
	d := openScratchDB(t, "_rsi_promotion_it")
	ctx := context.Background()
	root := rsiTestArtifactRoot(t)
	_ = root
	cid := rsiNewPromotableCandidate(t, d, "promotion-candidate", "bench:promotion-1")

	// Promotion without evaluation selection uses the latest completed evaluation.
	res, err := d.TransitionStrategyCandidateWithResult(ctx, cid, CandidateStatusPromoted, "operator", "promote fixture")
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if res.Status != CandidateStatusPromoted || res.Activation == nil || res.Activation.Action != StrategyActionPromote || res.Activation.VersionID == nil || res.EvidenceSnapshot == nil {
		t.Fatalf("promotion result = %+v activation=%+v", res, res.Activation)
	}
	ver, err := d.GetStrategyVersion(ctx, *res.Activation.VersionID)
	if err != nil || ver.Target != "planner-prompt" || ver.CandidateID == nil || *ver.CandidateID != cid || ver.EvaluationID == nil || ver.ArtifactSHA256 == "" {
		t.Fatalf("version = %+v err=%v", ver, err)
	}
	active, err := d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active == nil || active.ID != ver.ID {
		t.Fatalf("resolve active = %+v err=%v", active, err)
	}
	if txt := StrategyArtifactText(active); !strings.Contains(txt, "fixture strategy prompt") {
		t.Fatalf("artifact text = %q", txt)
	}
	target, err := d.GetStrategyTarget(ctx, "planner-prompt")
	if err != nil || target == nil || target.ActiveVersionID == nil || *target.ActiveVersionID != ver.ID || target.PreviousVersionID != nil {
		t.Fatalf("target = %+v err=%v", target, err)
	}
	acts, err := d.ListStrategyActivations(ctx, "planner-prompt", 10)
	if err != nil || len(acts) != 1 || acts[0].Action != StrategyActionPromote || acts[0].CandidateID == nil || *acts[0].CandidateID != cid || acts[0].Actor != "operator" {
		t.Fatalf("activations = %+v err=%v", acts, err)
	}
	// Version immutability.
	if _, err := d.Exec(`UPDATE rsi_strategy_versions SET version_label='tampered' WHERE id=$1`, ver.ID); err == nil {
		t.Fatal("version UPDATE must be rejected")
	}
	if _, err := d.Exec(`DELETE FROM rsi_strategy_versions WHERE id=$1`, ver.ID); err == nil {
		t.Fatal("version DELETE must be rejected")
	}
	// Candidate promoted -> rolled_back rolls the target back to builtin.
	res2, err := d.TransitionStrategyCandidateWithResult(ctx, cid, CandidateStatusRolledBack, "operator", "fixture rollback")
	if err != nil {
		t.Fatalf("candidate rollback: %v", err)
	}
	if res2.Rollback == nil || res2.Rollback.Outcome != RollbackOutcomeSucceeded || res2.Activation == nil || res2.Activation.Action != StrategyActionRollback {
		t.Fatalf("candidate rollback result = %+v rollback=%+v", res2, res2.Rollback)
	}
	active, err = d.ResolveActiveStrategy(ctx, "planner-prompt")
	if err != nil || active != nil {
		t.Fatalf("active after rollback = %+v err=%v, want builtin nil", active, err)
	}
	target, _ = d.GetStrategyTarget(ctx, "planner-prompt")
	if target == nil || target.ActiveVersionID != nil || target.PreviousVersionID != nil {
		t.Fatalf("target after rollback to builtin = %+v", target)
	}
}

func TestPromotionRejectsIneligibleOrMissingEvaluations(t *testing.T) {
	d := openScratchDB(t, "_rsi_promotion_gate_it")
	ctx := context.Background()
	_ = rsiTestArtifactRoot(t)

	newShadow := func(title, runKey string) int64 {
		cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
			Title: title, Target: "planner-prompt", Hypothesis: "h",
			Patch: json.RawMessage(`{"kind":"prompt","text":"prompt for ` + title + `"}`), CreatedBy: "operator",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusBenchmarked, "operator", ""); err != nil {
			t.Fatal(err)
		}
		run := rsiRecordTestBenchmarkRun(t, d, cid, runKey)
		if err := d.SetStrategyCandidateBenchmark(ctx, cid, json.RawMessage(`["`+run.RunKey+`"]`), ""); err != nil {
			t.Fatal(err)
		}
		if err := d.TransitionStrategyCandidate(ctx, cid, CandidateStatusShadow, "operator", ""); err != nil {
			t.Fatal(err)
		}
		return cid
	}

	// No evaluation at all.
	noEval := newShadow("no-eval-candidate", "bench:no-eval")
	if err := d.TransitionStrategyCandidate(ctx, noEval, CandidateStatusPromoted, "operator", ""); !errors.Is(err, ErrPromotionEvaluationRequired) {
		t.Fatalf("promote without eval err = %v", err)
	}
	// Regressed evaluation refused.
	regressed := newShadow("regressed-candidate", "bench:regressed")
	_ = rsiRecordTestEvaluation(t, d, regressed, BenchmarkVerdictRegressed)
	if err := d.TransitionStrategyCandidate(ctx, regressed, CandidateStatusPromoted, "operator", ""); !errors.Is(err, ErrPromotionEvaluationRequired) || !strings.Contains(err.Error(), "regressed") {
		t.Fatalf("promote regressed err = %v", err)
	}
	// Inconclusive evaluation refused without an explicit operator override,
	// accepted with a non-empty note.
	inconclusive := newShadow("inconclusive-candidate", "bench:inconclusive")
	_ = rsiRecordTestEvaluation(t, d, inconclusive, BenchmarkVerdictInconclusive)
	if err := d.TransitionStrategyCandidate(ctx, inconclusive, CandidateStatusPromoted, "operator", ""); !errors.Is(err, ErrPromotionEvaluationRequired) || !strings.Contains(err.Error(), "override") {
		t.Fatalf("promote inconclusive without note err = %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, inconclusive, CandidateStatusPromoted, "operator", "explicit override: fixture insufficient samples accepted for test"); err != nil {
		t.Fatalf("promote inconclusive with override note: %v", err)
	}
	// Equivalent evaluation requires an explicit operator note too.
	equiv := newShadow("equivalent-candidate", "bench:equivalent")
	_ = rsiRecordTestEvaluation(t, d, equiv, BenchmarkVerdictEquivalent)
	if err := d.TransitionStrategyCandidate(ctx, equiv, CandidateStatusPromoted, "operator", ""); !errors.Is(err, ErrPromotionEvaluationRequired) || !strings.Contains(err.Error(), "explicit operator note") {
		t.Fatalf("promote equivalent without note err = %v", err)
	}
	if err := d.TransitionStrategyCandidate(ctx, equiv, CandidateStatusPromoted, "operator", "accepted as equivalent behavior"); err != nil {
		t.Fatalf("promote equivalent with note: %v", err)
	}
	// Evaluation belonging to another candidate refused when explicitly passed.
	other := newShadow("other-eval-candidate", "bench:other-eval")
	_ = rsiRecordTestEvaluation(t, d, other, BenchmarkVerdictImproved)
	otherSel, _, _ := d.ListShadowEvaluations(ctx, ShadowEvaluationFilter{CandidateID: other, Status: ShadowEvalCompleted}, 1, 0)
	if len(otherSel) != 1 {
		t.Fatalf("other candidate evaluations = %+v", otherSel)
	}
	eligible := rsiNewPromotableCandidate(t, d, "eligible-candidate", "bench:eligible")
	if _, err := d.TransitionStrategyCandidateWithOptions(ctx, eligible, CandidateStatusPromoted, "operator", "", CandidateTransitionOptions{EvaluationID: otherSel[0].ID}); !errors.Is(err, ErrPromotionEvaluationRequired) {
		t.Fatalf("cross-candidate evaluation err = %v", err)
	}
	// Refusals left their candidates in shadow; only the note-approved
	// inconclusive/equivalent candidates were promoted.
	for _, cid := range []int64{noEval, regressed, eligible} {
		c, _ := d.GetStrategyCandidate(ctx, cid)
		if c.Status != CandidateStatusShadow {
			t.Fatalf("candidate #%d status = %q, want shadow after refused promotion", cid, c.Status)
		}
	}
	for _, cid := range []int64{inconclusive, equiv} {
		c, _ := d.GetStrategyCandidate(ctx, cid)
		if c.Status != CandidateStatusPromoted {
			t.Fatalf("candidate #%d status = %q, want promoted with explicit note", cid, c.Status)
		}
	}
}

func TestCompleteShadowEvaluationTruncatesErrorOnRuneBoundary(t *testing.T) {
	d := openScratchDB(t, "_rsi_eval_utf8_it")
	ctx := context.Background()
	cid, _, err := d.InsertStrategyCandidate(ctx, StrategyCandidate{
		Title: "eval-utf8-error", Target: "planner-prompt", Hypothesis: "h",
		Patch: json.RawMessage(`{"kind":"prompt","text":"fixture prompt"}`), CreatedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := d.CreateShadowEvaluation(ctx, ShadowEvaluationInput{CandidateID: cid, Evaluator: "fixture-runner/1", SuiteKey: "s", SuiteVersion: "1", FixtureVersion: "f", CreatedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	// Rune 2000 is the two-byte é, so a byte slice at 2000 splits it and
	// PostgreSQL rejects the text. The terminal write must succeed with valid
	// UTF-8 and remain bounded by the documented rune cap.
	errText := strings.Repeat("a", 1999) + "é" + strings.Repeat("b", 50)
	done, err := d.CompleteShadowEvaluation(ctx, ev.ID, ShadowEvalCompleted, BenchmarkVerdictImproved,
		json.RawMessage(`{}`), json.RawMessage(`{}`), errText, "operator")
	if err != nil {
		t.Fatalf("complete evaluation with multibyte error text: %v", err)
	}
	if done.Status != ShadowEvalCompleted {
		t.Fatalf("status = %q, want completed", done.Status)
	}
	if n := len([]rune(done.Error)); n != 2000 {
		t.Fatalf("error rune length = %d, want 2000", n)
	}
	if !utf8.ValidString(done.Error) {
		t.Fatalf("stored error is not valid UTF-8")
	}
}
