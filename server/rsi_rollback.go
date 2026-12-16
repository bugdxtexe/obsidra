package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"strconv"
	"time"

	"obsidra/db"
)

// Automatic rollback evaluation (US2, hardened after security review).
//
// Policies are opt-in per target (empty policy = manual-only). The metrics
// payload is decoded strictly; a policy whose required evidence is missing or
// malformed fails closed (no rollback). Automatic rollback is serialized and
// idempotent per (target, evaluation) by locking the target row and passing
// pinned expectations into the rollback transaction.

type rsiEvalRegression struct {
	Metric    string  `json:"metric"`
	Baseline  float64 `json:"baseline"`
	Candidate float64 `json:"candidate"`
	Threshold float64 `json:"threshold"`
	Severity  string  `json:"severity"`
}

type rsiEvalMetricSummary struct {
	Baseline    map[string]float64         `json:"baseline"`
	Candidate   map[string]float64         `json:"candidate"`
	Delta       map[string]float64         `json:"delta"`
	Samples     map[string]json.RawMessage `json:"samples"`
	Failures    map[string]json.RawMessage `json:"failures"`
	Regressions []rsiEvalRegression        `json:"regressions"`
}

func parseStrictInt(raw json.RawMessage) (int, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == '"' || raw[0] == '{' || raw[0] == '[' {
		return 0, false
	}
	var n int
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	return n, true
}

func parseStrictFloat(raw json.RawMessage) (float64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == '"' || raw[0] == '{' || raw[0] == '[' {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func (s *Server) maybeAutoRollback(ctx context.Context, target string, ev db.ShadowEvaluation) {
	if s == nil || s.rsiDB() == nil {
		return
	}
	pg := s.rsiDB()
	if ev.Status != db.ShadowEvalCompleted {
		return
	}
	tgt, err := pg.GetStrategyTarget(ctx, target)
	if err != nil || tgt == nil {
		return
	}
	_, policy, err := db.NormalizeRollbackPolicy(tgt.RollbackPolicy)
	if err != nil || !policy.AutoRollback {
		return
	}
	var m rsiEvalMetricSummary
	if err := json.Unmarshal(ev.Metrics, &m); err != nil {
		log.Printf("[rsi] auto-rollback skipped: evaluation #%d metrics are malformed for target %q: %v", ev.ID, target, err)
		return
	}
	// MinSamples: missing, zero, negative, non-integer or string cases fail closed.
	cases, casesOK := 0, false
	if raw, ok := m.Samples["cases"]; ok {
		cases, casesOK = parseStrictInt(raw)
		if casesOK && cases <= 0 {
			casesOK = false
		}
	}
	if policy.MinSamples > 0 && (!casesOK || cases < policy.MinSamples) {
		log.Printf("[rsi] auto-rollback skipped: evaluation #%d has %d valid cases, policy requires >= %d", ev.ID, cases, policy.MinSamples)
		return
	}
	// EvaluationWindowHours: evaluation must have completed within the window.
	if policy.EvaluationWindowHours > 0 {
		if ev.CompletedAt == nil || time.Since(*ev.CompletedAt) > time.Duration(policy.EvaluationWindowHours)*time.Hour {
			log.Printf("[rsi] auto-rollback skipped: evaluation #%d is outside the %dh policy window", ev.ID, policy.EvaluationWindowHours)
			return
		}
	}
	// MinVerifiedFindings: requires candidate.verified_findings or
	// samples.verified_findings >= threshold; missing data fails closed.
	if policy.MinVerifiedFindings > 0 {
		vf, ok := 0, false
		if raw, has := m.Samples["verified_findings"]; has {
			vf, ok = parseStrictInt(raw)
		} else if f, has := m.Candidate["verified_findings"]; has {
			if fi := int(f); float64(fi) == f {
				vf, ok = fi, true
			}
		}
		if !ok || vf < policy.MinVerifiedFindings {
			log.Printf("[rsi] auto-rollback skipped: evaluation #%d verified_findings=%d (present=%v), policy requires >= %d", ev.ID, vf, ok, policy.MinVerifiedFindings)
			return
		}
	}
	if ev.Verdict == db.BenchmarkVerdictBlocked {
		return
	}
	breach := ev.Verdict == db.BenchmarkVerdictRegressed
	if policy.MaxAcceptanceRegression > 0 && m.Delta["acceptance_rate"] < -policy.MaxAcceptanceRegression {
		breach = true
	}
	if policy.MaxFalsePositiveRise > 0 && m.Delta["false_positive_rate"] > policy.MaxFalsePositiveRise {
		breach = true
	}
	if policy.MaxCostRatio > 0 && m.Delta["cost_ratio"] > policy.MaxCostRatio {
		breach = true
	}
	if policy.MaxErrorRate > 0 {
		errRate, ok := evaluationErrorRate(m, cases, casesOK)
		if !ok {
			log.Printf("[rsi] auto-rollback skipped: evaluation #%d has no error-rate evidence (policy max_error_rate=%.3f)", ev.ID, policy.MaxErrorRate)
			return
		}
		if errRate > policy.MaxErrorRate {
			breach = true
		}
	}
	for _, r := range m.Regressions {
		if sev := r.Severity; sev == "blocking" || sev == "regression" || sev == "critical" || sev == "error" {
			breach = true
		}
	}
	if !breach {
		return
	}
	active, err := pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active == nil || active.CandidateID == nil || *active.CandidateID != ev.CandidateID {
		return
	}
	reason := fmt.Sprintf("automatic rollback: evaluation #%d verdict=%s breached rollback policy for target %s", ev.ID, ev.Verdict, target)
	evidence := map[string]any{
		"evaluation_id": ev.ID, "verdict": ev.Verdict, "candidate_id": ev.CandidateID,
		"policy": json.RawMessage(tgt.RollbackPolicy),
	}
	if len(m.Regressions) > 0 {
		evidence["regressions"] = m.Regressions
	}
	// Lock the target row and pin the expected active version/candidate plus
	// per-evaluation idempotency so concurrent evaluations cannot double-rollback
	// or roll back an unrelated version after another transaction moved it.
	exp := db.RollbackExpectation{
		RequireActive:   true,
		ActiveVersionID: &active.ID,
		CandidateID:     &ev.CandidateID,
		EvaluationID:    ev.ID,
	}
	rb, _, _, rerr := pg.RollbackTargetExpected(ctx, target, db.RollbackTriggerAutomatic, "rollback-policy", reason, evidence, exp)
	if rerr != nil {
		switch {
		case errors.Is(rerr, db.ErrStrategyTargetChanged),
			errors.Is(rerr, db.ErrAutoRollbackAlreadyApplied),
			errors.Is(rerr, db.ErrNothingToRollback),
			errors.Is(rerr, db.ErrStrategyTargetNotFound):
			log.Printf("[rsi] automatic rollback skipped for %q after evaluation #%d: %v", target, ev.ID, rerr)
		default:
			log.Printf("[rsi] automatic rollback for %q after evaluation #%d failed: %v", target, ev.ID, rerr)
		}
		return
	}
	log.Printf("[rsi] automatic rollback #%d succeeded for %q after evaluation #%d", rb.ID, target, ev.ID)
}

// evaluationErrorRate derives a failure rate, preferring failures.candidate /
// cases and falling back to 1 - candidate.acceptance_rate. Missing/non-numeric
// evidence returns ok=false so threshold checks fail closed.
func evaluationErrorRate(m rsiEvalMetricSummary, cases int, casesOK bool) (float64, bool) {
	if casesOK && cases > 0 {
		if raw, has := m.Failures["candidate"]; has {
			if n, ok := parseStrictInt(raw); ok && n >= 0 {
				return float64(n) / float64(cases), true
			}
		}
	}
	if acc, has := m.Candidate["acceptance_rate"]; has && acc >= 0 && acc <= 1 {
		return 1 - acc, true
	}
	return 0, false
}

// Keep strconv referenced for future metric parsers and test helpers.
var _ = strconv.Itoa
