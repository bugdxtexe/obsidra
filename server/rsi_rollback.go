package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"

	"obsidra/db"
)

// Automatic rollback evaluation (US2): when a completed shadow evaluation for
// the candidate whose strategy is currently active breaches the target's
// rollback policy, restore the previous known-good version automatically.
// Policies are opt-in per target (empty policy = manual-only); failures are
// logged and leave the active target unchanged.

type rsiEvalMetricSummary struct {
	Delta       map[string]float64 `json:"delta"`
	Samples     map[string]int     `json:"samples"`
	Regressions []map[string]any   `json:"regressions"`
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
	active, err := pg.ResolveActiveStrategy(ctx, target)
	if err != nil || active == nil || active.CandidateID == nil || *active.CandidateID != ev.CandidateID {
		// Only the strategy currently active for the target can be auto-rolled back
		// by this evaluation.
		return
	}
	var m rsiEvalMetricSummary
	_ = json.Unmarshal(ev.Metrics, &m)
	if policy.MinSamples > 0 && m.Samples["cases"] > 0 && m.Samples["cases"] < policy.MinSamples {
		return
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
	for _, r := range m.Regressions {
		if sev, _ := r["severity"].(string); sev == "blocking" || sev == "regression" || sev == "critical" || sev == "error" {
			breach = true
		}
	}
	if !breach {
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
	rb, _, _, rerr := pg.RollbackTarget(ctx, target, db.RollbackTriggerAutomatic, "rollback-policy", reason, evidence)
	if rerr != nil {
		log.Printf("[rsi] automatic rollback for %q after evaluation #%d failed: %v", target, ev.ID, rerr)
		return
	}
	log.Printf("[rsi] automatic rollback #%d succeeded for %q after evaluation #%d", rb.ID, target, ev.ID)
}
