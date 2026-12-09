package agent

import (
	"fmt"
	"strings"

	"obsidra/db"
)

// proofGateVerdict decides whether an evidence node may prove a goal. It exists because
// completion is the one decision that stops all hunting: without a gate any fact can prove
// any goal, and the task ends on the planner's own say-so while the scope is untested.
//
// The gate is deliberately narrow so it cannot stall an honest task:
//   - a goal that names a vulnerability class needs a finding, not a fact, and the finding
//     must not be triaged out (a fact such as "port 22 open" never proves an RCE goal);
//   - a finding used as proof must still be deliverable (rejected or quarantined evidence
//     proves nothing);
//   - a goal that declares a coverage quota must meet it, when coverage is computable. An
//     empty denominator means the scope was not anchored, which is reported by the coverage
//     view itself, so the gate stays silent there instead of inventing a failure.
//
// An empty verdict means the proof is acceptable.
func proofGateVerdict(goalVulnClass, evidenceKind, findingStatus string, coverage *db.Coverage, minCoveragePct float64) string {
	return proofGateVerdictWithExhaustion(goalVulnClass, evidenceKind, findingStatus, coverage, minCoveragePct, false, 0)
}

// proofGateVerdictWithExhaustion evaluates whether an evidence node may close a goal.
// When exhausted is false (default), a class goal requires a deliverable confirmed
// finding. When exhausted is true, a class goal may be closed with a negative-summary
// fact only if no open/running intents remain and in-scope coverage is complete.
func proofGateVerdictWithExhaustion(goalVulnClass, evidenceKind, findingStatus string, coverage *db.Coverage, minCoveragePct float64, exhausted bool, activeIntents int) string {
	goalClass := strings.TrimSpace(goalVulnClass)
	if evidenceKind == db.KindFinding {
		if findingStatus != "" && !db.DeliverableFindingStatus(findingStatus) {
			return fmt.Sprintf("the finding behind this proof is %s, so it cannot prove a goal; record the result as a fact and keep hunting, or have an operator release the finding", findingStatus)
		}
	} else if goalClass != "" {
		if !exhausted {
			return fmt.Sprintf("this goal is about %q, so it needs a confirmed finding as evidence, not a %s; if the class was not reached, record that as a fact and leave the goal open (or pass exhausted=true once all intents drain and scope coverage is complete)", goalClass, evidenceKind)
		}
		if activeIntents > 0 {
			return fmt.Sprintf("%d open or running intent(s) are still active; wait for them to finish before closing class goal %q as exhausted", activeIntents, goalClass)
		}
		if coverage == nil || coverage.Denominator <= 0 || coverage.Tested < coverage.Denominator {
			untested := 0
			denom := 0
			if coverage != nil {
				denom = coverage.Denominator
				untested = coverage.Denominator - coverage.Tested
			}
			return fmt.Sprintf("cannot close class goal %q as exhausted while coverage is incomplete (%d of %d in-scope assets untested); test the remaining surface first", goalClass, untested, denom)
		}
	}
	if minCoveragePct > 0 && coverage != nil && coverage.Pct != nil {
		if pct := *coverage.Pct; pct+0.05 < minCoveragePct {
			return fmt.Sprintf("coverage is %.1f%%, below the %.1f%% this goal requires (%d of %d in-scope assets tested); test more of the scope before proving it, or record why the rest is unreachable",
				pct, minCoveragePct, coverage.Tested, coverage.Denominator)
		}
	}
	return ""
}

// goalProofRequirements is the part of a goal payload the proof gate reads.
type goalProofRequirements struct {
	Text            string  `json:"text"`
	SuccessCriteria string  `json:"success_criteria"`
	VulnClass       string  `json:"vulnclass"`
	MinSeverity     string  `json:"min_severity"`
	CoverageMinPct  float64 `json:"coverage_min_pct"`
}

var goalSevRank = map[string]int{
	"info":          1,
	"informational": 1,
	"low":           1,
	"medium":        2,
	"high":          3,
	"critical":      4,
}

// checkFindingMeetsGoalBar verifies that a finding used to prove a goal meets the
// goal's minimum severity bar and class requirement. In bug-bounty hunting, low/info
// findings (e.g. username enumeration or exposed package.json) are stepping-stone
// leads, never campaign-ending goal proofs.
func checkFindingMeetsGoalBar(goalText, successCriteria, goalMinSev, goalVulnClass, findingSeverity, findingVulnClass string) string {
	sev := strings.ToLower(strings.TrimSpace(findingSeverity))
	fClass := db.NormalizeIntentClass(findingVulnClass)
	gClass := db.NormalizeIntentClass(goalVulnClass)

	if gClass != "" && fClass != "" && gClass != fClass {
		return fmt.Sprintf("this goal requires vulnerability class %q, but the evidence finding is %q; prove it with a confirmed %q finding instead", gClass, fClass, gClass)
	}
	if sev == "" {
		return ""
	}
	combinedGoal := strings.ToLower(goalText + " " + successCriteria)
	allowsLow := strings.Contains(combinedGoal, "low-severity") || strings.Contains(combinedGoal, "low severity") || strings.Contains(combinedGoal, "informational")
	if (sev == "low" || sev == "info" || sev == "informational") && !allowsLow {
		return fmt.Sprintf("a %s-severity finding (%s) cannot mark a hunting goal met: low/informational findings are stepping-stone leads, not goal-closing impact; keep the goal open and either chain/escalate this finding into a medium/high/critical exploit or continue hunting the target surface", sev, fClass)
	}

	requiredSev := strings.ToLower(strings.TrimSpace(goalMinSev))
	if requiredSev == "" {
		hasCrit := strings.Contains(combinedGoal, "critical-severity") || strings.Contains(combinedGoal, "critical severity") || strings.Contains(combinedGoal, "critical-impact") || strings.Contains(combinedGoal, "critical impact")
		hasHigh := strings.Contains(combinedGoal, "high-impact") || strings.Contains(combinedGoal, "high impact") || strings.Contains(combinedGoal, "high-severity") || strings.Contains(combinedGoal, "high severity")
		switch {
		case hasCrit && !hasHigh:
			requiredSev = "critical"
		case hasHigh:
			requiredSev = "high"
		}
	}
	if requiredRank := goalSevRank[requiredSev]; requiredRank > 0 {
		if gotRank := goalSevRank[sev]; gotRank > 0 && gotRank < requiredRank {
			return fmt.Sprintf("this goal requires at least %s-severity impact, but the evidence finding is %s-severity (%s); escalate the finding into a higher-impact chain or keep hunting for a %s+ vulnerability before calling prove_goal", requiredSev, sev, fClass, requiredSev)
		}
	}
	return ""
}

// completionBlockReason is the exhaustive-hunt completion gate. Bug bounty does not end
// because the planner feels done: while in-scope assets are untested or queued work is
// still open, marking the last goal met would cancel live hunting. The caller checks this
// only at a completion point (last goal, or goal_met), so ordinary per-goal proofs are
// unaffected.
func completionBlockReason(openIntents int, coverage *db.Coverage, coverageDisabled bool) string {
	return completionBlockReasonWithRunning(openIntents, 0, coverage, coverageDisabled)
}

func completionBlockReasonWithRunning(openIntents, runningIntents int, coverage *db.Coverage, coverageDisabled bool) string {
	return completionBlockReasonFull(openIntents, runningIntents, coverage, coverageDisabled, nil)
}

// completionBlockReasonFull is the full completion gate: open/running
// intents, incomplete coverage (unless the task disabled coverage), and
// high/critical findings still parked in quarantined/needs-evidence. The
// stuck-high leg applies regardless of coverageDisabled — evidence quality
// is not the coverage feature. Ending a task with a critical finding parked
// in quarantine silently buries it (observed live on finished tasks).
func completionBlockReasonFull(openIntents, runningIntents int, coverage *db.Coverage, coverageDisabled bool, stuckHigh []db.StuckFinding) string {
	if openIntents > 0 {
		return fmt.Sprintf("%d open intent(s) are still pending; dispatch or close them before ending the task", openIntents)
	}
	if runningIntents > 0 {
		return fmt.Sprintf("%d running intent(s) are still executing; wait for active workers to finish before ending the task", runningIntents)
	}
	if len(stuckHigh) > 0 {
		parts := make([]string, 0, len(stuckHigh))
		for i, sf := range stuckHigh {
			if i >= 5 {
				parts = append(parts, fmt.Sprintf("…and %d more", len(stuckHigh)-5))
				break
			}
			parts = append(parts, fmt.Sprintf("finding #%d (node #%d, %s, %s, %dd parked)", sf.FindingID, sf.NodeID, sf.Severity, sf.Status, sf.AgeDays))
		}
		return fmt.Sprintf("%d high/critical finding(s) are still parked: %s; release or revive them (deepen intent with new evidence, or operator release) before ending the task", len(stuckHigh), strings.Join(parts, "; "))
	}
	if !coverageDisabled && coverage != nil && coverage.Denominator > 0 && coverage.Tested < coverage.Denominator {
		return fmt.Sprintf("coverage is open: %d of %d in-scope assets are untested; test them (list_untested_assets) or record why they are unreachable before ending the task", coverage.Denominator-coverage.Tested, coverage.Denominator)
	}
	return ""
}

// blockedProofMarkers are phrases that declare the goal was NOT achieved: the target went
// away, the run was cut short, or testing is stuck. A proof built on such evidence must
// never close a goal — an achievement/capture goal stays open so an operator can restart
// the target and resume, and a class goal uses the exhausted path with its own gate.
var blockedProofMarkers = []string{
	"instance_stopped", "instance stopped", "http 410", " 410 ",
	"hard-blocked", "hard blocked", "testing is blocked", "further testing is blocked",
	"in-app testing is blocked", "no longer reachable", "cannot be reached",
	"goal not achieved", "not achieved", "not obtained", "unreachable",
	"context deadline exceeded", "task timed out with", "ran out of budget",
	"out_of_budget", "out of budget",
	// Exhaustion is a class-goal concept: for a capture goal the evidence must CONTAIN
	// the artifact, so "exhausted / nothing found" phrasings are proof of nothing.
	// (Tarnblisset 1980: three "Capture the Nth flag" goals were closed with a discovery
	// sweep that found nothing.)
	"exhausted:", "exhausted.", "exhausted with", "surface exhausted", "surface is exhausted",
	"exhaustively tested", "exhausted the", "exhaustion:", "found no new", "found nothing",
	"no flag", "not found", "nothing found", "no further evidence", "no remaining surface",
}

// proofDeclaresBlocked reports whether the planner's reason or the evidence text declares
// the goal unachieved/unreachable. It scans the reason and the evidence fact's own text.
// Achievement goals (no vulnclass) are the dangerous case: their proof is a capture fact,
// so a "we could not capture" fact must not close them.
func proofDeclaresBlocked(reason string, evidencePayload []byte) bool {
	hay := strings.ToLower(reason + "\n" + string(evidencePayload))
	for _, m := range blockedProofMarkers {
		if strings.Contains(hay, m) {
			return true
		}
	}
	return false
}
