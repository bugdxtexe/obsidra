package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func pct(v float64) *float64 { return &v }

// Completion ends all hunting, so the gate has to be strict where it can be certain and
// silent where it cannot. These cases pin exactly that line.
func TestProofGateVerdict(t *testing.T) {
	covered := &db.Coverage{Enabled: true, Denominator: 100, Tested: 90, Pct: pct(90)}
	case_ := []struct {
		name       string
		goalClass  string
		evKind     string
		findStatus string
		cov        *db.Coverage
		minPct     float64
		wantIssue  string // substring that must appear; empty means the proof is accepted
	}{
		{"fact proves a class-less goal", "", db.KindFact, "", nil, 0, ""},
		{"confirmed finding proves a class goal", "rce", db.KindFinding, db.FindingConfirmed, nil, 0, ""},
		{"pending finding cannot prove", "rce", db.KindFinding, db.FindingPending, nil, 0, "pending"},
		{"fact cannot prove a class goal", "rce", db.KindFact, "", nil, 0, "needs a confirmed finding"},
		{"rejected finding cannot prove", "idor", db.KindFinding, db.FindingFalsePositive, nil, 0, "cannot prove a goal"},
		{"quarantined finding cannot prove", "", db.KindFinding, db.FindingQuarantined, nil, 0, "cannot prove a goal"},
		{"coverage met", "", db.KindFact, "", covered, 80, ""},
		{"coverage short", "", db.KindFact, "", covered, 95, "below the 95.0%"},
		{"coverage unknown stays silent", "", db.KindFact, "", &db.Coverage{Enabled: true, Denominator: 0, Tested: 0, Pct: nil}, 50, ""},
		{"no coverage view and quota set stays silent", "", db.KindFact, "", nil, 50, ""},
	}
	for _, c := range case_ {
		got := proofGateVerdictWithExhaustion(c.goalClass, c.evKind, c.findStatus, c.cov, c.minPct, false, 0)
		if c.wantIssue == "" {
			if got != "" {
				t.Errorf("%s: expected acceptance, got %q", c.name, got)
			}
			continue
		}
		if !strings.Contains(got, c.wantIssue) {
			t.Errorf("%s: issue %q must contain %q", c.name, got, c.wantIssue)
		}
	}
}

// A gate message has to tell the model what to do instead, not just refuse.
func TestProofGateMessagesAreActionable(t *testing.T) {
	for _, issue := range []string{
		proofGateVerdictWithExhaustion("sql injection", db.KindFact, "", nil, 0, false, 0),
		proofGateVerdictWithExhaustion("", db.KindFinding, db.FindingQuarantined, nil, 0, false, 0),
		proofGateVerdictWithExhaustion("", db.KindFact, "", &db.Coverage{Denominator: 10, Tested: 1, Pct: pct(10)}, 90, false, 0),
	} {
		if !strings.Contains(issue, "record") && !strings.Contains(issue, "test") && !strings.Contains(issue, "operator") {
			t.Errorf("issue %q must suggest a next step", issue)
		}
	}
}

func TestProofGateVerdictAllowsExhaustedClassGoalWhenSurfaceCoveredAndDrained(t *testing.T) {
	fullCov := &db.Coverage{Enabled: true, Denominator: 20, Tested: 20, Pct: pct(100)}
	partialCov := &db.Coverage{Enabled: true, Denominator: 20, Tested: 8, Pct: pct(40)}

	// Exhaustive negative closure of a class goal must be accepted once all intents
	// have drained and in-scope coverage is complete.
	if got := proofGateVerdictWithExhaustion("rce", db.KindFact, "", fullCov, 0, true, 0); got != "" {
		t.Fatalf("expected exhausted class goal with full coverage and 0 active intents to pass, got %q", got)
	}
	// An empty denominator (coverage disabled / unanchored task) is "not
	// measurable", not "0 of 0 untested": it must not block exhausted closure.
	if got := proofGateVerdictWithExhaustion("rce", db.KindFact, "", &db.Coverage{Denominator: 0}, 0, true, 0); got != "" {
		t.Fatalf("0/0 coverage must not block exhausted class closure, got %q", got)
	}
	// Must refuse if active/running intents remain.
	if got := proofGateVerdictWithExhaustion("rce", db.KindFact, "", fullCov, 0, true, 1); !strings.Contains(got, "intent") {
		t.Fatalf("expected active intents to block negative class-goal exhaustion, got %q", got)
	}
	// Must refuse if coverage is incomplete.
	if got := proofGateVerdictWithExhaustion("rce", db.KindFact, "", partialCov, 0, true, 0); !strings.Contains(got, "untested") && !strings.Contains(got, "coverage") {
		t.Fatalf("expected partial coverage to block negative class-goal exhaustion, got %q", got)
	}
}

func TestCheckFindingMeetsGoalBarRejectsLowInfoAndUnderSeverityFindings(t *testing.T) {
	// 1. Low/info findings must never close a hunting goal (reproduces Task 1962 Goal 9203 bug).
	if issue := checkFindingMeetsGoalBar(
		"Find high-impact, reproducible vulnerabilities in the ESPC training website (training.espc.com)",
		"A verified, fully reproducible finding on training.espc.com",
		"", "", "low", "info-disclosure",
	); issue == "" {
		t.Fatal("expected low-severity info-disclosure finding to be rejected for prove_goal")
	}

	// 2. Medium finding must be rejected when goal demands "high-impact" or "high-severity".
	if issue := checkFindingMeetsGoalBar(
		"Find high-impact vulnerabilities in training.espc.com",
		"", "", "", "medium", "xss",
	); issue == "" {
		t.Fatal("expected medium-severity finding to be rejected when goal demands high-impact")
	}

	// 3. High or critical finding satisfies a "high-impact" goal.
	if issue := checkFindingMeetsGoalBar(
		"Find high-impact vulnerabilities in training.espc.com",
		"", "", "", "high", "idor",
	); issue != "" {
		t.Fatalf("expected high-severity IDOR finding to satisfy high-impact goal, got %q", issue)
	}

	// 4. Critical-only goal rejects high-severity finding.
	if issue := checkFindingMeetsGoalBar(
		"Find critical-severity vulnerabilities in the SEMS UAT environment",
		"", "", "", "high", "sqli",
	); issue == "" {
		t.Fatal("expected high-severity finding to be rejected when goal requires critical-severity")
	}

	// 5. Class-specific goal rejects mismatched finding class.
	if issue := checkFindingMeetsGoalBar(
		"Find and prove an RCE vulnerability",
		"", "", "rce", "critical", "info-disclosure",
	); issue == "" {
		t.Fatal("expected info-disclosure finding to be rejected for an RCE class goal")
	}
}
