package agent

import "testing"

// AG-2: a negated low-severity mention in the goal text must not allow a
// low finding to prove the goal (the substring-inference inversion).
func TestCheckFindingMeetsGoalBarNegatedLowMentionBlocks(t *testing.T) {
	if issue := checkFindingMeetsGoalBar(
		"Hunt the target surface",
		"low severity findings must NOT prove this goal; low severity findings do NOT close it",
		"", "", "low", "info-disclosure",
	); issue == "" {
		t.Fatal("low finding was allowed by a negated 'low severity' mention in the goal text")
	}
	if issue := checkFindingMeetsGoalBar(
		"informational findings must not prove this goal",
		"", "", "", "info", "info-disclosure",
	); issue == "" {
		t.Fatal("info finding was allowed by a negated 'informational' mention in the goal text")
	}
}

// AG-2: a class goal cannot be proven by a finding with no class or no
// severity — missing data blocks, it does not pass.
func TestCheckFindingMeetsGoalBarMissingClassOrSeverityBlocksClassGoal(t *testing.T) {
	if issue := checkFindingMeetsGoalBar("", "", "", "idor", "high", ""); issue == "" {
		t.Fatal("idor goal was proven by a finding with empty vulnclass")
	}
	if issue := checkFindingMeetsGoalBar("", "", "", "idor", "", "idor"); issue == "" {
		t.Fatal("idor goal was proven by a finding with empty severity")
	}
	if issue := checkFindingMeetsGoalBar("", "", "", "idor", "severe-ish", "idor"); issue == "" {
		t.Fatal("idor goal was proven by a finding with unrecognized severity")
	}
}

// AG-2: structured min_severity wins over text. An explicit structured
// "low" bar genuinely allows a low finding; a structured "high" bar blocks
// a medium one even when the text is silent.
func TestCheckFindingMeetsGoalBarStructuredMinSeverityWins(t *testing.T) {
	if issue := checkFindingMeetsGoalBar(
		"Find vulnerabilities on the target", "", "low", "", "low", "xss",
	); issue != "" {
		t.Fatalf("structured min_severity=low must allow a low finding, got %q", issue)
	}
	if issue := checkFindingMeetsGoalBar(
		"Find vulnerabilities on the target", "", "high", "", "medium", "xss",
	); issue == "" {
		t.Fatal("structured min_severity=high must block a medium finding")
	}
	if issue := checkFindingMeetsGoalBar(
		"low severity findings are acceptable proof for this goal",
		"", "", "", "low", "xss",
	); issue != "" {
		t.Fatalf("non-negated low-acceptable goal text must allow a low finding, got %q", issue)
	}
}

// AG-2: when the text mentions both critical and high bars, the stronger
// (critical) governs — inference must not pick the weaker bar.
func TestCheckFindingMeetsGoalBarStrongerMentionWins(t *testing.T) {
	if issue := checkFindingMeetsGoalBar(
		"Find critical-severity, high-impact vulnerabilities",
		"", "", "", "high", "sqli",
	); issue == "" {
		t.Fatal("high finding satisfied a goal mentioning both critical-severity and high-impact")
	}
}
