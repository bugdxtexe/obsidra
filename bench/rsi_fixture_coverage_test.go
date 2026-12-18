package bench

import (
	"strings"
	"testing"
	"time"
)

// A fixture transcript must cover every declared case for both roles. Missing
// candidate rows were previously treated as "no finding", so an omitted control
// or negative row was silently credited as a true negative and could reach an
// "improved" verdict.
func TestFixtureEvaluationRejectsMissingRoleCoverage(t *testing.T) {
	root := t.TempDir()
	writeFixtureSuite(t, root, "rsi-missing-row", baseManifest("rsi-missing-row", 1), []map[string]any{
		// baseline covers all cases and misses the positive
		caseRow("pos-1", "baseline", false, false),
		caseRow("pos-2", "baseline", false, false),
		caseRow("neg-1", "baseline", false, false),
		caseRow("ctl-1", "baseline", false, false),
		// candidate finds the positives but omits neg-1 and ctl-1
		caseRow("pos-1", "candidate", true, true),
		caseRow("pos-2", "candidate", true, true),
	})
	suite, _, dir, err := LoadFixtureSuite(root, "rsi-missing-row")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, rows, "builtin", "cand", now, now)
	if ev.Status != "incomplete" || ev.Verdict != "" || !strings.Contains(ev.Error, "missing") {
		t.Fatalf("missing coverage evaluation = status=%q verdict=%q error=%q; want incomplete with missing-row error", ev.Status, ev.Verdict, ev.Error)
	}
}

func TestFixtureEvaluationRejectsDuplicateRoleRows(t *testing.T) {
	root := t.TempDir()
	writeFixtureSuite(t, root, "rsi-dup-row", baseManifest("rsi-dup-row", 1), []map[string]any{
		caseRow("pos-1", "baseline", false, false),
		caseRow("pos-2", "baseline", false, false),
		caseRow("neg-1", "baseline", false, false),
		caseRow("ctl-1", "baseline", false, false),
		caseRow("pos-1", "candidate", true, true),
		caseRow("pos-2", "candidate", true, true),
		caseRow("neg-1", "candidate", false, false),
		caseRow("ctl-1", "candidate", false, false),
		// duplicate role row: must not silently let the last row win
		caseRow("ctl-1", "candidate", true, true),
	})
	suite, _, dir, err := LoadFixtureSuite(root, "rsi-dup-row")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := LoadFixtureTranscript(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ev := RunFixtureEvaluation(suite, rows, "builtin", "cand", now, now)
	if ev.Status != "incomplete" || ev.Verdict != "" || !strings.Contains(ev.Error, "duplicate") {
		t.Fatalf("duplicate coverage evaluation = status=%q verdict=%q error=%q; want incomplete with duplicate-row error", ev.Status, ev.Verdict, ev.Error)
	}
}
