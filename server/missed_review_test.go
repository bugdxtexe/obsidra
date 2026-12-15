package server

import (
	"strings"
	"testing"
	"time"
)

const missedReviewSample = "# What Did We Miss?\n\n## Final Verdict\n- Hunt coverage: Incomplete\n\n```json\n{\"verdict\":\"incomplete\",\"actions\":[{\"priority\":\"P1\",\"summary\":\"Revive quarantined critical finding with deepen intent\",\"evidence_ids\":[2231]},{\"priority\":\"P2\",\"summary\":\"Probe untested scoped assets from list_untested_assets\",\"evidence_ids\":[901]},{\"priority\":\"P3\",\"summary\":\"Low value cleanup task that must not be created\",\"evidence_ids\":[901]}]}\n```\n"

func TestParseMissedReviewExtractsReportAndActions(t *testing.T) {
	report, verdict, actions, ok := parseMissedReview(missedReviewSample)
	if !ok {
		t.Fatal("expected parse to succeed")
	}
	if verdict != "incomplete" {
		t.Fatalf("verdict = %q, want incomplete", verdict)
	}
	if strings.Contains(report, "\"verdict\"") {
		t.Fatalf("report still contains the JSON block:\n%s", report)
	}
	if len(actions) != 3 {
		t.Fatalf("actions = %d, want 3", len(actions))
	}
}

func TestParseMissedReviewRejectsGarbage(t *testing.T) {
	if _, _, _, ok := parseMissedReview("no json here at all"); ok {
		t.Fatal("garbage reply must not parse")
	}
}

func TestValidateMissedActionsFiltersAndDedupes(t *testing.T) {
	_, _, actions, ok := parseMissedReview(missedReviewSample)
	if !ok {
		t.Fatal("sample must parse")
	}
	ids := map[int64]bool{2231: true, 901: true}
	existing := []string{normalizeMissedSummary("Probe untested scoped assets from list_untested_assets")}
	create, skipped := validateMissedActions(actions, ids, existing)
	if len(create) != 1 || create[0].Priority != "P1" {
		t.Fatalf("create = %+v, want exactly the P1", create)
	}
	reasons := map[string]bool{}
	for _, sk := range skipped {
		reasons[sk.Reason] = true
	}
	if !reasons["duplicate"] || !reasons["unsupported_priority"] {
		t.Fatalf("skipped = %+v, want duplicate + unsupported_priority", skipped)
	}
}

func TestValidateMissedActionsRejectsUnknownEvidence(t *testing.T) {
	actions := []missedAction{
		{Priority: "P1", Summary: "A perfectly concrete follow-up task here", EvidenceIDs: []int64{99999}},
		{Priority: "P1", Summary: "Another concrete follow-up task with no evidence", EvidenceIDs: nil},
		{Priority: "p2", Summary: "Lowercase priority should normalize and pass", EvidenceIDs: []int64{7}},
	}
	create, skipped := validateMissedActions(actions, map[int64]bool{7: true}, nil)
	if len(create) != 1 || create[0].Priority != "P2" {
		t.Fatalf("create = %+v, want normalized P2 only", create)
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped = %+v, want 2", skipped)
	}
}

func TestMissedDuplicateContainment(t *testing.T) {
	existing := []string{normalizeMissedSummary("Revive quarantined critical finding #2231 via deepen intent")}
	if !missedDuplicate("Revive quarantined critical finding #2231 via deepen intent now please", existing) {
		t.Fatal("contained duplicate not detected")
	}
	if missedDuplicate("Probe entirely unrelated surface with credentials", existing) {
		t.Fatal("false positive duplicate")
	}
}

func TestMissedReviewDue(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	start := now.Add(-61 * time.Minute)
	last := now.Add(-30 * time.Minute)
	recentNode := now.Add(-2 * time.Minute)
	bootLongAgo := now.Add(-3 * time.Hour)
	bootRecent := now.Add(-10 * time.Minute)

	// Never reviewed, hunt older than interval, recent node, enough new nodes → due.
	if !missedReviewDue(now, true, 60, time.Time{}, false, start, recentNode, bootLongAgo, 6) {
		t.Fatal("first review should be due at 61m with 6 new nodes")
	}
	// Too soon after first activity.
	if missedReviewDue(now, true, 60, time.Time{}, false, now.Add(-30*time.Minute), recentNode, bootLongAgo, 50) {
		t.Fatal("must not fire before the interval from first activity")
	}
	// Reviewed 30m ago → not due even with many new nodes.
	if missedReviewDue(now, true, 60, last, true, start, recentNode, bootLongAgo, 50) {
		t.Fatal("must respect interval since last review")
	}
	// Idle hunt: interval elapsed but <5 new nodes → skip.
	if missedReviewDue(now, true, 60, last.Add(-time.Hour), true, start, recentNode, bootLongAgo, 4) {
		t.Fatal("must skip when fewer than 5 new nodes since last review")
	}
	// Off switch and non-running tasks never fire.
	if missedReviewDue(now, true, 0, time.Time{}, false, start, recentNode, bootLongAgo, 50) {
		t.Fatal("interval 0 must disable auto-fire")
	}
	if missedReviewDue(now, false, 60, time.Time{}, false, start, recentNode, bootLongAgo, 50) {
		t.Fatal("non-running task must not fire")
	}
	// 89-minute hunt shape: 90m interval must not fire at 61m.
	if missedReviewDue(now, true, 90, time.Time{}, false, start, recentNode, bootLongAgo, 50) {
		t.Fatal("90m interval must not fire at 61m")
	}
	// Dormant task: no node for 2h → never due, however old its first activity.
	if missedReviewDue(now, true, 60, time.Time{}, false, now.Add(-30*24*time.Hour), now.Add(-2*time.Hour), bootLongAgo, 500) {
		t.Fatal("dormant task (no recent node) must not fire")
	}
	// Boot grace: never-reviewed task with ancient first activity but a
	// recently-booted process must wait one interval from boot.
	if missedReviewDue(now, true, 60, time.Time{}, false, now.Add(-30*24*time.Hour), recentNode, bootRecent, 500) {
		t.Fatal("first review must wait one interval from process boot (no boot burst)")
	}
	// Boot grace elapsed + recent activity → due (the genuinely-running case).
	if !missedReviewDue(now, true, 60, time.Time{}, false, now.Add(-30*24*time.Hour), recentNode, bootLongAgo, 500) {
		t.Fatal("active old task should fire once boot grace has elapsed")
	}
}

func TestMissedReviewTaskInactiveSkipsAutoFire(t *testing.T) {
	if !missedReviewTaskInactive(nil) {
		t.Fatal("nil task must be treated as paused/ineligible")
	}
	if missedReviewTaskInactive(&Task{ID: "82"}) {
		t.Fatal("running unpaused task should be eligible")
	}
	if !missedReviewTaskInactive(&Task{ID: "82", Paused: true}) {
		t.Fatal("paused task must not receive missed-review auto-fire")
	}
	if !missedReviewTaskInactive(&Task{ID: "82", Queued: true}) {
		t.Fatal("queued task must not receive missed-review auto-fire")
	}
}
