package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// TestNeedsEvidenceFeedbackCarriesSuggestedNextTest: a needs_evidence verdict
// writes a structured triage-feedback hint (missing proof + suggested next
// test) into the task graph and wakes the planner.
func TestNeedsEvidenceFeedbackCarriesSuggestedNextTest(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		t.Fatal("fixture finding has no task")
	}
	task := s.m.ResolveTask(fmt.Sprint(*finding.TaskID))
	if task == nil {
		t.Fatal("fixture task not resolvable")
	}
	s.engine.StopTask(fmt.Sprint(*finding.TaskID))
	drainTaskNotify(task)
	expID := findingExplorationID(t, pg, f.FindingID)
	next := "Replay the DELETE as account B against the owner's record id and capture the 403"
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "needs_evidence", "reason": "control missing",
		"missing_evidence":    []string{"negative control request"},
		"suggested_next_test": next,
	}, false)
	dedup := triageFeedbackDedupKey(pg, f.FindingID, finding.EvidenceVersion, db.FindingNeedsEvidence)
	payload, count := hintByDedupKey(t, pg, expID, dedup)
	if count != 1 || payload == nil {
		t.Fatalf("needs_evidence feedback hint rows = %d, want 1", count)
	}
	if payload["triage_feedback"] != true || payload["verdict"] != db.FindingNeedsEvidence {
		t.Fatalf("feedback payload = %v", payload)
	}
	if payload["suggested_next_test"] != next {
		t.Fatalf("suggested_next_test = %v, want %q", payload["suggested_next_test"], next)
	}
	text, _ := payload["text"].(string)
	if !strings.Contains(text, "Suggested next test:") || !strings.Contains(text, next) {
		t.Fatalf("hint text lacks suggested next test: %q", text)
	}
	select {
	case <-task.notify:
	case <-time.After(2 * time.Second):
		t.Fatal("needs_evidence feedback did not wake the planner")
	}
}

// TestQuarantinedWritesStructuredFeedbackHint: a rejected finding also feeds
// structured feedback (verdict, reason, suggested next test) back to the planner.
func TestQuarantinedWritesStructuredFeedbackHint(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		t.Fatal("fixture finding has no task")
	}
	task := s.m.ResolveTask(fmt.Sprint(*finding.TaskID))
	if task == nil {
		t.Fatal("fixture task not resolvable")
	}
	s.engine.StopTask(fmt.Sprint(*finding.TaskID))
	drainTaskNotify(task)
	expID := findingExplorationID(t, pg, f.FindingID)
	next := "Check whether the same handler accepts a foreign tenant id on PATCH /records/{id}"
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "quarantined",
		"reason": "proven effect is self-only", "suggested_next_test": next,
	}, false)
	dedup := triageFeedbackDedupKey(pg, f.FindingID, finding.EvidenceVersion, db.FindingQuarantined)
	payload, count := hintByDedupKey(t, pg, expID, dedup)
	if count != 1 || payload == nil {
		t.Fatalf("quarantined feedback hint rows = %d, want 1", count)
	}
	if payload["triage_feedback"] != true || payload["verdict"] != db.FindingQuarantined {
		t.Fatalf("feedback payload = %v", payload)
	}
	if payload["suggested_next_test"] != next {
		t.Fatalf("suggested_next_test = %v, want %q", payload["suggested_next_test"], next)
	}
	text, _ := payload["text"].(string)
	if !strings.Contains(text, "quarantined") || !strings.Contains(text, "Suggested next test:") {
		t.Fatalf("quarantine hint text wrong: %q", text)
	}
	select {
	case <-task.notify:
	case <-time.After(2 * time.Second):
		t.Fatal("quarantine feedback did not wake the planner")
	}
}

// TestAcceptedStoresStructuredCVSSAndDelta: accepted stores the triager's CVSS
// v3.1 record and computes the delta against the reported severity.
func TestAcceptedStoresStructuredCVSSAndDelta(t *testing.T) {
	stubColdReviewAccept(t)
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	if _, err := pg.SetFindingSeverity(f.FindingID, "medium"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingReportByNodeID(f.NodeID, "# Detailed report\n\nVerified proof."); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "bound proof"); err != nil {
		t.Fatal(err)
	}
	res := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "verified cross-tenant read",
		"business_intent": "security_bug",
		"cvss_vector":     "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high",
		"cvss_reasoning": "cross-tenant write with low privileges",
	}, false)
	if !strings.Contains(res, "cvss high 8.1") {
		t.Fatalf("triage result lacks cvss line: %s", res)
	}
	cv, err := pg.GetFindingCVSS(f.FindingID)
	if err != nil || cv == nil {
		t.Fatalf("stored cvss = %+v err=%v", cv, err)
	}
	if cv.Vector != "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" || cv.Score != 8.1 || cv.Band != "high" ||
		cv.Reasoning != "cross-tenant write with low privileges" || cv.ReportedSeverity != "medium" ||
		cv.Delta != "up 1 band(s): reported medium -> assessed high" {
		t.Fatalf("stored cvss = %+v", cv)
	}
}

// TestAcceptedWithoutStructuredCVSSIsRefused: accepted requires the structured
// CVSS v3.1 fields; nothing is written when they are missing.
func TestAcceptedWithoutStructuredCVSSIsRefused(t *testing.T) {
	stubColdReviewAccept(t)
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	if _, err := pg.SetFindingSeverity(f.FindingID, "medium"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingReportByNodeID(f.NodeID, "# Detailed report\n\nVerified proof."); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "bound proof"); err != nil {
		t.Fatal(err)
	}
	out := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "verified",
		"business_intent": "security_bug",
	}, true)
	if !strings.Contains(out, "structured CVSS") {
		t.Fatalf("expected structured CVSS refusal, got: %s", out)
	}
	if row, _ := pg.GetFinding(f.FindingID); row == nil || row.Status == db.FindingConfirmed {
		t.Fatalf("finding accepted without CVSS: %+v", row)
	}
}

// TestCVSSBandScoreMismatchIsRefused: the qualitative band must agree with the
// numeric CVSS base score.
func TestCVSSBandScoreMismatchIsRefused(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	out := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "needs_review", "reason": "ambiguous",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 5.4, "cvss_band": "high",
		"cvss_reasoning": "mismatch fixture",
	}, true)
	if !strings.Contains(out, "does not match") {
		t.Fatalf("expected band/score mismatch refusal, got: %s", out)
	}
}
