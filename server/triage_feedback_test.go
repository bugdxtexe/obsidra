package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/db"
)

// triageQueue returns a copy of the queued triager trigger fires. Tests set
// s.chatAgent non-nil and use the fixture's cancelled server context, so
// StartTriggeredRun enqueues the fire without launching a real conversation.
func triageQueue(s *Server) []triggeredRun {
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	return append([]triggeredRun(nil), s.triggerQ["triager"]...)
}

func drainTaskNotify(task *Task) {
	for {
		select {
		case <-task.notify:
		default:
			return
		}
	}
}

func findingExplorationID(t *testing.T, pg *db.DB, findingID int64) int64 {
	t.Helper()
	var expID int64
	if err := pg.QueryRow(`SELECT COALESCE(t.exploration_id,0) FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, findingID).Scan(&expID); err != nil {
		t.Fatalf("exploration id for finding %d: %v", findingID, err)
	}
	return expID
}

func hintByDedupKey(t *testing.T, pg *db.DB, expID int64, dedup string) (map[string]any, int) {
	t.Helper()
	rows, err := pg.Query(`SELECT payload::text FROM exploration_nodes WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, expID, dedup)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	var raw string
	for rows.Next() {
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		return nil, 0
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	return payload, count
}

// TestAcceptedTriageNotifiesPlannerWithDedupedHint: accepting a finding must wake
// the owning task's planner through a deduplicated graph hint that names the
// finding node as prove_goal evidence_id. Without this, accepted findings sat
// deliverable while the planner was only ever woken on needs_evidence.
func TestAcceptedTriageNotifiesPlannerWithDedupedHint(t *testing.T) {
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
	finding, err := pg.GetFinding(f.FindingID)
	if err != nil || finding == nil || finding.TaskID == nil || *finding.TaskID <= 0 {
		t.Fatal("fixture finding has no task")
	}
	task := s.m.ResolveTask(fmt.Sprint(*finding.TaskID))
	if task == nil {
		t.Fatal("fixture task not resolvable")
	}
	// The fixture's server was created with this non-terminal task in the
	// manager, so New() auto-started planner loops that can consume the notify
	// token before this test reads it. Stop the task's loops so the wake-up
	// asserted below is observed deterministically.
	s.engine.StopTask(fmt.Sprint(*finding.TaskID))
	drainTaskNotify(task)
	expID := findingExplorationID(t, pg, f.FindingID)
	dedup := fmt.Sprintf("triage_accepted|f%d|ev%d", f.FindingID, finding.EvidenceVersion)
	tool := s.toolSetFindingTriage()
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "proof verified",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"business_intent": "security_bug", "escalation_hypothesis": "chain the read into admin takeover",
	}, false)
	payload, count := hintByDedupKey(t, pg, expID, dedup)
	if count != 1 || payload == nil {
		t.Fatalf("accepted hint rows = %d, want 1", count)
	}
	text, _ := payload["text"].(string)
	if !strings.Contains(text, "prove_goal") || !strings.Contains(text, fmt.Sprintf("evidence_id=%d", f.NodeID)) {
		t.Fatalf("accepted hint does not route the planner to prove_goal: %q", text)
	}
	if !strings.Contains(text, "deliverable evidence") {
		t.Fatalf("accepted hint does not say the finding is deliverable: %q", text)
	}
	if strings.Contains(text, "do not wait for more evidence") {
		t.Fatalf("accepted hint must not push an unconditional early prove_goal: %q", text)
	}
	if !strings.Contains(text, "open-ended") {
		t.Fatalf("accepted hint must warn that one finding does not prove an open-ended hunt goal: %q", text)
	}
	select {
	case <-task.notify:
	case <-time.After(2 * time.Second):
		t.Fatal("accepting a finding did not wake the planner")
	}
	// Re-accepting at the same evidence version must not duplicate the hint or
	// send another wake-up.
	drainTaskNotify(task)
	workflowCall(t, ctx, tool, map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "proof verified again",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"business_intent": "security_bug", "escalation_hypothesis": "chain the read into admin takeover",
	}, false)
	if _, count := hintByDedupKey(t, pg, expID, dedup); count != 1 {
		t.Fatalf("repeat accepted hint rows = %d, want 1 (deduplicated)", count)
	}
	select {
	case <-task.notify:
		t.Fatal("repeat acceptance at the same evidence version woke the planner again")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestNeedsEvidenceBindRearmsTriageOnce: binding new evidence to a needs_evidence
// finding resets it to pending and enqueues exactly one triager run carrying the
// evidence version. A duplicate bind, a triager report update, and an
// accepted/confirmed finding must not re-fire.
func TestNeedsEvidenceBindRearmsTriageOnce(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	initial, err := pg.GetFinding(f.FindingID)
	if err != nil || initial == nil || initial.TaskID == nil {
		t.Fatal(err)
	}
	s.chatAgent = &agent.ChatAgent{} // StartTriggeredRun requires a chat agent; s.ctx is cancelled so the fire only queues
	s.queueMu.Lock()
	s.triggerQ["triager"] = nil
	s.queueMu.Unlock()
	if _, err := pg.SetFindingTriageWithEvidence(f.FindingID, db.FindingNeedsEvidence, "need the bound proof response", []string{"bind the proof response body"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	seedServerEvidenceFlow(t, s, "rearm-proof", []byte("the proof body"))
	seedServerEvidenceFlow(t, s, "rearm-proof-2", []byte("more proof body"))
	bind := s.toolBindReviewerEvidence()
	workflowCall(t, ctx, bind, map[string]any{
		"finding_id": f.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "rearm-proof", Role: "proof", Note: "proves the finding"}},
	}, false)
	got, err := pg.GetFinding(f.FindingID)
	if err != nil || got == nil {
		t.Fatal(err)
	}
	if got.Status != db.FindingPending {
		t.Fatalf("status after bind = %q, want pending", got.Status)
	}
	if got.EvidenceVersion != 1 {
		t.Fatalf("evidence_version = %d, want 1", got.EvidenceVersion)
	}
	if len(got.MissingEvidence) != 0 || got.AcceptanceReason != "" {
		t.Fatalf("stale triage fields kept after re-arm: missing=%v reason=%q", got.MissingEvidence, got.AcceptanceReason)
	}
	queue := triageQueue(s)
	if len(queue) != 1 {
		t.Fatalf("queued triage fires = %d, want 1", len(queue))
	}
	fire := queue[0]
	for _, want := range []string{fmt.Sprintf("finding_id=%d", f.FindingID), fmt.Sprintf("finding_node_id=%d", f.NodeID), "evidence_version=1", "A vulnerability was just registered by report_finding"} {
		if !strings.Contains(fire.message, want) {
			t.Errorf("re-arm fire message missing %q:\n%s", want, fire.message)
		}
	}
	if fire.agentKey != "triager" || fire.taskID != *initial.TaskID || !fire.mergeable {
		t.Fatalf("re-arm fire target = %+v", fire)
	}
	if !strings.Contains(fire.title, "ev1") {
		t.Fatalf("re-arm fire title lacks evidence version: %q", fire.title)
	}
	expID := findingExplorationID(t, pg, f.FindingID)
	dedup := fmt.Sprintf("triage_rearm|f%d|ev1|bind", f.FindingID)
	if payload, n := hintByDedupKey(t, pg, expID, dedup); n != 1 || payload == nil {
		t.Fatalf("re-arm dedup hint rows = %d, want 1", n)
	}

	// Duplicate bind (same refs, version unchanged) must not queue another run.
	workflowCall(t, ctx, bind, map[string]any{
		"finding_id": f.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "rearm-proof", Role: "proof"}},
	}, false)
	if q := triageQueue(s); len(q) != 1 {
		t.Fatalf("duplicate bind queued %d triage fires, want 1", len(q))
	}

	// A triager report update (update_finding_report) is not an evidence attach
	// and must not re-arm triage or change the status.
	if _, err := pg.SetFindingTriageWithEvidence(f.FindingID, db.FindingNeedsEvidence, "report missing proof quotes", []string{"evidence_quotes"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	s.queueMu.Lock()
	s.triggerQ["triager"] = nil
	s.queueMu.Unlock()
	workflowCall(t, ctx, s.toolUpdateFindingReport(), map[string]any{
		"finding_id": f.NodeID, "report": "## Updated report\n\nReport text without quotes.",
	}, false)
	if row, _ := pg.GetFinding(f.FindingID); row == nil || row.Status != db.FindingNeedsEvidence {
		t.Fatalf("update_finding_report changed triage status: %+v", row)
	}
	if q := triageQueue(s); len(q) != 0 {
		t.Fatalf("triager report update queued %d triage fires, want 0", len(q))
	}

	// An accepted/confirmed finding is never reopened by a later bind.
	if err := pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "verified"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingTriageWithEvidence(f.FindingID, db.FindingConfirmed, "accepted", nil, "triager", 0); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, bind, map[string]any{
		"finding_id": f.FindingID, "traffic_refs": []db.TrafficRef{{TrafficID: "rearm-proof-2", Role: "verification"}},
	}, false)
	if row, _ := pg.GetFinding(f.FindingID); row == nil || row.Status != db.FindingConfirmed || row.EvidenceVersion != 2 {
		t.Fatalf("confirmed finding after new bind = %+v, want confirmed with evidence_version 2", row)
	}
	if q := triageQueue(s); len(q) != 0 {
		t.Fatalf("bind on confirmed finding queued %d triage fires, want 0", len(q))
	}
}

// TestReceiptRearmSourceIsDistinctAndVersioned: a passing artifact receipt uses
// its own re-arm source and carries the finding's evidence_version in the fire,
// so bind and receipt re-arms never dedup each other away.
func TestReceiptRearmSourceIsDistinctAndVersioned(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	pg := s.m.pg
	s.chatAgent = &agent.ChatAgent{}
	s.queueMu.Lock()
	s.triggerQ["triager"] = nil
	s.queueMu.Unlock()
	if _, err := pg.SetFindingTriageWithEvidence(f.FindingID, db.FindingNeedsEvidence, "need artifact receipt", []string{"artifact receipt"}, "triager", 0); err != nil {
		t.Fatal(err)
	}
	if ok := s.rearmFindingTriageAfterEvidence(ctx, f.FindingID, "receipt#42"); !ok {
		t.Fatal("receipt re-arm did not reopen/enqueue")
	}
	if row, _ := pg.GetFinding(f.FindingID); row == nil || row.Status != db.FindingPending {
		t.Fatalf("status after receipt re-arm = %+v, want pending", row)
	}
	queue := triageQueue(s)
	if len(queue) != 1 {
		t.Fatalf("queued triage fires = %d, want 1", len(queue))
	}
	for _, want := range []string{fmt.Sprintf("finding_id=%d", f.FindingID), "evidence_version=0"} {
		if !strings.Contains(queue[0].message, want) {
			t.Errorf("receipt re-arm message missing %q:\n%s", want, queue[0].message)
		}
	}
	expID := findingExplorationID(t, pg, f.FindingID)
	dedup := fmt.Sprintf("triage_rearm|f%d|ev0|receipt#42", f.FindingID)
	if payload, n := hintByDedupKey(t, pg, expID, dedup); n != 1 || payload == nil {
		t.Fatalf("receipt re-arm dedup hint rows = %d, want 1", n)
	}
}

// TestAgentTrafficBindingDefaultsOn: the automatic traffic-binding switch is on
// when the setting has never been written, while an explicit false still turns it
// off. This covers all three default call sites: settingsPayload, the bind tool
// gate (above), and agent.FindingTrafficBindingEnabled used at assembly time.
func TestAgentTrafficBindingDefaultsOn(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	t.Cleanup(preserveAgentTrafficBinding(t, pg))
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingAgentTrafficBinding); err != nil {
		t.Fatal(err)
	}
	if got := s.settingsPayload()[settingAgentTrafficBinding]; got != true {
		t.Fatalf("settingsPayload default = %v, want true", got)
	}
	if fn := agent.CurrentFindingTrafficBindingEnabled(); fn == nil || !fn() {
		t.Fatal("agent.FindingTrafficBindingEnabled default is not on")
	}
	tools, def, cleanup := agent.AugmentTools(context.Background(), "reporter", nil)
	defer cleanup()
	found := false
	for _, tool := range tools {
		if tool.Name() == "bind_finding_traffic" {
			found = true
		}
	}
	if !found || !strings.Contains(def.FindingGuidance, "Automatic traffic linking before reporting (enabled)") {
		t.Fatalf("default-on binding did not expose the reporter bind tool/guidance (found=%v guidance=%q)", found, def.FindingGuidance)
	}
	if err := pg.SetBool(settingAgentTrafficBinding, false); err != nil {
		t.Fatal(err)
	}
	if got := s.settingsPayload()[settingAgentTrafficBinding]; got != false {
		t.Fatalf("explicit off = %v, want false", got)
	}
	if fn := agent.CurrentFindingTrafficBindingEnabled(); fn == nil || fn() {
		t.Fatal("explicit false was not honored by agent.FindingTrafficBindingEnabled")
	}
}
