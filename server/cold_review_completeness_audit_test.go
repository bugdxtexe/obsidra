package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"obsidra/db"
)

// EV-12: the cold-review packet must not silently drop proof/verification
// bindings just because they are positioned after the first eight exchanges,
// and it must send both the report and the PoC/evidence text when both exist.
func TestAuditColdReviewPacketIncludesDecisiveBindingsAfterEightAndBothTexts(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	const reportMarker = "REPORT_BODY_MARKER_EV12_R12"
	const evidenceMarker = "POC_EVIDENCE_BODY_MARKER_EV12_R12"
	if _, err := s.m.pg.Exec(`UPDATE findings SET report=$2, evidence=$3 WHERE id=$1`, f.FindingID,
		"# Report\n"+reportMarker+"\nThe idor proof is documented here.",
		`curl -s https://app.example.test/api/invoices/9001 | tee poc.out # `+evidenceMarker); err != nil {
		t.Fatal(err)
	}

	refs := make([]db.TrafficRef, 0, 12)
	for i := 0; i < 9; i++ {
		id := fmt.Sprintf("audit-r12-support-%02d", i)
		seedServerEvidenceFlow(t, s, id, []byte(fmt.Sprintf("SUPPORT_PADDING_MARKER_%02d", i)))
		refs = append(refs, db.TrafficRef{TrafficID: id, Role: "supporting"})
	}
	seedServerEvidenceFlow(t, s, "audit-r12-baseline", []byte("BASELINE_OWN_OBJECT_MARKER_EV12"))
	seedServerEvidenceFlow(t, s, "audit-r12-proof", []byte("VICTIM_PROOF_MARKER_EV12_TERMINAL"))
	seedServerEvidenceFlow(t, s, "audit-r12-verification", []byte("VERIFICATION_MARKER_EV12_TERMINAL"))
	refs = append(refs,
		db.TrafficRef{TrafficID: "audit-r12-baseline", Role: "baseline"},
		db.TrafficRef{TrafficID: "audit-r12-proof", Role: "proof"},
		db.TrafficRef{TrafficID: "audit-r12-verification", Role: "verification"},
	)
	if _, err := s.evidenceStore().Bind(ctx, f.FindingID, refs); err != nil {
		t.Fatalf("bind traffic evidence: %v", err)
	}
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil {
		t.Fatalf("reload finding: %v %v", row, err)
	}
	packet := s.buildColdReviewPacket(ctx, row)
	for name, marker := range map[string]string{
		"report text":                  reportMarker,
		"PoC/evidence text":            evidenceMarker,
		"baseline binding after 8":     "BASELINE_OWN_OBJECT_MARKER_EV12",
		"proof binding after 8":        "VICTIM_PROOF_MARKER_EV12_TERMINAL",
		"verification binding after 8": "VERIFICATION_MARKER_EV12_TERMINAL",
	} {
		if !strings.Contains(packet, marker) {
			t.Errorf("cold-review packet dropped %s marker %q", name, marker)
		}
	}
	if !strings.Contains(packet, "- [proof]") || !strings.Contains(packet, "- [verification]") || !strings.Contains(packet, "- [baseline]") {
		t.Errorf("cold-review packet does not identify the decisive binding roles:\n%s", packet)
	}
}

// EV-12: when a finding has more bindings than the packet budget, decisive
// roles are included first and the omitted supporting count is stated in the
// packet (no silent truncation).
func TestAuditColdReviewPacketPrioritizesDecisiveBindingsAndMarksOmissions(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	const supportingBindings = 40 // well above the packet budget
	refs := make([]db.TrafficRef, 0, supportingBindings+2)
	for i := 0; i < supportingBindings; i++ {
		id := fmt.Sprintf("audit-r12-bulk-support-%03d", i)
		seedServerEvidenceFlow(t, s, id, []byte(fmt.Sprintf("BULK_SUPPORT_MARKER_%03d", i)))
		refs = append(refs, db.TrafficRef{TrafficID: id, Role: "supporting"})
	}
	// Decisive bindings are deliberately last in bind order.
	seedServerEvidenceFlow(t, s, "audit-r12-bulk-proof", []byte("BULK_PROOF_MARKER_EV12_TERMINAL"))
	seedServerEvidenceFlow(t, s, "audit-r12-bulk-baseline", []byte("BULK_BASELINE_MARKER_EV12"))
	refs = append(refs,
		db.TrafficRef{TrafficID: "audit-r12-bulk-baseline", Role: "baseline"},
		db.TrafficRef{TrafficID: "audit-r12-bulk-proof", Role: "proof"},
	)
	if _, err := s.evidenceStore().Bind(ctx, f.FindingID, refs); err != nil {
		t.Fatalf("bind bulk traffic evidence: %v", err)
	}
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil {
		t.Fatalf("reload finding: %v %v", row, err)
	}
	packet := s.buildColdReviewPacket(ctx, row)
	if !strings.Contains(packet, "BULK_PROOF_MARKER_EV12_TERMINAL") {
		t.Error("decisive proof binding was omitted when many supporting bindings existed")
	}
	if !strings.Contains(packet, "BULK_BASELINE_MARKER_EV12") {
		t.Error("decisive baseline binding was omitted when many supporting bindings existed")
	}
	if !strings.Contains(strings.ToLower(packet), "omitted") {
		t.Errorf("packet truncated supporting bindings without an explicit omission notice")
	}
}
