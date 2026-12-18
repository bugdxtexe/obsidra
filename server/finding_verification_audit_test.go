package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A blind finding whose only recorded proof is a token-bound OOB callback must
// be able to reach verified. derivePOE must count that callback as proof and
// the quote check must match it against the callback hit, not against the
// (usually empty) HTTP response that carried the payload.
func TestAuditBlindOOBOnlyFindingVerifies(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if _, err := s.m.pg.SetFindingVulnClass(f.FindingID, "ssrf"); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil || row.TaskID == nil {
		t.Fatalf("load finding: %+v %v", row, err)
	}
	tok, err := s.m.pg.NewOOBToken(ctx, *row.TaskID, "audit-oob", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hit := db.OOBHit{Proto: "http", Method: "GET", Host: tok.Token + ".oast.example", Path: "/audit-canary",
		RemoteAddr: "198.51.100.42:54321", UserAgent: "Java/17.0.2", Body: "UNIQUE_OOB_CANARY_198"}
	if _, err := s.m.pg.RecordOOBHit(ctx, tok.Token, hit); err != nil {
		t.Fatal(err)
	}
	// This is the normal blind filing: the prose says the response was not
	// reflected, and it cites the collaborator token that produced the hit.
	if _, err := s.m.pg.Exec(`UPDATE findings SET summary=$2, evidence=$3 WHERE id=$1`, f.FindingID,
		"blind SSRF callback to the collaborator (no response body)",
		"payload called back to "+tok.Token+".oast.example and the callback body contained UNIQUE_OOB_CANARY_198"); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"evidence_quotes":["UNIQUE_OOB_CANARY_198"]`)
	if isErr {
		t.Fatalf("update_report failed: %s", msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	t.Logf("blind OOB-only finding: verification=%s poe=%d note=%q msg=%q", status, poe, note, msg)
	if status != db.VerificationVerified || poe < verificationMinPOE {
		t.Fatalf("matching token-bound OOB callback quote left verification=%s poe=%d note=%q; want verified/POE>=3", status, poe, note)
	}
}

// An unrelated task callback must not replace the required quote in a bound
// proof response, and OOB evidence must not verify a non-blind finding.
func TestAuditOOBHitCannotSupplyMissingBoundProofQuote(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	if _, err := s.m.pg.SetFindingVulnClass(f.FindingID, "xss"); err != nil {
		t.Fatal(err)
	}
	seedServerEvidenceFlow(t, s, "audit-proof", []byte("HTTP/1.1 200 OK\n\nordinary public body, no canary here"))
	if _, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "audit-proof", Role: "proof"}}); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil || row.TaskID == nil {
		t.Fatalf("load finding: %+v %v", row, err)
	}
	tok, err := s.m.pg.NewOOBToken(ctx, *row.TaskID, "audit-oob-bypass", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hit := db.OOBHit{Proto: "http", Method: "GET", Host: tok.Token + ".oast.example", Path: "/audit-canary",
		RemoteAddr: "198.51.100.43:54321", UserAgent: "Java/17.0.2", Body: "OOB_BYPASS_CANARY_314159"}
	if _, err := s.m.pg.RecordOOBHit(ctx, tok.Token, hit); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"evidence_quotes":["OOB_BYPASS_CANARY_314159"]`)
	if isErr {
		t.Fatalf("update_report failed: %s", msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	t.Logf("quote absent from bound proof: verification=%s poe=%d note=%q msg=%q", status, poe, note, msg)
	if status != db.VerificationVerified && status != db.VerificationUnverified {
		t.Fatalf("unexpected verification state %q note=%q", status, note)
	}
	if status == db.VerificationVerified || !strings.Contains(note, "quote not found") {
		t.Fatalf("unrelated OOB callback supplied a missing proof quote: status=%s poe=%d note=%q", status, poe, note)
	}
}

// A second exchange with an identical response is not a negative control. The
// proof and baseline must differ on the tested security dimension before an
// access-control claim can verify (and before it can earn POE L4).
func TestAuditIdenticalBaselineIsNotANegativeControl(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	if _, err := s.m.pg.SetFindingVulnClass(f.FindingID, "idor"); err != nil {
		t.Fatal(err)
	}
	seedServerEvidenceFlow(t, s, "b-same-body", []byte(verificationBody))
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	w := req("POST", base, `{"traffic_refs":[{"traffic_id":"b-same-body","role":"baseline"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"evidence_quotes":["user admin:  x7"]`)
	if isErr {
		t.Fatalf("update_report failed: %s", msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	t.Logf("identical-body baseline: verification=%s poe=%d note=%q msg=%q", status, poe, note, msg)
	if status != db.VerificationUnverified || !strings.Contains(note, "baseline") {
		t.Fatalf("identical baseline response was accepted: status=%s poe=%d note=%q", status, poe, note)
	}
	if poe >= verificationMinPOE+1 {
		t.Fatalf("identical baseline still earned POE L%d", poe)
	}
}
