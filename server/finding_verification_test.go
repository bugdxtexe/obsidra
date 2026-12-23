package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

const verificationBody = "HTTP/1.1 200 OK\nuser   admin:\tx7\nend of dump"

func TestNormalizeEvidenceText(t *testing.T) {
	cases := map[string]string{
		"  a\t\tb\r\n c  ": "a b c",
		"Admin  User":      "Admin User", // case is kept
		"":                 "",
	}
	for in, want := range cases {
		if got := normalizeEvidenceText(in); got != want {
			t.Fatalf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShortQuoteCapsAtSixtyRunes(t *testing.T) {
	long := strings.Repeat("é", 100)
	if got := []rune(shortQuote(long)); len(got) != verificationNoteQuoteLen {
		t.Fatalf("shortQuote kept %d runes, want %d", len(got), verificationNoteQuoteLen)
	}
}

func TestQuoteInBodiesMatchesResponseHeadersForRedirectAndHeaderFindings(t *testing.T) {
	bodies := []boundBody{
		{
			head:    normalizeEvidenceText("HTTP/1.1 302 Found\r\nLocation: https://attacker.example/oauth-callback\r\nContent-Length: 0\r\n"),
			text:    "",
			nonText: false,
		},
	}
	quote := normalizeEvidenceText("Location: https://attacker.example/oauth-callback")
	if !quoteInBodies(quote, bodies) {
		t.Fatal("quoteInBodies failed to match decisive response header in 302 redirect with empty body")
	}
}

func TestOOBHitMatchesQuoteAndDistinctBaselineControl(t *testing.T) {
	hits := []db.OOBHit{
		{
			ID:         7,
			Token:      "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c",
			Proto:      "http",
			Method:     "GET",
			Host:       "9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c.oast.example",
			Path:       "/ssrf-canary",
			RemoteAddr: "198.51.100.42:54321",
			UserAgent:  "Java/17.0.2",
		},
	}
	if !oobHitMatchesQuote(normalizeEvidenceText("198.51.100.42:54321 Java/17.0.2"), hits) {
		t.Fatal("oobHitMatchesQuote failed to match recorded OOB callback metadata")
	}
	if oobHitMatchesQuote(normalizeEvidenceText("192.0.2.99 unrelated"), hits) {
		t.Fatal("oobHitMatchesQuote matched unrelated quote")
	}

	// Same-exchange proof and baseline must be rejected as a self-comparison.
	sameBindings := []db.FindingTrafficBinding{
		{Role: "proof", SnapshotID: "snap-1", Snapshot: db.TrafficEvidenceSnapshot{ID: "snap-1", SourceTrafficID: "ex-100"}},
		{Role: "baseline", SnapshotID: "snap-2", Snapshot: db.TrafficEvidenceSnapshot{ID: "snap-2", SourceTrafficID: "ex-100"}},
	}
	if hasDistinctBaselineControl(sameBindings) {
		t.Fatal("hasDistinctBaselineControl accepted identical SourceTrafficID for proof and baseline")
	}

	distinctBindings := []db.FindingTrafficBinding{
		{Role: "proof", SnapshotID: "snap-1", Snapshot: db.TrafficEvidenceSnapshot{ID: "snap-1", SourceTrafficID: "ex-100", Status: 200, RespLen: 28, RespHash: "proof-body-hash"}},
		{Role: "baseline", SnapshotID: "snap-2", Snapshot: db.TrafficEvidenceSnapshot{ID: "snap-2", SourceTrafficID: "ex-101", Status: 403, RespLen: 27, RespHash: "baseline-denied-hash"}},
	}
	if !hasDistinctBaselineControl(distinctBindings) {
		t.Fatal("hasDistinctBaselineControl rejected distinct proof and baseline exchanges")
	}
}

// TestRequiresNegativeControlCoversDifferentialAccessClasses: IDOR, auth-bypass,
// tenant-isolation and BFLA all claim a broken access boundary, so each needs a
// distinct baseline binding. NormalizeIntentClass/spellings must map onto the same
// classes the verifier checks.
func TestRequiresNegativeControlCoversDifferentialAccessClasses(t *testing.T) {
	for _, raw := range []string{"idor", "IDOR", "bola", "auth-bypass", "broken-access-control", "tenant-isolation", "tenant isolation", "cross-tenant", "bfla", "BFLA"} {
		if !requiresNegativeControl(db.NormalizeIntentClass(raw)) {
			t.Errorf("requiresNegativeControl(NormalizeIntentClass(%q)=%q) = false, want true", raw, db.NormalizeIntentClass(raw))
		}
	}
	for _, raw := range []string{"xss", "ssrf", "sqli", "information-disclosure"} {
		if requiresNegativeControl(db.NormalizeIntentClass(raw)) {
			t.Errorf("requiresNegativeControl(NormalizeIntentClass(%q)=%q) = true, want false", raw, db.NormalizeIntentClass(raw))
		}
	}
}

func TestDecodeEvidenceBodySupportsBrotliAndZstd(t *testing.T) {
	want := "secret_canary_value_for_verification_12345"

	var brBuf bytes.Buffer
	bw := brotli.NewWriter(&brBuf)
	if _, err := bw.Write([]byte(want)); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	gotBr, truncBr, err := decodeEvidenceBody("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\n", brBuf.Bytes(), verificationReadCap)
	if err != nil || truncBr || string(gotBr) != want {
		t.Fatalf("brotli decodeEvidenceBody = (%q, %v, %v), want (%q, false, nil)", string(gotBr), truncBr, err, want)
	}

	zw, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	zBytes := zw.EncodeAll([]byte(want), nil)
	_ = zw.Close()
	gotZstd, truncZstd, err := decodeEvidenceBody("HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\n", zBytes, verificationReadCap)
	if err != nil || truncZstd || string(gotZstd) != want {
		t.Fatalf("zstd decodeEvidenceBody = (%q, %v, %v), want (%q, false, nil)", string(gotZstd), truncZstd, err, want)
	}
}

// verificationFixture returns a server with one finding whose traffic "a" is
// bound with the given role and whose response body is verificationBody.
func verificationFixture(t *testing.T, role string) (*Server, *db.RecordedFinding, func(string, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	s, f, req := trafficEvidenceServer(t)
	seedServerEvidenceFlow(t, s, "a", []byte(verificationBody))
	if role != "" {
		base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
		w := req("POST", base, fmt.Sprintf(`{"traffic_refs":[{"traffic_id":"a","role":%q}]}`, role))
		if w.Code != 200 {
			t.Fatalf("bind: %d %s", w.Code, w.Body)
		}
	}
	return s, f, req
}

// updateReport calls update_finding_report with the node id, as the agent does.
func updateReport(t *testing.T, s *Server, nodeID int64, extra string) (string, bool) {
	t.Helper()
	in := fmt.Sprintf(`{"finding_id":%d,"report":"# report","evidence_version":null%s}`, nodeID, extra)
	res, err := s.toolUpdateFindingReport().Call(context.Background(), json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

func storedVerification(t *testing.T, s *Server, findingID int64) (status string, poe int, note, report string) {
	t.Helper()
	if err := s.m.pg.QueryRow(`SELECT verification_status, poe_level, verification_note, report FROM findings WHERE id=$1`, findingID).
		Scan(&status, &poe, &note, &report); err != nil {
		t.Fatal(err)
	}
	return
}

func TestVerificationNoBindingPOE4Unverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "")
	// A declared level must not be trusted: the host derives POE from bindings.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":4,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - no proof traffic bound") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || !strings.HasPrefix(note, "no proof traffic bound") || report == "" {
		t.Fatalf("stored: status=%s poe=%d note=%q report=%q", status, poe, note, report)
	}
}

// TestVerificationDeclaredPOECannotExceedBindings: the triager cannot self-award L4;
// proof-only evidence derives L3, and only a bound baseline raises it to L4.
func TestVerificationDeclaredPOECannotExceedBindings(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":4,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "(POE L3)") {
		t.Fatalf("declared L4 on proof-only: err=%v %q", isErr, msg)
	}
	status, poe, _, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 {
		t.Fatalf("stored: status=%s poe=%d, want verified/3", status, poe)
	}
	seedServerEvidenceFlow(t, s, "b", []byte("HTTP/1.1 403 Forbidden\nuser admin: denied\n"))
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("POST", base, `{"traffic_refs":[{"traffic_id":"b","role":"baseline"}]}`); w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	msg, isErr = updateReport(t, s, f.NodeID, `,"poe_level":4,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "(POE L4)") {
		t.Fatalf("baseline should derive L4: err=%v %q", isErr, msg)
	}
}

func TestVerificationProofPOE3MissingQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["secret=999"]`)
	if isErr || !strings.Contains(msg, "warning:") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.HasPrefix(note, "quote not found in bound evidence: secret=999") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationProofPOE3ExactQuoteVerified(t *testing.T) {
	s, f, _ := verificationFixture(t, "verification")
	// The quote differs from the body only in whitespace runs: it must still match.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}

func TestVerificationShortQuoteUnverified(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// "x7" is present in the body but below verificationMinQuoteRunes: it must not count.
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["x7"]`)
	if isErr || !strings.Contains(msg, "verification: unverified - evidence quote too short") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || note != "evidence quote too short" {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}
}

func TestVerificationOldStyleCallUnverifiedWithoutError(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, "")
	if isErr || !strings.Contains(msg, "verification: unverified") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	// POE is derived from bindings (proof present => L3) even when the call is old-style;
	// the verdict still fails closed for missing quotes.
	status, poe, _, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 3 || report == "" {
		t.Fatalf("stored: status=%s poe=%d report=%q", status, poe, report)
	}
}

func TestVerificationUnreadableStoreNotAssessedReportSaved(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	// Remove the blobs behind the bound snapshot: the evidence store cannot open the body.
	if err := os.RemoveAll(filepath.Join(s.m.dir, "evidence")); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: not_assessed") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	status, _, note, report := storedVerification(t, s, f.FindingID)
	if status != db.VerificationNotAssessed || !strings.HasPrefix(note, "evidence body unreadable") || report == "" {
		t.Fatalf("stored: status=%s note=%q report=%q", status, note, report)
	}
}

func TestVerificationRejectsOutOfRangePOE(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":9`)
	if !isErr || !strings.Contains(msg, "invalid poe_level 9") {
		t.Fatalf("unexpected result: err=%v %q", isErr, msg)
	}
	if _, _, _, report := storedVerification(t, s, f.FindingID); report != "" {
		t.Fatal("report must not be written when the input is rejected")
	}
}

func TestVerificationColumnsExistWithHonestDefaults(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_name='findings' AND column_name IN ('poe_level','verification_status','verification_note')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("expected 3 verification columns, found %d", n)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || poe != 0 || note != "" {
		t.Fatalf("new row: status=%s poe=%d note=%q", status, poe, note)
	}
}

// TestVerificationAccessControlRequiresBaseline: an IDOR/BOLA claim without a baseline
// (negative-control) traffic binding must not verify — the proof could be the caller's own
// echo or a public resource. Once the baseline is bound the same quotes verify.
func TestVerificationAccessControlRequiresBaseline(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	if _, err := s.m.pg.SetFindingVulnClass(f.FindingID, "idor"); err != nil {
		t.Fatal(err)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "requires a baseline traffic binding") {
		t.Fatalf("IDOR without baseline: err=%v %q", isErr, msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "baseline") {
		t.Fatalf("stored: status=%s note=%q", status, note)
	}

	// Bind a baseline/negative control, then the same quote verifies.
	seedServerEvidenceFlow(t, s, "b", []byte("HTTP/1.1 403 Forbidden\nuser admin: denied\n"))
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("POST", base, `{"traffic_refs":[{"traffic_id":"b","role":"baseline"}]}`); w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	msg, isErr = updateReport(t, s, f.NodeID, `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`)
	if isErr || !strings.Contains(msg, "verification: verified") {
		t.Fatalf("IDOR with baseline: err=%v %q", isErr, msg)
	}
}

// TestVerificationQuoteFromBaselineBodyCounts: a quote copied verbatim from a
// bound baseline (negative control) exchange is bound evidence and must satisfy
// the quote check. Regression for task 113 finding 346: the triager quoted the
// baseline body {"applied":[...repairs...],"receipt":null} (binding 2697,
// role baseline) and got "quote not found in bound evidence" because only
// proof/verification-role bodies were searched.
func TestVerificationQuoteFromBaselineBodyCounts(t *testing.T) {
	s, f, req := verificationFixture(t, "proof")
	seedServerEvidenceFlow(t, s, "b", []byte("HTTP/1.1 200 OK\n\nbaseline only token: bq-7788-x\n"))
	base := fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID)
	if w := req("POST", base, `{"traffic_refs":[{"traffic_id":"b","role":"baseline"}]}`); w.Code != 200 {
		t.Fatalf("bind baseline: %d %s", w.Code, w.Body)
	}
	msg, isErr := updateReport(t, s, f.NodeID, `,"evidence_quotes":["baseline only token: bq-7788-x"]`)
	if isErr || !strings.Contains(msg, "verification: verified (POE L4)") {
		t.Fatalf("baseline-body quote must verify: err=%v %q", isErr, msg)
	}
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 4 || note != "" {
		t.Fatalf("stored: status=%s poe=%d note=%q", status, poe, note)
	}
}
