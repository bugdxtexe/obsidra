package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

// AG-4: the HTTP method is part of a finding's identity. The same class on
// the same path via GET and via POST are distinct bugs and must not dedup
// against each other.
func TestFindingFingerprintIncludesMethod(t *testing.T) {
	get := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "GET https://app.example.test/api/v1/invoices/77?expand=1 returns another tenant's invoice",
		AssetIDs: []int64{10},
	}
	post := get
	post.Summary = "POST https://app.example.test/api/v1/invoices/77?expand=1 mutates another tenant's invoice"
	fpGet, fpPost := FindingFingerprint(get), FindingFingerprint(post)
	if fpGet == "" || fpPost == "" {
		t.Fatalf("fingerprints must be non-empty: GET %q POST %q", fpGet, fpPost)
	}
	if fpGet == fpPost {
		t.Fatalf("GET and POST findings on the same path must fingerprint differently, both %q", fpGet)
	}
}

// AG-4: numeric path segments template to {id}, so the same endpoint with
// different object ids is the same finding.
func TestFindingFingerprintTemplatesNumericSegments(t *testing.T) {
	a := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "GET https://app.example.test/api/v1/invoices/77 returns another tenant's invoice",
		AssetIDs: []int64{10},
	}
	b := a
	b.Summary = "GET https://app.example.test/api/v1/invoices/12345 returns another tenant's invoice"
	if fpA, fpB := FindingFingerprint(a), FindingFingerprint(b); fpA == "" || fpA != fpB {
		t.Fatalf("numeric-segment variants must fingerprint identically: %q vs %q", fpA, fpB)
	}
}

// AG-4: the endpoint key follows the LAST (proof) URL in the text, not the
// first (usually the baseline/control quoted first). Two findings with
// different baselines but the same proof endpoint are duplicates.
func TestFindingFingerprintPrefersLastProofURL(t *testing.T) {
	a := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "Baseline GET https://app.example.test/public/home returned 200. Proof GET https://app.example.test/api/v1/invoices/77 returned another tenant's invoice",
		AssetIDs: []int64{10},
	}
	b := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR re-verified",
		Summary:  "Control GET https://app.example.test/login returned 200. Confirmed GET https://app.example.test/api/v1/invoices/9999 returned another tenant's invoice",
		AssetIDs: []int64{10},
	}
	if fpA, fpB := FindingFingerprint(a), FindingFingerprint(b); fpA == "" || fpA != fpB {
		t.Fatalf("same proof endpoint with different baselines must fingerprint identically: %q vs %q", fpA, fpB)
	}
}

// AG-4: quarantined / needs-evidence / dismissed findings must not block a
// later filing of the same bug.
func TestFingerprintNonBlockingStatuses(t *testing.T) {
	for _, st := range []string{"quarantined", "needs_evidence", "false_positive", "ignored", "duplicate", db.FindingQuarantined, db.FindingNeedsEvidence} {
		if !isDismissedFindingStatus(st) {
			t.Errorf("status %q must not block fingerprint dedup", st)
		}
	}
	for _, st := range []string{"confirmed", "pending", "in_progress", ""} {
		if isDismissedFindingStatus(st) {
			t.Errorf("status %q must still block fingerprint dedup as a live canonical", st)
		}
	}
}

// AG-4: an id-keyed candidate and a host-keyed stored record (or vice
// versa) still match: component compatibility bridges the asset-key
// mismatch, and a method stated on only one side does not block a match.
func TestFindingFingerprintComponentsBridgeAssetKeyAndMethodGaps(t *testing.T) {
	withIDs := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "GET https://app.example.test/api/v1/invoices/77 returns another tenant's invoice",
		AssetIDs: []int64{42},
	}
	withoutIDs := withIDs
	withoutIDs.AssetIDs = nil
	withoutMethod := withoutIDs
	withoutMethod.Summary = "curl -i https://app.example.test/api/v1/invoices/77 returns another tenant's invoice"

	a, okA := fingerprintComponents(withIDs)
	b, okB := fingerprintComponents(withoutIDs)
	c, okC := fingerprintComponents(withoutMethod)
	if !okA || !okB || !okC {
		t.Fatalf("components must decompose: %v %v %v", okA, okB, okC)
	}
	if !a.compatible(b) {
		t.Fatal("id-keyed and host-keyed records of the same endpoint must be compatible")
	}
	if !a.compatible(c) {
		t.Fatal("a stated-method record must be compatible with an unstated-method record of the same endpoint")
	}
	post := withIDs
	post.Summary = "POST https://app.example.test/api/v1/invoices/77 mutates another tenant's invoice"
	p, okP := fingerprintComponents(post)
	if !okP || a.compatible(p) {
		t.Fatal("GET-stated and POST-stated records must not be compatible")
	}
}

// AG-4: force_new is advertised in the report_finding schema so models can
// actually use the escape hatch the handler honors.
func TestReportFindingSchemaAdvertisesForceNew(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	tool := ts.addFinding()
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"force_new"`) {
		t.Fatalf("report_finding schema must advertise force_new, got: %s", raw)
	}
}
