package agent

import (
	"testing"

	"obsidra/db"
)

// TestFindingFingerprintDeterminismAndDistinctness: the fingerprint is stable under
// wording, case and asset-order changes, and distinct across endpoint, parameter and
// vulnerability class.
func TestFindingFingerprintDeterminismAndDistinctness(t *testing.T) {
	base := db.RecordFindingInput{
		VulnClass: "SQLi",
		Name:      "SQL Injection on search",
		Summary:   "GET https://app.example.test/api/v1/products/search?q=1&sort=asc is injectable",
		AssetIDs:  []int64{42, 10},
	}
	reworded := db.RecordFindingInput{
		VulnClass: "sqli",
		Name:      "Re-verified SQLi",
		Summary:   "Confirmed again: GET https://APP.EXAMPLE.TEST/api/v1/products/search/?sort=desc&q=2",
		AssetIDs:  []int64{10, 42, 10},
	}
	fp1, fp2 := FindingFingerprint(base), FindingFingerprint(reworded)
	if fp1 == "" || fp1 != fp2 {
		t.Fatalf("equivalent findings must yield an identical non-empty fingerprint: %q vs %q", fp1, fp2)
	}

	diffEndpoint := base
	diffEndpoint.Summary = "GET https://app.example.test/api/v1/users/search?q=1 is injectable"
	if fp := FindingFingerprint(diffEndpoint); fp == "" || fp == fp1 {
		t.Fatalf("a different endpoint must yield a different fingerprint")
	}
	diffParam := base
	diffParam.Summary = "GET https://app.example.test/api/v1/products/search?category=1 is injectable"
	if fp := FindingFingerprint(diffParam); fp == "" || fp == fp1 {
		t.Fatalf("a different parameter must yield a different fingerprint")
	}
	diffClass := base
	diffClass.VulnClass = "XSS"
	if fp := FindingFingerprint(diffClass); fp == "" || fp == fp1 {
		t.Fatalf("a different vulnclass must yield a different fingerprint")
	}

	if fp := FindingFingerprint(db.RecordFindingInput{VulnClass: "SQLi", Summary: "generic database error", AssetIDs: []int64{10}}); fp != "" {
		t.Fatalf("a finding with no endpoint must not get a fingerprint, got %q", fp)
	}
	if fp := FindingFingerprint(db.RecordFindingInput{VulnClass: "SQLi", Summary: "GET /login?user=a is injectable"}); fp != "" {
		t.Fatalf("a finding with no asset or host must not get a fingerprint, got %q", fp)
	}
}

// TestFindingPayloadForFingerprintReadsRecordedShape: the stored payload shape written
// by ReportFinding must round-trip into a fingerprintable input.
func TestFindingPayloadForFingerprintReadsRecordedShape(t *testing.T) {
	in, status, ok := findingPayloadForFingerprint([]byte(`{"vulnclass":"idor","name":"IDOR on /api/invoices/{id}","summary":"GET https://t.test/api/invoices/77 returns another tenant's invoice","evidence":{"poc":"curl -i https://t.test/api/invoices/77"},"severity":"high","status":"confirmed"}`))
	if !ok || status != "confirmed" || in.VulnClass != "idor" {
		t.Fatalf("payload decode = %+v status=%q ok=%v", in, status, ok)
	}
	if fp := FindingFingerprint(in); fp == "" {
		t.Fatal("a recorded idor finding must fingerprint")
	}
}
