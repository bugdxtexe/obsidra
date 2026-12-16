package agent

import "testing"

// P0.4: keyword mentions in prose must not mint verified capabilities. Facts
// (no attached proof refs) and findings without traffic/receipt refs produce
// nothing; only a deliverable finding carrying real proof refs is eligible.
func TestAutoRecordCapabilityRequiresProofRefs(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)

	// A fact mentioning WAF-bypass/path-normalization keywords mints nothing.
	if n := ts.autoRecordCapabilities(1,
		"Confirmed WAF bypass on https://api.example.com/admin/export using ..;/ path normalization (returned 200)",
		"GET https://api.example.com/public/..;/admin/export bypassed edge ACL",
		"", "observed", false, nil, nil); n != 0 {
		t.Fatalf("fact prose minted %d capability/capabilities, want 0", n)
	}

	// A finding whose summary mentions an open redirect mints nothing without
	// proof refs, even if it were deliverable.
	if n := ts.autoRecordCapabilities(1,
		"Confirmed open redirect on https://auth.example.com/callback?next=https://evil.test",
		"302 Location: https://evil.test", "open-redirect", "observed", true, nil, nil); n != 0 {
		t.Fatalf("unreferenced finding minted %d capability/capabilities, want 0", n)
	}

	if autoCapabilityProofEligible(false, []string{"snap-1"}) {
		t.Fatal("facts must never be auto-capability-eligible")
	}
	if !autoCapabilityProofEligible(true, []string{"snap-1"}) {
		t.Fatal("finding with a proof ref must be eligible")
	}
	if autoCapabilityProofEligible(true, nil) || autoCapabilityProofEligible(true, []string{}) {
		t.Fatal("finding without proof refs must not be eligible")
	}
}
