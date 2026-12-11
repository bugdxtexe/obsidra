package agent

import "testing"

// AG-1: negative markers must apply to findings too. A finding whose own
// summary says the attack was blocked proves no capability, whatever class
// it was filed under.
func TestExtractHeldCapabilitiesRejectsNegativeFindings(t *testing.T) {
	cases := []struct {
		name      string
		summary   string
		detail    string
		vulnClass string
	}{
		{"ssrf blocked no callback", "SSRF blocked, no OOB callback, 403", "", "ssrf"},
		{"ssrf blocked in detail", "SSRF on https://api.example.com/import", "SSRF blocked, no OOB callback, 403", "ssrf"},
		{"idor not vulnerable", "IDOR not vulnerable on https://api.example.com/v1/orders/123: 403 Forbidden, ownership enforced", "", "idor"},
		{"xss filtered by waf", "Stored XSS blocked by WAF on https://app.example.com/comment; payload filtered", "", "xss"},
	}
	for _, tc := range cases {
		got := ExtractHeldCapabilitiesFromText(tc.summary, tc.detail, tc.vulnClass, "observed", true)
		if len(got) != 0 {
			t.Errorf("%s: negative finding minted capabilities %+v, want none", tc.name, got)
		}
	}
}

// AG-1: only deliverable/confirmed findings auto-record verified
// capabilities. A pending (triage-mode) finding must mint none, however
// positive its text; facts are unaffected by finding status.
func TestExtractHeldCapabilitiesPendingFindingMintsNone(t *testing.T) {
	summary := "Confirmed SSRF on https://api.example.com/import returned internal metadata"
	for _, status := range []string{"pending", "needs_evidence", "quarantined", "false_positive"} {
		got := extractHeldCapabilitiesForStatus(summary, "", "ssrf", "observed", true, status)
		if len(got) != 0 {
			t.Errorf("finding status %q minted %+v, want none", status, got)
		}
	}
	got := extractHeldCapabilitiesForStatus(summary, "", "ssrf", "observed", true, "confirmed")
	if len(got) == 0 {
		t.Fatal("confirmed finding must still mint capabilities")
	}
	// Facts carry no finding status: an observed WAF-bypass fact still extracts.
	got = extractHeldCapabilitiesForStatus(
		"Confirmed WAF bypass on https://api.example.com/admin/export using ..;/ path normalization (returned 200)",
		"", "", "observed", false, "pending")
	if len(got) == 0 {
		t.Fatal("observed fact must still mint capabilities regardless of findingStatus")
	}
}

// AG-1: mentioning a bearer/JWT is not acquiring one. A token capability
// needs a positive acquisition cue; isFinding alone is not a cue.
func TestExtractHeldCapabilitiesTokenRequiresAcquisitionCue(t *testing.T) {
	got := ExtractHeldCapabilitiesFromText(
		"Bearer JWT mentioned for https://admin.example.com/api/v1/users endpoint",
		"endpoint returns 401 for unauthenticated calls",
		"auth-bypass", "observed", true)
	if len(got) != 0 {
		t.Fatalf("cue-less token mention minted %+v, want none", got)
	}

	// Positive control: an explicit acquisition still extracts.
	got = ExtractHeldCapabilitiesFromText(
		"Extracted valid admin bearer JWT token for https://admin.example.com/api/v1/users",
		"Authorization: Bearer eyJ... returned 200 admin user list",
		"auth-bypass", "observed", true)
	if len(got) == 0 {
		t.Fatal("extracted token finding must still mint a capability")
	}
}
