package db

import "testing"

func TestCanonicalCoverageClassMapping(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"idor", "idor", true},
		{"IDOR", "idor", true},
		{"tenant-isolation", "idor-x", true},
		{"bfla", "func-level", true},
		{"sqli", "injection", true},
		{"SQL Injection", "injection", true},
		{"info-disclosure", "information-disclosure", true},
		{"race-condition", "race", true},
		{"cache-poisoning", "cache", true},
		{"host_header_injection", "header-inj", true},
		{"upload", "upload", true},
		{"target:public-admin-debug", "", false},
		{"public-admin-debug", "public-admin-debug", true},
		{"cors", "", false},
		{"user-enumeration", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := CanonicalCoverageClass(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("CanonicalCoverageClass(%q) = %q,%v want %q,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestBuildCoverageMatrixStatuses(t *testing.T) {
	entries := []CoverageEntry{
		{Surface: "GET /api/v1/items", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "fact 1"},
		{Surface: "GET /api/v1/items/{id}", RiskArea: "tenant-isolation", Outcome: OutcomeReported},
		{Surface: "GET /api/v1/search", RiskArea: "sqli", Outcome: OutcomeNeedsFollowUp},
		{Surface: "target", RiskArea: "cors", Outcome: OutcomeNoIssueFound, Evidence: "e"},
		{Surface: "POST /api/v1/x", RiskArea: "race-condition", Outcome: OutcomeRuledOut, Reason: "serialised"},
	}
	m := BuildCoverageMatrix(entries)
	if len(m.Classes) != CoverageClassCount() {
		t.Fatalf("classes = %d, want %d", len(m.Classes), CoverageClassCount())
	}
	byKey := map[string]CoverageClassStatus{}
	for _, c := range m.Classes {
		byKey[c.Key] = c
	}
	if byKey["idor"].Status != "covered" || byKey["idor"].NoIssue != 1 {
		t.Fatalf("idor row = %+v", byKey["idor"])
	}
	if byKey["idor-x"].Status != "covered" || byKey["idor-x"].Reported != 1 {
		t.Fatalf("idor-x row = %+v", byKey["idor-x"])
	}
	if byKey["injection"].Status != "follow_up" || byKey["injection"].NeedsFollowUp != 1 {
		t.Fatalf("injection row = %+v", byKey["injection"])
	}
	if byKey["race"].Status != "covered" || byKey["race"].RuledOut != 1 {
		t.Fatalf("race row = %+v", byKey["race"])
	}
	if byKey["ssrf"].Status != "pending" {
		t.Fatalf("ssrf row = %+v, want pending", byKey["ssrf"])
	}
	if len(m.FollowUp) != 1 || m.FollowUp[0] != "injection" {
		t.Fatalf("follow_up = %v", m.FollowUp)
	}
	if len(m.Unmapped) != 1 || m.Unmapped[0] != "cors" {
		t.Fatalf("unmapped = %v", m.Unmapped)
	}
	for _, k := range []string{"idor", "idor-x", "race"} {
		found := false
		for _, c := range m.Covered {
			if c == k {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s missing from covered %v", k, m.Covered)
		}
	}
	// injection is the only demoted class
	demoted := 0
	for _, c := range m.Classes {
		if c.Demoted {
			demoted++
			if c.Key != "injection" {
				t.Fatalf("unexpected demoted class %s", c.Key)
			}
		}
	}
	if demoted != 1 {
		t.Fatalf("demoted classes = %d, want 1", demoted)
	}
}

func TestBuildCoverageMatrixEmptyIsAllPending(t *testing.T) {
	m := BuildCoverageMatrix(nil)
	if len(m.Covered) != 0 || len(m.FollowUp) != 0 {
		t.Fatalf("empty matrix should have no covered/follow_up: %d/%d", len(m.Covered), len(m.FollowUp))
	}
	if len(m.Pending) != CoverageClassCount() {
		t.Fatalf("pending = %d, want %d", len(m.Pending), CoverageClassCount())
	}
	if len(m.Unmapped) != 0 {
		t.Fatalf("unmapped = %v", m.Unmapped)
	}
}

// The class-level matrix used to collapse every surface into one row: one
// no_issue_found entry for idor on one endpoint marked the whole idor class
// covered. Cells preserve the surface and an unverified terminal entry is
// "claimed", not "covered".
func TestBuildCoverageMatrixCellsPreserveSurfaceAndClaimedStatus(t *testing.T) {
	entries := []CoverageEntry{
		{Surface: "GET /api/items", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "fact 1"},
		{Surface: "GET /api/orders", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: ""},
		{Surface: "GET /api/items", RiskArea: "ssrf", Outcome: OutcomeNoIssueFound, Evidence: "traffic-2"},
	}
	m := BuildCoverageMatrix(entries)
	if m.CellsTotal != 3 || m.CellsCovered != 2 || m.CellsClaimed != 1 || m.CellsFollowUp != 0 {
		t.Fatalf("cell counts = total:%d covered:%d claimed:%d follow_up:%d, want 3/2/1/0",
			m.CellsTotal, m.CellsCovered, m.CellsClaimed, m.CellsFollowUp)
	}
	got := map[string]string{}
	for _, c := range m.Cells {
		got[c.Surface+"|"+c.Class] = c.Status
	}
	if got["GET /api/items|idor"] != "covered" {
		t.Errorf("verified cell = %q, want covered", got["GET /api/items|idor"])
	}
	if got["GET /api/orders|idor"] != "claimed" {
		t.Errorf("unverified cell = %q, want claimed", got["GET /api/orders|idor"])
	}
	if got["GET /api/items|ssrf"] != "covered" {
		t.Errorf("ssrf cell = %q, want covered", got["GET /api/items|ssrf"])
	}
	byKey := map[string]CoverageClassStatus{}
	for _, c := range m.Classes {
		byKey[c.Key] = c
	}
	if byKey["idor"].Status != "follow_up" {
		t.Fatalf("idor class with one claimed cell = %q, want follow_up", byKey["idor"].Status)
	}
}

func TestBuildCoverageMatrixCellsDistinguishSurfaces(t *testing.T) {
	entries := []CoverageEntry{
		{Surface: "GET /api/items", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "fact 1"},
		{Surface: "GET /api/orders", RiskArea: "idor", Outcome: OutcomeRuledOut, Reason: "route is public read-only"},
	}
	m := BuildCoverageMatrix(entries)
	if m.CellsTotal != 2 || m.CellsCovered != 2 || len(m.Cells) != 2 {
		t.Fatalf("cells = %d (total %d, covered %d), want two distinct covered cells", len(m.Cells), m.CellsTotal, m.CellsCovered)
	}
}

func TestCoverageMatrixEligibleCellsDenominator(t *testing.T) {
	m := BuildCoverageMatrix([]CoverageEntry{
		// Target-scoped class recorded under a prose label; it must still satisfy
		// the target-scoped eligible cell (the class applies to the whole target).
		{Surface: "class: DNS takeover", RiskArea: "dns-takeover", Outcome: OutcomeNotApplicable, Reason: "single-host web target"},
		{Surface: "GET api.example.com /api/items/{id}", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "fact 1"},
	})
	m.ApplyEligibleCells([]CoverageCell{
		{Surface: "target", Class: "dns-takeover"},
		{Surface: "GET api.example.com /api/items/{id}", Class: "idor"},
		{Surface: "GET api.example.com /api/orders/{id}", Class: "idor"},
		{Surface: "POST api.example.com /api/orders", Class: "ssrf"},
	})
	if m.EligibleTotal != 4 || m.EligibleCovered != 2 || m.EligiblePending != 2 {
		t.Fatalf("eligible counts = total:%d covered:%d pending:%d, want 4/2/2",
			m.EligibleTotal, m.EligibleCovered, m.EligiblePending)
	}
	if len(m.EligiblePendingCells) != 2 {
		t.Fatalf("eligible pending cells = %+v, want 2", m.EligiblePendingCells)
	}
}

func TestCoverageMatrixEligibleCellsRouteSurfaceMatching(t *testing.T) {
	m := BuildCoverageMatrix([]CoverageEntry{
		// Concrete prose surface from a worker: method + concrete path, not the
		// canonical template label. It should satisfy the template's eligible cell.
		{Surface: "GET /api/items/123 returned 403 for account B", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "fact 1"},
	})
	m.ApplyEligibleCells([]CoverageCell{
		{Surface: "GET api.example.com /api/items/{id}", Class: "idor"},
	})
	if m.EligibleTotal != 1 || m.EligibleCovered != 1 || m.EligiblePending != 0 {
		t.Fatalf("concrete-surface coverage did not satisfy template cell: total:%d covered:%d pending:%d",
			m.EligibleTotal, m.EligibleCovered, m.EligiblePending)
	}
}
