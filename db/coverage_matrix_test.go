package db

import (
	"errors"
	"strings"
	"testing"
)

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

func TestCoverageMatrixRouteMatchingRequiresSegmentBoundaryAndAuthority(t *testing.T) {
	cases := []struct {
		name, recorded, eligible string
		want                     bool
	}{
		{"same template", "GET api.example.com /api/items/{id}", "GET api.example.com /api/items/{id}", true},
		{"concrete path", "GET /api/items/123 returned 403", "GET api.example.com /api/items/{id}", true},
		{"same static path", "GET /api/items", "GET api.example.com /api/items/{id}", true},
		{"segment boundary", "GET /api/items/123", "GET api.example.com /api/items/{id}", true},
		{"query boundary", "GET /api/items?limit=1", "GET api.example.com /api/items/{id}", true},
		{"suffix collision", "GET /api/users", "GET api.example.com /api/user/{id}", false},
		{"prefix collision", "GET /api/items-admin", "GET api.example.com /api/items/{id}", false},
		{"other host", "GET admin.example.com /api/items/123", "GET api.example.com /api/items/{id}", false},
		{"other host with scheme", "GET https://admin.example.com/api/items/123", "GET api.example.com /api/items/{id}", false},
		{"same host with scheme", "GET https://api.example.com/api/items/123", "GET api.example.com /api/items/{id}", true},
		{"different method", "POST /api/items/123", "GET api.example.com /api/items/{id}", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := coverageSurfaceCoversRoute(tc.recorded, tc.eligible); got != tc.want {
				t.Fatalf("coverageSurfaceCoversRoute(%q, %q) = %v, want %v", tc.recorded, tc.eligible, got, tc.want)
			}
		})
	}
}

func TestCoverageMatrixMixedCellPrecedence(t *testing.T) {
	m := BuildCoverageMatrix([]CoverageEntry{
		// A verified entry must not hide an open follow-up on the same cell.
		{Surface: "GET /api/items", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "403 control"},
		{Surface: "get /api/items", RiskArea: "idor", Outcome: OutcomeNeedsFollowUp, Reason: "retest cross-tenant"},
		// A verified entry plus a claimed (no-evidence) terminal entry must
		// remain claimed, not covered.
		{Surface: "GET /api/orders", RiskArea: "idor", Outcome: OutcomeNoIssueFound, Evidence: "403 control"},
		{Surface: "get /api/orders", RiskArea: "idor", Outcome: OutcomeNoIssueFound},
	})
	if m.CellsFollowUp != 1 || m.CellsClaimed != 1 || m.CellsCovered != 0 {
		t.Fatalf("mixed cells = follow_up:%d claimed:%d covered:%d; want 1/1/0", m.CellsFollowUp, m.CellsClaimed, m.CellsCovered)
	}
	m.ApplyEligibleCells([]CoverageCell{
		{Surface: "GET api.example.com /api/items/{id}", Class: "idor"},
		{Surface: "GET api.example.com /api/orders/{id}", Class: "idor"},
	})
	if m.EligiblePending != 2 || m.EligibleCovered != 0 {
		t.Fatalf("mixed eligible cells = pending:%d covered:%d, want 2/0", m.EligiblePending, m.EligibleCovered)
	}
	for _, c := range m.EligiblePendingCells {
		if c.Status != "follow_up" && c.Status != "claimed" {
			t.Fatalf("eligible pending cell status = %q, want follow_up/claimed", c.Status)
		}
	}
}

func TestCoverageMatrixCanonicalSurfaceTruncation(t *testing.T) {
	var m CoverageMatrix
	m.ApplyCanonicalSurfaceCompleteness(401, 400, nil)
	if !m.CanonicalSurfaceTruncated || m.CanonicalRoutesTotal != 401 || m.CanonicalRoutesReturned != 400 {
		t.Fatalf("truncated surface not recorded: %+v", m)
	}
	m.ApplyCanonicalSurfaceCompleteness(401, 401, nil)
	if m.CanonicalSurfaceTruncated {
		t.Fatalf("complete surface marked truncated: %+v", m)
	}
	m.ApplyCanonicalSurfaceCompleteness(0, 0, errors.New("lookup down"))
	if !m.CanonicalSurfaceTruncated || !strings.Contains(m.CanonicalSurfaceReason, "lookup failed") {
		t.Fatalf("count failure must fail closed: %+v", m)
	}
}
