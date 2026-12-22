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
