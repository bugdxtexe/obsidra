package goalspec

import (
	"strings"
	"testing"
)

// Real program text shape (Pavilion Payments HackerOne policy) — test plans, credentials,
// required header, multiple declared hosts.
const pavilionText = `Pavilion Payments looks forward to working with the security community to find vulnerabilities.
# Session Layer: HTTP Headers
Researchers should add headers to requests such as: "X-HackerOne-Research: [H1 username]"
# Patron Portal Test Plan
The Patron Portal requires the input of PII to facilitate an enrollment.
Complete a successful enrollment: 1. Request Credentials from HackerOne 2. Enter Credentials 3. Enter Plaid or Finicity information
Plaid credentials: ID custom_test1 PWD testtest
# DCP Admin Test Plan
The site can be accessed at: https://www-cert.playercashadvantage.com/DCPAdmin/
Use the following login information: tester123@pavilionpay.com
Declared scope: https://www-cert.playercashadvantage.com/paynow/, api.portal.vipprefered.com, playercashadvantage.com
Out of scope: enumeration absent a demonstrated ability to access another user's data.
`

func TestDeriveStructuredGoalsFromDescription(t *testing.T) {
	drafts := Derive(pavilionText)
	if len(drafts) < 3 {
		t.Fatalf("drafts = %d, want at least 3 (paynow, DCPAdmin, api host)", len(drafts))
	}
	byTarget := map[string]Draft{}
	for _, d := range drafts {
		if len(d.Target) != 1 || d.SuccessCriteria == "" {
			t.Fatalf("draft not structured: %+v", d)
		}
		byTarget[d.Target[0]] = d
	}
	if _, ok := byTarget["www-cert.playercashadvantage.com/paynow"]; !ok {
		t.Fatalf("paynow tree missing: %v", byTarget)
	}
	if _, ok := byTarget["www-cert.playercashadvantage.com/dcpadmin"]; !ok {
		t.Fatalf("dcpadmin tree missing: %v", byTarget)
	}
	api, ok := byTarget["api.portal.vipprefered.com"]
	if !ok {
		t.Fatalf("api host missing: %v", byTarget)
	}
	for _, want := range []string{"test plan", "research header", "cross-account"} {
		if !strings.Contains(strings.ToLower(api.ProofRequired), want) {
			t.Fatalf("proof bar lacks %q: %q", want, api.ProofRequired)
		}
	}
	if _, ok := byTarget["hackerone.com"]; ok {
		t.Fatal("program marketplace host must not become a target")
	}
}

func TestDeriveEmptyDescription(t *testing.T) {
	if drafts := Derive("   "); drafts != nil {
		t.Fatalf("empty description produced %v", drafts)
	}
}

// TestDeriveFromHostsGroupsAreas: declared hosts collapse into product-area goals
// (one per domain family, <=3 targets, short text, no class lists) — the BugBunny shape.
func TestDeriveFromHostsGroupsAreas(t *testing.T) {
	hosts := []string{
		"api.airbnb.com", "www.airbnb.com", "m.airbnb.com", "next.airbnb.com", "one.airbnb.com",
		"support-api.airbnb.com", "callbacks.airbnb.com", "es.airbnb.com", "it.airbnb.com",
		"airbnb.org", "airbnbmust.ch", "airbnbpayments.com", "hoteltonight.com", "luxuryretreats.com",
	}
	drafts := DeriveFromHosts(hosts)
	if len(drafts) != 6 {
		t.Fatalf("drafts = %d, want 6 domain-family goals", len(drafts))
	}
	for _, d := range drafts {
		if len(d.Target) > 3 {
			t.Fatalf("goal has %d targets: %v", len(d.Target), d.Target)
		}
		if len(d.Text) > 160 {
			t.Fatalf("goal text too long (%d): %s", len(d.Text), d.Text)
		}
		if strings.Contains(strings.ToLower(d.Text), "idor") || strings.Contains(strings.ToLower(d.Text), "sqli") {
			t.Fatalf("goal lists vulnerability classes (belongs to checks): %s", d.Text)
		}
	}
	var airbnb *Draft
	for i := range drafts {
		if strings.Contains(drafts[i].Text, "airbnb.com") {
			airbnb = &drafts[i]
		}
	}
	if airbnb == nil || len(airbnb.Target) != 3 {
		t.Fatalf("airbnb.com area goal = %+v", airbnb)
	}
}

// TestDeriveAreaGoalsSeverityWording: the goal sentence follows the program's severity
// policy, matching how BugBunny scopes goals ("critical-severity" / "high-severity").
func TestDeriveAreaGoalsSeverityWording(t *testing.T) {
	hosts := []string{"api.example.test", "www.example.test"}
	if got := DeriveAreaGoals(hosts, "Only critical severity reports are eligible")[0].Text; !strings.Contains(got, "critical-severity") {
		t.Fatalf("critical program goal = %q", got)
	}
	if got := DeriveAreaGoals(hosts, "critical and high severity accepted")[0].Text; !strings.Contains(got, "critical and high-severity") {
		t.Fatalf("mixed severity goal = %q", got)
	}
	if got := DeriveAreaGoals(hosts, "Find bugs")[0].Text; !strings.Contains(got, "exploitable") {
		t.Fatalf("default goal = %q", got)
	}
}

// TestDeriveAreaGoalsCapsFragmentation: many tiny root domains collapse into one
// "remaining in-scope assets" goal, keeping the total near BugBunny's 2.5 average.
func TestDeriveAreaGoalsCapsFragmentation(t *testing.T) {
	hosts := []string{"api.airbnb.com", "www.airbnb.com", "m.airbnb.com"}
	for _, d := range []string{"airbnb.org", "airbnbcitizen.com", "airbnbpayments.com", "atairbnb.com", "byairbnb.com", "hoteltonight.com", "hoteltonight-test.com", "luxuryretreats.com", "muscache.com", "musta.ch", "withairbnb.com", "airbnb-aws.com"} {
		hosts = append(hosts, d)
	}
	drafts := DeriveAreaGoals(hosts, "critical and high severity")
	if len(drafts) > 5 {
		t.Fatalf("goals = %d, want <=5 after folding low-material domains", len(drafts))
	}
	other := drafts[len(drafts)-1]
	if !strings.Contains(strings.ToLower(other.Text), "remaining in-scope assets") {
		t.Fatalf("tail goal = %q, want the remaining-assets goal", other.Text)
	}
	if len(other.Target) > 3 {
		t.Fatalf("tail goal targets = %d", len(other.Target))
	}
}

// TestAreaGoalsNamePrimaryEntrypoint: after ordering, the goal text names www/api first.
func TestAreaGoalsNamePrimaryEntrypoint(t *testing.T) {
	drafts := DeriveAreaGoals([]string{"api.airbnb.com", "www.airbnb.com", "m.airbnb.com"}, "critical severity")
	if len(drafts) != 1 {
		t.Fatalf("drafts = %d", len(drafts))
	}
	if !strings.Contains(drafts[0].Text, "reachable through www.airbnb.com") {
		t.Fatalf("goal entrypoint = %q", drafts[0].Text)
	}
}
