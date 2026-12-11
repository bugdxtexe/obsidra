package agent

import (
	"testing"

	"obsidra/db"
)

// AG-14: blocked classes match against vulnclass + name ONLY. A real
// account-takeover finding whose summary/evidence merely quotes
// rate-limit or CSP observations circumstantially must not be quarantined.
func TestFindingAcceptanceBlockedIgnoresSummaryHaystack(t *testing.T) {
	if blocked, reason := FindingAcceptanceBlocked(
		"account-takeover",
		"ATO via password reset token reuse",
		"Victim password was reset with the leaked token; separately the login had no rate limit and the CSP header was missing",
	); blocked {
		t.Fatalf("ATO finding blocked by circumstantial summary vocabulary: %s", reason)
	}
	// The same words in the class/name still block: the finding's own
	// declared class is what the gate judges.
	if blocked, _ := FindingAcceptanceBlocked(
		"rate limiting", "No rate limit on login", "unlimited attempts accepted",
	); !blocked {
		t.Fatal("a finding whose class+name declare no-rate-limit must still block")
	}
}

// AG-14: short keyword tokens match on word boundaries, so a substring
// inside an unrelated word does not quarantine a finding.
func TestFindingAcceptanceBlockedShortTokenWordBoundary(t *testing.T) {
	if blocked, reason := FindingAcceptanceBlocked(
		"", "Aspf migration checklist published", "",
	); blocked {
		t.Fatalf("'spf' inside the unrelated word 'aspf' must not block: %s", reason)
	}
	if blocked, _ := FindingAcceptanceBlocked(
		"spf", "SPF record missing for the domain", "",
	); !blocked {
		t.Fatal("standalone SPF token must still block")
	}
}

// AG-14 end to end: report_finding with ATO evidence that mentions
// rate-limit/CSP circumstantially records pending, not quarantined.
func TestReportFindingATONotQuarantinedByEvidenceVocabulary(t *testing.T) {
	old := TriageAgentEnabled
	TriageAgentEnabled = false
	t.Cleanup(func() { TriageAgentEnabled = old })

	f := newFindingGateFixture(t, true)
	result, quarantined := f.reportFindingFiles(t, map[string]any{
		"vulnclass":   "account-takeover",
		"name":        "ATO via password reset token reuse",
		"severity":    "critical",
		"summary":     "Reset token for a victim account was accepted for an attacker-controlled login",
		"evidence":    "POST /password/reset with token T for victim@example.test -> 200 and session issued; note the login also has no rate limit and a missing CSP header",
		"description": "Reset tokens are not bound to the requesting browser.",
		"impact":      "Any leaked reset token yields full victim account takeover.",
		"remediation": "Bind reset tokens to the initiating session and expire them after first use.",
	})
	if quarantined {
		t.Fatalf("ATO finding was quarantined by circumstantial evidence vocabulary: %v", result)
	}
	if status, _ := f.findingStatus(t, result); status != db.FindingPending {
		t.Fatalf("stored status = %q, want pending (not quarantined)", status)
	}
}
