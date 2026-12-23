package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/agent"
	"obsidra/db"
)

func TestValidateAcceptPreconditionsEnforcesLedgerAndBusinessIntent(t *testing.T) {
	// All reachable + security_bug passes.
	okLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "victim order_id", AcquisitionStep: "leaked via GET /api/public/feed", Status: "reachable"},
	}
	if err := validateAcceptPreconditions(okLedger, "security_bug"); err != nil {
		t.Fatalf("valid reachable ledger rejected: %v", err)
	}
	if err := validateAcceptPreconditions(okLedger, "intended_but_overexposed"); err != nil {
		t.Fatalf("intended_but_overexposed must be allowed to accept: %v", err)
	}

	// Unreachable prerequisite (Owned-Test-Account Trap) MUST block acceptance.
	badLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "victim UUIDv4", AcquisitionStep: "copied from Account B", Status: "not_reachable"},
	}
	if err := validateAcceptPreconditions(badLedger, "security_bug"); err == nil || !strings.Contains(err.Error(), "not_reachable") {
		t.Fatalf("not_reachable prerequisite must refuse accepted, got %v", err)
	}

	// Blocked prerequisite MUST block acceptance.
	blockedLedger := []PrerequisiteLedgerRow{
		{Prerequisite: "admin role", Status: "blocked"},
	}
	if err := validateAcceptPreconditions(blockedLedger, "security_bug"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("blocked prerequisite must refuse accepted, got %v", err)
	}

	// Intended business behavior or unclear intent MUST block acceptance.
	if err := validateAcceptPreconditions(okLedger, "intended_behavior"); err == nil || !strings.Contains(err.Error(), "intended_behavior") {
		t.Fatalf("intended_behavior must refuse accepted, got %v", err)
	}
	if err := validateAcceptPreconditions(okLedger, "unclear"); err == nil || !strings.Contains(err.Error(), "unclear") {
		t.Fatalf("unclear business_intent must refuse accepted, got %v", err)
	}
}

func TestValidateDuplicateConvergenceEnforcesMaterialContribution(t *testing.T) {
	// Distinct security boundary cannot be closed as duplicate.
	if err := validateDuplicateConvergence("distinct_security_boundary", nil); err == nil {
		t.Fatal("distinct_security_boundary must refuse duplicate status")
	}
	// strengthens_canonical requires non-empty unique_material_facts.
	if err := validateDuplicateConvergence("strengthens_canonical", nil); err == nil {
		t.Fatal("strengthens_canonical without unique_material_facts must fail")
	}
	if err := validateDuplicateConvergence("strengthens_canonical", []string{"proves unauthenticated reach without victim session"}); err != nil {
		t.Fatalf("valid strengthens_canonical rejected: %v", err)
	}
	if err := validateDuplicateConvergence("none", nil); err != nil {
		t.Fatalf("none contribution rejected: %v", err)
	}
}

func TestEvaluateSubmissionReadinessAppliesResearcherFloors(t *testing.T) {
	// 1. Medium SSRF fails researcher High/Critical floor.
	ssrfMed := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "ssrf",
		Severity:  "medium",
		Report:    "SSRF pings external callback server on webhook URL.",
	})
	if ssrfMed.Verdict != ReadinessNo || ssrfMed.FloorReason != "ssrf_below_researcher_floor" {
		t.Fatalf("medium SSRF readiness = %+v, want NO / ssrf_below_researcher_floor", ssrfMed)
	}

	// 2. High SSRF with concrete internal impact passes.
	ssrfHigh := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass:      "ssrf",
		Severity:       "high",
		Report:         "SSRF reads AWS IMDS credentials from 169.254.169.254 via webhook redirect.",
		BusinessIntent: "security_bug",
		Prerequisites:  []PrerequisiteLedgerRow{{Prerequisite: "authenticated user", AcquisitionStep: "self-signup", Status: "reachable"}},
	})
	if ssrfHigh.Verdict != ReadinessYes {
		t.Fatalf("high SSRF readiness = %+v, want YES", ssrfHigh)
	}

	// 3. Pure DoS / lockout fails researcher policy even at High severity.
	dos := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "denial-of-service",
		Severity:  "high",
		Report:    "Sending 5 invalid login requests locks out any user account permanently.",
		PureDoS:   true,
	})
	if dos.Verdict != ReadinessNo || dos.FloorReason != "pure_dos_rejected" {
		t.Fatalf("pure DoS readiness = %+v, want NO / pure_dos_rejected", dos)
	}

	// 4. Below-medium severity (Low/Info) fails submission floor.
	low := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "info-disclosure",
		Severity:  "low",
		Report:    "Server banner discloses nginx 1.24.",
	})
	if low.Verdict != ReadinessNo || low.FloorReason != "below_medium_submission_floor" {
		t.Fatalf("low severity readiness = %+v, want NO / below_medium_submission_floor", low)
	}

	// 5. Blocked prerequisite returns CANNOT_DECIDE_SAFELY.
	blocked := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass:     "idor",
		Severity:      "high",
		Report:        "Cross-tenant read of internal support ticket.",
		Prerequisites: []PrerequisiteLedgerRow{{Prerequisite: "internal viewer consumer", Status: "blocked"}},
	})
	if blocked.Verdict != ReadinessCannotDecideSafely {
		t.Fatalf("blocked prereq readiness = %+v, want CANNOT_DECIDE_SAFELY", blocked)
	}

	// 6. Over-long report (>1500 words) emits compression warning.
	longReport := strings.Repeat("word ", 1600)
	over := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "idor",
		Severity:  "high",
		Report:    longReport,
	})
	if over.Verdict != ReadinessNotYet || len(over.Warnings) == 0 {
		t.Fatalf("over-long report readiness = %+v, want NOT_YET with compression warning", over)
	}
}

func TestTriagerPromptIncludesHostileTriageGatesAndCompressionRules(t *testing.T) {
	for _, want := range []string{
		"Owned-test-account trap",
		"prerequisite_ledger",
		"business_intent",
		"Self-only state",
		"SSRF",
		"strengthens_canonical",
		"1,500",
	} {
		if !strings.Contains(triagerHostileGateV2Addition, want) {
			t.Errorf("triagerHostileGateV2Addition missing %q", want)
		}
	}
}

// The triager must know that access-control findings need a proof binding PLUS a
// distinct baseline binding before verification, and that poe_level is derived from
// bound evidence rather than declared in update_finding_report.
func TestTriagerDefaultPromptStatesBaselineRequirementAndDeprecatedPOE(t *testing.T) {
	prompt := agent.TriagerDefaultPrompt
	for _, want := range []string{
		"IDOR, auth-bypass, tenant-isolation and BFLA",
		"proof binding PLUS a distinct baseline binding",
		"bind_reviewer_evidence",
		"baseline refs",
		"poe_level: it is deprecated and ignored",
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("TriagerDefaultPrompt missing %q", want)
		}
	}
	if strings.Contains(prompt, "poe_level=<3 or 4>") {
		t.Error("TriagerDefaultPrompt still tells the triager to declare poe_level")
	}
}

func TestBuildNeedsEvidenceHintRoutesCandidatePrerequisiteFirst(t *testing.T) {
	f := &db.DBFinding{ID: 88, VulnClass: "idor", Name: "Cross-tenant order read"}
	hint := buildNeedsEvidenceHint(f, "UUIDv4 acquisition unproven", []string{"Prove attacker A can obtain victim B order UUID"})
	for _, want := range []string{"CANDIDATE prerequisite-first", `tier="candidate_prereq"`, "#88"} {
		if !strings.Contains(hint, want) {
			t.Errorf("needs_evidence hint missing %q:\n%s", want, hint)
		}
	}
}

func TestEvaluateSubmissionReadinessCalibratedFromRealFindings(t *testing.T) {
	// 1. account-lockout-dos auto-classified as pure_dos_rejected even without PureDoS=true.
	lockout := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "account-lockout-dos",
		Severity:  "medium",
		Report:    "Five invalid attempts lock out any target account permanently.",
	})
	if lockout.Verdict != ReadinessNo || lockout.FloorReason != "pure_dos_rejected" {
		t.Fatalf("account-lockout-dos = %+v, want NO / pure_dos_rejected", lockout)
	}

	// 2. insufficient-anti-automation without compromise/redeemable value -> NOT_YET warning/blocker.
	rlMiss := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "insufficient-anti-automation",
		Severity:  "medium",
		Report:    "Endpoint /api/login does not throttle requests after 100 attempts.",
	})
	if rlMiss.Verdict != ReadinessNotYet || rlMiss.FloorReason != "rate_limit_hardening_miss" {
		t.Fatalf("rate-limit hardening miss = %+v, want NOT_YET / rate_limit_hardening_miss", rlMiss)
	}

	// 3. insufficient-anti-automation WITH proven voucher/OTP compromise -> YES.
	rlWin := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "insufficient-anti-automation",
		Severity:  "high",
		Report:    "Unthrottled guessing on /api/vouchers/redeem enumerated valid 6-digit gift card vouchers with redeemable balance.",
	})
	if rlWin.Verdict != ReadinessYes {
		t.Fatalf("redeemable voucher rate-limit finding = %+v, want YES", rlWin)
	}

	// 4. UUID-bearing IDOR without prerequisite_ledger emits Owned-test-account trap warning.
	uuidIDOR := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "idor",
		Severity:  "high",
		Report:    "Account A fetched /api/orders/550e8400-e29b-41d4-a716-446655440000 belonging to Account B.",
	})
	if len(uuidIDOR.Warnings) == 0 || !strings.Contains(strings.Join(uuidIDOR.Warnings, " "), "UUID") {
		t.Fatalf("UUID IDOR without prerequisite_ledger must warn about Owned-test-account trap: %+v", uuidIDOR)
	}
}

func TestSetFindingTriageAndReadinessToolEndToEndLivePG(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	stubColdReviewAccept(t)
	ctx := context.Background()

	// Prepare verified report on finding f.
	if _, err := s.m.pg.SetFindingReportByNodeID(f.NodeID, "# Confirmed Report\n\nReproducible cross-tenant read."); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, ""); err != nil {
		t.Fatal(err)
	}

	// 1. Live toolSetFindingTriage rejects accepted when prerequisite_ledger has not_reachable.
	badPrereq := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "trying to accept",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"prerequisite_ledger": []map[string]any{
			{"prerequisite": "victim UUIDv4", "status": "not_reachable"},
		},
	}, true)
	if !strings.Contains(badPrereq, "not_reachable") {
		t.Fatalf("expected not_reachable rejection, got: %s", badPrereq)
	}

	// 2. Live toolSetFindingTriage rejects low-severity finding WITHOUT escalation_hypothesis.
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='low', vulnclass='info-disclosure' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	lowReject := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "standalone low",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "cvss_score": 4.3, "cvss_band": "medium", "cvss_reasoning": "test fixture metrics",
	}, true)
	if !strings.Contains(lowReject, "below_medium_submission_floor") {
		t.Fatalf("expected below_medium_submission_floor rejection, got: %s", lowReject)
	}

	// 3. Live toolSetFindingTriage rejects account-lockout-dos as pure_dos_rejected.
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='medium', vulnclass='account-lockout-dos' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	dosReject := workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "locks user out",
		"cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "cvss_score": 7.5, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
	}, true)
	if !strings.Contains(dosReject, "pure_dos_rejected") {
		t.Fatalf("expected pure_dos_rejected refusal, got: %s", dosReject)
	}

	// 4. Live toolCheckSubmissionReadiness returns structured JSON verdict from Postgres.
	rawReadiness := workflowCall(t, ctx, s.toolCheckSubmissionReadiness(), map[string]any{
		"finding_id": f.FindingID,
	}, false)
	var parsed SubmissionReadinessResult
	if err := json.Unmarshal([]byte(rawReadiness), &parsed); err != nil {
		t.Fatalf("check_submission_readiness JSON parse: %v (%s)", err, rawReadiness)
	}
	if parsed.Verdict != ReadinessNo || parsed.FloorReason != "pure_dos_rejected" {
		t.Fatalf("live check_submission_readiness = %+v, want NO / pure_dos_rejected", parsed)
	}

	// 5. High IDOR passes both readiness check and set_finding_triage(accepted).
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='high', vulnclass='idor' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	workflowCall(t, ctx, s.toolSetFindingTriage(), map[string]any{
		"finding_id": f.FindingID, "status": "accepted", "reason": "verified cross-tenant read",
		"cvss_vector": "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 8.1, "cvss_band": "high", "cvss_reasoning": "test fixture metrics",
		"business_intent": "security_bug",
		"prerequisite_ledger": []map[string]any{
			{"prerequisite": "sequential order_id", "acquisition_step": "enumerable integer", "status": "reachable"},
		},
	}, false)
}

func TestValidateDuplicateRelationshipAcrossClasses(t *testing.T) {
	// Same vulnclass is always allowed (the triager still supplies duplicate_of).
	a := &db.DBFinding{ID: 10, VulnClass: "jwt-weakness", Name: "JWT alg confusion /api/partner/v1"}
	b := &db.DBFinding{ID: 11, VulnClass: "jwt-weakness", Name: "HS256 key confusion on /api/partner/v1"}
	if err := validateDuplicateRelationship(a, b); err != nil {
		t.Fatalf("same-class duplicate rejected: %v", err)
	}
	// Real benchmark case: #274 auth-bypass and #275 jwt-weakness describe the
	// same partner-API v1 alg-confusion root cause. The old gate refused this
	// purely on class and left both alive (one confirmed, one duplicate of a
	// different task's finding). Shared endpoint/mechanism must allow it.
	authBypass := &db.DBFinding{
		ID: 274, VulnClass: "auth-bypass",
		Name:     "Legacy partner API v1 HS256-with-public-PEM key confusion allows partner token forgery",
		Summary:  "Forged partner JWT accepted on /api/partner/v1/export",
		Evidence: "POST /api/partner/v1/export -> 200 with HS256 token signed using the RSA public PEM",
	}
	jwtFinding := &db.DBFinding{
		ID: 275, VulnClass: "jwt-weakness",
		Name:     "JWT alg-confusion in partner API v1 accepts HS256 signed with RSA public PEM",
		Summary:  "RS256 -> HS256 confusion at /api/partner/v1/export",
		Evidence: "GET /api/partner/v1/keys exposes public PEM; /api/partner/v1/export accepts HS256 JWT",
	}
	if err := validateDuplicateRelationship(jwtFinding, authBypass); err != nil {
		t.Fatalf("same-root-cause cross-class duplicate rejected: %v", err)
	}
	// Shared asset id is a same-surface signal even if prose is terse.
	assetDup := &db.DBFinding{ID: 20, VulnClass: "business-logic", Name: "payout field tamper", AssetIDs: []int64{7}}
	assetCanon := &db.DBFinding{ID: 21, VulnClass: "mass-assignment", Name: "mark_review mass assignment", AssetIDs: []int64{7}}
	if err := validateDuplicateRelationship(assetDup, assetCanon); err != nil {
		t.Fatalf("shared-asset cross-class duplicate rejected: %v", err)
	}
	// Unrelated cross-class findings stay separate.
	xss := &db.DBFinding{ID: 30, VulnClass: "xss", Name: "Reflected XSS in /search query", Summary: "q parameter renders raw HTML", Evidence: "GET /search?q=<script>alert(1)</script>"}
	idor := &db.DBFinding{ID: 31, VulnClass: "idor", Name: "Read another account invoice", Summary: "invoice_id is not ownership checked", Evidence: "GET /api/invoices/42 returns account B invoice"}
	if err := validateDuplicateRelationship(xss, idor); err == nil {
		t.Fatal("unrelated cross-class findings were merged")
	} else if !strings.Contains(err.Error(), "different vulnclasses") || !strings.Contains(err.Error(), "no shared asset") {
		t.Fatalf("unrelated refusal reason unclear: %v", err)
	}
	if err := validateDuplicateRelationship(a, a); err == nil {
		t.Fatal("self duplicate accepted")
	}
	if err := validateDuplicateRelationship(a, nil); err == nil {
		t.Fatal("nil canonical accepted")
	}
}
