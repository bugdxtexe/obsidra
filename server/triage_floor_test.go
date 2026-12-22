package server

import (
	"strings"
	"testing"
)

func TestEffectiveSubmissionFloorLowersAccessControlClasses(t *testing.T) {
	cases := []struct {
		configured string
		vc         string
		want       string
	}{
		{"", "idor", "low"},       // default medium -> access-control low
		{"medium", "idor", "low"}, //
		{"medium", "bfla", "low"}, //
		{"medium", "auth-bypass", "low"},
		{"medium", "tenant-isolation", "low"},
		{"medium", "sqli", "medium"}, // non access-control keeps the configured floor
		{"medium", "info-disclosure", "medium"},
		{"low", "idor", "info"}, // configured low -> access-control info
		{"low", "sqli", "low"},
		{"info", "idor", "info"},
		{"info", "sqli", "info"},
		{"bogus", "idor", "low"}, // invalid configured value falls back to medium
	}
	for _, c := range cases {
		if got := effectiveSubmissionFloor(c.configured, c.vc); got != c.want {
			t.Errorf("effectiveSubmissionFloor(%q, %q) = %q, want %q", c.configured, c.vc, got, c.want)
		}
	}
}

func TestNormalizeSubmissionFloorRejectsUnknown(t *testing.T) {
	for in, want := range map[string]string{"": "medium", "medium": "medium", "LOW": "low", " info ": "info", "informational": "info"} {
		got, ok := normalizeSubmissionFloor(in)
		if !ok || got != want {
			t.Errorf("normalizeSubmissionFloor(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	if _, ok := normalizeSubmissionFloor("critical"); ok {
		t.Error("critical must not be a valid submission floor")
	}
}

func TestEvaluateSubmissionReadinessAccessControlFloor(t *testing.T) {
	base := func(vc, sev, floor string) SubmissionReadinessResult {
		return EvaluateSubmissionReadiness(SubmissionReadinessInput{
			VulnClass:   vc,
			Severity:    sev,
			Report:      "Any member reads another tenant's record; owner baseline 200, foreign id 200, anonymous 401, nonexistent 404.",
			MinSeverity: floor,
		})
	}

	// A proven cross-tenant read at honest Low is accepted for an access-control class.
	if got := base("idor", "low", ""); got.Verdict != ReadinessYes {
		t.Fatalf("low idor readiness = %+v, want YES (access-control floor is low)", got)
	}
	// Info is still below the lowered access-control floor (effective floor Low).
	if got := base("idor", "info", ""); got.Verdict != ReadinessNo || got.FloorReason != "below_configured_submission_floor" {
		t.Fatalf("info idor readiness = %+v, want NO / below_configured_submission_floor", got)
	}
	// Non access-control classes keep the Medium floor: a low info-disclosure is still below it.
	if got := base("info-disclosure", "low", ""); got.Verdict != ReadinessNo || got.FloorReason != "below_medium_submission_floor" {
		t.Fatalf("low info-disclosure readiness = %+v, want NO / below_medium_submission_floor", got)
	}
	// The operator can lower the global floor: low is then accepted for any class...
	if got := base("info-disclosure", "low", "low"); got.Verdict != ReadinessYes {
		t.Fatalf("low info-disclosure with floor=low readiness = %+v, want YES", got)
	}
	// ...and info is below that configured floor with the generic reason.
	if got := base("sqli", "info", "low"); got.Verdict != ReadinessNo || got.FloorReason != "below_configured_submission_floor" {
		t.Fatalf("info sqli with floor=low readiness = %+v, want NO / below_configured_submission_floor", got)
	}
	// Configured low + access-control class sits at info: low is accepted.
	if got := base("auth-bypass", "low", "low"); got.Verdict != ReadinessYes {
		t.Fatalf("low auth-bypass with floor=low readiness = %+v, want YES", got)
	}
	// Medium and above are unaffected for every class.
	for _, sev := range []string{"medium", "high", "critical"} {
		if got := base("idor", sev, ""); got.Verdict != ReadinessYes {
			t.Fatalf("%s idor readiness = %+v, want YES", sev, got)
		}
	}
	// Escalation hypothesis still turns a below-floor finding into NOT_YET, not NO.
	esc := EvaluateSubmissionReadiness(SubmissionReadinessInput{
		VulnClass: "info-disclosure", Severity: "low", Report: "x",
		HasEscalationHypothesis: true,
	})
	if esc.Verdict != ReadinessNotYet || esc.FloorReason != "below_medium_pending_escalation" {
		t.Fatalf("low info-disclosure with escalation = %+v, want NOT_YET / below_medium_pending_escalation", esc)
	}
	// An unrecognised severity is not floor-blocked by this check (historical behaviour).
	if got := base("idor", "", ""); got.Verdict == ReadinessNo && strings.Contains(got.FloorReason, "floor") {
		t.Fatalf("empty severity must not be floor-blocked: %+v", got)
	}
}

func TestTriagerAccessControlFloorPromptText(t *testing.T) {
	for _, want := range []string{
		"Lead-to-finding rule and access-control floor",
		"is not a quarantine reason",
		"Access-control classes sit below the Medium floor",
		"check_submission_readiness already reflects the effective floor",
	} {
		if !strings.Contains(triagerAccessControlFloorV3Addition, want) {
			t.Errorf("triager v3 addition missing %q", want)
		}
	}
}
