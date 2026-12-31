package db

import "testing"

func TestIntentClassYieldTierAndNegativeControlParse(t *testing.T) {
	for _, class := range []string{"open-redirect", "cors", "csrf", "info-disclosure", "user-enumeration", "host-header-injection"} {
		if !IsLowYieldIntentClass(class) {
			t.Errorf("%s must be low_yield", class)
		}
		if IntentClassYieldTier(class) != "low_yield" {
			t.Errorf("IntentClassYieldTier(%q) = %q", class, IntentClassYieldTier(class))
		}
	}
	for _, class := range []string{"idor", "ssrf", "sqli", "auth-bypass", "business-logic"} {
		if IsLowYieldIntentClass(class) {
			t.Errorf("%s must be impact_bearing", class)
		}
		if IntentClassYieldTier(class) != "impact_bearing" {
			t.Errorf("IntentClassYieldTier(%q) = %q", class, IntentClassYieldTier(class))
		}
	}
	exp, present, err := ParseExperimentPayload(map[string]any{"experiment": map[string]any{
		"negative_control": "same request without the redirect parameter returns 200",
	}})
	if err != nil || !present || exp.NegativeControl != "same request without the redirect parameter returns 200" {
		t.Fatalf("negative_control parse = %+v present=%v err=%v", exp, present, err)
	}
	if _, _, err := ParseExperimentPayload(map[string]any{"experiment": map[string]any{
		"negative_control": "   ",
	}}); err == nil {
		t.Fatal("blank negative_control must be refused")
	}
}
