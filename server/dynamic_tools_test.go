package server

import (
	"testing"

	actool "obsidra-sdk/tool"
)

func TestSelectDynamicDeferredToolsUsesTaskSignals(t *testing.T) {
	tools := []actool.CoreTool{
		actool.Build(actool.Spec{Name: "Bash"}),
		actool.Build(actool.Spec{Name: "mobile_pipeline"}),
		actool.Build(actool.Spec{Name: "android_stealth_browse"}),
		actool.Build(actool.Spec{Name: "ghidra_analyze"}),
		actool.Build(actool.Spec{Name: "ingest_ffuf_json"}),
	}
	got := selectDynamicDeferredTools(tools, "Intuit web program with REST endpoints", false)
	want := map[string]bool{"mobile_pipeline": true, "android_stealth_browse": true, "ghidra_analyze": true, "ingest_ffuf_json": true}
	if len(got) != len(want) {
		t.Fatalf("web task deferred %v, want %v", got, want)
	}
	for _, n := range got {
		if !want[n] {
			t.Fatalf("unexpected deferred tool %q in %v", n, got)
		}
	}
	got = selectDynamicDeferredTools(tools, "Android APK mobile app review", false)
	for _, n := range got {
		if n == "mobile_pipeline" || n == "android_stealth_browse" || n == "ghidra_analyze" {
			t.Fatalf("mobile/ghidra tool %q deferred despite mobile task signal: %v", n, got)
		}
	}
	if len(got) != 1 || got[0] != "ingest_ffuf_json" {
		t.Fatalf("mobile task deferred %v, want only ingest", got)
	}
	got = selectDynamicDeferredTools(tools, "run nmap and ingest scanner output", false)
	if len(got) != 3 {
		t.Fatalf("scanner-ingest task deferred %v, want mobile/ghidra only", got)
	}
	if got = selectDynamicDeferredTools(tools, "web target", true); len(got) != 1 || got[0] != "ingest_ffuf_json" {
		t.Fatalf("mobile asset should keep mobile/ghidra direct, deferred %v", got)
	}
}

// TestSelectDynamicDeferredToolsSurfacesStealthBrowserOnWAFSignal: the anti-WAF
// stealth browser (android_stealth_browse) must not be withheld as "mobile" on
// a web task that is hitting Cloudflare/Turnstile/DataDome — the worker only
// saw its bare name in <available-deferred-tools> and never loaded it (task
// 147, skin.club, Cloudflare block page).
func TestSelectDynamicDeferredToolsSurfacesStealthBrowserOnWAFSignal(t *testing.T) {
	tools := []actool.CoreTool{
		actool.Build(actool.Spec{Name: "mobile_pipeline"}),
		actool.Build(actool.Spec{Name: "android_stealth_browse"}),
		actool.Build(actool.Spec{Name: "ghidra_analyze"}),
		actool.Build(actool.Spec{Name: "ingest_ffuf_json"}),
	}
	got := selectDynamicDeferredTools(tools, "skin.club — Cloudflare challenges direct curl; Turnstile captcha on login", false)
	for _, n := range got {
		if n == "android_stealth_browse" {
			t.Fatalf("android_stealth_browse deferred on a WAF-challenged web task: %v", got)
		}
	}
	// Without a WAF signal it stays deferred as before (plain web task).
	got = selectDynamicDeferredTools(tools, "Intuit web program with REST endpoints", false)
	found := false
	for _, n := range got {
		if n == "android_stealth_browse" {
			found = true
		}
	}
	if !found {
		t.Fatalf("android_stealth_browse should remain deferred on a plain web task: %v", got)
	}
}
