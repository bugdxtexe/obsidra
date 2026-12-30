package server

import "testing"

func TestCacheDeceptionURLsDerivesStaticVariants(t *testing.T) {
	got := cacheDeceptionURLs("https://app.test/account/profile?tab=1", nil)
	if len(got) != 4 {
		t.Fatalf("variants = %v", got)
	}
	if got[0] != "https://app.test/account/profile/x.css" || got[1] != "https://app.test/account/profile/x.js" || got[2] != "https://app.test/account/profile/x.png" || got[3] != "https://app.test/account/profile/x.woff2" {
		t.Fatalf("variants = %v", got)
	}
	if g := cacheDeceptionURLs("https://app.test/account/", []string{"css", ".map"}); len(g) != 2 || g[0] != "https://app.test/account/x.css" || g[1] != "https://app.test/account/x.map" {
		t.Fatalf("custom suffixes = %v", g)
	}
	if cacheDeceptionURLs("not a url", nil) != nil {
		t.Fatal("invalid URL must produce no variants")
	}
}

func TestClassifyCacheDeceptionVerdicts(t *testing.T) {
	const ctl = "shaControl"
	// authenticated dynamic page + anonymous same hash -> cached leak
	if got := classifyCacheDeception(200, "text/html; charset=utf-8", "shaA", 200, "shaA", true, ctl); got != "cached_leak" {
		t.Fatalf("verdict = %q, want cached_leak", got)
	}
	// authenticated dynamic page, anonymous differs -> candidate only
	if got := classifyCacheDeception(200, "application/json", "shaA", 200, "shaB", true, ctl); got != "deception_candidate" {
		t.Fatalf("verdict = %q, want deception_candidate", got)
	}
	// static content served -> no deception
	if got := classifyCacheDeception(200, "text/css", "shaA", 200, "shaA", true, ctl); got != "no_deception" {
		t.Fatalf("verdict = %q, want no_deception", got)
	}
	// no session used -> cannot claim cached_leak
	if got := classifyCacheDeception(200, "text/html", "shaA", 200, "shaA", false, ctl); got != "deception_candidate" {
		t.Fatalf("verdict = %q, want deception_candidate", got)
	}
	// SPA catch-all: the same dynamic body is what an unknown static path returns
	// -> spa_fallback, even when the anonymous variant has the same hash.
	if got := classifyCacheDeception(200, "text/html", "shaShell", 200, "shaShell", true, "shaShell"); got != "spa_fallback" {
		t.Fatalf("verdict = %q, want spa_fallback", got)
	}
	// Without a control hash the old behaviour is unchanged.
	if got := classifyCacheDeception(200, "text/html", "shaA", 200, "shaB", true, ""); got != "deception_candidate" {
		t.Fatalf("verdict = %q, want deception_candidate", got)
	}
}

func TestCacheProbeControlURL(t *testing.T) {
	got := cacheProbeControlURL("https://app.test/account/profile?tab=1")
	if got != "https://app.test/account/profile/__obsidra_cache_probe_nonexistent__.css" {
		t.Fatalf("control url = %q", got)
	}
	if cacheProbeControlURL("not a url") != "" {
		t.Fatal("invalid URL must yield no control URL")
	}
}

func TestCacheProbeVerdictAndSignalHeaders(t *testing.T) {
	leak := []cacheDeceptionProbe{{Verdict: "deception_candidate"}, {Verdict: "cached_leak"}}
	if cacheProbeVerdict(leak) != "cache_deception_leak" {
		t.Fatal("leak must win the verdict")
	}
	if cacheProbeVerdict([]cacheDeceptionProbe{{Verdict: "no_deception"}}) != "not_detected" {
		t.Fatal("no_deception must be not_detected")
	}
	h := cacheSignalHeaders(map[string]string{"Age": "12", "CF-Cache-Status": "HIT", "Content-Type": "text/html", "X-Cache": "HIT"})
	if len(h) != 3 || h["age"] != "12" || h["cf-cache-status"] != "HIT" || h["x-cache"] != "HIT" {
		t.Fatalf("signal headers = %v", h)
	}
}
