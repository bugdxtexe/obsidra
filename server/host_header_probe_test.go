package server

import "testing"

func TestHostHeaderProbeCandidatesDefaultsAndDedupe(t *testing.T) {
	// "host" (lower-case) is kept as given and dedupes the default "Host" case-insensitively.
	got := hostHeaderProbeCandidates([]string{"x-custom-host", "host"})
	if len(got) != 5 {
		t.Fatalf("candidates = %v", got)
	}
	if got[0] != "x-custom-host" || got[1] != "host" || got[2] != "X-Forwarded-Host" || got[3] != "X-Forwarded-Server" || got[4] != "Forwarded" {
		t.Fatalf("candidates = %v", got)
	}
	if g := hostHeaderProbeCandidates([]string{"Host"}); len(g) != 4 || g[0] != "Host" || g[1] != "X-Forwarded-Host" {
		t.Fatalf("explicit Host must dedupe the default: %v", g)
	}
	if len(hostHeaderProbeCandidates(nil)) != 4 {
		t.Fatal("default candidate set changed")
	}
}

func TestHostHeaderProbeValueForwarded(t *testing.T) {
	if got := hostHeaderProbeValue("Forwarded", "c.example"); got != "host=c.example;proto=https" {
		t.Fatalf("Forwarded value = %q", got)
	}
	if got := hostHeaderProbeValue("X-Forwarded-Host", "c.example"); got != "c.example" {
		t.Fatalf("X-Forwarded-Host value = %q", got)
	}
}

func TestHostHeaderReflectionForBodyLocationAndHeaders(t *testing.T) {
	r := hostHeaderReflectionFor("obsidra-canary.example", "<a href='https://obsidra-canary.example/reset'>x</a>", "", nil)
	if !r.Body || r.Location || r.Header {
		t.Fatalf("body reflection = %+v", r)
	}
	r = hostHeaderReflectionFor("obsidra-canary.example", "", "https://obsidra-canary.example/login", nil)
	if !r.Location || r.Body {
		t.Fatalf("location reflection = %+v", r)
	}
	r = hostHeaderReflectionFor("obsidra-canary.example", "ok", "", map[string]string{"Content-Location": "https://obsidra-canary.example/x"})
	if !r.Header || r.Body || r.Location {
		t.Fatalf("header reflection = %+v", r)
	}
	if r := hostHeaderReflectionFor("obsidra-canary.example", "plain page", "", map[string]string{"Server": "nginx"}); r.any() {
		t.Fatalf("no reflection expected: %+v", r)
	}
}
