package requestpolicy

import (
	"net/http"
	"testing"
)

// GD-23: every UA-valued header key is sanitized, not just the first
// canonical User-Agent entry.
func TestApplyAssessmentUserAgentAllKeys(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://target.example/", nil)
	req.Header = http.Header{}
	req.Header["User-Agent"] = []string{"curl/8.0"}
	req.Header["user-agent"] = []string{"python-requests/2.31"} // non-canonical duplicate key
	req.Header["X-User-Agent"] = []string{"ffuf"}
	ApplyAssessmentUserAgent(req, "")
	for key, vals := range req.Header {
		for _, v := range vals {
			if IsToolUserAgent(v) {
				t.Errorf("tool UA survived under key %q: %q", key, v)
			}
		}
	}
	if got := req.Header.Get("User-Agent"); IsToolUserAgent(got) || got == "" {
		t.Fatalf("canonical UA after sanitize = %q", got)
	}
}

// GD-23: x-obsidra without the dash is stripped; Forwarded / X-Forwarded-* are
// legitimate probe inputs and survive by default. They are dropped only when
// the caller explicitly opts out.
func TestSanitizePreservesForwardingHeadersUnlessOptedOut(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://target.example/", nil)
	req.Header.Set("XObsidra-Trace", "1")
	req.Header.Set("X-Obsidra", "1")
	req.Header.Set("Forwarded", "for=10.0.0.1")
	req.Header.Set("X-Forwarded-For", "10.0.0.1")
	req.Header.Set("X-Forwarded-Host", "internal.example")
	req.Header.Set("X-Custom-Keep", "yes")
	SanitizeOutboundHeaders(req, "")
	for _, h := range []string{"XObsidra-Trace", "X-Obsidra"} {
		if req.Header.Get(h) != "" {
			t.Errorf("header %s survived sanitization", h)
		}
	}
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host"} {
		if req.Header.Get(h) == "" {
			t.Errorf("probe header %s was stripped by default", h)
		}
	}
	if req.Header.Get("X-Custom-Keep") != "yes" {
		t.Error("unrelated header must be preserved")
	}

	// Explicit opt-out through options strips the forwarding chain too.
	SanitizeOutboundHeadersWithOptions(req, "", SanitizeOptions{StripForwardingHeaders: true})
	for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host"} {
		if req.Header.Get(h) != "" {
			t.Errorf("header %s survived explicit opt-out", h)
		}
	}

	// Explicit opt-out through the environment flag does the same.
	req2, _ := http.NewRequest("GET", "https://target.example/", nil)
	req2.Header.Set("X-Forwarded-For", "10.0.0.1")
	t.Setenv("OBSIDRA_STRIP_FORWARDING_HEADERS", "1")
	SanitizeOutboundHeaders(req2, "")
	if req2.Header.Get("X-Forwarded-For") != "" {
		t.Error("X-Forwarded-For survived OBSIDRA_STRIP_FORWARDING_HEADERS=1")
	}
}
