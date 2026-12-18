package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func clearCORSOriginsEnv(t *testing.T) {
	t.Helper()
	old, existed := os.LookupEnv("OBSIDRA_CORS_ORIGINS")
	if err := os.Unsetenv("OBSIDRA_CORS_ORIGINS"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("OBSIDRA_CORS_ORIGINS", old)
		} else {
			_ = os.Unsetenv("OBSIDRA_CORS_ORIGINS")
		}
	})
}

func corsProbe(t *testing.T, method, origin string, preflight bool) *httptest.ResponseRecorder {
	t.Helper()
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(method, "/api/auth/sse-ticket", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if preflight {
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// AUD-SSE-01: a trusted dev/console origin gets an exact ACAO and
// Access-Control-Allow-Credentials; an arbitrary origin is never reflected.
func TestSSECORSAllowlistsCredentialedOrigins(t *testing.T) {
	clearCORSOriginsEnv(t)
	for _, origin := range []string{"http://localhost:5173", "http://127.0.0.1:5173"} {
		for _, method := range []string{http.MethodOptions, http.MethodPost, http.MethodGet} {
			preflight := method == http.MethodOptions
			rec := corsProbe(t, method, origin, preflight)
			if preflight && rec.Code != http.StatusNoContent {
				t.Fatalf("%s preflight = %d, want 204", origin, rec.Code)
			}
			if !preflight && rec.Code != http.StatusOK {
				t.Fatalf("%s request = %d, want 200", origin, rec.Code)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("%s %s ACAO = %q, want exact origin", method, origin, got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
				t.Fatalf("%s %s ACAC = %q, want true", method, origin, got)
			}
			if vary := strings.Join(rec.Header().Values("Vary"), ","); !strings.Contains(strings.ToLower(vary), "origin") {
				t.Fatalf("%s %s Vary = %q, want Origin", method, origin, vary)
			}
		}
	}
	rec := corsProbe(t, http.MethodOptions, "http://localhost:5173", true)
	if methods := rec.Header().Get("Access-Control-Allow-Methods"); !strings.Contains(methods, "PATCH") {
		t.Fatalf("Allow-Methods = %q, want PATCH included", methods)
	}
	if headers := rec.Header().Get("Access-Control-Allow-Headers"); !strings.Contains(headers, "Authorization") || !strings.Contains(headers, "Content-Type") {
		t.Fatalf("Allow-Headers = %q, want Authorization and Content-Type", headers)
	}
}

func TestSSECORSDoesNotReflectUntrustedOrigins(t *testing.T) {
	clearCORSOriginsEnv(t)
	for _, origin := range []string{
		"http://localhost:3000",
		"http://localhost:5173.evil.example",
		"https://evil.example",
		"null",
	} {
		for _, method := range []string{http.MethodOptions, http.MethodGet, http.MethodPost} {
			rec := corsProbe(t, method, origin, method == http.MethodOptions)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
				t.Fatalf("%s %s reflected untrusted origin as ACAO %q", method, origin, got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Fatalf("%s %s set ACAC %q for untrusted origin", method, origin, got)
			}
			if method == http.MethodOptions && rec.Code != http.StatusNoContent {
				t.Fatalf("%s disallowed preflight = %d, want 204 without ACAO", origin, rec.Code)
			}
		}
	}
	// No Origin (curl/bearer/API clients) keeps the legacy methods/headers
	// advertisement but never gets wildcard ACAO/credentials.
	rec := corsProbe(t, http.MethodOptions, "", true)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("no-Origin preflight = %d ACAO=%q ACAC=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"), rec.Header().Get("Access-Control-Allow-Credentials"))
	}
	if !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "PATCH") ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("no-Origin preflight lost methods/headers: %v", rec.Header())
	}
}

func TestSSECORSConfiguredOriginsReplaceDefaultsAndRejectWildcards(t *testing.T) {
	t.Setenv("OBSIDRA_CORS_ORIGINS", "https://console.example.test/, https://api.example.test:443, *, https://bad.example/path")

	allowed := corsProbe(t, http.MethodOptions, "https://console.example.test", true)
	if got := allowed.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.test" {
		t.Fatalf("configured origin ACAO = %q", got)
	}
	if got := allowed.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("configured origin ACAC = %q, want true", got)
	}
	if got := corsProbe(t, http.MethodGet, "https://api.example.test", false).Header().Get("Access-Control-Allow-Origin"); got != "https://api.example.test" {
		t.Fatalf("default-port-normalized origin ACAO = %q", got)
	}
	// Once configured, dev defaults are not implicitly trusted.
	for _, origin := range []string{
		"http://localhost:5173",
		"http://127.0.0.1:5173",
		"https://evil.example",
		"*",
		"https://bad.example",
	} {
		rec := corsProbe(t, http.MethodOptions, origin, true)
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("configured allowlist reflected %q as %q", origin, got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("configured allowlist set ACAC %q for %q", got, origin)
		}
	}
}

func TestSSECORSConfiguredEmptyDisablesCrossOriginAllowlist(t *testing.T) {
	t.Setenv("OBSIDRA_CORS_ORIGINS", "")
	rec := corsProbe(t, http.MethodOptions, "http://localhost:5173", true)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("empty configured allowlist reflected %q", got)
	}
}
