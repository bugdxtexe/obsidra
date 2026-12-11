package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func webuiTestFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html":                        {Data: []byte("<html>shell</html>")},
		"_next/static/chunks/app-abc123.js": {Data: []byte("console.log(1)")},
		"function/programs/index.html":      {Data: []byte("<html>programs</html>")},
	}
}

func getWebui(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	webuiFileHandler(webuiTestFS()).ServeHTTP(rec, req)
	return rec
}

func assertWebuiSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Errorf("Referrer-Policy = %q, want strict-origin-when-cross-origin", got)
	}
}

// The cache policy must be computed from the file actually served, not the
// request path: a missing hashed asset falls back to index.html, and that
// HTML must never inherit the immutable policy (blank app after a deploy).
func TestWebUIHandlerMissingStaticAssetFallsBackWithoutImmutable(t *testing.T) {
	rec := getWebui(t, "/_next/static/chunks/missing.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (SPA fallback)", rec.Code)
	}
	if body := rec.Body.String(); body != "<html>shell</html>" {
		t.Fatalf("body = %q, want index.html shell", body)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" || strings.Contains(cc, "immutable") {
		t.Errorf("Cache-Control = %q, want no-cache for fallback HTML", cc)
	}
	assertWebuiSecurityHeaders(t, rec)
}

func TestWebUIHandlerServesHashedAssetImmutable(t *testing.T) {
	rec := getWebui(t, "/_next/static/chunks/app-abc123.js")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=31536000, immutable" {
		t.Errorf("Cache-Control = %q, want immutable for hashed asset", cc)
	}
	assertWebuiSecurityHeaders(t, rec)
}

func TestWebUIHandlerSPAFallbackAndDocumentsAreNoCache(t *testing.T) {
	for path, wantBody := range map[string]string{
		"/":                   "<html>shell</html>",
		"/some/client/route":  "<html>shell</html>",
		"/function/programs":  "<html>programs</html>",
		"/function/programs/": "<html>programs</html>",
	} {
		rec := getWebui(t, path)
		if rec.Code != http.StatusOK || rec.Body.String() != wantBody {
			t.Errorf("GET %s = %d %q, want 200 %q", path, rec.Code, rec.Body.String(), wantBody)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("GET %s Cache-Control = %q, want no-cache", path, cc)
		}
		assertWebuiSecurityHeaders(t, rec)
	}
}

func TestWebUIHandlerSecurityHeadersOnEveryResponse(t *testing.T) {
	header := http.Header{}
	applyWebuiSecurityHeaders(header)
	if header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", header.Get("X-Content-Type-Options"))
	}
	if header.Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
		t.Errorf("Referrer-Policy = %q", header.Get("Referrer-Policy"))
	}
}
