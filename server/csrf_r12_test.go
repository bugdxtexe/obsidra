package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCSRFProtectBoundaryMatrix(t *testing.T) {
	t.Setenv("OBSIDRA_CORS_ORIGINS", "http://localhost:5173")
	const target = "http://console.example.test/api/workspace/write"
	cookie := &http.Cookie{Name: sessionCookieName, Value: "session"}
	cases := []struct {
		name        string
		method      string
		target      string
		origin      []string
		contentType string
		setCookie   bool
		bearer      bool
		fetchSite   string
		body        string
		want        int
	}{
		{name: "same-origin JSON allowed", method: "POST", target: target, origin: []string{"http://console.example.test"}, contentType: "application/json", setCookie: true, body: `{}`, want: 200},
		{name: "allowlisted dev origin allowed", method: "POST", target: target, origin: []string{"http://localhost:5173"}, contentType: "application/json; charset=utf-8", setCookie: true, body: `{}`, want: 200},
		{name: "untrusted same-site origin refused", method: "POST", target: target, origin: []string{"http://localhost:3000"}, contentType: "application/json", setCookie: true, body: `{}`, want: 403},
		{name: "null origin refused", method: "POST", target: target, origin: []string{"null"}, contentType: "application/json", setCookie: true, body: `{}`, want: 403},
		{name: "multiple Origin headers refused", method: "POST", target: target, origin: []string{"http://console.example.test", "http://localhost:3000"}, contentType: "application/json", setCookie: true, body: `{}`, want: 403},
		{name: "cookie text/plain refused", method: "POST", target: target, contentType: "text/plain", setCookie: true, body: `{}`, want: 415},
		{name: "cookie form urlencoded refused", method: "POST", target: target, contentType: "application/x-www-form-urlencoded", setCookie: true, body: `a=b`, want: 415},
		{name: "cookie JSON with Origin missing allowed for CLI", method: "POST", target: target, contentType: "application/json", setCookie: true, body: `{}`, want: 200},
		{name: "cookie empty body needs no content type", method: "POST", target: "http://console.example.test/api/auth/logout", setCookie: true, want: 200},
		{name: "cookie multipart workspace upload allowed", method: "POST", target: "http://console.example.test/api/workspace/upload", origin: []string{"http://console.example.test"}, contentType: "multipart/form-data; boundary=x", setCookie: true, body: "x", want: 200},
		{name: "cookie multipart upload untrusted origin refused", method: "POST", target: "http://console.example.test/api/workspace/upload", origin: []string{"http://localhost:3000"}, contentType: "multipart/form-data; boundary=x", setCookie: true, body: "x", want: 403},
		{name: "cookie POST non-upload endpoint with multipart refused", method: "POST", target: target, origin: []string{"http://console.example.test"}, contentType: "multipart/form-data; boundary=x", setCookie: true, body: "x", want: 415},
		{name: "cookie Sec-Fetch-Site same-site without Origin refused", method: "POST", target: target, contentType: "application/json", setCookie: true, fetchSite: "same-site", body: `{}`, want: 403},
		{name: "cookie Sec-Fetch-Site cross-site without Origin refused", method: "POST", target: target, contentType: "application/json", setCookie: true, fetchSite: "cross-site", body: `{}`, want: 403},
		{name: "cookie Sec-Fetch-Site same-origin without Origin allowed", method: "POST", target: target, contentType: "application/json", setCookie: true, fetchSite: "same-origin", body: `{}`, want: 200},
		{name: "cookie GET with untrusted origin not a CSRF mutation", method: "GET", target: "http://console.example.test/api/workspace/read?path=x", origin: []string{"http://localhost:3000"}, setCookie: true, want: 200},
		{name: "bearer untrusted origin text/plain unaffected", method: "POST", target: target, origin: []string{"http://localhost:3000"}, contentType: "text/plain", bearer: true, body: `{}`, want: 200},
		{name: "no cookie login-style request unaffected", method: "POST", target: "http://console.example.test/api/auth/login", origin: []string{"http://localhost:3000"}, contentType: "text/plain", body: `{}`, want: 200},
		{name: "default port normalized same-origin", method: "POST", target: "http://console.example.test/api/workspace/write", origin: []string{"http://console.example.test:80"}, contentType: "application/json", setCookie: true, body: `{}`, want: 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			h := csrfProtect(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				called = true
				w.WriteHeader(http.StatusOK)
			}))
			var body *strings.Reader
			if tc.body == "" {
				body = strings.NewReader("")
			} else {
				body = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.target, body)
			for _, origin := range tc.origin {
				req.Header.Add("Origin", origin)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.setCookie {
				req.AddCookie(cookie)
			}
			if tc.bearer {
				req.Header.Set("Authorization", "Bearer token")
			}
			if tc.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == 200 && !called {
				t.Fatal("allowed request did not reach the next handler")
			}
			if tc.want != 200 && called {
				t.Fatal("refused request reached the next handler")
			}
		})
	}
}

// AUD-SEC-01 / PLAT-05: a sandboxed local origin is same-site with localhost
// (only the port differs), so the SameSite=Lax cookie accompanies this
// text/plain POST. The console must reject the untrusted Origin and never
// write the workspace file. The legitimate same-origin JSON request still works.
func TestCookieCSRFOriginAndContentTypeAreRejected(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newLiveServer(t, m, td, td, td)
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	// This is the audit reproduction: cookie + untrusted same-site Origin +
	// CORS-safelisted text/plain body.
	badBody, _ := json.Marshal(map[string]string{"path": "csrf-write.txt", "content": "written-by-cross-origin"})
	req := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(badBody))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Content-Type", "text/plain")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin text/plain cookie POST = %d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(filepath.Join(m.dir, "csrf-write.txt")); err == nil {
		t.Fatal("cross-origin POST wrote the workspace file")
	}

	// A missing Origin from a non-browser client is tolerated, but a JSON
	// endpoint must still receive JSON rather than a CORS-safelisted simple
	// content type.
	reqPlain := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(badBody))
	reqPlain.Host = "127.0.0.1:8787"
	reqPlain.Header.Set("Content-Type", "text/plain")
	reqPlain.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	recPlain := httptest.NewRecorder()
	h.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("cookie text/plain POST without Origin = %d body=%s, want 415", recPlain.Code, recPlain.Body.String())
	}
	if _, err := os.Stat(filepath.Join(m.dir, "csrf-write.txt")); err == nil {
		t.Fatal("text/plain POST wrote the workspace file")
	}

	// Same-origin JSON mutation remains valid.
	goodBody, _ := json.Marshal(map[string]string{"path": "csrf-write.txt", "content": "ok"})
	reqOK := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(goodBody))
	reqOK.Host = "127.0.0.1:8787"
	reqOK.Header.Set("Origin", "http://127.0.0.1:8787")
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tok})
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("same-origin JSON cookie POST = %d body=%s, want 200", recOK.Code, recOK.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(m.dir, "csrf-write.txt"))
	if err != nil || strings.TrimSpace(string(got)) != "ok" {
		t.Fatalf("same-origin workspace write = %q err=%v, want ok", got, err)
	}

	// Bearer clients are not cookie-authenticated and are unaffected by the
	// browser CSRF boundary.
	reqBearer := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(badBody))
	reqBearer.Host = "127.0.0.1:8787"
	reqBearer.Header.Set("Origin", "http://localhost:3000")
	reqBearer.Header.Set("Content-Type", "text/plain")
	reqBearer.Header.Set("Authorization", "Bearer "+tok)
	recBearer := httptest.NewRecorder()
	h.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusOK {
		t.Fatalf("bearer text/plain POST = %d body=%s, want 200 (no cookie CSRF surface)", recBearer.Code, recBearer.Body.String())
	}
}
