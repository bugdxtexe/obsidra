package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Logout must clear the HttpOnly session cookie on the server. Clearing only
// in-memory JS state leaves the seven-day cookie valid, so /login probes
// /api/auth/me and redirects the operator straight back into the app.
func TestAuditLogoutRouteClearsSessionCookie(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("POST /api/auth/logout = %d body=%s; want 200 or 204", w.Code, w.Body.String())
	}
	var found *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookieName {
			found = c
			break
		}
	}
	if found == nil {
		t.Fatalf("logout did not emit %s cookie; Set-Cookie=%v", sessionCookieName, w.Header().Values("Set-Cookie"))
	}
	if found.Value != "" || found.MaxAge >= 0 {
		t.Fatalf("logout cookie = %q MaxAge=%d; want empty expired cookie", found.Value, found.MaxAge)
	}
	if !found.HttpOnly || found.Path != "/" {
		t.Fatalf("logout cookie attributes = HttpOnly:%v Path:%q; want same site scope", found.HttpOnly, found.Path)
	}
}
