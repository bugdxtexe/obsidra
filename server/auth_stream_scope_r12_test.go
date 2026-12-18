package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// PLAT-10: query-string credentials are for GET event streams only. In
// particular POST /api/side-questions/{id}/cancel is a mutating request and
// must use a header or cookie, never a JWT/ticket in its URL.
func TestStreamQueryCredentialsAreLimitedToGetEventStreams(t *testing.T) {
	ticket := globalSseTickets.issue("jwt-from-ticket")
	if ticket == "" {
		t.Fatal("issue returned an empty ticket")
	}
	refused := []struct {
		method string
		target string
	}{
		{http.MethodPost, "/api/side-questions/req-1/cancel?token=jwt123"},
		{http.MethodPost, "/api/side-questions/req-1/cancel?ticket=" + ticket},
		{http.MethodPost, "/api/logs/stream?token=jwt123"},
		{http.MethodGet, "/api/side-questions/req-1/cancel?token=jwt123"},
		{http.MethodGet, "/api/side-questions/req-1/extra/events?token=jwt123"},
		{http.MethodGet, "/api/side-questions//events?token=jwt123"},
		{http.MethodGet, "/api/logs/streams?token=jwt123"},
		{http.MethodPost, "/api/mobile/device/input?token=jwt123"},
	}
	for _, tc := range refused {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		if got := extractToken(r); got != "" {
			t.Errorf("%s %s accepted query credential %q, want none", tc.method, tc.target, got)
		}
	}

	// The actual GET event-stream route still accepts ?token=.
	if got := extractToken(httptest.NewRequest(http.MethodGet, "/api/side-questions/req-1/events?token=jwt123", nil)); got != "jwt123" {
		t.Fatalf("GET side-question events ?token= = %q, want jwt123", got)
	}
	// A refused POST must not consume the ticket before the cookie fallback decides.
	r := httptest.NewRequest(http.MethodPost, "/api/side-questions/req-1/cancel?ticket="+ticket, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "cookie-jwt"})
	if got := extractToken(r); got != "cookie-jwt" {
		t.Fatalf("POST cancel with cookie = %q, want cookie-jwt (query ticket must not be used)", got)
	}
	if got := extractToken(httptest.NewRequest(http.MethodGet, "/api/side-questions/req-1/events?ticket="+ticket, nil)); got != "jwt-from-ticket" {
		t.Fatalf("unused ticket was not accepted on the GET stream: %q", got)
	}
}
