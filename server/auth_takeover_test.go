package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrowserTakeoverStreamAuthPathAndTicketScope(t *testing.T) {
	stream := "/api/tasks/137/browser/leases/317/takeover/stream"
	if !isStreamPath(stream) {
		t.Fatalf("isStreamPath(%q) = false, want true", stream)
	}
	if !isBrowserTakeoverStreamPath(stream) {
		t.Fatalf("isBrowserTakeoverStreamPath(%q) = false", stream)
	}
	for _, p := range []string{
		"/api/tasks/137/browser/leases/317/takeover",
		"/api/tasks/137/browser/leases/317/takeover/stream/extra",
		"/api/tasks/137/browser/leases/317/takeover/streams",
		"/api/tasks//browser/leases/317/takeover/stream",
		"/api/tasks/137/browser/leases//takeover/stream",
		"/api/tasks/137/browser/leases/317/pause",
	} {
		if isStreamPath(p) {
			t.Fatalf("isStreamPath(%q) = true, want false", p)
		}
	}
	ticket := globalSseTickets.issue("jwt-from-ticket")
	if ticket == "" {
		t.Fatal("issue returned an empty ticket")
	}
	r := httptest.NewRequest(http.MethodGet, stream+"?ticket="+ticket, nil)
	if got := extractToken(r); got != "jwt-from-ticket" {
		t.Fatalf("GET stream ticket token = %q, want jwt-from-ticket", got)
	}
	// A long-lived JWT in the takeover stream query is refused by default.
	if got := extractToken(httptest.NewRequest(http.MethodGet, stream+"?token=long-lived-jwt", nil)); got != "" {
		t.Fatalf("GET stream ?token= = %q, want empty", got)
	}
	// Mutating routes never accept query credentials, even a valid ticket.
	post := httptest.NewRequest(http.MethodPost, "/api/tasks/137/browser/leases/317/takeover?ticket="+globalSseTickets.issue("jwt"), nil)
	if got := extractToken(post); got != "" {
		t.Fatalf("POST takeover accepted query credential %q", got)
	}
	// Cookie auth still works for the stream.
	r = httptest.NewRequest(http.MethodGet, stream, nil)
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "cookie-jwt"})
	if got := extractToken(r); got != "cookie-jwt" {
		t.Fatalf("GET stream cookie = %q, want cookie-jwt", got)
	}
}
