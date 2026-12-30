package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func newWSServer(t *testing.T, acceptAnyOrigin bool) *httptest.Server {
	t.Helper()
	up := websocket.Upgrader{}
	if acceptAnyOrigin {
		up.CheckOrigin = func(*http.Request) bool { return true }
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
}

func TestWebSocketOriginProbeFlagsCrossOriginAcceptance(t *testing.T) {
	srv := newWSServer(t, true)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	origins := wsOriginCandidates(wsURL, nil)
	results := probeWebSocketOrigins(context.Background(), wsURL, origins, 3*time.Second)
	if got := classifyWSOriginProbe(wsOwnOrigin(wsURL), results); got != "cross_origin_accepted" {
		t.Fatalf("verdict = %q, want cross_origin_accepted (results=%+v)", got, results)
	}
}

func TestWebSocketOriginProbeSeesOriginChecked(t *testing.T) {
	srv := newWSServer(t, false) // default gorilla CheckOrigin: same-origin only
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	origins := wsOriginCandidates(wsURL, nil)
	results := probeWebSocketOrigins(context.Background(), wsURL, origins, 3*time.Second)
	if got := classifyWSOriginProbe(wsOwnOrigin(wsURL), results); got != "origin_checked" {
		t.Fatalf("verdict = %q, want origin_checked (results=%+v)", got, results)
	}
}

func TestNormalizeWSProbeURLRejectsNonWS(t *testing.T) {
	if _, err := normalizeWSProbeURL("https://x.test/ws"); err == nil {
		t.Fatal("https URL accepted")
	}
	if _, err := normalizeWSProbeURL("not a url"); err == nil {
		t.Fatal("garbage accepted")
	}
	if got, err := normalizeWSProbeURL(" wss://x.test/ws "); err != nil || got != "wss://x.test/ws" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestWSOriginProbeClassifiesByURLOriginEvenIfCallerPassesOwnOrigin(t *testing.T) {
	srv := newWSServer(t, false) // same-origin only
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	own := wsOwnOrigin(wsURL)
	// Caller supplies the endpoint's own origin as an "extra": it lands FIRST in
	// the candidate list (dedupe keeps first-seen), so a classifier that assumed
	// "own origin is last" would use null as the control and answer
	// control_rejected. The URL-derived control gives the right answer.
	origins := wsOriginCandidates(wsURL, []string{own})
	if len(origins) == 0 || origins[0] != own {
		t.Fatalf("candidate order changed: %v", origins)
	}
	results := probeWebSocketOrigins(context.Background(), wsURL, origins, 3*time.Second)
	if got := classifyWSOriginProbe(own, results); got != "origin_checked" {
		t.Fatalf("verdict = %q, want origin_checked (results=%+v)", got, results)
	}
}
