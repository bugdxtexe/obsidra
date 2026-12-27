package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestEnrichmentProbeDoesNotMatchARTEXProberFingerprint pins the request
// shape used by asset enrichment. The ARTEX detection kit flags a GET with a
// User-Agent, no Accept header, Connection: close and no cookie as its
// high-confidence enrichment-prober heuristic.
func TestEnrichmentProbeDoesNotMatchARTEXProberFingerprint(t *testing.T) {
	seen := make(chan http.Header, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<title>ok</title>"))
	}))
	defer srv.Close()

	req, err := newEnrichRequest(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("newEnrichRequest: %v", err)
	}
	resp, err := buildClient(nil).Do(req)
	if err != nil {
		t.Fatalf("enrich request: %v", err)
	}
	_ = resp.Body.Close()

	got := <-seen
	if strings.TrimSpace(got.Get("User-Agent")) == "" {
		t.Fatal("User-Agent is empty; the probe would be an anonymous Go client")
	}
	if strings.TrimSpace(got.Get("Accept")) == "" {
		t.Fatal("Accept is empty; this matches the ARTEX enrichment-prober heuristic")
	}
	if strings.TrimSpace(got.Get("Accept-Language")) == "" {
		t.Fatal("Accept-Language is empty; add the normal browser header set")
	}
	if strings.EqualFold(got.Get("Connection"), "close") {
		t.Fatal("Connection: close matches the ARTEX enrichment-prober heuristic; keep the transport alive")
	}
	if got.Get("Cookie") != "" {
		t.Fatalf("enrichment probe unexpectedly sent a cookie: %q", got.Get("Cookie"))
	}
}
