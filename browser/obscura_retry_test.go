package browser

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

// The published-port launch path has no launcher readiness wait: the engine
// socket can accept (or EOF) before /json/version is served. Discovery must
// retry transient failures instead of failing the lease launch outright,
// while auth failures stay immediate.
func TestFetchVersionWithRetrySurvivesStartupFlake(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n <= 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/x"}`))
	}))
	defer srv.Close()
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := &ObscuraCDPBackend{endpoint: base}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	info, err := b.fetchVersionWithRetry(ctx, base, "tok", "")
	if err != nil {
		t.Fatalf("fetchVersionWithRetry: %v (hits=%d)", err, hits.Load())
	}
	if info.WebSocketDebuggerURL == "" {
		t.Fatal("empty websocket URL after retry success")
	}
	if got := hits.Load(); got < 4 {
		t.Fatalf("hits=%d, want at least 4 (3 flakes + success)", got)
	}
}

func TestFetchVersionWithRetryAuthFailsFast(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	base, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := &ObscuraCDPBackend{endpoint: base}
	_, err = b.fetchVersionWithRetry(context.Background(), base, "bad", "")
	if !errors.Is(err, ErrCDPUnauthorized) {
		t.Fatalf("err=%v, want ErrCDPUnauthorized", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("auth failure must not retry: hits=%d, want 1", got)
	}
}
