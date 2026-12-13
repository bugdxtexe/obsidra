package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type countingTransport struct {
	base  http.RoundTripper
	calls atomic.Int64
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	r.Header.Set("X-Governed", "yes")
	return c.base.RoundTrip(r)
}

// The host-injected TransportWrapper (the egress governor in Obsidra) wraps the
// fetch transport; a nil wrapper leaves fetching unchanged.
func TestWebFetchTransportWrapper(t *testing.T) {
	var governed atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		governed.Store(r.Header.Get("X-Governed"))
		_, _ = w.Write([]byte("<html><body>hi</body></html>"))
	}))
	defer srv.Close()

	ct := &countingTransport{}
	cfg := WebFetchConfig{TransportWrapper: func(base http.RoundTripper) http.RoundTripper {
		if base == nil {
			base = http.DefaultTransport
		}
		ct.base = base
		return ct
	}}
	tool := NewWebFetch(cfg)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"url":"`+srv.URL+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), "hi") {
		t.Fatalf("fetch = %q err=%v", res.Flatten(), err)
	}
	if governed.Load() != "yes" {
		t.Fatal("wrapper did not wrap the fetch transport")
	}
	if ct.calls.Load() != 1 {
		t.Fatalf("wrapped transport calls = %d, want 1", ct.calls.Load())
	}
}
