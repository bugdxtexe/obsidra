package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestWebFetchUsesPoolIdentity: with a pool installed, fetches use an identity
// from that pool.
func TestWebFetchUsesPoolIdentity(t *testing.T) {
	seen := make(chan string, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pool := []string{"Mozilla/5.0 PoolAgent-One", "Mozilla/5.0 PoolAgent-Two"}
	fetch := NewWebFetch(WebFetchConfig{UserAgents: pool})
	for i := 0; i < 3; i++ {
		input, _ := json.Marshal(map[string]string{"url": srv.URL})
		if res, err := fetch.Call(context.Background(), input, nil); err != nil || res.IsError {
			t.Fatalf("fetch %d failed: %v %+v", i, err, res)
		}
		ua := <-seen
		if ua != pool[0] && ua != pool[1] {
			t.Fatalf("request %d sent %q, not a pool identity", i, ua)
		}
	}
}

func TestWebFetchPoolUsesStableUserAgent(t *testing.T) {
	seen := make(chan string, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pool := make([]string, 20)
	for i := range pool {
		pool[i] = "Mozilla/5.0 PoolAgent-" + string(rune('A'+i))
	}
	fetch := NewWebFetch(WebFetchConfig{UserAgents: pool})
	var first string
	for i := 0; i < 12; i++ {
		input, _ := json.Marshal(map[string]string{"url": srv.URL})
		if res, err := fetch.Call(context.Background(), input, nil); err != nil || res.IsError {
			t.Fatalf("fetch %d failed: %v %+v", i, err, res)
		}
		ua := <-seen
		if i == 0 {
			first = ua
			continue
		}
		if ua != first {
			t.Fatalf("request %d sent %q, first request sent %q; rotating UAs matches the ARTEX web-scan diversity signature", i, ua, first)
		}
	}
}
