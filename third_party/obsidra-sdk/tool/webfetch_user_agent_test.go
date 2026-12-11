package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

const testCommonChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func TestWebFetchDefaultUserAgent(t *testing.T) {
	unsetAssessmentUserAgent(t)

	got := captureWebFetchUserAgent(t, WebFetchConfig{})
	assertCommonWebFetchUserAgent(t, got)
}

func TestWebFetchDirectRetryDefaultUserAgent(t *testing.T) {
	// GD-17: there is no direct retry — a dead proxy is an error, and the
	// target must never see a request.
	unsetAssessmentUserAgent(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("target contacted despite dead proxy (direct retry?): %s", r.URL)
	}))
	defer srv.Close()
	raw, _ := json.Marshal(map[string]any{"url": srv.URL})
	res, err := NewWebFetch(WebFetchConfig{Proxy: "http://127.0.0.1:1"}).Call(context.Background(), raw, &ToolContext{})
	if err != nil {
		t.Fatalf("webfetch: %v", err)
	}
	if !res.IsError {
		t.Fatalf("dead proxy must error without direct retry, got %q", res.Flatten())
	}
}

func TestWebFetchEnvironmentUserAgent(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	got := captureWebFetchUserAgent(t, WebFetchConfig{})
	if got != "environment-agent" {
		t.Fatalf("User-Agent = %q, want environment override %q", got, "environment-agent")
	}
}

func TestWebFetchExplicitUserAgent(t *testing.T) {
	t.Setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

	for _, test := range []struct {
		name string
		cfg  WebFetchConfig
	}{
		{name: "initial request", cfg: WebFetchConfig{UserAgent: "  explicit-agent  "}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := captureWebFetchUserAgent(t, test.cfg)
			if got != "explicit-agent" {
				t.Fatalf("User-Agent = %q, want explicit override %q", got, "explicit-agent")
			}
		})
	}
}

func captureWebFetchUserAgent(t *testing.T, cfg WebFetchConfig) string {
	t.Helper()

	userAgents := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userAgents <- r.UserAgent()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	input, err := json.Marshal(map[string]any{"url": srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	result, err := NewWebFetch(cfg).Call(context.Background(), input, &ToolContext{})
	if err != nil {
		t.Fatalf("WebFetch call: %v", err)
	}
	if result.IsError {
		t.Fatalf("WebFetch returned an error: %s", result.Flatten())
	}

	return <-userAgents
}

func assertCommonWebFetchUserAgent(t *testing.T, got string) {
	t.Helper()
	if got == "obsidra-webfetch/1.0" || got == "obsidra-sdk/0.4" {
		t.Fatalf("WebFetch sent legacy identifying User-Agent %q", got)
	}
	if got != testCommonChromeUserAgent {
		t.Fatalf("User-Agent = %q, want common Chrome value %q", got, testCommonChromeUserAgent)
	}
}

func unsetAssessmentUserAgent(t *testing.T) {
	t.Helper()
	value, existed := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT")
	if err := os.Unsetenv("OBSIDRA_HTTP_USER_AGENT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("OBSIDRA_HTTP_USER_AGENT", value)
		} else {
			_ = os.Unsetenv("OBSIDRA_HTTP_USER_AGENT")
		}
	})
}
