package db

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestBrowserLeaseEndpointValueScanRejectsCredentials: the endpoint guard
// must inspect string VALUES, not only key names. A bearer token smuggled as
// `ws://host/devtools?token=...` or as a "Bearer ..." value passed the old
// key-name-only guard and landed in the lease row (DB-17). The rejected
// value itself must never appear in the error.
func TestBrowserLeaseEndpointValueScanRejectsCredentials(t *testing.T) {
	const canary = "CANARY-value-9f27b1"
	rejected := []map[string]any{
		{"url": "ws://127.0.0.1:9222/devtools/browser?token=" + canary},
		{"ws_url": "ws://127.0.0.1:9222/devtools?access_token=" + canary},
		{"endpoint": "Bearer " + canary},
		{"headers": map[string]any{"x": "Authorization: Bearer " + canary}},
		{"paths": []any{"/devtools/browser", "/cb?api_key=" + canary}},
		{"redirect": "https://example.invalid/cb#token=" + canary},
		{"password_url": "wss://user:" + canary + "@127.0.0.1:9222/socket"},
	}
	for i, endpoint := range rejected {
		err := browserLeaseEndpointAllowed(endpoint)
		if !errors.Is(err, ErrBrowserLeaseEndpointKey) {
			t.Fatalf("case %d: browserLeaseEndpointAllowed(%v) = %v, want ErrBrowserLeaseEndpointKey", i, endpoint, err)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("case %d: error leaked the rejected value: %v", i, err)
		}
	}
}

// TestBrowserLeaseEndpointValueScanAllowsStructuralValues: ordinary endpoint
// metadata (hosts, ports, paths, transports) must keep passing, including
// values that merely contain a credential-shaped word without carrying one.
func TestBrowserLeaseEndpointValueScanAllowsStructuralValues(t *testing.T) {
	allowed := []map[string]any{
		{"cdp_port": 9222, "ws_path": "/devtools/browser", "transport": map[string]any{"host": "127.0.0.1", "tls": false}},
		{"url": "ws://127.0.0.1:9222/devtools/browser"},
		{"url": "wss://browser.internal:9223/socket?session=abc"},
		{"note": "tokenizer retries handled by supervisor"},
		{"paths": []any{"/devtools/page", "/devtools/browser"}},
	}
	for i, endpoint := range allowed {
		if err := browserLeaseEndpointAllowed(endpoint); err != nil {
			t.Fatalf("case %d: browserLeaseEndpointAllowed(%v) = %v, want nil", i, endpoint, err)
		}
	}
}

// TestBrowserLeaseAcquireRejectsTokenInEndpointValue: the value scan is wired
// into Acquire, so a token-bearing endpoint never reaches the row.
func TestBrowserLeaseAcquireRejectsTokenInEndpointValue(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease endpoint value")
	expiry := time.Now().UTC().Add(time.Hour)
	_, err := store.Acquire(BrowserLease{
		TaskID:       task.ID,
		Engine:       "obscura-cdp",
		ProfilePath:  "data/protected/profiles/value-scan",
		Owner:        "supervisor-1",
		ExpiresAt:    &expiry,
		ArtifactRoot: "data/protected/tasks/x/browser/value-scan",
		Endpoint:     map[string]any{"url": "ws://127.0.0.1:9222/devtools?token=CANARY-value-9f27b1"},
	})
	if !errors.Is(err, ErrBrowserLeaseEndpointKey) {
		t.Fatalf("Acquire with token in endpoint value = %v, want ErrBrowserLeaseEndpointKey", err)
	}
	if err != nil && strings.Contains(err.Error(), "CANARY-value-9f27b1") {
		t.Fatalf("error leaked the endpoint value: %v", err)
	}
}
