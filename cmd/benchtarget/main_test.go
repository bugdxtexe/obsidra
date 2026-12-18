package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestValidateListenAddrRefusesAccidentalExposure(t *testing.T) {
	t.Parallel()
	cases := []struct {
		addr      string
		allow     bool
		wantError bool
	}{
		{addr: "127.0.0.1:18080"},
		{addr: "[::1]:18080"},
		{addr: "localhost:18080"},
		{addr: "0.0.0.0:18080", wantError: true},
		{addr: ":18080", wantError: true},
		{addr: "192.0.2.10:18080", wantError: true},
		{addr: "bench.internal:18080", wantError: true},
		{addr: "0.0.0.0:18080", allow: true},
		{addr: "", wantError: true},
		{addr: "127.0.0.1", wantError: true},
	}
	for _, tc := range cases {
		err := validateListenAddr(tc.addr, tc.allow)
		if tc.wantError && err == nil {
			t.Errorf("validateListenAddr(%q, allow=%v) = nil, want error", tc.addr, tc.allow)
		}
		if !tc.wantError && err != nil {
			t.Errorf("validateListenAddr(%q, allow=%v) = %v, want nil", tc.addr, tc.allow, err)
		}
	}
	if defaultTargetAddr != "127.0.0.1:18080" {
		t.Fatalf("default target address %q is not loopback-only", defaultTargetAddr)
	}
}

func TestRunRefusesNonLoopbackBeforeListening(t *testing.T) {
	t.Parallel()
	err := run(context.Background(), []string{"-addr", "0.0.0.0:0"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "refusing non-loopback") {
		t.Fatalf("run(0.0.0.0:0) = %v, want non-loopback refusal", err)
	}
}

func TestServeTargetServesSeededBenchmarkBugs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveTarget(ctx, ln, io.Discard) }()

	client := &http.Client{Timeout: 2 * time.Second}
	endpoint := "http://" + ln.Addr().String() + "/api/v2/invoices/9001"
	deadline := time.Now().Add(3 * time.Second)
	var resp *http.Response
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, endpoint, nil)
		req.Header.Set("Authorization", "Bearer token-tenant-alpha-peer")
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("target did not become ready: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "INV-ALPHA-9001") {
		cancel()
		t.Fatalf("seeded IDOR probe = %d %s, want the deterministic target response", resp.StatusCode, body)
	}

	// Without credentials the same handler must reject the request.
	resp, err = client.Get(endpoint)
	if err != nil {
		cancel()
		t.Fatalf("unauthenticated probe: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		cancel()
		t.Fatalf("unauthenticated probe status = %d, want 401", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serveTarget shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("serveTarget did not stop after context cancellation")
	}
}
