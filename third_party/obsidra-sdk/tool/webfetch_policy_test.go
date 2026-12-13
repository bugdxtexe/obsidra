package tool

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
)

// TestWebFetchURLPolicyRefusesBeforeFetching: the host app installs an egress
// policy (obsidra/netguard) so an internal address is refused before a request is
// made, and the model gets a readable tool error.
func TestWebFetchURLPolicyRefusesBeforeFetching(t *testing.T) {
	called := false
	fetch := NewWebFetch(WebFetchConfig{URLPolicy: func(raw string) error {
		called = true
		if strings.Contains(raw, "169.254.169.254") {
			return errPolicyRefused
		}
		return nil
	}})
	res, err := fetch.Call(context.Background(), json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`), nil)
	if err != nil {
		t.Fatalf("transport error: %v", err)
	}
	if !called {
		t.Fatal("the policy was not consulted")
	}
	if !res.IsError {
		t.Fatalf("egress policy refusal was not an error result: %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "169.254.169.254") {
		t.Fatalf("refusal does not name the target: %s", res.Content[0].Text)
	}
}

type policyError struct{}

func (policyError) Error() string { return "refusing to reach 169.254.169.254: link-local address" }

// TestBlockedFetchIPManagementForms keeps the dialer mirror in sync with
// netguard.BlockedIP: Tailscale space and NAT64/6to4 spellings of blocked
// IPv4 addresses (incl. 100.100.100.200 metadata) are refused, while a
// NAT64 spelling of a public address stays allowed.
func TestBlockedFetchIPManagementForms(t *testing.T) {
	blocked := []string{
		"100.64.0.42", "100.100.100.200",
		"fd7a:115c:a1e0::42",
		"64:ff9b::6464:64c8", "64:ff9b::7f00:1",
		"2002:6464:64c8::1", "2002:7f00:1::1",
	}
	for _, host := range blocked {
		ip := net.ParseIP(host)
		if ip == nil {
			t.Fatalf("test vector %q does not parse", host)
		}
		if reason, is := blockedFetchIP(ip); !is {
			t.Errorf("blockedFetchIP(%s) = allowed (%s), want blocked", host, reason)
		}
	}
	for _, host := range []string{"64:ff9b::808:808", "2002:808:808::1", "100.128.0.0"} {
		if reason, is := blockedFetchIP(net.ParseIP(host)); is {
			t.Errorf("blockedFetchIP(%s) = blocked (%s), want allowed", host, reason)
		}
	}
}

var errPolicyRefused = policyError{}
