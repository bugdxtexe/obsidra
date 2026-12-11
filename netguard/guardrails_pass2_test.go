package netguard

import (
	"context"
	"net"
	"testing"
	"time"
)

// GD-12: trailing-dot forms normalize before the localhost/IP checks.
func TestBlockedHostTrailingDot(t *testing.T) {
	for _, h := range []string{"127.0.0.1.", "localhost.", "LOCALHOST.", "[::1]."} {
		if _, blocked := BlockedHost(h); !blocked {
			t.Errorf("BlockedHost(%q) not blocked", h)
		}
	}
	if _, blocked := BlockedHost("example.com."); blocked {
		t.Error("BlockedHost(example.com.) must not block")
	}
}

// GD-11: the validating DialContext refuses blocked post-resolution IPs and
// fails closed on resolution errors.
func TestValidatingDialContextBlocks(t *testing.T) {
	dial := ValidatingDialContext(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, addr := range []string{"127.0.0.1:80", "localhost:80", "[::1]:80", "nonexistent.invalid:80"} {
		conn, err := dial(ctx, "tcp", addr)
		if err == nil {
			conn.Close()
			t.Errorf("dial %s must be refused", addr)
		}
	}
}

var _ net.Dialer
