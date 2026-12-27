package uapool

import (
	"strings"
	"testing"
)

// TestPoolIsPlausibleAndUnique: browser user agents used to blend egress traffic
// must be distinct, well formed, and cover more than one browser family.
func TestPoolIsPlausibleAndUnique(t *testing.T) {
	all := All()
	if len(all) < 10 {
		t.Fatalf("pool has %d entries, want at least 10", len(all))
	}
	seen := map[string]bool{}
	families := map[string]bool{}
	for _, ua := range all {
		if seen[ua] {
			t.Fatalf("duplicate user agent %q", ua)
		}
		seen[ua] = true
		if !strings.HasPrefix(ua, "Mozilla/5.0") || strings.Contains(ua, "obsidra") {
			t.Fatalf("implausible agent %q", ua)
		}
		for _, marker := range []string{"Chrome/", "Firefox/", "Safari/"} {
			if strings.Contains(ua, marker) {
				families[marker] = true
			}
		}
	}
	if len(families) < 2 {
		t.Fatalf("pool covers only %v", families)
	}
}

func TestPickReturnsPoolMember(t *testing.T) {
	all := All()
	member := func(ua string) bool {
		for _, candidate := range all {
			if candidate == ua {
				return true
			}
		}
		return false
	}
	for i := 0; i < 20; i++ {
		if ua := Pick(); !member(ua) {
			t.Fatalf("Pick() = %q, not in the pool", ua)
		}
	}
}

func TestPickIsStable(t *testing.T) {
	first := Pick()
	for i := 0; i < 100; i++ {
		if got := Pick(); got != first {
			t.Fatalf("Pick() rotated from %q to %q; target-facing UA rotation matches the ARTEX web-scan diversity signature", first, got)
		}
	}
}
