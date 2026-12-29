package server

import (
	"testing"
	"time"
)

func TestTrafficRetentionCutoff(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if got, want := trafficRetentionCutoff(now, 7), now.Add(-7*24*time.Hour).Unix(); got != want {
		t.Fatalf("cutoff = %d, want %d", got, want)
	}
	if got, want := trafficRetentionCutoff(now, 0), now.Unix(); got != want {
		t.Fatalf("zero-day cutoff = %d, want %d", got, want)
	}
}

func TestTrafficRetentionDefaultIsDisabled(t *testing.T) {
	if defaultTrafficRetentionDays != 0 {
		t.Fatalf("defaultTrafficRetentionDays = %d, want 0 (opt-in)", defaultTrafficRetentionDays)
	}
	// nil server / zero days must be a no-op, never a panic or a delete.
	var s *Server
	if n, err := s.pruneTrafficOlderThan(t.Context(), 7); err != nil || n != 0 {
		t.Fatalf("nil server prune = %d, %v", n, err)
	}
}
