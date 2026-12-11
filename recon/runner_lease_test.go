package recon

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TR-3 (runner side): when lease renewal fails, the run context must be
// cancelled so the source stops committing over the new lease owner instead
// of finishing over it.
func TestLeaseWatchCancelsContextOnRenewalFailure(t *testing.T) {
	r := &Runner{lease: 30 * time.Millisecond, owner: "test-owner"}
	r.renewLeaseFn = func(id int64, owner string, lease time.Duration) error {
		return errors.New("lease no longer held")
	}
	ctx, cancel, lost := r.watchLease(context.Background(), 42)
	defer cancel()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("run context was not cancelled after lease renewal failure")
	}
	if !lost.Load() {
		t.Fatal("lease-lost flag not set after renewal failure")
	}
}

func TestLeaseWatchKeepsContextWhileRenewalSucceeds(t *testing.T) {
	r := &Runner{lease: 30 * time.Millisecond, owner: "test-owner"}
	r.renewLeaseFn = func(id int64, owner string, lease time.Duration) error { return nil }
	ctx, cancel, lost := r.watchLease(context.Background(), 42)
	defer cancel()
	select {
	case <-ctx.Done():
		t.Fatal("run context cancelled despite successful renewals")
	case <-time.After(200 * time.Millisecond):
	}
	if lost.Load() {
		t.Fatal("lease-lost flag set despite successful renewals")
	}
}
