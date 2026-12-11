package db

import (
	"errors"
	"testing"
	"time"
)

// TestBrowserLeaseSetStatusOwnedRequiresTheOwner: the owner-guarded status
// transition refuses a different owner (and an empty owner) and leaves the
// row untouched; the lease owner can still move it (DB-17).
func TestBrowserLeaseSetStatusOwnedRequiresTheOwner(t *testing.T) {
	d := openBrowserLeaseTestDB(t)
	store := d.BrowserLeases()
	task := browserLeaseFixtureTask(t, d, "browser lease owned status")
	expiry := time.Now().UTC().Add(time.Hour)
	lease, err := store.Acquire(BrowserLease{
		TaskID:       task.ID,
		Engine:       "obscura-cdp",
		ProfilePath:  "data/protected/profiles/owned-status",
		Owner:        "supervisor-1",
		ExpiresAt:    &expiry,
		ArtifactRoot: "data/protected/tasks/x/browser/owned-status",
		Endpoint:     map[string]any{"ws_path": "/devtools/browser"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetStatusOwned(lease.ID, "someone-else", BrowserLeaseStatusDegraded, "hostile transition"); !errors.Is(err, ErrBrowserLeaseOwnerMismatch) {
		t.Fatalf("SetStatusOwned with wrong owner = %v, want ErrBrowserLeaseOwnerMismatch", err)
	}
	if err := store.SetStatusOwned(lease.ID, "  ", BrowserLeaseStatusDegraded, "no owner"); !errors.Is(err, ErrBrowserLeaseInvalid) {
		t.Fatalf("SetStatusOwned with empty owner = %v, want ErrBrowserLeaseInvalid", err)
	}
	if status, _, _ := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusActive {
		t.Fatalf("status after refused transitions = %q, want %q untouched", status, BrowserLeaseStatusActive)
	}
	if err := store.SetStatusOwned(lease.ID, "supervisor-1", BrowserLeaseStatusDegraded, "the CDP connection is unstable"); err != nil {
		t.Fatalf("SetStatusOwned by the owner: %v", err)
	}
	if status, _, detail := browserLeaseStatusRow(t, d, lease.ID); status != BrowserLeaseStatusDegraded || detail != "the CDP connection is unstable" {
		t.Fatalf("status after owned transition = (%q, %q), want degraded with detail", status, detail)
	}
}
