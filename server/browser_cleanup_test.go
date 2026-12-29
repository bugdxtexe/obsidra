package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// pinBrowserCleanupClock makes idle-cleanup timing deterministic without
// sleeping for the configured grace period, and restores the package vars.
func pinBrowserCleanupClock(t *testing.T) *time.Time {
	t.Helper()
	prevNow, prevIdle := browserCleanupNow, browserIdleTimeout
	t.Cleanup(func() {
		browserCleanupNow, browserIdleTimeout = prevNow, prevIdle
	})
	now := time.Now()
	browserCleanupNow = func() time.Time { return now }
	browserIdleTimeout = 10 * time.Minute
	return &now
}

func browserLeaseDetail(t *testing.T, fixture *browserE2EFixture, leaseID int64) string {
	t.Helper()
	var detail string
	if err := fixture.manager.PG().QueryRow(
		`SELECT COALESCE(last_detail, '') FROM browser_leases WHERE id=$1`, leaseID,
	).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	return detail
}

func TestBrowserCleanupIdleReleasesLeaseAndStopsEngine(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(browserIdleTimeout + time.Second)
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("sweepBrowserCleanup() = %v, want lease %d", cleaned, leaseID)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("idle-cleaned lease status = %q, want released", status)
	}
	if detail := browserLeaseDetail(t, fixture, leaseID); !strings.Contains(detail, "browser inactivity") {
		t.Fatalf("idle-cleaned lease detail = %q, want browser inactivity reason", detail)
	}
	waitProcessGone(t, pid)
	session := fixture.engine.lastSession()
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("idle cleanup did not close the engine session")
	}
}

func TestBrowserCleanupIdleHonorsRecentActivityAndStatusPolling(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	clock := pinBrowserCleanupClock(t)
	leaseID, pid := openLiveEngine(t, fixture)

	*clock = clock.Add(5 * time.Minute)
	if _, text, isErr := fixture.call(t, fmt.Sprintf(
		`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.fixtureURL("/login"),
	)); isErr {
		t.Fatalf("navigate after open = %s", text)
	}

	*clock = clock.Add(browserIdleTimeout - time.Minute)
	if cleaned := fixture.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("recently active lease cleaned early: %v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("recently active lease status = %q, want active", status)
	}

	*clock = clock.Add(2 * time.Minute)
	if _, text, isErr := fixture.call(t, fmt.Sprintf(
		`{"action":"status","lease_id":%d}`, leaseID,
	)); isErr {
		t.Fatalf("status after idle grace = %s", text)
	}
	cleaned := fixture.server.sweepBrowserCleanup()
	if !containsLeaseID(cleaned, leaseID) {
		t.Fatalf("status polling kept the idle lease alive: sweep=%v", cleaned)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("idle-cleaned lease status = %q, want released", status)
	}
	waitProcessGone(t, pid)
}

func containsLeaseID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
