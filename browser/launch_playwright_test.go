package browser

import (
	"strconv"
	"testing"

	"obsidra/db"
)

func playwrightPlanPort(t *testing.T, planner *PlaywrightMCPLaunchPlanner, leaseID int64) (int, []string) {
	t.Helper()
	spec := planner.LaunchPlan(SessionConfig{Lease: db.BrowserLease{ID: leaseID}})
	return spec.Port, spec.Args
}

func argAfter(args []string, flag string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

// Lease IDs a thousand apart previously collided on the same derived port
// (lease.ID % 1000), and a custom configured port was shared by every lease.
func TestPlaywrightLaunchPlanAllocatesDistinctPerLeasePorts(t *testing.T) {
	leaseIDs := []int64{880001, 881001, 880002, 881002}
	for _, id := range leaseIDs {
		releasePlaywrightPort(id)
		t.Cleanup(func() { releasePlaywrightPort(id) })
	}

	defaultPlanner, err := NewPlaywrightMCPLaunchPlanner(PlaywrightMCPConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]int64{}
	for _, id := range leaseIDs[:2] {
		port, args := playwrightPlanPort(t, defaultPlanner, id)
		if port < 1 || port > 65535 {
			t.Fatalf("lease %d allocated invalid port %d", id, port)
		}
		if got := argAfter(args, "--port"); got != strconv.Itoa(port) {
			t.Fatalf("lease %d args --port = %q, want %d", id, got, port)
		}
		if other, collision := seen[port]; collision {
			t.Fatalf("leases %d and %d collided on port %d", other, id, port)
		}
		seen[port] = id
	}
	// A restart reuses the same LaunchSpec, so planning the same lease again
	// must return its already-allocated port rather than another one.
	again, _ := playwrightPlanPort(t, defaultPlanner, leaseIDs[0])
	if first := seen[again]; first != leaseIDs[0] {
		t.Fatalf("re-planning lease %d returned port %d owned by lease %d", leaseIDs[0], again, first)
	}

	customPlanner, err := NewPlaywrightMCPLaunchPlanner(PlaywrightMCPConfig{Port: 19001})
	if err != nil {
		t.Fatal(err)
	}
	customSeen := map[int]int64{}
	for _, id := range leaseIDs[2:] {
		port, _ := playwrightPlanPort(t, customPlanner, id)
		if port < 1 || port > 65535 {
			t.Fatalf("lease %d allocated invalid custom port %d", id, port)
		}
		if other, collision := customSeen[port]; collision {
			t.Fatalf("leases %d and %d collided on custom port %d", other, id, port)
		}
		customSeen[port] = id
	}
}
