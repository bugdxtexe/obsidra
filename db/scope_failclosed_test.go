package db

import (
	"errors"
	"testing"
)

// TestTaskAllowsHostEmptyHostDenied: an empty host can never be inside scope.
// Returning true for "" let callers that failed to extract a hostname proceed
// as if the host had been authorized (DB-1). This needs no database: the
// empty-host decision happens before any query.
func TestTaskAllowsHostEmptyHostDenied(t *testing.T) {
	as := &AssetStore{}
	for _, host := range []string{"", "   ", "."} {
		if allowed, err := as.TaskAllowsHost(1, host); err != nil || allowed {
			t.Fatalf("TaskAllowsHost(1, %q) = (%v, %v), want (false, nil)", host, allowed, err)
		}
		if allowed, err := as.TaskAllowsHostAuthorized(1, host); err != nil || allowed {
			t.Fatalf("TaskAllowsHostAuthorized(1, %q) = (%v, %v), want (false, nil)", host, allowed, err)
		}
	}
}

// TestScopeDecisionAllowsFailsClosedOnError: every scope gate in db/ must
// treat a failed scope lookup as a denial. The previous shape
// `err == nil && !allowed` proceeded whenever the lookup errored (DB-1).
func TestScopeDecisionAllowsFailsClosedOnError(t *testing.T) {
	lookupErr := errors.New("scope store unavailable")
	cases := []struct {
		name    string
		allowed bool
		err     error
		want    bool
	}{
		{"allowed without error", true, nil, true},
		{"denied without error", false, nil, false},
		{"allowed flag with error", true, lookupErr, false},
		{"denied with error", false, lookupErr, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scopeDecisionAllows(tc.allowed, tc.err); got != tc.want {
				t.Fatalf("scopeDecisionAllows(%v, %v) = %v, want %v", tc.allowed, tc.err, got, tc.want)
			}
		})
	}
}

// TestTaskAllowsHostNoTaskContextKeepsPermissiveSemantics: taskID <= 0 means
// "no task scope context" (global flows with no task). That permissive
// sentinel is deliberate product semantics, kept and documented here so the
// empty-host denial above is not confused with it: no task is not a failed
// scope check, it is the absence of one to check against.
func TestTaskAllowsHostNoTaskContextKeepsPermissiveSemantics(t *testing.T) {
	as := &AssetStore{}
	if allowed, err := as.TaskAllowsHost(0, "anything.example"); err != nil || !allowed {
		t.Fatalf("TaskAllowsHost(0, host) = (%v, %v), want (true, nil)", allowed, err)
	}
	if allowed, err := as.TaskAllowsHostAuthorized(-1, "anything.example"); err != nil || !allowed {
		t.Fatalf("TaskAllowsHostAuthorized(-1, host) = (%v, %v), want (true, nil)", allowed, err)
	}
}
