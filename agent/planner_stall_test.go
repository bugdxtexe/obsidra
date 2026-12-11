package agent

import "testing"

// The planner hard floor is a prompt invariant; the post-round check surfaces
// a silent stall (empty frontier + open goals + no intent created) as an
// activity/log instead of ending the round quietly (AG-15).
func TestPlannerStallNote(t *testing.T) {
	if note := plannerStallNote(false, true, 0, false); note == "" {
		t.Fatal("empty frontier + open goals + no intent created must surface a stall")
	}
	cases := []struct {
		name                          string
		hasActive, goalsOpen, goalMet bool
		intentsCreated                int
		wantStall                     bool
	}{
		{"active work exists", true, true, false, 0, false},
		{"goals all met", false, false, false, 0, false},
		{"goal met this round", false, true, true, 0, false},
		{"intent created", false, true, false, 2, false},
	}
	for _, tc := range cases {
		note := plannerStallNote(tc.hasActive, tc.goalsOpen, tc.intentsCreated, tc.goalMet)
		if (note != "") != tc.wantStall {
			t.Errorf("%s: stall=%v (%q)", tc.name, note != "", note)
		}
	}
}
