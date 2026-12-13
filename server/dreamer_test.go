package server

import "testing"

func TestDreamerModeFlag(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "on"}, // default on (operator directive 2026-12-13)
		{"off", "off"},
		{"shadow", "shadow"},
		{"SHADOW", "shadow"},
		{" on ", "on"},
		{"ON", "on"},
		{"inject", "on"},   // unknown spellings fall back to the on default
		{"banana", "on"},   // ditto
		{"OFF", "off"},     // explicit off (any case) still disables
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("OBSIDRA_DREAMER", tc.env)
			if got := dreamerMode(); got != tc.want {
				t.Fatalf("OBSIDRA_DREAMER=%q: got %q, want %q", tc.env, got, tc.want)
			}
		})
	}
}
