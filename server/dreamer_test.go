package server

import "testing"

func TestDreamerModeFlag(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "off"},
		{"off", "off"},
		{"shadow", "shadow"},
		{"SHADOW", "shadow"},
		{" on ", "on"},
		{"ON", "on"},
		{"inject", "off"}, // lessons-flag spelling must not turn dreamer on
		{"banana", "off"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("OBSIDRA_DREAMER", tc.env)
			if got := dreamerMode(); got != tc.want {
				t.Fatalf("OBSIDRA_DREAMER=%q: got %q, want %q", tc.env, got, tc.want)
			}
		})
	}
}
