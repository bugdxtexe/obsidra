package intercept

import "testing"

// GD-8: host file/search tools are in the mandatory intercept floor.
func TestMandatoryFloorIncludesHostTools(t *testing.T) {
	i := New(nil)
	for _, tool := range []string{"Read", "Grep", "LS", "Glob", "Bash", "Write"} {
		if !i.IsToolEnabled(tool) {
			t.Errorf("%s must be intercept-enabled by the mandatory floor", tool)
		}
	}
}

// GD-24: resolvedPathForm expands ~/ , $HOME/$VAR, and <path forms.
func TestResolvedPathFormExpansions(t *testing.T) {
	t.Setenv("HOME", "/home/tester")
	t.Setenv("OBSIDRA_TEST_XHOME", "/var/xhome")
	cases := []struct{ name, in, workDir, want string }{
		{"tilde", "cat ~/jwt.key", "/app/tasks", "cat /home/tester/jwt.key"},
		{"tilde no workdir", "cat ~/jwt.key", "", "cat /home/tester/jwt.key"},
		{"dollar var", "cat $OBSIDRA_TEST_XHOME/jwt.key", "/app", "cat /var/xhome/jwt.key"},
		{"dollar home", "cat $HOME/jwt.key", "/app", "cat /home/tester/jwt.key"},
		{"angle form", "cat <~/jwt.key", "/app", "cat </home/tester/jwt.key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolvedPathForm(tc.in, tc.workDir); got != tc.want {
				t.Fatalf("resolvedPathForm(%q,%q) = %q, want %q", tc.in, tc.workDir, got, tc.want)
			}
		})
	}
}
