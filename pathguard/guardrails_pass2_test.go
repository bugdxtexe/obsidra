package pathguard

import (
	"path/filepath"
	"testing"
)

// GD-13: the egress-gateway credentials dir (~/.obsidra/egress) is in the
// default protected set.
func TestDefaultProtectsEgressDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	g := Default()
	hit, blocked := g.Blocked(filepath.Join(home, ".obsidra", "egress", "upstreams.txt"), "")
	if !blocked {
		t.Fatalf("egress creds path not protected (hit=%q)", hit)
	}
}
