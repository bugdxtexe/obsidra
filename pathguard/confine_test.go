package pathguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveWithinRootConfinement(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	skillDir := filepath.Join(root, "demo")
	for _, d := range []string{root, outside, skillDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inside := filepath.Join(skillDir, "real.md")
	if err := os.WriteFile(inside, []byte("inside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	realInside, err := filepath.EvalSymlinks(inside)
	if err != nil {
		t.Fatal(err)
	}
	realInside = filepath.Clean(realInside)
	outsideFile := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.md", filepath.Join(skillDir, "link-in.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(skillDir, "link-out.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "outside", "secret.md"), filepath.Join(skillDir, "link-rel.md")); err != nil {
		t.Fatal(err)
	}

	// In-root symlink (target inside the skill dir) is permitted.
	cp, err := ResolveWithinRoot(skillDir, "link-in.md", false)
	if err != nil {
		t.Fatalf("in-root symlink refused: %v", err)
	}
	if !cp.Exists || cp.RealPath != realInside {
		t.Fatalf("in-root symlink = %+v, want real path %q", cp, realInside)
	}

	// Escaping symlinks (absolute and relative) are refused.
	for _, name := range []string{"link-out.md", "link-rel.md"} {
		if _, err := ResolveWithinRoot(skillDir, name, false); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("%s: err = %v, want ErrPathEscape", name, err)
		}
	}

	// ".." segments and absolute rel paths are refused.
	for _, rel := range []string{"../outside/secret.md", "/etc/passwd"} {
		if _, err := ResolveWithinRoot(root, rel, false); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("%q: err = %v, want ErrPathEscape", rel, err)
		}
	}

	// A not-yet-existing path confined under root resolves with Exists=false.
	cp, err = ResolveWithinRoot(root, filepath.Join("newdir", "new.md"), false)
	if err != nil {
		t.Fatalf("non-existent confined path refused: %v", err)
	}
	if cp.Exists {
		t.Fatalf("non-existent confined path marked exists: %+v", cp)
	}
	realRoot, err := ResolveRealRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if !WithinRoot(realRoot, cp.RealPath) {
		t.Fatalf("non-existent confined path escaped: %+v", cp)
	}

	// ResolveSkillFile confines the file to its own skill subdirectory, even
	// when the target is still inside the top-level skill root.
	if _, _, err := ResolveSkillFile(root, "demo", "link-out.md"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("ResolveSkillFile escape: err = %v, want ErrPathEscape", err)
	}
	exists, cp, err := ResolveSkillFile(root, "demo", "link-in.md")
	if err != nil || !exists || !cp.Exists || cp.RealPath != realInside {
		t.Fatalf("ResolveSkillFile in-root = exists=%v cp=%+v err=%v", exists, cp, err)
	}
}
