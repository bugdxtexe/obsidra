//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOwnershipDiffersOnlyWhenValuesChange pins the startup fast path: the
// hardening walk must skip chown/chmod for files that already carry the target
// uid/gid/mode, and must catch every kind of drift.
func TestOwnershipDiffersOnlyWhenValuesChange(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if ownershipDiffers(fi, uid, gid, 0o600) {
		t.Fatal("a file already at its target ownership must not be rewritten")
	}
	if !ownershipDiffers(fi, uid, gid, 0o640) {
		t.Fatal("a mode change must be detected")
	}
	if !ownershipDiffers(fi, uid+1, gid, 0o600) {
		t.Fatal("a uid change must be detected")
	}
	if !ownershipDiffers(fi, uid, gid+1, 0o600) {
		t.Fatal("a gid change must be detected")
	}
}

// TestDirAlreadyOwnedFastPath: steady-state startup must skip the recursive
// walk when a task/session root already carries the target ownership/mode;
// a root-owned 0755 legacy tree or a wrong uid/mode must still be walked.
func TestDirAlreadyOwnedFastPath(t *testing.T) {
	dir := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !dirAlreadyOwned(dir, uid, gid, 0o700) {
		t.Fatal("correctly owned directory must take the fast path")
	}
	if dirAlreadyOwned(dir, uid, gid, 0o755) {
		t.Fatal("wrong mode must not take the fast path")
	}
	if dirAlreadyOwned(dir, uid+1, gid, 0o700) {
		t.Fatal("wrong uid must not take the fast path")
	}
	if dirAlreadyOwned(filepath.Join(dir, "missing"), uid, gid, 0o700) {
		t.Fatal("missing directory must not take the fast path")
	}
}
