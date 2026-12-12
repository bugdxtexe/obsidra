//go:build unix

package tool

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GD-15 pass-6: the shared fd-walk (files_fdwalk_unix.go) is the linux
// ENOSYS fallback (pre-openat2 kernels) as well as the darwin/BSD rooted
// open. These tests call openRelFDWalk directly with a pre-canonicalised
// rel — bypassing relBeneathRoot's lexical refusal — so they exercise the
// walk-time component judging itself: a symlink component swapped in after
// canonicalisation must be resolved+confined (or refused) by readlinkat
// against the pinned root fd, never followed unchecked by the kernel.

func runFDWalkOnce(t *testing.T, root, rel string, noFollowFinal bool) (string, error) {
	t.Helper()
	rootFile, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer rootFile.Close()
	f, err := openRelFDWalk(int(rootFile.Fd()), realPathLite(root), rel, os.O_RDONLY, 0o644, noFollowFinal, filepath.Join(root, rel), root)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

func TestFDWalkRefusesEscapingSymlinkComponent(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(root, "sub"))

	data, err := runFDWalkOnce(t, root, filepath.Join("sub", "file.txt"), false)
	if err == nil {
		t.Fatalf("fd-walk followed escaping symlink component: %q", data)
	}
	if !errors.Is(err, errSymlinkEscapesRoot) {
		t.Fatalf("fd-walk escaping component err=%v, want errSymlinkEscapesRoot (resolved+confined, not an incidental errno)", err)
	}
}

func TestFDWalkResolvesInRootSymlinkComponent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "linkdir"))

	data, err := runFDWalkOnce(t, root, filepath.Join("linkdir", "file.txt"), false)
	if err != nil || data != "hello world\n" {
		t.Fatalf("fd-walk via in-root symlink dir: %q, %v", data, err)
	}
}

func TestFDWalkFinalSymlinkRules(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.txt"), []byte("real"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "file.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "real.txt"), filepath.Join(root, "inlink.txt"))
	mustSymlink(t, outsideFile, filepath.Join(root, "outlink.txt"))

	if data, err := runFDWalkOnce(t, root, "inlink.txt", false); err != nil || data != "real" {
		t.Fatalf("fd-walk read of in-root final symlink: %q, %v", data, err)
	}
	if data, err := runFDWalkOnce(t, root, "outlink.txt", false); err == nil {
		t.Fatalf("fd-walk read of escaping final symlink leaked: %q", data)
	} else if !errors.Is(err, errSymlinkEscapesRoot) {
		t.Fatalf("fd-walk escaping final symlink err=%v, want errSymlinkEscapesRoot", err)
	}
	if _, err := runFDWalkOnce(t, root, "inlink.txt", true); err == nil {
		t.Fatal("fd-walk write-open (noFollowFinal) of final symlink must be refused")
	}
}

func TestFDWalkSymlinkLoopFailsClosed(t *testing.T) {
	root := t.TempDir()
	mustSymlink(t, "b", filepath.Join(root, "a"))
	mustSymlink(t, "a", filepath.Join(root, "b"))

	_, err := runFDWalkOnce(t, root, filepath.Join("a", "file.txt"), false)
	if err == nil || !strings.Contains(err.Error(), "too many symlinks") {
		t.Fatalf("fd-walk symlink loop: err=%v, want capped too-many-symlinks refusal", err)
	}
}
