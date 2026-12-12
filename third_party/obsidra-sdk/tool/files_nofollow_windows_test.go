//go:build windows

package tool

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// GD-15 pass-6 (windows): the rooted open walks components with
// CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS)
// (files_nofollow_windows.go). Reparse (symlink/junction) components are
// resolved via GetFinalPathNameByHandleW and confined to the root's final
// path; writes refuse a reparse final component, reads resolve it only
// while it stays inside. These tests run on the windows CI runner (see the
// traffic-windows job in .github/workflows/ci.yml); symlink creation may
// be unavailable on locked-down runners, in which case winMustSymlink
// skips rather than failing spuriously.

func winMustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
}

func TestRootedOpenWindowsRegularFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "sub", "new.txt")
	if err := writeFileNoFollowRooted(p, []byte("hello"), 0o600, root); err != nil {
		t.Fatalf("rooted write create: %v", err)
	}
	if data, err := openReadRooted(p, root); err != nil || string(data) != "hello" {
		t.Fatalf("rooted read: %q, %v", data, err)
	}
	// Truncate-overwrite through the rooted open.
	if err := writeFileNoFollowRooted(p, []byte("x"), 0o600, root); err != nil {
		t.Fatalf("rooted overwrite: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "x" {
		t.Fatalf("rooted overwrite content (must truncate): %q", b)
	}
	// Edit-style RDWR open through the rooted path.
	f, err := openFileNoFollowRooted(p, os.O_RDWR, 0o644, root)
	if err != nil {
		t.Fatalf("rooted RDWR open: %v", err)
	}
	f.Close()
}

func TestRootedOpenWindowsParentSwapRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "file.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "sub", "file.txt")
	if data, err := openReadRooted(path, root); err != nil || string(data) != "inside" {
		t.Fatalf("rooted read before swap: %q, %v", data, err)
	}

	// Swap the parent component for a symlink to outside after the check.
	if err := os.Rename(filepath.Join(root, "sub"), filepath.Join(root, "sub.moved")); err != nil {
		t.Fatal(err)
	}
	winMustSymlink(t, outside, filepath.Join(root, "sub"))

	if data, err := openReadRooted(path, root); err == nil {
		t.Fatalf("rooted read after parent swap escaped: %q", data)
	}
	if err := writeFileNoFollowRooted(path, []byte("PWNED"), 0o600, root); err == nil {
		t.Fatal("rooted write after parent swap escaped")
	}
	f, err := openFileNoFollowRooted(path, os.O_RDWR, 0o644, root)
	if err == nil {
		f.Close()
		t.Fatal("rooted edit-open after parent swap escaped")
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "file.txt")); string(b) != "SECRET-OUTSIDE" {
		t.Fatalf("outside file modified: %q", b)
	}
}

// Direct walk seam (the windows analogue of the unix direct fd-walk tests):
// bypassing relBeneathRoot's lexical refusal, openRelWinWalk itself must
// resolve+confine a reparse component — refusing one whose final path
// escapes the root, resolving one that stays inside — and cap symlink loops.
func TestRootedWinWalkRefusesEscapingComponent(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	winMustSymlink(t, outside, filepath.Join(root, "sub"))

	rootFinal, err := winRootFinalPath(root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = openRelWinWalk(root, rootFinal, filepath.Join("sub", "file.txt"), os.O_RDONLY, 0o644, false, filepath.Join(root, "sub", "file.txt"))
	if err == nil {
		t.Fatal("win walk followed escaping reparse component")
	}
	if !errors.Is(err, errSymlinkEscapesRoot) {
		t.Fatalf("win walk escaping component err=%v, want errSymlinkEscapesRoot", err)
	}
}

func TestRootedWinWalkResolvesInRootComponent(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winMustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "linkdir"))

	rootFinal, err := winRootFinalPath(root)
	if err != nil {
		t.Fatal(err)
	}
	f, err := openRelWinWalk(root, rootFinal, filepath.Join("linkdir", "file.txt"), os.O_RDONLY, 0o644, false, filepath.Join(root, "linkdir", "file.txt"))
	if err != nil {
		t.Fatalf("win walk via in-root reparse dir: %v", err)
	}
	buf := make([]byte, 64)
	n, err := f.Read(buf)
	f.Close()
	if err != nil || string(buf[:n]) != "hello world\n" {
		t.Fatalf("win walk in-root content: %q, %v", buf[:n], err)
	}
}

func TestRootedOpenWindowsFinalSymlinkRules(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.txt"), []byte("real"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "file.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	winMustSymlink(t, filepath.Join(root, "real.txt"), filepath.Join(root, "inlink.txt"))
	winMustSymlink(t, outsideFile, filepath.Join(root, "outlink.txt"))

	if data, err := openReadRooted(filepath.Join(root, "inlink.txt"), root); err != nil || string(data) != "real" {
		t.Fatalf("rooted read of in-root final symlink: %q, %v", data, err)
	}
	if data, err := openReadRooted(filepath.Join(root, "outlink.txt"), root); err == nil {
		t.Fatalf("rooted read of escaping final symlink leaked: %q", data)
	}
	if err := writeFileNoFollowRooted(filepath.Join(root, "inlink.txt"), []byte("PWNED"), 0o600, root); err == nil {
		t.Fatal("rooted write through final symlink must be refused")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real.txt")); string(b) != "real" {
		t.Fatalf("in-root final-symlink target modified: %q", b)
	}
}

func TestRootedOpenWindowsInRootSymlinkedDirWorks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winMustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "linkdir"))

	if data, err := openReadRooted(filepath.Join(root, "linkdir", "file.txt"), root); err != nil || string(data) != "hello world\n" {
		t.Fatalf("rooted read via in-root symlinked dir: %q, %v", data, err)
	}
	if err := writeFileNoFollowRooted(filepath.Join(root, "linkdir", "new.txt"), []byte("fresh"), 0o600, root); err != nil {
		t.Fatalf("rooted write via in-root symlinked dir: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real", "new.txt")); string(b) != "fresh" {
		t.Fatalf("in-root target content via symlinked dir: %q", b)
	}
}

func TestRootedWinWalkSymlinkLoopFailsClosed(t *testing.T) {
	root := t.TempDir()
	winMustSymlink(t, "b", filepath.Join(root, "a"))
	winMustSymlink(t, "a", filepath.Join(root, "b"))

	rootFinal, err := winRootFinalPath(root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = openRelWinWalk(root, rootFinal, filepath.Join("a", "file.txt"), os.O_RDONLY, 0o644, false, filepath.Join(root, "a", "file.txt"))
	if err == nil || !strings.Contains(err.Error(), "too many symlinks") {
		t.Fatalf("win walk symlink loop: err=%v, want capped too-many-symlinks refusal", err)
	}
}
