//go:build unix

package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// GD-15 residual: a parent-directory symlink swapped in after resolvePathE's
// check must not redirect the final open outside the sandbox root. Linux
// enforces this in-kernel with openat2(RESOLVE_BENEATH) anchored at the root
// fd (files_openat2_linux.go); darwin enforces it with an fd-walk from the
// root fd (openat(O_NOFOLLOW) per component + containment-checked symlink
// resolution, files_nofollow_unix.go). The swap-refusal subtests run on
// linux and darwin; other unix keeps the final-component-only behaviour.

func runRooted(t *testing.T, tl CoreTool, root string, in any) Result {
	t.Helper()
	raw, _ := json.Marshal(in)
	tc := &ToolContext{WorkingDir: root, Env: SandboxEnv(20001, 20001, root, root, root)}
	res, err := tl.Call(context.Background(), raw, tc)
	if err != nil {
		t.Fatalf("%s: %v", tl.Name(), err)
	}
	return res
}

// A parent symlink planted before the call is refused at the tool level by
// resolvePathE/pathWithin on every unix platform; the linux openat2 layer
// below covers the harder swap-after-check window.
func TestParentSymlinkEscapePreplantedRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "victim.txt"), []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(root, "sub"))

	res := runRooted(t, NewRead(), root, map[string]any{"file_path": "sub/secret.txt"})
	if !res.IsError || strings.Contains(res.Flatten(), "SECRET-OUTSIDE") {
		t.Fatalf("Read through escaping parent symlink = %q, want refusal without the secret", res.Flatten())
	}
	res = runRooted(t, NewWrite(), root, map[string]any{"file_path": "sub/victim.txt", "content": "PWNED"})
	if !res.IsError {
		t.Fatalf("Write through escaping parent symlink succeeded: %q", res.Flatten())
	}
	res = runRooted(t, NewEdit(), root, map[string]any{
		"file_path": "sub/victim.txt", "old_string": "original", "new_string": "PWNED",
	})
	if !res.IsError {
		t.Fatalf("Edit through escaping parent symlink succeeded: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "victim.txt")); string(b) != "original" {
		t.Fatalf("outside victim modified: %q", b)
	}
}

// A symlinked subdir that resolves INSIDE the root is legitimate and must keep
// working for read, write, and edit (also under linux RESOLVE_BENEATH).
func TestParentSymlinkInRootStillWorks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "linkdir"))

	res := runRooted(t, NewRead(), root, map[string]any{"file_path": "linkdir/file.txt"})
	if res.IsError || !strings.Contains(res.Flatten(), "hello world") {
		t.Fatalf("Read via in-root symlinked dir: %q", res.Flatten())
	}
	res = runRooted(t, NewWrite(), root, map[string]any{"file_path": "linkdir/new.txt", "content": "fresh"})
	if res.IsError {
		t.Fatalf("Write via in-root symlinked dir: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real", "new.txt")); string(b) != "fresh" {
		t.Fatalf("in-root target content: %q", b)
	}
	res = runRooted(t, NewEdit(), root, map[string]any{
		"file_path": "linkdir/file.txt", "old_string": "world", "new_string": "gophers",
	})
	if res.IsError {
		t.Fatalf("Edit via in-root symlinked dir: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real", "file.txt")); string(b) != "hello gophers\n" {
		t.Fatalf("edited in-root content: %q", b)
	}
}

// skipUnlessRootedFDWalk gates the swap/final-symlink rooted-open tests to
// the platforms whose rooted open is fd-anchored (linux openat2, darwin
// fd-walk).
func skipUnlessRootedFDWalk(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skipf("fd-anchored rooted open only on linux/darwin; %s keeps final-component O_NOFOLLOW (documented residual)", runtime.GOOS)
	}
}

// The post-check swap: the path is approved while sub/ is a real directory,
// then sub/ is replaced by a symlink to outside (absolute target). The
// rooted opens must refuse: linux in-kernel (openat2 RESOLVE_BENEATH),
// darwin at the fd-walk's per-component symlink containment check.
func TestRootedOpenParentSwapRefused(t *testing.T) {
	skipUnlessRootedFDWalk(t)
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

	// Sanity: rooted read works before the swap.
	data, err := openReadRooted(path, root)
	if err != nil || string(data) != "inside" {
		t.Fatalf("rooted read before swap: %q, %v", data, err)
	}

	// Swap the parent component after the (simulated) resolvePathE check.
	if err := os.Rename(filepath.Join(root, "sub"), filepath.Join(root, "sub.moved")); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(root, "sub"))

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

	// Restoring the real directory makes the rooted path work again.
	if err := os.Remove(filepath.Join(root, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "sub.moved"), filepath.Join(root, "sub")); err != nil {
		t.Fatal(err)
	}
	if data, err := openReadRooted(path, root); err != nil || string(data) != "inside" {
		t.Fatalf("rooted read after restore: %q, %v", data, err)
	}
}

// Final-component semantics under the rooted open: reads follow a final
// symlink only while it stays beneath the root; writes refuse any final
// symlink (the pre-existing O_NOFOLLOW rule).
func TestRootedOpenFinalSymlinkRules(t *testing.T) {
	skipUnlessRootedFDWalk(t)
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

	if data, err := openReadRooted(filepath.Join(root, "inlink.txt"), root); err != nil || string(data) != "real" {
		t.Fatalf("rooted read of in-root final symlink: %q, %v", data, err)
	}
	if data, err := openReadRooted(filepath.Join(root, "outlink.txt"), root); err == nil {
		t.Fatalf("rooted read of escaping final symlink: %q", data)
	}
	if err := writeFileNoFollowRooted(filepath.Join(root, "inlink.txt"), []byte("PWNED"), 0o600, root); err == nil {
		t.Fatal("rooted write through final symlink must be refused")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real.txt")); string(b) != "real" {
		t.Fatalf("in-root final-symlink target modified: %q", b)
	}
}

// Regular files through the rooted opens, with a sandbox root attached to the
// tool context: create (with parent creation), truncate-overwrite, edit, read.
func TestRootedOpenRegularFilesUnchanged(t *testing.T) {
	root := t.TempDir()

	res := runRooted(t, NewWrite(), root, map[string]any{"file_path": "sub/deep/new.txt", "content": "hello\nworld\n"})
	if res.IsError {
		t.Fatalf("rooted create: %q", res.Flatten())
	}
	res = runRooted(t, NewWrite(), root, map[string]any{"file_path": "sub/deep/new.txt", "content": "x"})
	if res.IsError {
		t.Fatalf("rooted overwrite: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub/deep/new.txt")); string(b) != "x" {
		t.Fatalf("rooted overwrite content (must truncate): %q", b)
	}
	res = runRooted(t, NewRead(), root, map[string]any{"file_path": "sub/deep/new.txt"})
	if res.IsError || !strings.Contains(res.Flatten(), "x") {
		t.Fatalf("rooted read: %q", res.Flatten())
	}
	res = runRooted(t, NewEdit(), root, map[string]any{
		"file_path": "sub/deep/new.txt", "old_string": "x", "new_string": "yz",
	})
	if res.IsError {
		t.Fatalf("rooted edit: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub/deep/new.txt")); string(b) != "yz" {
		t.Fatalf("rooted edit content: %q", b)
	}

	// Direct rooted API on a pre-existing parent dir.
	p := filepath.Join(root, "sub/deep/direct.txt")
	if err := writeFileNoFollowRooted(p, []byte("direct"), 0o600, root); err != nil {
		t.Fatalf("direct rooted write: %v", err)
	}
	if data, err := openReadRooted(p, root); err != nil || string(data) != "direct" {
		t.Fatalf("direct rooted read: %q, %v", data, err)
	}
}

// Post-check swap to a RELATIVE symlink escaping the root (sub -> ../<outside>):
// the fd-walk resolves the relative target against the current directory and
// must refuse (linux resolves it in-kernel under RESOLVE_BENEATH).
func TestRootedOpenParentSwapRelativeEscapeRefused(t *testing.T) {
	skipUnlessRootedFDWalk(t)
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(root, outside)
	if err != nil || strings.Contains(rel, ".."+string(filepath.Separator)) && filepath.Dir(rel) != ".." {
		// Rel between sibling temp dirs is ../<base>; anything else means
		// this setup cannot form the relative escape — skip rather than fib.
		t.Skipf("cannot form relative escape from root to outside: %q", rel)
	}
	path := filepath.Join(root, "sub", "file.txt")
	if err := os.Rename(filepath.Join(root, "sub"), filepath.Join(root, "sub.moved")); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, rel, filepath.Join(root, "sub"))

	if data, err := openReadRooted(path, root); err == nil {
		t.Fatalf("rooted read after relative parent swap escaped: %q", data)
	}
	if err := writeFileNoFollowRooted(path, []byte("PWNED"), 0o600, root); err == nil {
		t.Fatal("rooted write after relative parent swap escaped")
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "file.txt")); string(b) != "SECRET-OUTSIDE" {
		t.Fatalf("outside file modified: %q", b)
	}
}

// An ABSOLUTE symlink dir pointing back inside the root is legitimate:
// rooted read and write through it land on the in-root target.
func TestRootedOpenAbsoluteInRootSymlinkDirWorks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "abslink"))

	if data, err := openReadRooted(filepath.Join(root, "abslink", "file.txt"), root); err != nil || string(data) != "hello world\n" {
		t.Fatalf("rooted read via absolute in-root symlink dir: %q, %v", data, err)
	}
	if err := writeFileNoFollowRooted(filepath.Join(root, "abslink", "new.txt"), []byte("fresh"), 0o600, root); err != nil {
		t.Fatalf("rooted write via absolute in-root symlink dir: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real", "new.txt")); string(b) != "fresh" {
		t.Fatalf("in-root target content via absolute symlink dir: %q", b)
	}
}

// Post-check swap to an ABSOLUTE symlink dir pointing back INSIDE the root:
// the fd-walk's symlink resolution must accept it read+write (containment is
// judged on the resolved target, not on symlink-ness).
func TestRootedOpenParentSwapToAbsoluteInRootWorks(t *testing.T) {
	skipUnlessRootedFDWalk(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "real"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "real", "file.txt"), []byte("inside"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Swap sub/ for an absolute symlink to real/ AFTER the check.
	if err := os.Rename(filepath.Join(root, "sub"), filepath.Join(root, "sub.moved")); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(root, "real"), filepath.Join(root, "sub"))

	if data, err := openReadRooted(filepath.Join(root, "sub", "file.txt"), root); err != nil || string(data) != "inside" {
		t.Fatalf("rooted read after swap to absolute in-root symlink: %q, %v", data, err)
	}
	if err := writeFileNoFollowRooted(filepath.Join(root, "sub", "new.txt"), []byte("via-swap"), 0o600, root); err != nil {
		t.Fatalf("rooted write after swap to absolute in-root symlink: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "real", "new.txt")); string(b) != "via-swap" {
		t.Fatalf("content after swap-to-in-root write: %q", b)
	}
}

// A pre-planted ABSOLUTE symlink dir escaping the root must be refused by
// the rooted opens directly (not only at the tool layer).
func TestRootedOpenEscapingAbsoluteSymlinkRefused(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "file.txt"), []byte("SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(root, "sub"))
	path := filepath.Join(root, "sub", "file.txt")

	if data, err := openReadRooted(path, root); err == nil {
		t.Fatalf("rooted read through escaping absolute symlink leaked: %q", data)
	}
	if err := writeFileNoFollowRooted(path, []byte("PWNED"), 0o600, root); err == nil {
		t.Fatal("rooted write through escaping absolute symlink succeeded")
	}
	f, err := openFileNoFollowRooted(path, os.O_RDWR, 0o644, root)
	if err == nil {
		f.Close()
		t.Fatal("rooted edit-open through escaping absolute symlink succeeded")
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "file.txt")); string(b) != "SECRET-OUTSIDE" {
		t.Fatalf("outside file modified: %q", b)
	}
}

func TestRelBeneathRoot(t *testing.T) {
	root := t.TempDir()
	rel, err := relBeneathRoot(root, filepath.Join(root, "a", "b.txt"))
	if err != nil || rel != filepath.Join("a", "b.txt") {
		t.Fatalf("relBeneathRoot inside = %q, %v", rel, err)
	}
	if _, err := relBeneathRoot(root, filepath.Join(t.TempDir(), "outside.txt")); err == nil {
		t.Fatal("relBeneathRoot must refuse a path outside the root")
	}
	if _, err := relBeneathRoot(root, filepath.Join(root, "..", "outside.txt")); err == nil {
		t.Fatal("relBeneathRoot must refuse a .. escape")
	}
}
