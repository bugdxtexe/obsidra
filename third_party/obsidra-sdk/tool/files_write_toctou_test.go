//go:build unix

package tool

import (
	"os"
	"path/filepath"
	"testing"
)

// GD-15 (write side): Write/Edit must refuse a final-component symlink
// instead of following it — including a dangling symlink, which path-based
// WriteFile would happily create through. The symlink cases are unix-only:
// O_NOFOLLOW closes the check-to-open race there; the !unix fallback keeps
// the check-then-open residual documented in files_nofollow_fallback.go.

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
}

func TestWriteRefusesSymlinkFinalComponent(t *testing.T) {
	cases := []struct {
		name string
		// plant sets up dir and reports the victim path whose contents must
		// be unchanged (or, for dangling, still absent).
		plant func(t *testing.T, dir string) (victim string)
	}{
		{
			name: "symlink to file outside work dir",
			plant: func(t *testing.T, dir string) string {
				victim := filepath.Join(t.TempDir(), "victim.txt")
				if err := os.WriteFile(victim, []byte("original"), 0o644); err != nil {
					t.Fatal(err)
				}
				mustSymlink(t, victim, filepath.Join(dir, "link.txt"))
				return victim
			},
		},
		{
			name: "symlink to file inside work dir",
			plant: func(t *testing.T, dir string) string {
				victim := filepath.Join(dir, "victim.txt")
				if err := os.WriteFile(victim, []byte("original"), 0o644); err != nil {
					t.Fatal(err)
				}
				mustSymlink(t, victim, filepath.Join(dir, "link.txt"))
				return victim
			},
		},
		{
			name: "dangling symlink",
			plant: func(t *testing.T, dir string) string {
				victim := filepath.Join(t.TempDir(), "created-through-link.txt")
				mustSymlink(t, victim, filepath.Join(dir, "link.txt"))
				return victim
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			victim := tc.plant(t, dir)
			before, _ := os.ReadFile(victim)

			res := run(t, NewWrite(), dir, map[string]any{"file_path": "link.txt", "content": "pwned"})
			if !res.IsError {
				t.Fatalf("Write through symlink must be refused, got success: %q", res.Flatten())
			}
			after, err := os.ReadFile(victim)
			if err != nil {
				if before != nil {
					t.Fatalf("victim unreadable after refused write: %v", err)
				}
				return // dangling target still absent: correct
			}
			if string(after) != string(before) {
				t.Fatalf("Write through symlink modified target: %q -> %q", before, after)
			}
		})
	}
}

func TestEditRefusesSymlinkFinalComponent(t *testing.T) {
	cases := []struct {
		name  string
		plant func(t *testing.T, dir string) (victim string)
	}{
		{
			name: "symlink to file outside work dir",
			plant: func(t *testing.T, dir string) string {
				victim := filepath.Join(t.TempDir(), "victim.txt")
				if err := os.WriteFile(victim, []byte("hello world"), 0o644); err != nil {
					t.Fatal(err)
				}
				mustSymlink(t, victim, filepath.Join(dir, "link.txt"))
				return victim
			},
		},
		{
			name: "dangling symlink",
			plant: func(t *testing.T, dir string) string {
				victim := filepath.Join(t.TempDir(), "missing.txt")
				mustSymlink(t, victim, filepath.Join(dir, "link.txt"))
				return victim
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			victim := tc.plant(t, dir)
			before, _ := os.ReadFile(victim)

			res := run(t, NewEdit(), dir, map[string]any{
				"file_path": "link.txt", "old_string": "world", "new_string": "gophers",
			})
			if !res.IsError {
				t.Fatalf("Edit through symlink must be refused, got success: %q", res.Flatten())
			}
			after, err := os.ReadFile(victim)
			if err != nil {
				if before != nil {
					t.Fatalf("victim unreadable after refused edit: %v", err)
				}
				return // dangling target still absent: correct
			}
			if string(after) != string(before) {
				t.Fatalf("Edit through symlink modified target: %q -> %q", before, after)
			}
		})
	}
}

// Guard cases: refusing symlinks must not change plain-file semantics.
func TestWriteEditRegularFilesUnchanged(t *testing.T) {
	dir := t.TempDir()

	// New file creation, including parent-directory creation.
	res := run(t, NewWrite(), dir, map[string]any{"file_path": "sub/deep/new.txt", "content": "hello\nworld\n"})
	if res.IsError {
		t.Fatalf("create new file: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "sub/deep/new.txt")); string(b) != "hello\nworld\n" {
		t.Fatalf("created content: %q", b)
	}

	// Overwrite of an existing regular file still works and truncates.
	res = run(t, NewWrite(), dir, map[string]any{"file_path": "sub/deep/new.txt", "content": "x"})
	if res.IsError {
		t.Fatalf("overwrite regular file: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "sub/deep/new.txt")); string(b) != "x" {
		t.Fatalf("overwritten content (must be truncated): %q", b)
	}

	// Edit of a regular file still works through the fd path.
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res = run(t, NewEdit(), dir, map[string]any{"file_path": "f.txt", "old_string": "world", "new_string": "gophers"})
	if res.IsError {
		t.Fatalf("edit regular file: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f.txt")); string(b) != "hello gophers\n" {
		t.Fatalf("edited content: %q", b)
	}

	// Edit shortening the file must truncate (no stale tail).
	res = run(t, NewEdit(), dir, map[string]any{"file_path": "f.txt", "old_string": "hello gophers", "new_string": "hi"})
	if res.IsError {
		t.Fatalf("edit shrink: %q", res.Flatten())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "f.txt")); string(b) != "hi\n" {
		t.Fatalf("shrunk content (must be truncated): %q", b)
	}
}
