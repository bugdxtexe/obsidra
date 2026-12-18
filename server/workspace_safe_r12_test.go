package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// PLAT-13: the fd-based helpers must refuse a symlink swapped in after
// wsResolve. These tests exercise the safe layer directly with planted links,
// including a symlinked intermediate directory (the parent-swap TOCTOU case).
func TestWorkspaceSafeHelpersRejectPlantedSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, ".keys", "jwt.key")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(root, "public")
	if err := os.MkdirAll(public, 0o755); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(public, "notes.txt")
	if err := os.WriteFile(notes, []byte("benign"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A symlink at the final component must never be followed.
	if err := os.Remove(notes); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, notes); err != nil {
		t.Fatal(err)
	}
	if f, err := workspaceSafeOpen(root, "public/notes.txt"); err == nil {
		got, _ := f.Stat()
		_ = f.Close()
		t.Fatalf("workspaceSafeOpen followed final symlink to secret (mode=%v)", got.Mode())
	}
	if err := workspaceSafeWriteFile(root, "public/notes.txt", []byte("pwned")); err == nil {
		t.Fatal("workspaceSafeWriteFile followed a final symlink")
	}
	if got, _ := os.ReadFile(secret); !bytes.Equal(got, []byte("TOP-SECRET-KEY")) {
		t.Fatalf("secret was overwritten through symlink: %q", got)
	}
	if err := os.Remove(notes); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notes, []byte("benign"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A symlinked intermediate directory must also be refused.
	realPublic := filepath.Join(root, "public-real")
	if err := os.Rename(public, realPublic); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".keys", public); err != nil {
		t.Fatal(err)
	}
	if f, err := workspaceSafeOpen(root, "public/jwt.key"); err == nil {
		_ = f.Close()
		t.Fatal("workspaceSafeOpen followed a symlinked intermediate directory")
	}
	if err := workspaceSafeWriteFile(root, "public/jwt.key", []byte("pwned")); err == nil {
		t.Fatal("workspaceSafeWriteFile followed a symlinked intermediate directory")
	}
	if err := workspaceSafeRemoveAll(root, "public/jwt.key"); err == nil {
		t.Fatal("workspaceSafeRemoveAll followed a symlinked intermediate directory")
	}
	if got, _ := os.ReadFile(secret); !bytes.Equal(got, []byte("TOP-SECRET-KEY")) {
		t.Fatalf("secret was modified/deleted through parent symlink: %q", got)
	}
}

// A concurrent swapper tries to turn a validated read target into a link to the
// protected key between wsResolve and the open. With fd-pinned O_NOFOLLOW
// traversal the handler can return the benign file, a refusal, or not found,
// but never the key bytes.
func TestWorkspaceReadCannotBeRedirectedBySymlinkSwap(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".keys", "jwt.key"), []byte("TOP-SECRET-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "public", "notes.txt")
	if err := os.WriteFile(target, []byte("benign-notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			_ = os.Remove(target)
			if err := os.Symlink(filepath.Join("..", ".keys", "jwt.key"), target); err == nil {
				runtime.Gosched()
				_ = os.Remove(target)
			}
			_ = os.WriteFile(target, []byte("benign-notes"), 0o644)
		}
	}()

	s := &Server{m: &Manager{dir: root}}
	deadline := time.Now().Add(3 * time.Second)
	leaked := false
	for time.Now().Before(deadline) && !leaked {
		for range 100 {
			req := httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=public/notes.txt", nil)
			rec := httptest.NewRecorder()
			s.wsRead(rec, req)
			if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "TOP-SECRET-KEY") {
				leaked = true
				break
			}
		}
	}
	stop.Store(true)
	<-done
	if leaked {
		t.Fatal("workspace read returned the protected key through a symlink swap")
	}
}
