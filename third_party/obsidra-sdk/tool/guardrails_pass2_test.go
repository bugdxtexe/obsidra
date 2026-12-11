package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/permission"
)

// GD-4: the pure-Go Grep fallback must not follow a symlink planted in the
// work dir to a secret outside it.
func TestGrepGoFallbackSkipsSymlinkEscape(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	dir := t.TempDir()
	vault := filepath.Join(t.TempDir(), "vault.txt")
	if err := os.WriteFile(vault, []byte("TOPSECRET-VALUE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(vault, filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("nothing\n"), 0o644)
	res := run(t, NewGrep(), dir, map[string]any{"pattern": "TOPSECRET", "output_mode": "content"})
	if strings.Contains(res.Flatten(), "TOPSECRET") {
		t.Fatalf("Go-fallback Grep followed symlink out of root: %q", res.Flatten())
	}
}

// GD-4 (dir symlink): a symlinked directory must not be descended.
func TestGrepGoFallbackSkipsSymlinkedDir(t *testing.T) {
	t.Setenv("NORMA_DISABLE_RIPGREP", "1")
	dir := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "s.txt"), []byte("DIRSECRET\n"), 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "subdir")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	res := run(t, NewGrep(), dir, map[string]any{"pattern": "DIRSECRET", "output_mode": "content"})
	if strings.Contains(res.Flatten(), "DIRSECRET") {
		t.Fatalf("Go-fallback Grep descended symlinked dir: %q", res.Flatten())
	}
}

// GD-5: the ripgrep child must not inherit server secrets from the process
// environment, and must be context-bounded.
func TestRipgrepChildEnvScrubbed(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-rg")
	body := "#!/bin/sh\nenv | grep -i 'OBSIDRA_TEST_SECRET\\|DSN' && exit 9 || echo clean-match\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OBSIDRA_TEST_SECRET", "hunter2")
	res, ok := runWithRipgrep(context.Background(), script, ripgrepReq{pattern: "x", mode: "content", root: dir}, &ToolContext{WorkingDir: dir})
	if !ok {
		t.Fatal("fake rg run not ok")
	}
	if strings.Contains(res.Flatten(), "hunter2") {
		t.Fatalf("ripgrep child inherited secret env: %q", res.Flatten())
	}
}

// GD-5: runtime npm install is disabled unless explicitly opted in. In prod
// path (NORMA_RIPGREP_NO_INSTALL set by host tests/env) resolve returns "".
func TestRipgrepNoInstallEnv(t *testing.T) {
	t.Setenv("NORMA_RIPGREP_NO_INSTALL", "1")
	if p := resolveRipgrepNoRg(t); p != "" {
		t.Fatalf("expected no install, got %q", p)
	}
}

func resolveRipgrepNoRg(t *testing.T) string {
	t.Helper()
	old := os.Getenv("PATH")
	t.Setenv("PATH", t.TempDir()) // no rg, no npm on PATH
	defer os.Setenv("PATH", old)
	return resolveRipgrep()
}

// GD-14: sandbox apply must fail loudly (error) when a sandbox is requested
// but euid!=0 instead of silently running unconfined.
func TestSandboxApplyFailsLoudNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	sb := SandboxFromEnv(SandboxEnv(1000, 1000, "/tmp/h", "/tmp/t", "/tmp/r"))
	if sb == nil {
		t.Fatal("sandbox from env nil")
	}
	if err := sb.apply(&exec.Cmd{}); err == nil {
		t.Fatal("apply with euid!=0 must return error, got nil (silent no-op)")
	}
}

// GD-17: a proxy-shaped failure must NOT fall back to a direct dial.
func TestWebFetchNoDirectRetryOnProxyError(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("direct-secret-page"))
	}))
	defer target.Close()
	// Proxy points at a closed port (proxy-shaped connection refused).
	fetch := NewWebFetch(WebFetchConfig{Proxy: "http://127.0.0.1:1"})
	res, err := fetch.Call(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, target.URL)), &ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("proxied failure must surface as error, got success: %q", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "direct-secret-page") {
		t.Fatal("WebFetch retried direct on proxy error")
	}
}

// GD-17: malformed proxy / missing CA file must hard-fail, not silently dial direct.
func TestWebFetchBadProxyHardFails(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hi"))
	}))
	defer target.Close()
	for name, cfg := range map[string]WebFetchConfig{
		"bad-proxy": {Proxy: "://not-a-url"},
		"bad-ca":    {CACert: filepath.Join(t.TempDir(), "missing.pem")},
	} {
		t.Run(name, func(t *testing.T) {
			fetch := NewWebFetch(cfg)
			res, err := fetch.Call(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, target.URL)), &ToolContext{})
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError {
				t.Fatalf("%s: expected hard error, got %q", name, res.Flatten())
			}
		})
	}
}

// GD-11: with a URLPolicy wired (production always wires netguard.Policy),
// the direct transport validates the post-resolution IP at dial time — a
// name that passes the check-time policy (rebinding) still cannot dial a
// blocked address.
func TestWebFetchValidatingDialBlocksLoopback(t *testing.T) {
	fetch := NewWebFetch(WebFetchConfig{URLPolicy: func(string) error { return nil }})
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("loopback"))
	}))
	defer loop.Close()
	url := strings.Replace(loop.URL, "127.0.0.1", "localhost", 1)
	res, err := fetch.Call(context.Background(), []byte(fmt.Sprintf(`{"url":%q}`, url)), &ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("validating dialer must block localhost dial, got %q", res.Flatten())
	}
}

// GD-27: catastrophic denylist covers spelling variants.
func TestCatastrophicBashDenylistVariants(t *testing.T) {
	for _, cmd := range []string{
		"rm -rf /*",
		"rm -rf /.",
		"rm --no-preserve-root -rf /",
		"rm -rf --no-preserve-root /",
		"find / -delete",
		"find / -name x -delete",
	} {
		raw, _ := json.Marshal(map[string]any{"command": cmd})
		d := bashPermissions(context.Background(), raw, permission.Context{})
		if d.Behavior != permission.Deny {
			t.Errorf("%q not denied: %+v", cmd, d)
		}
	}
}

// GD-27: spill files are 0600 inside a 0700 dir.
func TestSpillOutputModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spill")
	p, err := spillOutput(dir, strings.Repeat("x", 100))
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("spill file mode = %o, want 600", fi.Mode().Perm())
	}
	di, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("spill dir mode = %o, want 700", di.Mode().Perm())
	}
}

// GD-15: open-then-verify inode compare detects a symlink swap between
// resolve and open.
func TestOpenVerifiedDetectsSwap(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "f.txt")
	os.WriteFile(target, []byte("A"), 0o644)
	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// Swap path to a symlink pointing elsewhere.
	outside := filepath.Join(t.TempDir(), "evil.txt")
	os.WriteFile(outside, []byte("B"), 0o644)
	os.Remove(target)
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := verifyOpenedMatchesPath(f, target); err == nil {
		t.Fatal("verifyOpenedMatchesPath must detect swap")
	}
	if err := verifyOpenedMatchesPath(f, outside); err == nil {
		t.Fatal("verifyOpenedMatchesPath must detect inode mismatch vs other path")
	}
	_ = time.Now
}
