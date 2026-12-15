package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureMobileFridaHookScriptsExportsEmbeddedLibrary(t *testing.T) {
	dataDir := t.TempDir()
	dir, scripts, err := ensureMobileFridaHookScripts(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dataDir, "mobile", mobileFridaHookDirName); dir != want {
		t.Fatalf("hook dir = %q, want %q", dir, want)
	}
	if len(scripts) != 3 {
		t.Fatalf("exported scripts = %d, want 3 (%+v)", len(scripts), scripts)
	}
	seen := map[string]bool{}
	for _, sc := range scripts {
		seen[sc.Name] = true
		if len(sc.SHA256) != 64 || sc.Path == "" {
			t.Fatalf("bad metadata: %+v", sc)
		}
		body, err := os.ReadFile(sc.Path)
		if err != nil {
			t.Fatalf("read %s: %v", sc.Path, err)
		}
		if len(body) == 0 || !strings.Contains(string(body), "OBSIDRA_") {
			t.Fatalf("%s does not look like the shipped hook library", sc.Path)
		}
	}
	for _, name := range []string{"network-observer", "okhttp-unpin", "trustmanager-unpin"} {
		if !seen[name] {
			t.Fatalf("missing exported hook %q: %+v", name, scripts)
		}
	}
	// Idempotent: second call overwrites atomically, same paths/hashes.
	_, scripts2, err := ensureMobileFridaHookScripts(dataDir)
	if err != nil || len(scripts2) != len(scripts) || scripts2[0].Path != scripts[0].Path || scripts2[0].SHA256 != scripts[0].SHA256 {
		t.Fatalf("second export changed result: %+v err=%v", scripts2, err)
	}
}

func TestMobileFridaHooksBlockAdvertisesExport(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	block := s.mobileFridaHooksBlock()
	if block["available"] != true {
		t.Fatalf("hooks unavailable: %+v", block)
	}
	scripts, _ := block["scripts"].([]mobileHookScriptInfo)
	if len(scripts) != 3 {
		t.Fatalf("hooks block scripts = %+v", block["scripts"])
	}
	usage, _ := block["usage"].(string)
	if !strings.Contains(usage, "bootstrap_frida=true") || !strings.Contains(usage, "frida -H") {
		t.Fatalf("usage guidance missing: %q", usage)
	}
}

// The hook directory lives under the agent-writable data dir: a symlinked hook
// dir must be refused (it could redirect mobile_doctor's exports at a protected
// directory), and a pre-planted predictable *.tmp symlink must not be followed.
func TestEnsureMobileFridaHookScriptsRejectsSymlinkedDirAndPredictableTmp(t *testing.T) {
	dataDir := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dataDir, "mobile"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDir, "mobile", mobileFridaHookDirName)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ensureMobileFridaHookScripts(dataDir); err == nil {
		t.Fatal("symlinked hook directory was accepted")
	}
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Fatalf("hook export wrote through symlinked dir: %v", entries)
	}

	// Replace the symlinked dir with a real one and plant the old predictable
	// temp name pointing at an attacker-chosen target; the export must not
	// follow it.
	dir := filepath.Join(dataDir, "mobile", mobileFridaHookDirName)
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(outside, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "network-observer.js.tmp")); err != nil {
		t.Fatal(err)
	}
	_, scripts, err := ensureMobileFridaHookScripts(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := os.ReadFile(victim); string(body) != "keep" {
		t.Fatalf("export followed predictable temp symlink: victim=%q", body)
	}
	if len(scripts) != 3 {
		t.Fatalf("scripts = %+v", scripts)
	}
}
