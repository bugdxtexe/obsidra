package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRSIArtifactRef(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	okPath := filepath.Join(root, "reports", "ok.json")
	if err := os.WriteFile(okPath, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Oversized artifacts (>8 MiB) are refused before read/hash.
	bigPath := filepath.Join(root, "reports", "oversized.bin")
	bf, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := bf.Truncate(int64(rsiArtifactMaxSize) + 1); err != nil {
		_ = bf.Close()
		t.Fatal(err)
	}
	_ = bf.Close()
	if _, err := ValidateRSIArtifactRef("reports/oversized.bin", []string{root}); err == nil {
		t.Fatal("oversized artifact must be refused")
	}
	// A symlink inside the root pointing outside must be refused (real-path containment).
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "reports", "escape.json")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	resolved, err := ValidateRSIArtifactRef("reports/ok.json", []string{root})
	if err != nil {
		t.Fatalf("valid relative artifact rejected: %v", err)
	}
	if !strings.HasSuffix(resolved, filepath.Join("reports", "ok.json")) {
		t.Fatalf("resolved path = %q", resolved)
	}

	bad := []string{
		"",
		"   ",
		"/etc/passwd",
		"../outside.txt",
		"reports/../../outside.txt",
		"http://example.test/report.json",
		"https://example.test/report.json",
		"file:///tmp/report.json",
		"reports/missing.json",
		"reports",
		"reports/escape.json",
		"bad\x00.json",
		"reports\\ok.json",
	}
	for _, ref := range bad {
		if _, err := ValidateRSIArtifactRef(ref, []string{root}); err == nil {
			t.Fatalf("artifact ref %q accepted, want refusal", ref)
		}
	}

	// The env override supplies roots when callers do not pass explicit ones.
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", root)
	if _, err := ValidateRSIArtifactRef("reports/ok.json", nil); err != nil {
		t.Fatalf("env artifact root: %v", err)
	}
	t.Setenv("OBSIDRA_RSI_ARTIFACT_ROOTS", "")
	if _, err := ValidateRSIArtifactRef("reports/ok.json", nil); err == nil {
		t.Fatal("artifact outside default roots must be refused")
	}
}

func TestStrategyArtifactDigestCanonical(t *testing.T) {
	a, err := StrategyArtifactDigest(json.RawMessage(`{"b":2,"a":{"y":1,"x":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := StrategyArtifactDigest(json.RawMessage(`{ "a": { "x": 2, "y": 1 }, "b": 2 }`))
	if err != nil {
		t.Fatal(err)
	}
	if a != b || len(a) != 64 {
		t.Fatalf("canonical digest mismatch: %s vs %s", a, b)
	}
	c, err := StrategyArtifactDigest(json.RawMessage(`{"b":2,"a":{"y":1,"x":3}}`))
	if err != nil || c == a {
		t.Fatalf("different artifact must produce a different digest: %s err=%v", c, err)
	}
	if _, err := StrategyArtifactDigest(json.RawMessage(`{`)); err == nil {
		t.Fatal("invalid JSON must error")
	}
	if _, err := StrategyArtifactDigest(nil); err == nil {
		t.Fatal("empty JSON must error")
	}
}
