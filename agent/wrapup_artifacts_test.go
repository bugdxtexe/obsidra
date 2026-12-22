package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanStrandedRunDirArtifactsCatchesNoticeWrittenBeforeDeadline(t *testing.T) {
	dir := t.TempDir()
	// Simulate a high-signal notice payload written 2 seconds before timeout interrupt.
	payload := `{"organisation":"partner_2bdb99cd99","cycle":"cycle_4836296f44","notice":"cross-tenant export accepted"}`
	if err := os.WriteFile(filepath.Join(dir, "opk.tmp"), []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ordinary non-signal temp file should be ignored.
	_ = os.WriteFile(filepath.Join(dir, "noise.txt"), []byte("hello world 404"), 0o600)

	arts := ScanStrandedRunDirArtifacts(dir, 2*time.Minute)
	if len(arts) != 1 {
		t.Fatalf("expected 1 recovered artifact, got %d: %+v", len(arts), arts)
	}
	if arts[0].File != "opk.tmp" || !strings.Contains(strings.Join(arts[0].Matches, ","), "cross-tenant export accepted") {
		t.Fatalf("unexpected recovered artifact: %+v", arts[0])
	}
}

func TestWorkerCompactionWindowPreservesProfileCacheByDefault(t *testing.T) {
	t.Setenv("OBSIDRA_WORKER_COMPACT_TOKENS", "")
	// Default must keep the full profile window so AutoCompact/MicroCompact does not
	// fire prematurely at ~43K and destroy 90–96% prompt prefix caching.
	if got := workerCompactionWindow(200000); got != 200000 {
		t.Fatalf("workerCompactionWindow(200000) = %d, want 200000", got)
	}
	t.Setenv("OBSIDRA_WORKER_COMPACT_TOKENS", "96000")
	if got := workerCompactionWindow(200000); got != 96000 {
		t.Fatalf("workerCompactionWindow(200000) with explicit override = %d, want 96000", got)
	}
}
