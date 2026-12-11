//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSinglePageBudgetBoundsTurnGrowth pins the size of one tool result relative
// to the prompt cache economics. Measured on live traffic (VPS task 42, 505 warm
// calls): a 131K-token average prompt re-billed 3,450 new tokens per turn, and the
// hit rate improves almost linearly as that number falls — capping per-turn growth
// at ~2K tokens projects 98.8% versus today's 97.4%. The old 12KB ceiling allowed
// ~3K tokens from a single tool result, which is most of that budget by itself.
//
// 6KB is the ceiling that keeps a single result near 1.5K tokens, leaving room for
// the assistant message and reminder. Raising it silently gives back the cache win,
// which is why this is asserted rather than left as a comment.
func TestSinglePageBudgetBoundsTurnGrowth(t *testing.T) {
	const wantMax = 6 * 1024
	if DefaultSinglePageToolBytes != wantMax {
		t.Fatalf("DefaultSinglePageToolBytes = %d, want %d (per-turn cache budget; see test doc)",
			DefaultSinglePageToolBytes, wantMax)
	}

	spillDir := filepath.Join(t.TempDir(), ".tool-spill")
	// A 100KB result: two orders of magnitude past the ceiling, so an off-by-one
	// in the truncation path cannot make this pass.
	big := strings.Repeat("y", 100*1024)
	got := SpillOversizedOutput(big, spillDir, "fetch_page", "cafe1234", DefaultSinglePageToolBytes)

	if len(got) > DefaultSinglePageToolBytes+2048 {
		t.Fatalf("injected output is %d bytes, way past the %d ceiling", len(got), DefaultSinglePageToolBytes)
	}
	if !strings.Contains(got, "fetch_page-cafe1234.txt") {
		t.Fatalf("spilled output must point at the full file, got %q", got[:min(200, len(got))])
	}

	files, err := os.ReadDir(spillDir)
	if err != nil || len(files) != 1 {
		t.Fatalf("spill file not written: err=%v files=%d", err, len(files))
	}
	info, err := os.Stat(filepath.Join(spillDir, files[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != int64(len(big)) {
		t.Fatalf("spill must preserve the full result byte-exact: got %d want %d", info.Size(), len(big))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
