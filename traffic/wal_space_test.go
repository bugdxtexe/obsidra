package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWalSpaceHelpers(t *testing.T) {
	dir := t.TempDir()
	free, err := diskFreeBytes(dir)
	if err != nil || free <= 0 {
		t.Fatalf("diskFreeBytes(%q) = %d, %v", dir, free, err)
	}
	p := filepath.Join(dir, "index.sqlite-wal")
	if err := os.WriteFile(p, []byte("123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := sqliteFileSize(p)
	if err != nil || n != 9 {
		t.Fatalf("sqliteFileSize = %d, %v, want 9", n, err)
	}
}
