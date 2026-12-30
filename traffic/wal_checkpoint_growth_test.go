package traffic

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A PASSIVE checkpoint writes WAL frames back into existing index.sqlite pages;
// it does not need a WAL-sized free-space margin. Regression guard for the
// 2026-12-27 deadlock where the old free<wal rule deferred the checkpoint
// forever: measured DB growth must stay a small fraction of the WAL size.
func TestPassiveCheckpointGrowthIsSmallRelativeToWAL(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer tr.Close()
	idx := filepath.Join(dir, "_index")
	dbPath := filepath.Join(idx, "index.sqlite")
	walPath := dbPath + "-wal"
	size := func(p string) int64 {
		fi, serr := os.Stat(p)
		if serr != nil {
			return -1
		}
		return fi.Size()
	}
	const rows = 6000
	for i := 0; i < rows; i++ {
		if _, ierr := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			fmt.Sprintf("wal-growth-%d", i), time.Now().Unix(), "exp.example", "GET", "/x", "https://exp.example/x", 200, "text/plain", 10, 100, "/x"); ierr != nil {
			t.Fatalf("insert %d: %v", i, ierr)
		}
	}
	walBefore, dbBefore := size(walPath), size(dbPath)
	if walBefore < 50<<20 {
		t.Fatalf("WAL too small for the test to mean anything: %d bytes", walBefore)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := tr.db.Conn(ctx)
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	_ = conn.Close()
	dbAfter := size(dbPath)
	growth := dbAfter - dbBefore
	if busy != 0 || checkpointed == 0 {
		t.Fatalf("checkpoint did not run: busy=%d log=%d checkpointed=%d", busy, logFrames, checkpointed)
	}
	if growth < 0 || growth > walBefore/10 {
		t.Fatalf("checkpoint DB growth %d is not a small fraction of the %d-byte WAL (want <= 10%%)", growth, walBefore)
	}
	t.Logf("WAL %d bytes, DB growth %d bytes (%.2f%%)", walBefore, growth, 100*float64(growth)/float64(walBefore))
}
