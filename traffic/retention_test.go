package traffic

import (
	"context"
	"testing"
	"time"
)

func TestPruneOlderThanDeletesOnlyOldExchangesInBatches(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer tr.Close()
	now := time.Now().Unix()
	insert := func(id string, ts int64) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, ts, "ret.example", "GET", "/x", "https://ret.example/x", 200, "text/plain", 0, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	insert("old-1", now-10*86400)
	insert("old-2", now-9*86400)
	insert("old-3", now-8*86400)
	insert("new-1", now-60)
	cutoff := now - 7*86400
	// limit 2 -> only two old rows per call.
	n, err := tr.PruneOlderThan(context.Background(), cutoff, 2)
	if err != nil || n != 2 {
		t.Fatalf("first prune n=%d err=%v, want 2", n, err)
	}
	n, err = tr.PruneOlderThan(context.Background(), cutoff, 2)
	if err != nil || n != 1 {
		t.Fatalf("second prune n=%d err=%v, want 1", n, err)
	}
	n, err = tr.PruneOlderThan(context.Background(), cutoff, 2)
	if err != nil || n != 0 {
		t.Fatalf("third prune n=%d err=%v, want 0", n, err)
	}
	var remaining int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("remaining exchanges = %d, want 1 (the new row)", remaining)
	}
	var newCount int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id='new-1'`).Scan(&newCount); err != nil || newCount != 1 {
		t.Fatalf("new row was deleted: count=%d err=%v", newCount, err)
	}
}
