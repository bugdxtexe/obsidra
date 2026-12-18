package traffic

import (
	"testing"
	"time"
)

func waitForTrafficWriteLock(t *testing.T, tr *Traffic) {
	t.Helper()
	acquired := make(chan struct{})
	go func() {
		tr.LockHostDeletion()
		close(acquired)
		tr.UnlockHostDeletion()
	}()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("traffic write lock was not released")
	}
}

// PLAT-02 traffic contract: archive staging has a locked entry point used by
// server compaction. It consumes only the caller-held wmu (never re-locks), and
// its invalid-id error must release that lock so a retry cannot wedge capture.
func TestArchiveLockedStagingUsesCallerHeldTrafficWriteLock(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const (
		id   = "archive-lock-contract-1"
		host = "archive-lock-contract.example"
	)
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "GET", "/", "https://"+host+"/", 200,
		"text/plain", 0, 0, ""); err != nil {
		t.Fatal(err)
	}

	tr.LockHostDeletion()
	if _, err := tr.StageDeleteHostsExactForArchiveLocked([]string{host}, 0, 42); err == nil {
		tr.UnlockHostDeletion()
		t.Fatal("archive staging accepted invalid ids")
	}
	// The invalid-id branch runs after the caller took wmu and must release it;
	// otherwise this lock attempt would hang forever.
	waitForTrafficWriteLock(t, tr)

	tr.LockHostDeletion()
	stage, err := tr.StageDeleteHostsExactForArchiveLocked([]string{host}, 17, 42)
	if err != nil {
		tr.UnlockHostDeletion()
		t.Fatal(err)
	}
	if stage.Deleted() != 1 {
		stage.Rollback() //nolint:errcheck // cleanup only
		t.Fatalf("staged deleted=%d, want 1", stage.Deleted())
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get(id); err == nil {
		t.Fatal("committed archive stage left the exchange readable")
	}
	waitForTrafficWriteLock(t, tr)
}
