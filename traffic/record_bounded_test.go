package traffic

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenUsesWALJournalMode: the traffic index must run in WAL mode with
// synchronous=NORMAL. Under DELETE+FULL, commits on a multi-GB index took
// 1.4–21s (stage-timed 2026-12-09: FTS insert ~30ms, commit ~6–13s), each
// hold starving recordBounded into drops and stalling proxied responses.
// WAL+NORMAL makes commits append-only without per-commit fsync of the
// main file; readers never block the writer's commit.
func TestOpenUsesWALJournalMode(t *testing.T) {
	tr, _ := openTraffic(t)
	var mode string
	if err := tr.DB().QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}
	var sync int
	if err := tr.DB().QueryRow(`PRAGMA synchronous`).Scan(&sync); err != nil {
		t.Fatal(err)
	}
	if sync != 1 {
		t.Fatalf("synchronous = %d, want NORMAL(1)", sync)
	}
	// Autocheckpoint must be off: a commit that crosses the WAL threshold
	// pays a full checkpoint (seconds on a multi-GB index) inside the
	// writer transaction. checkpointLoop checkpoints passively in the
	// background instead.
	var ac int
	if err := tr.DB().QueryRow(`PRAGMA wal_autocheckpoint`).Scan(&ac); err != nil {
		t.Fatal(err)
	}
	if ac != 0 {
		t.Fatalf("wal_autocheckpoint = %d, want 0 (disabled; background loop owns checkpointing)", ac)
	}
}

// TestSecondaryInstancePendingOnlySweep: per-task jump/egress-pool capture
// proxies open secondary Traffic instances on the main instance's index
// file. A secondary must not run its own FTS worker or integrity scan
// (two workers racing the same pending table with multi-second commits
// starved record() process-wide); it records pending text only, and the
// owning instance's worker indexes it via the pending sweep.
func TestSecondaryInstancePendingOnlySweep(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })

	sec, err := OpenWithOptions(dir, "127.0.0.1:0", OpenOptions{SecondaryInstance: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sec.Close() })
	if !sec.skipFTSIntegrity {
		t.Fatal("secondary instance must skip the FTS integrity scan")
	}
	if sec.ftsq != nil {
		t.Fatal("secondary instance must not run an FTS worker")
	}

	sec.record(newFlow("peer.example.com", "GET", "/hello", nil, []byte("peer-body-token-xyz")))
	var pending int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts_pending`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 1 {
		t.Fatalf("secondary record must leave exactly one pending row, got %d", pending)
	}
	var indexed int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH '"peer-body-token-xyz"'`).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if indexed != 0 {
		t.Fatalf("secondary must not index directly, FTS matches=%d", indexed)
	}

	tr.ftsq.sweepPending()
	tr.ftsq.wait()
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM ex_fts WHERE ex_fts MATCH '"peer-body-token-xyz"'`).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if indexed != 1 {
		t.Fatalf("owning instance sweep must index secondary pending row, matches=%d", indexed)
	}
}

// TestSinkResponseQueuesRecordWhenWriterBusy pins the data-plane contract:
// recording is best-effort observability queued behind the writer, never
// stalling a proxied response. Live evidence (2026-12-09): the recording
// proxy hung every request because record() blocked on the writer lock /
// a locked SQLite index while holding the response hostage in
// sink.Response; multi-second FTS commits then starved even bounded
// waits into drops. The sink now enqueues and returns immediately; the
// recorder goroutine records once the writer frees up.
func TestSinkResponseQueuesRecordWhenWriterBusy(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newFlow("example.com", "GET", "/hello", nil, []byte("ok"))

	tr.wmu.Lock()
	start := time.Now()
	s.Response(f)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		tr.wmu.Unlock()
		t.Fatalf("sink.Response blocked on busy traffic writer for %v (must enqueue and return)", elapsed)
	}
	var c int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&c); err != nil {
		tr.wmu.Unlock()
		t.Fatal(err)
	}
	if c != 0 {
		tr.wmu.Unlock()
		t.Fatalf("exchange recorded while writer held (recorder must still be queued), rows=%d", c)
	}
	tr.wmu.Unlock()

	// Once the writer frees up, the recorder drains the queue.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&c); err != nil {
			t.Fatal(err)
		}
		if c == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued exchange never recorded after writer released, rows=%d", c)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSinkEnqueueDropsWhenQueueFull: sustained writer overload beyond
// queue capacity drops recordings (counted) instead of ever blocking
// the proxied response path.
func TestSinkEnqueueDropsWhenQueueFull(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	tr.wmu.Lock()
	start := time.Now()
	for i := 0; i < recordQueueCap+16; i++ {
		s.Response(newFlow("example.com", "GET", "/hello", nil, []byte("ok")))
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		tr.wmu.Unlock()
		t.Fatalf("enqueue blocked for %v with full queue", elapsed)
	}
	tr.wmu.Unlock()
	if got := tr.recordFailures.Load(); got == 0 {
		t.Fatal("queue-full drops must be counted via noteRecordFailure")
	}
}

// lockHoldingConn opens a raw second connection to the same index file and
// holds a RESERVED write lock on it, simulating a long writer (integrity
// scan / stuck maintenance transaction) in another pooled connection.
func lockHoldingConn(t *testing.T, dir string) (*sql.Conn, context.CancelFunc) {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "_index", "index.sqlite")+"?_pragma=busy_timeout(0)")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := raw.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO ex_fts_pending(rowid,id,content) VALUES(999999,'lock-holder','x')`); err != nil {
		t.Fatal(err)
	}
	cancel := func() {
		_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		_ = conn.Close()
		_ = raw.Close()
	}
	return conn, cancel
}

// TestEnsureFTSHealthySkipFlag: shared-index instances (per-task jump /
// egress-pool capture proxies open a second Traffic on the same dir) must
// not run the integrity check at all — on a multi-GB index the check's
// write statement holds the SQLite RESERVED lock for minutes, starving
// every record() on the main instance.
func TestEnsureFTSHealthySkipFlag(t *testing.T) {
	tr, dir := openTraffic(t)
	_, release := lockHoldingConn(t, dir)
	defer release()

	conn, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	skipper := &Traffic{skipFTSIntegrity: true}
	start := time.Now()
	if ok := skipper.ensureFTSHealthy(context.Background(), conn, false); !ok {
		t.Fatal("skip-flag instance must report FTS healthy")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("skip-flag integrity check took %v under a held write lock (must return immediately)", elapsed)
	}
}

// TestEnsureFTSHealthySkipsWhenLockedAndHuge: the integrity-check INSERT
// scans the whole FTS b-tree while holding the write lock. On a multi-GB
// index that is unbounded runtime, so the check must skip fast (a) when
// the DB is locked by another connection (busy_timeout=0 fast-fail, not a
// 30s busy wait) and (b) when the index exceeds the size guard. A skipped
// check reports healthy — the pre-existing degradation path.
func TestEnsureFTSHealthySkipsWhenLockedAndHuge(t *testing.T) {
	tr, dir := openTraffic(t)
	_, release := lockHoldingConn(t, dir)
	defer release()

	conn, err := tr.DB().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	start := time.Now()
	if ok := tr.ensureFTSHealthy(context.Background(), conn, false); !ok {
		t.Fatal("locked integrity check must degrade to skipped-healthy, not disable FTS")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("integrity check waited on locked DB: took %v (must fast-fail via busy_timeout=0)", elapsed)
	}

	// Size guard: a sparse 3GiB index file in t.dir skips the scan even
	// when the live DB is small and unlocked.
	bigDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(bigDir, "_index"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(bigDir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(3 << 30); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	big := &Traffic{dir: bigDir}
	start = time.Now()
	if ok := big.ensureFTSHealthy(context.Background(), conn, false); !ok {
		t.Fatal("huge-index integrity check must skip as healthy")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("huge-index integrity check did not skip fast: took %v", elapsed)
	}
}
