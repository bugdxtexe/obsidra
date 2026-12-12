package traffic

import (
	"database/sql"
	"log/slog"
	"sync"
	"time"
)

// ftsPendingSchema holds index text that is committed with its exchange but not
// yet in ex_fts. A crash or kill loses nothing: Open queues what is left.
// attempts/dead are TR-18 bookkeeping: repeated indexing failures increment
// attempts and dead-letter the row at ftsMaxAttempts instead of retrying forever.
const ftsPendingSchema = `CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  dead     INTEGER NOT NULL DEFAULT 0
);`

// ftsOutboxSchema is the fallback landing spot when the pending insert itself
// fails inside the recording transaction (TR-7): the exchange still commits,
// and the owning instance drains the outbox into ex_fts_pending on its sweep,
// so the text is retried instead of silently lost.
const ftsOutboxSchema = `CREATE TABLE IF NOT EXISTS ex_fts_outbox (
  rowid   INTEGER NOT NULL,
  id      TEXT NOT NULL,
  content TEXT NOT NULL,
  PRIMARY KEY (rowid, id)
);`

// ftsMaxAttempts dead-letters a pending row after this many failed indexing
// attempts (TR-18).
const ftsMaxAttempts = 5

// ftsSweepLimit bounds one pending sweep (TR-18) so a huge backlog cannot
// monopolize the sweep; the next sweep picks up the remainder.
const ftsSweepLimit = 1000

const ftsWaitLimit = 30 * time.Second

// pendingSweepInterval bounds how long a pending row written by a
// secondary shared-index instance (or left by a crash) waits before the
// owning instance's worker picks it up.
const pendingSweepInterval = 30 * time.Second

type ftsJob struct {
	rowid int64
	id    string
}

type ftsQueue struct {
	t         *Traffic
	mu        sync.Mutex
	cond      *sync.Cond
	jobs      []ftsJob
	inflight  map[int64]bool
	queued    int64
	done      int64
	closed    bool
	exited    chan struct{}
	stopSweep chan struct{}
}

func newFTSQueue(t *Traffic) *ftsQueue {
	q := &ftsQueue{t: t, exited: make(chan struct{}), stopSweep: make(chan struct{}), inflight: make(map[int64]bool)}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	go q.sweepLoop()
	return q
}

func (q *ftsQueue) resume() {
	if n := q.sweepPending(); n > 0 {
		slog.Info("[traffic] indexing exchanges left unindexed by the last run", "count", n)
	}
}

// sweepPending enqueues pending rows not already queued or in flight
// (bounded by ftsSweepLimit, TR-18; dead-lettered rows excluded).
// Secondary shared-index instances write pending rows without running a
// worker; this sweep (at resume and every pendingSweepInterval) is how the
// owning instance picks them up — exactly one FTS worker process-wide per
// index file. Outbox rows (TR-7) are drained into pending first.
func (q *ftsQueue) sweepPending() int {
	q.drainOutbox()
	rows, err := q.t.db.Query(`SELECT rowid, id FROM ex_fts_pending WHERE COALESCE(dead,0)=0 ORDER BY rowid LIMIT ?`, ftsSweepLimit)
	if err != nil {
		slog.Error("[traffic] failed to read pending full-text entries", "err", err)
		return 0
	}
	var jobs []ftsJob
	for rows.Next() {
		var j ftsJob
		if err := rows.Scan(&j.rowid, &j.id); err != nil {
			slog.Error("[traffic] failed to scan pending full-text entry", "err", err)
			continue
		}
		jobs = append(jobs, j)
	}
	rows.Close()
	n := 0
	for _, j := range jobs {
		if q.add(j) {
			n++
		}
	}
	return n
}

// drainOutbox moves FTS outbox rows (written when the in-transaction pending
// insert failed, TR-7) into ex_fts_pending so the normal sweep indexes them.
func (q *ftsQueue) drainOutbox() {
	if q.t == nil || q.t.db == nil {
		return
	}
	tx, err := q.t.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content,attempts,dead)
SELECT rowid,id,content,0,0 FROM ex_fts_outbox LIMIT ?`, ftsSweepLimit); err != nil {
		slog.Error("[traffic] failed to drain full-text outbox into pending", "err", err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM ex_fts_outbox WHERE rowid IN (SELECT rowid FROM ex_fts_pending)`); err != nil {
		slog.Error("[traffic] failed to clear drained full-text outbox rows", "err", err)
		return
	}
	_ = tx.Commit()
}

// recordIndexFailure counts one failed indexing attempt for a pending row,
// dead-lettering it at ftsMaxAttempts (TR-18). The row stays in the table so
// the loss remains visible in RecordingHealth instead of vanishing silently.
func (q *ftsQueue) recordIndexFailure(j ftsJob) {
	if q.t == nil || q.t.db == nil {
		return
	}
	_, err := q.t.db.Exec(`UPDATE ex_fts_pending
SET attempts = attempts + 1, dead = CASE WHEN attempts + 1 >= ? THEN 1 ELSE dead END
WHERE rowid = ? AND id = ?`, ftsMaxAttempts, j.rowid, j.id)
	if err != nil {
		slog.Error("[traffic] failed to record full-text indexing failure", "exchange", j.id, "err", err)
		return
	}
	var attempts, dead int
	if err := q.t.db.QueryRow(`SELECT attempts, COALESCE(dead,0) FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id).Scan(&attempts, &dead); err != nil {
		slog.Error("[traffic] failed to read full-text pending row after indexing failure", "exchange", j.id, "err", err)
	} else if dead != 0 {
		slog.Error("[traffic] full-text row dead-lettered after repeated indexing failures", "exchange", j.id, "attempts", attempts)
	}
}

func (q *ftsQueue) sweepLoop() {
	ticker := time.NewTicker(pendingSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-q.stopSweep:
			return
		case <-ticker.C:
			q.sweepPending()
		}
	}
}

// add enqueues j unless its rowid is already queued/in flight (the sweep
// and per-record enqueue race for the same rows). Reports whether the
// job was newly queued.
func (q *ftsQueue) add(j ftsJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || q.inflight[j.rowid] {
		return false
	}
	q.inflight[j.rowid] = true
	q.jobs = append(q.jobs, j)
	q.queued++
	q.cond.Broadcast()
	return true
}

func (q *ftsQueue) wait() {
	// Pick up rows written by secondary instances (pending in the shared DB
	// but never queued on this worker) before deciding we are caught up (TR-18).
	q.sweepPending()
	q.mu.Lock()
	defer q.mu.Unlock()
	target := q.queued
	expired := false
	timer := time.AfterFunc(ftsWaitLimit, func() {
		q.mu.Lock()
		expired = true
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	for {
		for q.done < target && !q.closed && !expired {
			q.cond.Wait()
		}
		if q.closed || expired {
			break
		}
		// Queue caught up locally: still unindexed pending DB rows mean the
		// index is NOT caught up (TR-18 watermark). Sweep and extend target;
		// if the sweep added nothing (rows in flight on this worker), wait
		// for the next completion broadcast instead of spinning.
		if q.pendingCountLocked() == 0 {
			return
		}
		q.mu.Unlock()
		q.sweepPending()
		q.mu.Lock()
		if q.done >= q.queued && !q.closed && !expired {
			q.cond.Wait()
		}
		target = q.queued
	}
	if expired {
		slog.Warn("[traffic] search ran before the full-text index caught up", "pending", target-q.done, "db_pending", q.pendingCountLocked())
	}
}

// pendingCountLocked counts live (non-dead-lettered) pending rows. The caller
// holds q.mu; the worker never needs q.mu for DB work, so this cannot deadlock
// with indexing. A read error is treated as zero with a log line: searches
// degrade to the pre-TR-18 behavior rather than hanging on a broken read.
func (q *ftsQueue) pendingCountLocked() int64 {
	if q.t == nil || q.t.db == nil {
		return 0
	}
	var n int64
	if err := q.t.db.QueryRow(`SELECT count(*) FROM ex_fts_pending WHERE COALESCE(dead,0)=0`).Scan(&n); err != nil {
		slog.Error("[traffic] failed to count pending full-text rows", "err", err)
		return 0
	}
	return n
}

func (q *ftsQueue) close() {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.stopSweep)
	}
	q.cond.Broadcast()
	q.mu.Unlock()
	<-q.exited
}

func (q *ftsQueue) run() {
	defer close(q.exited)
	for {
		q.mu.Lock()
		for len(q.jobs) == 0 && !q.closed {
			q.cond.Wait()
		}
		if q.closed {
			q.mu.Unlock()
			return
		}
		j := q.jobs[0]
		q.jobs[0] = ftsJob{}
		q.jobs = q.jobs[1:]
		if len(q.jobs) == 0 {
			q.jobs = nil
		}
		q.mu.Unlock()

		q.index(j)

		q.mu.Lock()
		delete(q.inflight, j.rowid)
		q.done++
		q.cond.Broadcast()
		q.mu.Unlock()
	}
}

func (q *ftsQueue) index(j ftsJob) {
	lockStart := time.Now()
	q.t.wmu.Lock()
	defer q.t.wmu.Unlock()
	// Stage timings distinguish lock wait (recordBounded contention) from
	// the FTS insert/delete/commit work itself (hold duration stalls record()).
	var lockWait, insertDur, deleteDur, commitDur time.Duration
	lockWait = time.Since(lockStart)
	started := time.Now()
	defer func() {
		if d := time.Since(started); d > time.Second {
			slog.Warn("[traffic] slow fts index", "exchange", j.id, "dur", d, "lockwait", lockWait, "insert", insertDur, "delete", deleteDur, "commit", commitDur)
		}
	}()
	// fail accounts the attempt AFTER any open tx is rolled back, so the
	// attempts UPDATE never contends with this goroutine's own transaction.
	fail := func(tx *sql.Tx) {
		if tx != nil {
			_ = tx.Rollback()
		}
		q.recordIndexFailure(j)
	}
	tx, err := q.t.db.Begin()
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
		fail(nil)
		return
	}
	defer tx.Rollback() //nolint:errcheck
	t0 := time.Now()
	_, err = tx.Exec(`INSERT INTO ex_fts(rowid,content)
SELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
WHERE p.rowid=? AND p.id=?`, j.rowid, j.id)
	insertDur = time.Since(t0)
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
		fail(tx)
		return
	}
	t0 = time.Now()
	_, err = tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id)
	deleteDur = time.Since(t0)
	if err != nil {
		slog.Error("[traffic] failed to clear pending full-text entry", "exchange", j.id, "err", err)
		fail(tx)
		return
	}
	t0 = time.Now()
	err = tx.Commit()
	commitDur = time.Since(t0)
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
		fail(tx)
	}
}
