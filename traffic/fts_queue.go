package traffic

import (
	"log/slog"
	"sync"
	"time"
)

// ftsPendingSchema holds index text that is committed with its exchange but not
// yet in ex_fts. A crash or kill loses nothing: Open queues what is left.
const ftsPendingSchema = `CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL
);`

const ftsWaitLimit = 30 * time.Second

type ftsJob struct {
	rowid int64
	id    string
}

type ftsQueue struct {
	t      *Traffic
	mu     sync.Mutex
	cond   *sync.Cond
	jobs   []ftsJob
	queued int64
	done   int64
	closed bool
	exited chan struct{}
}

func newFTSQueue(t *Traffic) *ftsQueue {
	q := &ftsQueue{t: t, exited: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	go q.run()
	return q
}

func (q *ftsQueue) resume() {
	rows, err := q.t.db.Query(`SELECT rowid, id FROM ex_fts_pending ORDER BY rowid`)
	if err != nil {
		slog.Error("[traffic] failed to read pending full-text entries", "err", err)
		return
	}
	var jobs []ftsJob
	for rows.Next() {
		var j ftsJob
		if err := rows.Scan(&j.rowid, &j.id); err == nil {
			jobs = append(jobs, j)
		}
	}
	rows.Close()
	if len(jobs) > 0 {
		slog.Info("[traffic] indexing exchanges left unindexed by the last run", "count", len(jobs))
	}
	for _, j := range jobs {
		q.add(j)
	}
}

func (q *ftsQueue) add(j ftsJob) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.jobs = append(q.jobs, j)
	q.queued++
	q.cond.Broadcast()
}

func (q *ftsQueue) wait() {
	q.mu.Lock()
	defer q.mu.Unlock()
	target := q.queued
	if q.done >= target {
		return
	}
	expired := false
	timer := time.AfterFunc(ftsWaitLimit, func() {
		q.mu.Lock()
		expired = true
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer timer.Stop()
	for q.done < target && !q.closed && !expired {
		q.cond.Wait()
	}
	if expired {
		slog.Warn("[traffic] search ran before the full-text index caught up", "pending", target-q.done)
	}
}

func (q *ftsQueue) close() {
	q.mu.Lock()
	q.closed = true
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
	tx, err := q.t.db.Begin()
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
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
		return
	}
	t0 = time.Now()
	_, err = tx.Exec(`DELETE FROM ex_fts_pending WHERE rowid=? AND id=?`, j.rowid, j.id)
	deleteDur = time.Since(t0)
	if err != nil {
		slog.Error("[traffic] failed to clear pending full-text entry", "exchange", j.id, "err", err)
		return
	}
	t0 = time.Now()
	err = tx.Commit()
	commitDur = time.Since(t0)
	if err != nil {
		slog.Error("[traffic] failed to write full-text index", "exchange", j.id, "err", err)
	}
}
