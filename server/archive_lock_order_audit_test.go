package server

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	pgdb "obsidra/db"
)

const archiveLockAuditAdvisoryKey int64 = 831729451

func archiveBackendHasCompactionLocks(pg *pgdb.DB, applicationName string) (bool, error) {
	var n int
	err := pg.QueryRow(`
SELECT count(*)
FROM pg_locks lock
JOIN pg_stat_activity activity ON activity.pid=lock.pid
WHERE activity.datname=current_database()
  AND activity.application_name=$1
  AND lock.locktype='relation'
  AND lock.granted
  AND lock.mode='ShareRowExclusiveLock'
  AND lock.relation='assets'::regclass`, applicationName).Scan(&n)
	return n > 0, err
}

func archiveBackendBlockedOnPhaseGate(pg *pgdb.DB, applicationName string) (bool, error) {
	var n int
	err := pg.QueryRow(`
SELECT count(*)
FROM pg_stat_activity activity
WHERE activity.datname=current_database()
  AND activity.application_name=$1
  AND activity.wait_event_type='Lock'
  AND activity.query ILIKE 'UPDATE task_archives SET phase=%'`, applicationName).Scan(&n)
	return n > 0, err
}

// PLAT-02: while another traffic operation owns wmu, archive compaction must
// wait for wmu BEFORE entering its PostgreSQL transaction. Pre-fix, it acquired
// the asset-table lock first and then blocked on wmu: a concurrent delete
// holding wmu would wait for the same table lock forever (a Go-mutex/PG-lock
// cycle PostgreSQL cannot detect).
//
// The test pauses the archive on the compact_database progress UPDATE with a
// transaction advisory lock, then acquires wmu as a delete would. Holding wmu
// without starting the conflicting delete transaction lets the test observe a
// bad lock order without hanging the suite forever.
func TestArchiveTaskAcquiresTrafficLockBeforeCompactionTableLocks(t *testing.T) {
	const appName = "obsidra_archive_lock_order_audit"
	t.Setenv("PGAPPNAME", appName)
	fixture := newReconArchiveServerFixture(t, "lock-order")
	pg := fixture.server.m.pg
	tr := fixture.server.m.traffic

	var backendCount int
	err := pg.QueryRow(`SELECT count(*) FROM pg_stat_activity
WHERE datname=current_database() AND application_name=$1`, appName).Scan(&backendCount)
	if err != nil {
		t.Fatal(err)
	}
	if backendCount == 0 {
		t.Fatal("archive audit connection is not tagged with the test application_name")
	}

	gateFunction := fmt.Sprintf("audit_archive_phase_gate_%d", fixture.job.ID)
	gateTrigger := fmt.Sprintf("audit_archive_phase_gate_%d", fixture.job.ID)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DROP TRIGGER IF EXISTS ` + gateTrigger + ` ON task_archives`)
		_, _ = pg.Exec(`DROP FUNCTION IF EXISTS ` + gateFunction + `()`)
	})
	if _, err := pg.Exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $body$
BEGIN
 IF NEW.phase='compact_database' THEN
   PERFORM pg_advisory_xact_lock(%d);
 END IF;
 RETURN NEW;
END
$body$`, gateFunction, archiveLockAuditAdvisoryKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON task_archives
FOR EACH ROW WHEN (NEW.id = %d) EXECUTE FUNCTION %s()`, gateTrigger, fixture.job.ID, gateFunction)); err != nil {
		t.Fatal(err)
	}

	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin.SetMaxOpenConns(1)
	conn, err := admin.Conn(context.Background())
	if err != nil {
		_ = admin.Close()
		t.Fatal(err)
	}
	gateHeld := false
	releaseGate := func() {
		if gateHeld {
			_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, archiveLockAuditAdvisoryKey)
			gateHeld = false
		}
	}
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1)`, archiveLockAuditAdvisoryKey); err != nil {
		_ = conn.Close()
		_ = admin.Close()
		t.Fatal(err)
	}
	gateHeld = true

	lockHeldByTest := false
	unlockTest := func() {
		if lockHeldByTest {
			tr.UnlockHostDeletion()
			lockHeldByTest = false
		}
	}
	var runErr error
	finished := make(chan struct{})
	defer func() {
		// A failed assertion must release wmu and the phase gate so the archive
		// goroutine can finish before server/manager cleanup closes pools.
		unlockTest()
		releaseGate()
		select {
		case <-finished:
		case <-time.After(20 * time.Second):
			t.Error("archive goroutine did not finish after the test released its locks")
		}
		_ = conn.Close()
		_ = admin.Close()
	}()
	go func() {
		runErr = fixture.server.archiveTask(fixture.job)
		close(finished)
	}()

	// Wait until the archive is parked inside the compact_database progress
	// UPDATE. Its own wmu from snapshot_traffic has been released by then, so
	// the test can now model a concurrent delete that owns wmu before its DB tx.
	waitDeadline := time.NewTimer(20 * time.Second)
	defer waitDeadline.Stop()
	waitTicker := time.NewTicker(10 * time.Millisecond)
	defer waitTicker.Stop()
	for {
		blocked, err := archiveBackendBlockedOnPhaseGate(pg, appName)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-finished:
			t.Fatalf("archive finished before the compact_database gate (runErr=%v)", runErr)
		case <-waitDeadline.C:
			t.Fatal("archive did not reach the compact_database progress gate")
		case <-waitTicker.C:
		}
	}

	tr.LockHostDeletion()
	lockHeldByTest = true
	releaseGate()

	// Correct code is blocked on Go's traffic mutex and holds no PostgreSQL
	// table lock. The old ordering locks assets/anchors/observations first and
	// only then waits on wmu, which this query detects by application_name.
	lockOrderViolation := false
	probeDeadline := time.Now().Add(time.Second)
	for time.Now().Before(probeDeadline) {
		holds, err := archiveBackendHasCompactionLocks(pg, appName)
		if err != nil {
			t.Fatal(err)
		}
		if holds {
			lockOrderViolation = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	unlockTest()
	select {
	case <-finished:
	case <-time.After(15 * time.Second):
		t.Fatal("archive did not finish after traffic write lock was released")
	}
	if runErr != nil {
		t.Fatalf("archive failed after lock release: %v", runErr)
	}
	if lockOrderViolation {
		t.Fatal("archive acquired asset table locks before waiting for traffic wmu; a delete holding wmu and waiting for those table locks deadlocks")
	}
	var trafficRows int
	if err := tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, fixture.host).Scan(&trafficRows); err != nil {
		t.Fatal(err)
	}
	if trafficRows != 0 {
		t.Fatalf("traffic rows after archive = %d, want 0", trafficRows)
	}
}
