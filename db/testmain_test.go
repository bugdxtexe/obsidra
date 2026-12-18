package db

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// db test suite. Packages agent and server hold the same lock, so parallel
// `go test ./...` runs serialize across packages on the shared dev DB and
// avoid cross-package cleanup races (e.g. DELETE FROM assets WHERE id > X
// from one package deleting assets created by another).
func TestMain(m *testing.M) {
	dsn, _, err := DSN()
	if err != nil {
		// No DB configured — tests that need PG will skip themselves.
		os.Exit(runAndDropScratch(m))
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "db tests: postgres is not reachable (%s); failing the suite\n", dsn)
		os.Exit(1)
	}
	if conn.Ping() != nil {
		// A fresh DSN names a database nothing has created yet: Open creates it
		// (ensureDatabase), and until then Ping fails. Skipping the lock here would
		// run this suite unlocked alongside another package's suite on the same
		// database, and archive-job claiming is database-wide, so the two would
		// claim each other's jobs.
		if created, cerr := Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			// A configured database that stays unreachable must fail the suite,
			// never exit 0 with zero executed database tests.
			fmt.Fprintf(os.Stderr, "db tests: postgres is not reachable (%s); failing the suite\n", dsn)
			os.Exit(1)
		}
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "db tests: acquire advisory lock: %v; failing the suite\n", err)
		os.Exit(1)
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(runAndDropScratch(m))
}
