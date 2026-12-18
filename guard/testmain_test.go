package guard

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"obsidra/db"
)

// TestMain serializes guard's shared-database tests with the db, server and
// agent suites. Guard creates and cleans tasks in the ordinary test database;
// running that DDL/DML alongside the archive suite's table-wide lock can
// deadlock even though both packages use independent test data.
func TestMain(m *testing.M) {
	os.Exit(runWithTestDBLock(m))
}

func runWithTestDBLock(m *testing.M) int {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guard tests: postgres is not reachable (%s); failing the suite\n", dsn)
		return 1
	}
	defer conn.Close()
	if conn.Ping() != nil {
		if created, cerr := db.Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			fmt.Fprintf(os.Stderr, "guard tests: postgres is not reachable (%s); failing the suite\n", dsn)
			return 1
		}
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "guard tests: acquire suite lock: %v; failing the suite\n", err)
		return 1
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}
