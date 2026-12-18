package server

import (
	"database/sql"
	"fmt"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"obsidra/db"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "server tests: postgres is not reachable (%s); failing the suite\n", dsn)
		os.Exit(1)
	}
	if conn.Ping() != nil {
		// A fresh DSN names a database nothing has created yet; db.Open creates it.
		// Skipping the lock here would run this suite unlocked alongside db/ suite on
		// the same database, and archive-job claiming is database-wide.
		if created, cerr := db.Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			fmt.Fprintf(os.Stderr, "server tests: postgres is not reachable (%s); failing the suite\n", dsn)
			os.Exit(1)
		}
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "server tests: acquire advisory lock: %v; failing the suite\n", err)
		os.Exit(1)
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
