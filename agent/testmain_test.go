package agent

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"obsidra/db"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// Account-tool attempts are append-logged; keep the suite's log in a temp dir so
	// tests never write into the real ~/.obsidra vault directory.
	dir, err := os.MkdirTemp("", "obsidra-agent-test-*")
	if err == nil {
		accountToolEventsFile = filepath.Join(dir, "test_account_tool_events.jsonl")
	}
	code := runAgentTests(m)
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	os.Exit(code)
}

func runAgentTests(m *testing.M) int {
	dsn, _, err := db.DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent tests: postgres is not reachable (%s); failing the suite\n", dsn)
		return 1
	}
	defer conn.Close()
	if conn.Ping() != nil {
		// A fresh DSN names a database nothing has created yet: db.Open creates
		// it. If the database is still unreachable, fail loudly instead of
		// silently skipping every DB-backed test.
		if created, cerr := db.Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			fmt.Fprintf(os.Stderr, "agent tests: postgres is not reachable (%s); failing the suite\n", dsn)
			return 1
		}
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "agent tests: acquire advisory lock: %v; failing the suite\n", err)
		return 1
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}
