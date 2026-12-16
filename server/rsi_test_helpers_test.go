package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

// Shared helpers for RSI operator-route tests added by 001-rsi-remaining-backlog.
// They keep DB-backed handler tests isolated with unique fixtures and clean up
// rows they create; they never use real credentials or live target data.

// rsiTestOpenDB opens the configured test database or skips when no DSN is set.
func rsiTestOpenDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("test postgres not configured: %v", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

// rsiTestServerWithDB returns a minimal Server backed by the test database.
func rsiTestServerWithDB(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	pg := rsiTestOpenDB(t)
	return &Server{m: &Manager{pg: pg}}, pg
}

// rsiCleanupSetting removes one or more settings rows before and after a test.
func rsiCleanupSetting(t *testing.T, pg *db.DB, keys ...string) {
	t.Helper()
	cleanup := func() {
		for _, k := range keys {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
}

// rsiAssertNoSentinel fails when any reserved sentinel value appears in output.
func rsiAssertNoSentinel(t *testing.T, output string, sentinels ...string) {
	t.Helper()
	for _, s := range sentinels {
		if s == "" {
			continue
		}
		if strings.Contains(output, s) {
			t.Fatalf("sentinel value leaked into output: %q", s)
		}
	}
}
