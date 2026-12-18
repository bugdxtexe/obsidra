package db

import (
	"net/url"
	"strings"
	"testing"
)

// PLAT-11: a database at the same schemaVersion but carrying a different
// schema.sql checksum is schema drift. Startup must refuse it rather than log
// a warning and run queries against a schema this binary did not build.
func TestCurrentVersionChecksumMismatchFailsClosed(t *testing.T) {
	const suffix = "_schema_checksum_it"
	d := openScratchDB(t, suffix)
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + suffix
	dsn := u.String()

	res, err := d.Exec(`UPDATE schema_migrations SET checksum=$1 WHERE version=$2`, strings.Repeat("0", 64), schemaVersion)
	if err != nil {
		t.Fatalf("tamper checksum: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("checksum rows updated = %d, want 1", n)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("close scratch DB: %v", err)
	}

	reopened, err := Open(dsn)
	if err == nil {
		_ = reopened.Close()
		t.Fatal("Open accepted a current-version database with a mismatched schema checksum")
	}
	if !strings.Contains(err.Error(), "schema checksum mismatch") {
		t.Fatalf("Open error = %v, want an actionable schema checksum mismatch", err)
	}
}
