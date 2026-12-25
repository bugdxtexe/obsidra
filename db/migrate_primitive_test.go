package db

import "testing"

// A v76 database may already contain primitive findings. Re-running the
// schema pre-clean during the v76->v77 migration must preserve them instead of
// silently rewriting them to pending.
func TestMigrationPreservesPrimitiveFindings(t *testing.T) {
	d := openSchemaTestDB(t)
	var id int64
	if err := d.QueryRow(`INSERT INTO findings(vulnclass,status,severity,name) VALUES('idor','primitive','high','migration fixture') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, id) })
	// Simulate a v76 database marker, then open a second connection so the
	// migration runs schema.sql's pre-clean against the existing primitive row.
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >= 76`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO schema_migrations(version, checksum) VALUES(76, '')`); err != nil {
		t.Fatal(err)
	}
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("reopen at v77: %v", err)
	}
	defer d2.Close()
	var status string
	if err := d2.QueryRow(`SELECT status FROM findings WHERE id=$1`, id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != FindingPrimitive {
		t.Fatalf("primitive finding status after v76->v77 migration = %q, want %q", status, FindingPrimitive)
	}
}
