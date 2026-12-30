package db

import (
	"strings"
	"testing"
)

// schema.sql must be complete on its own: runtime-created tables are part of
// the versioned schema and covered by its checksum.
func TestSchemaSQLOwnsRuntimeTables(t *testing.T) {
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS schema_migrations",
		"CREATE TABLE IF NOT EXISTS llm_usage",
		"CREATE TABLE IF NOT EXISTS llm_records",
		"actual_model   TEXT",
		"generation_id  TEXT",
		"raw_request   TEXT",
		"raw_response  TEXT",
	} {
		if !strings.Contains(schemaSQL, want) {
			t.Fatalf("schema.sql missing %q", want)
		}
	}
	if schemaVersion != 85 {
		t.Fatalf("schemaVersion = %d, want 85", schemaVersion)
	}
}

// Opening a brand-new database must create llm_usage/llm_records without any
// Go ensure helper being called first.
func TestFreshDatabaseOwnsRuntimeTablesFromSchema(t *testing.T) {
	d := openScratchDB(t, "_schema_init_it")
	for _, table := range []string{"schema_migrations", "llm_usage", "llm_records"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("fresh database missing table %s", table)
		}
	}
	var checksumCol, rawReqCol, actualModelCol bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='schema_migrations' AND column_name='checksum')`).Scan(&checksumCol); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='llm_records' AND column_name='raw_request')`).Scan(&rawReqCol); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_name='llm_usage' AND column_name='actual_model')`).Scan(&actualModelCol); err != nil {
		t.Fatal(err)
	}
	if !checksumCol || !rawReqCol || !actualModelCol {
		t.Fatalf("fresh schema columns missing: checksum=%v raw_request=%v actual_model=%v", checksumCol, rawReqCol, actualModelCol)
	}
}
