package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// PG-gated lifecycle for kb_entries (schema v51): seed idempotency, add →
// search brief → get full, tag filter, duplicate-title rejection.
func TestKBEntriesPG(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()
	ctx := context.Background()

	title := fmt.Sprintf("kb pg lifecycle %d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM kb_entries WHERE title=$1`, title) })

	// Seed is idempotent by title.
	n1, err := d.SeedKBEntries(ctx, []KBEntry{{Title: title, Description: "lifecycle probe", Detail: "detail body", Tags: []string{"web"}}})
	if err != nil || n1 != 1 {
		t.Fatalf("first seed n=%d err=%v, want 1/nil", n1, err)
	}
	n2, err := d.SeedKBEntries(ctx, []KBEntry{{Title: title, Description: "lifecycle probe", Detail: "detail body", Tags: []string{"web"}}})
	if err != nil || n2 != 0 {
		t.Fatalf("second seed n=%d err=%v, want 0/nil", n2, err)
	}

	// Add duplicate title directly must error (append-only).
	if _, err := d.AddKBEntry(ctx, KBEntry{Title: title, Description: "dup", Detail: "x"}); err == nil {
		t.Fatal("duplicate title accepted, want error")
	}

	hits, err := d.SearchKBEntries(ctx, "lifecycle probe", "web", 5)
	if err != nil {
		t.Fatal(err)
	}
	var found *KBBrief
	for i := range hits {
		if hits[i].Title == title {
			found = &hits[i]
		}
	}
	if found == nil {
		t.Fatalf("search did not return seeded entry: %+v", hits)
	}
	if found.Score <= 0 || found.ID == 0 {
		t.Fatalf("brief malformed: %+v", found)
	}

	full, err := d.GetKBEntry(ctx, found.ID)
	if err != nil || full == nil || full.Detail != "detail body" {
		t.Fatalf("get full = %+v err=%v", full, err)
	}
	missing, err := d.GetKBEntry(ctx, 999999999)
	if err != nil || missing != nil {
		t.Fatalf("missing get = %+v err=%v, want nil/nil", missing, err)
	}
}
