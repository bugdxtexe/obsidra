package db

import (
	"context"
	"testing"
	"time"
)

func TestPruneLLMRecordsByAgeAndLimit(t *testing.T) {
	d := openScratchDB(t, "_llmrec_gc_it")
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatalf("ensure llm_records: %v", err)
	}
	ctx := context.Background()
	if _, err := d.ExecContext(ctx, `DELETE FROM llm_records`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_records`) })

	insert := func(model string, ageDays int) {
		r := &LLMRecord{Model: model, Status: "ok", RequestBody: "req", ResponseBody: "resp"}
		if err := d.InsertLLMRecord(r); err != nil {
			t.Fatal(err)
		}
		if ageDays > 0 {
			if _, err := d.ExecContext(ctx, `UPDATE llm_records SET ts = now() - make_interval(days => $2) WHERE model=$1`, model, ageDays); err != nil {
				t.Fatal(err)
			}
		}
	}
	insert("old-1", 200)
	insert("old-2", 190)
	insert("fresh-1", 0)
	insert("fresh-2", 0)

	deleted, err := d.PruneLLMRecords(ctx, 90*24*time.Hour, 500)
	if err != nil {
		t.Fatalf("PruneLLMRecords: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted %d old rows, want 2", deleted)
	}
	var rows int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM llm_records`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("rows after age prune = %d, want 2", rows)
	}

	insert("fresh-3", 0)
	insert("fresh-4", 0)
	deleted, err = d.PruneLLMRecordsToLimit(ctx, 2, 500)
	if err != nil {
		t.Fatalf("PruneLLMRecordsToLimit: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted %d overflow rows, want 2", deleted)
	}
	var oldestModel, newestModel string
	if err := d.QueryRowContext(ctx, `SELECT model FROM llm_records ORDER BY ts ASC, id ASC LIMIT 1`).Scan(&oldestModel); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT model FROM llm_records ORDER BY ts DESC, id DESC LIMIT 1`).Scan(&newestModel); err != nil {
		t.Fatal(err)
	}
	if oldestModel == "" || newestModel == "" || oldestModel == newestModel {
		t.Fatalf("remaining rows = oldest %q newest %q, want two distinct rows", oldestModel, newestModel)
	}

	statsRows, oldest, newest, bytes, err := d.LLMRecordStats(ctx)
	if err != nil {
		t.Fatalf("LLMRecordStats: %v", err)
	}
	if statsRows != 2 || oldest.IsZero() || newest.IsZero() || bytes <= 0 {
		t.Fatalf("stats = rows %d oldest %v newest %v bytes %d", statsRows, oldest, newest, bytes)
	}
	if _, err := d.PruneLLMRecords(ctx, 0, 500); err == nil {
		t.Fatal("PruneLLMRecords(0) must refuse")
	}
	if _, err := d.PruneLLMRecordsToLimit(ctx, -1, 500); err == nil {
		t.Fatal("PruneLLMRecordsToLimit(-1) must refuse")
	}
}
