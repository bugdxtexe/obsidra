package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// PG-free contract for schema v55 (the dreamer port): the three dreamer
// tables, the paging index and the lease-invalidation trigger are present in
// schema.sql, guarded so re-running the script is idempotent.
func TestDreamerSchemaV55Contract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	for _, s := range []string{
		"CREATE TABLE IF NOT EXISTS task_dreamer_batches",
		"CREATE INDEX IF NOT EXISTS task_dreamer_batches_page ON task_dreamer_batches(task_id, id DESC)",
		"CREATE TABLE IF NOT EXISTS task_dreamer_state",
		"CREATE TABLE IF NOT EXISTS task_dreamer_activity",
		"CREATE OR REPLACE FUNCTION invalidate_dreamer_lease()",
		"DROP TRIGGER IF EXISTS invalidate_dreamer_lease ON tasks;",
		"AFTER UPDATE OF paused, queued, status, deleted_at, archived_at ON tasks",
	} {
		if !strings.Contains(schemaSQL, s) {
			t.Errorf("schema.sql missing %q", s)
		}
	}
}

func TestDreamerBatchIsolationPagingAndIdempotence(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	first, err := d.CreateTask("memory fixture", "compare reports", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(first.ID)
	second, err := d.CreateTask("other fixture", "compare records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(second.ID)
	ctx := context.Background()
	payload := func(id int64, text string) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","text":%q}`, id, text))
	}
	save := func(id int64, hash, text string, want bool) {
		t.Helper()
		ok, err := d.SaveDreamerBatch(ctx, id, strings.Repeat(hash, 64), payload(id, text))
		if err != nil || ok != want {
			t.Fatalf("save: %v %v", ok, err)
		}
	}
	save(first.ID, "a", "ORIGINAL", true)
	save(first.ID, "a", "MUST_NOT_OVERWRITE", false)
	save(second.ID, "a", "OTHER_TASK", true)
	save(first.ID, "b", "NEWER", true)
	page, more, err := d.DreamerBatches(ctx, first.ID, 0, 1)
	if err != nil || !more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "NEWER") {
		t.Fatalf("first page: %+v %v %v", page, more, err)
	}
	page, more, err = d.DreamerBatches(ctx, first.ID, page[0].ID, 1)
	if err != nil || more || len(page) != 1 || !strings.Contains(string(page[0].Payload), "ORIGINAL") {
		t.Fatalf("second page: %+v %v %v", page, more, err)
	}
	if strings.Contains(string(page[0].Payload), "OTHER_TASK") || strings.Contains(string(page[0].Payload), "MUST_NOT_OVERWRITE") {
		t.Fatal("wrong task or replacement payload")
	}
	if _, err := d.SaveDreamerBatch(ctx, first.ID, strings.Repeat("c", 64), payload(second.ID, "wrong identity")); err == nil {
		t.Fatal("cross-task envelope accepted")
	}
	if _, _, err := d.DreamerBatches(ctx, first.ID, 0, 21); err == nil {
		t.Fatal("unbounded page accepted")
	}
	// A candidate page skips empty attempts (and proposal-less rows) before
	// LIMIT, so the cursor walks only rows that carry proposals.
	empty := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, first.ID))
	if ok, err := d.SaveDreamerBatch(ctx, first.ID, strings.Repeat("e", 64), empty); err != nil || !ok {
		t.Fatal("save empty attempt", ok, err)
	}
	withProposal := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"advice","text":"CANDIDATE_TEXT"}]}`, first.ID))
	if ok, err := d.SaveDreamerBatch(ctx, first.ID, strings.Repeat("f", 64), withProposal); err != nil || !ok {
		t.Fatal("save candidate", ok, err)
	}
	candidates, _, err := d.DreamerCandidates(ctx, first.ID, 0, 10)
	if err != nil || len(candidates) != 1 || !strings.Contains(string(candidates[0].Payload), "CANDIDATE_TEXT") {
		t.Fatalf("candidate page: %+v %v", candidates, err)
	}
	if err := d.DeleteTask(first.ID); err != nil {
		t.Fatal(err)
	}
	page, _, err = d.DreamerBatches(ctx, first.ID, 0, 10)
	if err != nil || len(page) != 0 {
		t.Fatalf("delete left candidates: %+v %v", page, err)
	}
}

func TestDreamerBatchSurvivesReopen(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	task, err := d.CreateTask("reopen fixture", "review records", nil, 0, 0)
	if err != nil {
		d.Close()
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","text":"KEPT"}`, task.ID))
	if ok, err := d.SaveDreamerBatch(t.Context(), task.ID, strings.Repeat("a", 64), payload); err != nil || !ok {
		t.Fatal("save before reopen", ok, err)
	}
	d.Close()
	d, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	rows, _, err := d.DreamerBatches(t.Context(), task.ID, 0, 10)
	if err != nil || len(rows) != 1 || string(rows[0].Payload) != string(payload) {
		t.Fatal("reopen lost the candidate", rows, err)
	}
}
