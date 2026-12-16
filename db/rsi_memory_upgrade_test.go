package db

import (
	"context"
	"testing"
)

// Opening a v65 database keeps legacy-shaped KB/legislation/target-learning/fact
// rows readable with safe defaults, task-scoped learnings stay task-only, and a
// second open performs no additional migration rows.
func TestRSIMemoryUpgradeCompatV65(t *testing.T) {
	d := openScratchDB(t, "_rsi_memory_upgrade_it")
	ctx := context.Background()
	if schemaVersion < 65 {
		t.Fatalf("schemaVersion = %d, want >= 65", schemaVersion)
	}
	task, err := d.CreateTask("legacy upgrade task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Legacy-style KB row (minimal columns) defaults to active/usage 0 and is searchable.
	var kbID int64
	if err := d.QueryRow(`INSERT INTO kb_entries(title,description,detail,commands,tags) VALUES('Legacy KB Entry','legacy description','legacy detail','[]'::jsonb,'[]'::jsonb) RETURNING id`).Scan(&kbID); err != nil {
		t.Fatal(err)
	}
	kb, err := d.GetKBEntry(ctx, kbID)
	if err != nil || kb == nil || kb.Status != "active" || kb.UsageCount != 0 || kb.RetiredAt != nil {
		t.Fatalf("legacy kb = %+v err=%v", kb, err)
	}
	if hits, _ := d.SearchKBEntries(ctx, "legacy description", "", 5); len(hits) != 1 {
		t.Fatalf("legacy kb not searchable: %+v", hits)
	}
	// Legacy-style legislation row defaults to pending with no expiry.
	var legID int64
	if err := d.QueryRow(`INSERT INTO legislation_proposals(kind,title,description,detail,commands,tags) VALUES('kb','Legacy Proposal','desc','detail','[]'::jsonb,'[]'::jsonb) RETURNING id`).Scan(&legID); err != nil {
		t.Fatal(err)
	}
	leg, err := d.GetLegislationProposal(ctx, legID)
	if err != nil || leg == nil || leg.Status != "pending" || leg.ExpiresAt != nil || leg.AppliedAt != nil {
		t.Fatalf("legacy legislation = %+v err=%v", leg, err)
	}
	// Legacy target learning defaults to task scope and is selected only for its task.
	var tlID int64
	if err := d.QueryRow(`INSERT INTO target_learnings(task_id,host,kind,line,evidence_exchange_id,control_exchange_id,death_condition,status)
VALUES($1,'legacy.lab.local','fact','legacy task-only line','ex-legacy','', '{"host":"legacy.lab.local","contradict_status_codes":[403]}'::jsonb,'active') RETURNING id`, task.ID).Scan(&tlID); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetTargetLearningForTest(ctx, tlID)
	if err != nil || row == nil || row.ScopeKind != "task" || row.Status != "active" {
		t.Fatalf("legacy learning = %+v err=%v", row, err)
	}
	if rows, _ := d.ListActiveTargetLearnings(ctx, task.ID, "", "", 10); len(rows) != 1 {
		t.Fatalf("legacy learning not selected for task: %+v", rows)
	}
	// Legacy fact payload (no claim_key/supersede fields) is readable as current.
	var factID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'fact','{"summary":"legacy fact without claim key","confidence":"observed"}'::jsonb,5,'confirmed','agent') RETURNING id`, task.ExplorationID).Scan(&factID); err != nil {
		t.Fatal(err)
	}
	facts, _, err := d.ListFacts(ctx, FactListFilter{ExplorationID: task.ExplorationID})
	if err != nil || len(facts) != 1 || facts[0].ID != factID {
		t.Fatalf("legacy fact read = %+v err=%v", facts, err)
	}
	// Legacy Dreamer batch remains readable.
	var batchID int64
	if err := d.QueryRow(`INSERT INTO task_dreamer_batches(task_id,input_hash,payload) VALUES($1,$2,'{"proposals":[]}'::json) RETURNING id`, task.ID, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").Scan(&batchID); err != nil {
		t.Fatal(err)
	}
	if list, _, err := d.DreamerBatches(ctx, task.ID, 0, 10); err != nil || len(list) != 1 || list[0].ID != batchID {
		t.Fatalf("legacy dreamer batch = %+v err=%v", list, err)
	}
	// New tables exist and start empty for this task; proposals/blindspots read cleanly.
	if props, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{TaskID: task.ID}, 10, 0); err != nil || len(props) != 0 {
		t.Fatalf("fresh proposals = %+v err=%v", props, err)
	}
	if bs, _, err := d.ListBlindspots(ctx, BlindspotFilter{TaskID: task.ID}, 10, 0); err != nil || len(bs) != 0 {
		t.Fatalf("fresh blindspots = %+v err=%v", bs, err)
	}
	// Second open adds no duplicate migration row.
	d2 := openScratchDB(t, "_rsi_memory_upgrade_it")
	var rows int
	if err := d2.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=$1`, schemaVersion).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("schema_migrations rows for %d = %d err=%v, want 1", schemaVersion, rows, err)
	}
}
