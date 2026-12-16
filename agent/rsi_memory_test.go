package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

func rsiMemoryTools(t *testing.T) (*ToolSet, *db.DB, *db.Task) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("rsi memory agent test", "probe api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "work#1")
	ts.SetTaskID(task.ID)
	return ts, d, task
}

func TestRecordFactMemoryDedupeSupersessionAndCurrentViews(t *testing.T) {
	ts, _, _ := rsiMemoryTools(t)
	rf := ts.recordFact()
	ctx := context.Background()
	// Legacy call: unchanged "fact recorded: N" output (unless additive fields used).
	res, err := rf.Call(ctx, json.RawMessage(`{"summary":"legacy fact about api lab","confidence":"observed"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "fact recorded:") {
		t.Fatalf("legacy record_fact output: err=%v res=%s", err, res.Flatten())
	}
	// Explicit supersedes/claim key returns additive JSON fields and supersedes prior.
	res, err = rf.Call(ctx, json.RawMessage(`{"summary":"newer fact about api lab","claim_key":"legacy fact about api lab","confidence":"observed","supersedes":`+jsonNumFromFlatten(res.Flatten())+`}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("superseding record_fact failed: err=%v res=%s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("additive output not JSON: %s err=%v", res.Flatten(), err)
	}
	if ids, ok := out["superseded_fact_ids"].([]any); !ok || len(ids) != 1 {
		t.Fatalf("superseded_fact_ids = %#v", out["superseded_fact_ids"])
	}
	// Current-only list_facts hides the superseded fact; include_superseded shows both.
	cur, err := statusJSON(ts.listFacts().Call(ctx, json.RawMessage(`{}`), nil))
	if err != nil {
		t.Fatal(err)
	}
	if facts, _ := cur["facts"].([]any); len(facts) != 1 {
		t.Fatalf("current facts = %#v", cur["facts"])
	}
	all, err := statusJSON(ts.listFacts().Call(ctx, json.RawMessage(`{"include_superseded":true}`), nil))
	if err != nil {
		t.Fatal(err)
	}
	allFacts, _ := all["facts"].([]any)
	nonOrigin := 0
	for _, f := range allFacts {
		if fm, _ := f.(map[string]any); fm != nil && fm["state"] != "origin" {
			nonOrigin++
		}
	}
	if nonOrigin != 2 {
		t.Fatalf("include_superseded facts = %#v", all["facts"])
	}
	if strings.Contains(mustJSONString(cur), "legacy fact about api lab") {
		t.Fatalf("superseded fact text leaked into current view: %s", mustJSONString(cur))
	}
	// graph_overview recent_facts is current-only (hidden superseded summary absent).
	ov := ts.graphOverviewData()
	ovJSON, _ := json.Marshal(ov)
	if strings.Contains(string(ovJSON), "legacy fact about api lab") {
		t.Fatalf("superseded fact leaked into graph_overview: %s", ovJSON)
	}
	if !strings.Contains(string(ovJSON), "newer fact about api lab") {
		t.Fatalf("current fact missing from graph_overview: %s", ovJSON)
	}
}

func TestRecordBlindspotToolAndKBUsage(t *testing.T) {
	ts, _, task := rsiMemoryTools(t)
	ctx := context.Background()
	// record_blindspot is registered on worker/main tool surfaces.
	found := false
	for _, tool := range ts.WorkerTools() {
		if tool.Name() == "record_blindspot" {
			found = true
		}
	}
	if !found {
		t.Fatal("record_blindspot not in worker tools")
	}
	res, err := ts.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"missing replay evidence for idor","category":"missing_evidence","detail":"needs second account"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_blindspot failed: err=%v res=%s", err, res.Flatten())
	}
	// Second call same summary increments occurrences.
	_, _ = ts.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"missing replay evidence for idor","category":"missing_evidence"}`), nil)
	list, _, err := ts.ts.DB().ListBlindspots(ctx, db.BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(list) != 1 || list[0].Occurrences != 2 {
		t.Fatalf("blindspots = %+v err=%v", list, err)
	}
	// KB usage logging via optional store interface.
	id, err := ts.ts.DB().AddKBEntry(ctx, db.KBEntry{Title: "Agent KB Usage Test " + time.Now().Format("150405.000000000"), Description: "ssrf technique", Detail: "ssrf detail", Tags: []string{"ssrf"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = ts.ts.DB().Exec(`DELETE FROM kb_entries WHERE id=$1`, id)
		_, _ = ts.ts.DB().Exec(`DELETE FROM kb_usage WHERE kb_id=$1`, id)
	})
	ks := &usageKBStore{db: ts.ts.DB(), id: id}
	ts.SetKB(ks)
	res, err = ts.kbSearchTool().Call(ctx, json.RawMessage(`{"query":"ssrf technique"}`), nil)
	if err != nil || res.IsError || ks.recorded == 0 {
		t.Fatalf("kb_search usage logging: err=%v res=%s recorded=%d", err, res.Flatten(), ks.recorded)
	}
	entry, _ := ts.ts.DB().GetKBEntry(ctx, id)
	if entry.UsageCount != 1 || entry.LastUsedAt == nil {
		t.Fatalf("kb usage counters = %+v", entry)
	}
}

func jsonNumFromFlatten(s string) string {
	// "fact recorded: 12" -> "12"
	idx := strings.LastIndex(s, ":")
	if idx < 0 {
		return "0"
	}
	return strings.TrimSpace(s[idx+1:])
}

func mustJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func statusJSON(res actool.Result, err error) (map[string]any, error) {
	if err != nil {
		return nil, err
	}
	if res.IsError {
		return nil, errTestResult(res.Flatten())
	}
	out := map[string]any{}
	if uerr := json.Unmarshal([]byte(res.Flatten()), &out); uerr != nil {
		return nil, uerr
	}
	return out, nil
}

type testResultErr string

func (e testResultErr) Error() string { return string(e) }

func errTestResult(s string) error { return testResultErr(s) }

// usageKBStore wraps a *db.DB as an agent KBStore and implements the optional
// usage-logging interface.
type usageKBStore struct {
	db       *db.DB
	id       int64
	recorded int
}

func (s *usageKBStore) SearchKBEntries(ctx context.Context, query, tag string, limit int) ([]db.KBBrief, error) {
	// Return the fixture entry directly so this usage-logging test does not depend
	// on the shared DB's accumulated KB corpus/search load bound.
	if s.id > 0 {
		e, err := s.db.GetKBEntry(ctx, s.id)
		if err != nil {
			return nil, err
		}
		if e != nil {
			return []db.KBBrief{{ID: e.ID, Title: e.Title, Description: e.Description, Tags: e.Tags, Score: 1}}, nil
		}
	}
	return s.db.SearchKBEntries(ctx, query, tag, limit)
}
func (s *usageKBStore) GetKBEntry(ctx context.Context, id int64) (*db.KBEntry, error) {
	return s.db.GetKBEntry(ctx, id)
}
func (s *usageKBStore) AddKBEntry(ctx context.Context, e db.KBEntry) (int64, error) {
	return s.db.AddKBEntry(ctx, e)
}
func (s *usageKBStore) RecordKBUsage(ctx context.Context, u db.KBUsage) (db.KBUsage, error) {
	s.recorded++
	return s.db.RecordKBUsage(ctx, u)
}
