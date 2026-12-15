package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func recordFactToolSet(t *testing.T) *ToolSet {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("record_fact alias test", "probe api.lab.local", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := NewToolSet(d.Exploration(task.ExplorationID), "work#2")
	ts.SetTaskID(task.ID)
	return ts
}

// Task 83 work#2 sent {"fact":[{...}]} (singular key); the old handler ignored
// the unknown key and reported "summary cannot be empty". Accept the legacy
// alias and keep a useful error for a genuinely empty fact.
func TestRecordFactAcceptsSingularFactAlias(t *testing.T) {
	ts := recordFactToolSet(t)
	rf := ts.recordFact()
	res, err := rf.Call(context.Background(), json.RawMessage(`{"fact":[{"summary":"staging exposes local-auth endpoints","detail":"GET local-auth/get-msisdn returned 200","evidence":"curl ... -> 200","confidence":"observed"}]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("singular fact alias must be accepted: err=%v res=%s", err, res.Flatten())
	}
	facts, lerr := ts.ts.ListByKind(db.KindFact, 10)
	if lerr != nil || len(facts) == 0 {
		t.Fatalf("facts = %d err=%v, want at least the recorded fact", len(facts), lerr)
	}
	found := false
	for _, f := range facts {
		if strings.Contains(missedPayloadTextProbe(f), "staging exposes local-auth endpoints") {
			found = true
		}
	}
	if !found {
		t.Fatalf("stored facts missing the alias summary: %+v", facts)
	}

	res, err = rf.Call(context.Background(), json.RawMessage(`{"summary":"   "}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "facts") {
		t.Fatalf("empty fact error must mention the facts key: err=%v res=%s", err, res.Flatten())
	}
}

func missedPayloadTextProbe(n *db.Node) string {
	var m map[string]any
	_ = json.Unmarshal(n.Payload, &m)
	s, _ := m["summary"].(string)
	return s
}
