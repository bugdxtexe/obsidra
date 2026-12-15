package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/db"
)

type stubTool struct {
	name  string
	out   string
	calls int
}

func (s *stubTool) Name() string                           { return s.name }
func (s *stubTool) Description() string                    { return "stub" }
func (s *stubTool) Prompt() string                         { return "" }
func (s *stubTool) InputSchema() map[string]any            { return map[string]any{"type": "object"} }
func (s *stubTool) IsReadOnly(json.RawMessage) bool        { return true }
func (s *stubTool) IsConcurrencySafe(json.RawMessage) bool { return true }
func (s *stubTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Decision{Behavior: permission.Allow}
}
func (s *stubTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	s.calls++
	return actool.Text(s.out), nil
}

func TestSinglePageOutputBudgetSpillsAndCollapsesUnchangedPolls(t *testing.T) {
	spillDir := t.TempDir()
	bigPayload := strings.Repeat("HEADER_LINE_0123456789\n", 1200) // ~27 KB
	bashStub := &stubTool{name: "Bash", out: bigPayload}
	pollStub := &stubTool{name: "oob_hits", out: strings.Repeat("hit_row_payload_abcde\n", 30)}

	wrapped := WrapSinglePageOutputBudget([]actool.CoreTool{bashStub, pollStub}, spillDir, 4096)

	// 1. Oversized Bash output is capped to single-page budget and spilled byte-exact to disk.
	res, err := wrapped[0].Call(context.Background(), json.RawMessage(`{"command":"cat huge"}`), nil)
	if err != nil {
		t.Fatalf("Bash call failed: %v", err)
	}
	gotText := res.Content[0].Text
	if len(gotText) >= len(bigPayload) {
		t.Fatalf("expected Bash output to be capped below %d bytes, got %d", len(bigPayload), len(gotText))
	}
	if !strings.Contains(gotText, "saved byte-exact to ") {
		t.Fatalf("expected spill pointer in capped output, got:\n%s", gotText)
	}
	// Verify the spilled file holds the EXACT original bytes.
	entries, err := os.ReadDir(spillDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 spilled file in %s, got %v (err=%v)", spillDir, entries, err)
	}
	diskBytes, err := os.ReadFile(spillDir + "/" + entries[0].Name())
	if err != nil || string(diskBytes) != bigPayload {
		t.Fatalf("spilled file content mismatch (got %d bytes, want %d)", len(diskBytes), len(bigPayload))
	}

	// 2. Identical consecutive poll call collapses into 1-line delta notice.
	first, err := wrapped[1].Call(context.Background(), json.RawMessage(`{"after_id":0}`), nil)
	if err != nil || !strings.Contains(first.Content[0].Text, "hit_row_payload_abcde") {
		t.Fatalf("first poll should return full output, got: %v err=%v", first, err)
	}
	second, err := wrapped[1].Call(context.Background(), json.RawMessage(`{"after_id":0}`), nil)
	if err != nil || !strings.Contains(second.Content[0].Text, "[delta: unchanged since previous identical oob_hits call") {
		t.Fatalf("second identical poll should collapse to delta notice, got: %q", second.Content[0].Text)
	}
}

type fakeLearningStore struct {
	saved []db.TargetLearning
}

func (f *fakeLearningStore) AdmitTargetLearning(_ context.Context, l db.TargetLearning) (db.TargetLearning, error) {
	if err := db.ValidateLearningAdmission(l); err != nil {
		return db.TargetLearning{}, err
	}
	l.ID = int64(len(f.saved) + 1)
	l.Status = "active"
	f.saved = append(f.saved, l)
	return l, nil
}

func (f *fakeLearningStore) ListActiveTargetLearnings(_ context.Context, _ int64, _, _ string, _ int) ([]db.TargetLearning, error) {
	return f.saved, nil
}

func (f *fakeLearningStore) UpsertWorkingControl(_ context.Context, c db.WorkingControl) (db.WorkingControl, error) {
	if err := db.ValidateWorkingControl(c); err != nil {
		return db.WorkingControl{}, err
	}
	c.ID = 1
	c.Status = "active"
	return c, nil
}

func (f *fakeLearningStore) ListActiveWorkingControls(_ context.Context, _, _ string, _ int) ([]db.WorkingControl, error) {
	return nil, nil
}

func (f *fakeLearningStore) VerifyWorkingControlRef(_ context.Context, _ string) (bool, error) {
	return false, nil
}

func TestAdmitLearningRejectsUnverifiedExchangeID(t *testing.T) {
	store := &fakeLearningStore{}
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetTaskID(99)
	ts.SetTargetLearningStore(store, func(_ context.Context, id string) bool {
		return id == "ex-real-1" || id == "ex-ctrl-2"
	})
	tool := ts.admitLearningTool()

	// Fabricated exchange ID MUST be refused before reaching the store.
	badInput := json.RawMessage(`{"host":"app.example","kind":"fact","line":"admin route open","evidence_exchange_id":"ex-hallucinated","death_condition":{"expected_status":200}}`)
	res, err := tool.Call(context.Background(), badInput, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "admission refused") {
		t.Fatalf("expected admission refusal for unverified exchange id, got: %+v", res)
	}
	if len(store.saved) != 0 {
		t.Fatalf("hallucinated learning leaked into store: %+v", store.saved)
	}

	// Real exchange + real control exchange succeeds.
	goodInput := json.RawMessage(`{"host":"app.example","kind":"setup_recipe","line":"POST /login mints trade cookie","evidence_exchange_id":"ex-real-1","control_exchange_id":"ex-ctrl-2","death_condition":{"path_prefix":"/login","expected_status":200}}`)
	res, err = tool.Call(context.Background(), goodInput, nil)
	if err != nil || res.IsError {
		t.Fatalf("expected valid setup_recipe to succeed, got res=%+v err=%v", res, err)
	}
	if len(store.saved) != 1 {
		t.Fatalf("expected 1 saved learning, got %d", len(store.saved))
	}
}
