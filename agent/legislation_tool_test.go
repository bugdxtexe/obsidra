package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// fakeLegislationStore is an in-memory LegislationStore (which embeds
// KBStore) for the legislation tool tests: no PG needed.
type fakeLegislationStore struct {
	proposals []db.LegislationProposal
	nextID    int64
	kbAdded   []db.KBEntry
	kbByTitle map[string]int64
	markErr   error
}

func newFakeLegislationStore() *fakeLegislationStore {
	return &fakeLegislationStore{nextID: 100, kbByTitle: map[string]int64{}}
}

func (f *fakeLegislationStore) SearchKBEntries(_ context.Context, _, _ string, _ int) ([]db.KBBrief, error) {
	return nil, nil
}

func (f *fakeLegislationStore) GetKBEntry(_ context.Context, _ int64) (*db.KBEntry, error) {
	return nil, nil
}

func (f *fakeLegislationStore) AddKBEntry(_ context.Context, e db.KBEntry) (int64, error) {
	if _, dup := f.kbByTitle[e.Title]; dup {
		return 0, fmt.Errorf("kb: an entry titled %q already exists", e.Title)
	}
	f.nextID++
	f.kbByTitle[e.Title] = f.nextID
	f.kbAdded = append(f.kbAdded, e)
	return f.nextID, nil
}

func (f *fakeLegislationStore) ListLegislationProposals(_ context.Context, status string, limit int) ([]db.LegislationProposal, error) {
	var out []db.LegislationProposal
	for _, p := range f.proposals {
		if status == "" || p.Status == status {
			out = append(out, p)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeLegislationStore) GetLegislationProposal(_ context.Context, id int64) (*db.LegislationProposal, error) {
	for i := range f.proposals {
		if f.proposals[i].ID == id {
			p := f.proposals[i]
			return &p, nil
		}
	}
	return nil, nil
}

func (f *fakeLegislationStore) MarkLegislationApplied(_ context.Context, id, kbID int64) error {
	if f.markErr != nil {
		return f.markErr
	}
	for i := range f.proposals {
		if f.proposals[i].ID == id {
			if f.proposals[i].Status != "pending" {
				return errors.New("legislation: not pending")
			}
			f.proposals[i].Status = "applied"
			f.proposals[i].AppliedKBID = kbID
			return nil
		}
	}
	return errors.New("legislation: missing")
}

func seedPendingProposal(f *fakeLegislationStore) db.LegislationProposal {
	p := db.LegislationProposal{
		ID: 7, Kind: "kb", Status: "pending",
		Title:       "Avoid sqli/time-based: repeated dead ends",
		Description: "sqli/time-based failed 3 of 3 attempts.",
		Detail:      "SECRETDETAILMARKER treat as a dead end",
		Commands:    []string{"curl -s <url>"},
		Tags:        []string{"legislation", "sqli"},
		CreatedAt:   time.Unix(1700000000, 0),
	}
	f.proposals = append(f.proposals, p)
	return p
}

func findLegislationTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not offered in %v", name, tools)
	return nil
}

// legislationWiredToolSet builds a ToolSet with a non-nil exploration
// sentinel (the list/apply handlers never touch the graph, but
// readExpTool/writeExpTool refuse a nil store) and the fake store wired.
func legislationWiredToolSet(t *testing.T, store *fakeLegislationStore) *ToolSet {
	t.Helper()
	ts := NewToolSet(&db.ExplorationStore{}, "worker")
	ts.SetLegislation(store)
	return ts
}

func TestLegislationToolsAbsentWhenUnwired(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	if got := ts.legislationTools(); got != nil {
		t.Fatalf("unwired legislation offered %d tools, want none", len(got))
	}
	ts2 := NewToolSet(nil, "worker")
	ts2.SetLegislation(newFakeLegislationStore())
	if got := ts2.legislationTools(); got != nil {
		t.Fatalf("legislation with nil exploration store offered %d tools, want none (ts gate)", len(got))
	}
}

func TestLegislationListAndApply(t *testing.T) {
	store := newFakeLegislationStore()
	p := seedPendingProposal(store)
	ts := legislationWiredToolSet(t, store)

	tools := ts.legislationTools()
	if len(tools) != 2 {
		t.Fatalf("legislationTools = %d tools, want 2 (list/apply)", len(tools))
	}
	list := findLegislationTool(t, tools, "legislation_list")
	apply := findLegislationTool(t, tools, "legislation_apply")

	// List returns a brief: title/status present, detail body absent.
	res, err := list.Call(context.Background(), json.RawMessage(`{"status":"pending"}`), nil)
	if err != nil {
		t.Fatalf("legislation_list call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, p.Title) || !strings.Contains(out, `"pending"`) {
		t.Fatalf("legislation_list missing brief fields: %s", out)
	}
	if strings.Contains(out, "SECRETDETAILMARKER") {
		t.Fatalf("legislation_list leaked detail body (briefs only): %s", out)
	}

	// Apply creates the KB entry from the proposal and marks it applied.
	res, err = apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("legislation_apply call: %v", err)
	}
	out = res.Flatten()
	if !strings.Contains(out, `"applied":true`) {
		t.Fatalf("legislation_apply result = %s, want applied:true", out)
	}
	if len(store.kbAdded) != 1 || store.kbAdded[0].Title != p.Title || store.kbAdded[0].Detail != p.Detail {
		t.Fatalf("kb entry not created from proposal: %+v", store.kbAdded)
	}
	if store.proposals[0].Status != "applied" || store.proposals[0].AppliedKBID == 0 {
		t.Fatalf("proposal not marked applied with kb id: %+v", store.proposals[0])
	}
	if !strings.Contains(out, fmt.Sprintf(`"kb_id":%d`, store.proposals[0].AppliedKBID)) {
		t.Fatalf("apply result missing kb_id: %s", out)
	}

	// Second apply is refused before touching the KB again.
	res, err = apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("second legislation_apply call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "already") {
		t.Fatalf("second apply = %s, want already-applied error", res.Flatten())
	}
	if len(store.kbAdded) != 1 {
		t.Fatalf("second apply created another KB entry: %+v", store.kbAdded)
	}

	// Unknown id is an error, not a silent success.
	res, err = apply.Call(context.Background(), json.RawMessage(`{"id":424242}`), nil)
	if err != nil {
		t.Fatalf("unknown-id apply call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "not found") {
		t.Fatalf("unknown-id apply = %s, want not-found error", res.Flatten())
	}
}
