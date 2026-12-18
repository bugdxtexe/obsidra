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
	// afterGet runs after GetLegislationProposal snapshots the row, letting a
	// test simulate a concurrent dismissal/expiry landing before apply.
	afterGet     func(*fakeLegislationStore)
	applyCalls   int
	markCalls    int
	applyOptions []db.LegislationApplyOptions
	audits       []fakeLegislationAudit
}

type fakeLegislationAudit struct {
	Actor    string
	Action   string
	ObjectID int64
	KBID     int64
	TaskID   int64
	Source   string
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
	e.ID = f.nextID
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
	var out *db.LegislationProposal
	for i := range f.proposals {
		if f.proposals[i].ID == id {
			p := f.proposals[i]
			out = &p
			break
		}
	}
	if f.afterGet != nil {
		f.afterGet(f)
	}
	return out, nil
}

func (f *fakeLegislationStore) MarkLegislationApplied(_ context.Context, id, kbID int64) error {
	f.markCalls++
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

// ApplyLegislationProposal mirrors the PG transaction: lock/recheck the current
// proposal state (never the snapshot returned by Get), refuse non-pending or
// expired drafts without touching the KB, create the KB entry with attribution,
// mark the proposal applied, and record the apply audit.
func (f *fakeLegislationStore) ApplyLegislationProposal(_ context.Context, id int64, actor string, expiresAt *time.Time, opts ...db.LegislationApplyOptions) (db.LegislationProposal, error) {
	f.applyCalls++
	var opt db.LegislationApplyOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	f.applyOptions = append(f.applyOptions, opt)
	idx := -1
	for i := range f.proposals {
		if f.proposals[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return db.LegislationProposal{}, fmt.Errorf("legislation: proposal %d not found", id)
	}
	p := &f.proposals[idx]
	if p.Status != "pending" {
		return db.LegislationProposal{}, fmt.Errorf("invalid legislation lifecycle: proposal %d is already %s (not pending); refusing to apply again", id, p.Status)
	}
	now := time.Now()
	if p.ExpiresAt != nil && !p.ExpiresAt.After(now) {
		p.Status = "expired"
		return db.LegislationProposal{}, fmt.Errorf("invalid legislation lifecycle: proposal %d is already expired (not pending); refusing to apply", id)
	}
	source := strings.TrimSpace(opt.Source)
	if source == "" {
		source = fmt.Sprintf("legislation:%d", id)
	}
	if _, dup := f.kbByTitle[p.Title]; dup {
		return db.LegislationProposal{}, fmt.Errorf("legislation: a KB entry titled %q already exists", p.Title)
	}
	f.nextID++
	kbID := f.nextID
	f.kbByTitle[p.Title] = kbID
	f.kbAdded = append(f.kbAdded, db.KBEntry{
		ID: kbID, Title: p.Title, Description: p.Description, Detail: p.Detail,
		Commands: append([]string(nil), p.Commands...), Tags: append([]string(nil), p.Tags...),
		Source: source, TaskID: opt.TaskID,
	})
	p.Status = "applied"
	p.AppliedKBID = kbID
	p.AppliedBy = actor
	appliedAt := now
	p.AppliedAt = &appliedAt
	if expiresAt != nil {
		p.ExpiresAt = expiresAt
	}
	f.audits = append(f.audits, fakeLegislationAudit{
		Actor: actor, Action: "legislation.apply", ObjectID: id, KBID: kbID, TaskID: opt.TaskID, Source: source,
	})
	return *p, nil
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

// legislationOwnerToolSet builds the owner-facing (interactive main agent) run
// that is authorized to apply a reviewed legislation draft (F-L06).
func legislationOwnerToolSet(t *testing.T, store *fakeLegislationStore) *ToolSet {
	t.Helper()
	ts := NewToolSet(&db.ExplorationStore{}, "human")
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
	ts := legislationOwnerToolSet(t, store)

	tools := ts.legislationTools()
	if len(tools) != 3 {
		t.Fatalf("owner legislationTools = %d tools, want 3 (list/preview/apply)", len(tools))
	}
	list := findLegislationTool(t, tools, "legislation_list")
	preview := findLegislationTool(t, tools, "legislation_preview")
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

	// Preview (F-L06) shows the complete draft; apply is gated on it.
	res, err = preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "SECRETDETAILMARKER") {
		t.Fatalf("legislation_preview did not return full draft: err=%v res=%s", err, res.Flatten())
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

// A dismissal landing between the tool's pending lookup and its apply write
// must not create an active KB entry that no applied_kb_id/rollback reaches.
func TestLegislationApplyDismissedAfterLookupCreatesNoOrphanKB(t *testing.T) {
	store := newFakeLegislationStore()
	p := seedPendingProposal(store)
	store.afterGet = func(f *fakeLegislationStore) {
		f.proposals[0].Status = "dismissed"
		f.proposals[0].DismissedBy = "operator"
		f.proposals[0].DismissReason = "duplicate draft"
	}
	ts := legislationOwnerToolSet(t, store)
	preview := findLegislationTool(t, ts.legislationTools(), "legislation_preview")
	if res, err := preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil); err != nil || res.IsError {
		t.Fatalf("legislation_preview before dismissal: %v %s", err, res.Flatten())
	}
	apply := findLegislationTool(t, ts.legislationTools(), "legislation_apply")
	res, err := apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("legislation_apply call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"error"`) || (!strings.Contains(out, "already") && !strings.Contains(out, "not pending") && !strings.Contains(out, "dismissed")) {
		t.Fatalf("dismissed apply = %s, want already-dismissed/not-pending error", out)
	}
	if len(store.kbAdded) != 0 {
		t.Fatalf("dismissed proposal created orphan KB entry: %+v", store.kbAdded)
	}
	if store.proposals[0].Status != "dismissed" || store.proposals[0].AppliedKBID != 0 {
		t.Fatalf("dismissed proposal mutated by apply: %+v", store.proposals[0])
	}
	for _, a := range store.audits {
		if a.Action == "legislation.apply" {
			t.Fatalf("dismissed proposal wrote an apply audit: %+v", a)
		}
	}
}

// Expiry landing between the tool's pending lookup and its apply write must
// also leave no orphan KB entry and transition the proposal to expired.
func TestLegislationApplyExpiredAfterLookupCreatesNoOrphanKB(t *testing.T) {
	store := newFakeLegislationStore()
	p := seedPendingProposal(store)
	past := time.Now().Add(-time.Minute)
	store.afterGet = func(f *fakeLegislationStore) {
		f.proposals[0].ExpiresAt = &past
	}
	ts := legislationOwnerToolSet(t, store)
	preview := findLegislationTool(t, ts.legislationTools(), "legislation_preview")
	if res, err := preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil); err != nil || res.IsError {
		t.Fatalf("legislation_preview before expiry: %v %s", err, res.Flatten())
	}
	apply := findLegislationTool(t, ts.legislationTools(), "legislation_apply")
	res, err := apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("legislation_apply call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"error"`) || !strings.Contains(out, "expired") {
		t.Fatalf("expired apply = %s, want expired error", out)
	}
	if len(store.kbAdded) != 0 {
		t.Fatalf("expired proposal created orphan KB entry: %+v", store.kbAdded)
	}
	if store.proposals[0].Status != "expired" || store.proposals[0].AppliedKBID != 0 {
		t.Fatalf("expired proposal not left expired without applied KB id: %+v", store.proposals[0])
	}
	for _, a := range store.audits {
		if a.Action == "legislation.apply" {
			t.Fatalf("expired proposal wrote an apply audit: %+v", a)
		}
	}
}

// Apply must go through one atomic store operation with the tool's task/source
// attribution and an audit row, never the AddKBEntry + Mark split.
func TestLegislationApplyAtomicAttributionAndAudit(t *testing.T) {
	store := newFakeLegislationStore()
	p := seedPendingProposal(store)
	ts := legislationOwnerToolSet(t, store)
	ts.SetTaskID(4242)
	preview := findLegislationTool(t, ts.legislationTools(), "legislation_preview")
	if res, err := preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil); err != nil || res.IsError {
		t.Fatalf("legislation_preview: %v %s", err, res.Flatten())
	}
	apply := findLegislationTool(t, ts.legislationTools(), "legislation_apply")
	res, err := apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("legislation_apply call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"applied":true`) {
		t.Fatalf("legislation_apply result = %s, want applied:true", out)
	}
	if store.applyCalls != 1 || store.markCalls != 0 {
		t.Fatalf("applyCalls=%d markCalls=%d, want one atomic store apply and no separate mark", store.applyCalls, store.markCalls)
	}
	if len(store.kbAdded) != 1 {
		t.Fatalf("kbAdded = %d, want 1", len(store.kbAdded))
	}
	kb := store.kbAdded[0]
	if kb.TaskID != 4242 || kb.Source != "legislation:kb" {
		t.Fatalf("kb attribution task_id=%d source=%q, want 4242 / legislation:kb", kb.TaskID, kb.Source)
	}
	if store.proposals[0].Status != "applied" || store.proposals[0].AppliedKBID != kb.ID {
		t.Fatalf("proposal after apply = %+v, want applied with kb_id=%d", store.proposals[0], kb.ID)
	}
	if len(store.audits) != 1 {
		t.Fatalf("apply audits = %+v, want one legislation.apply audit", store.audits)
	}
	a := store.audits[0]
	if a.Action != "legislation.apply" || a.ObjectID != p.ID || a.KBID != kb.ID || a.TaskID != 4242 || a.Source != "legislation:kb" || a.Actor == "" {
		t.Fatalf("apply audit = %+v, want action/object/kb/task/source/actor filled", a)
	}
}
