package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra-sdk/llm"

	pgdb "obsidra/db"
	"obsidra/llmrec"
)

const reviewerSample = "# What Did We Miss?\n\n## Final Verdict\n- Hunt coverage: Incomplete\n\n```json\n{\"verdict\":\"incomplete\",\"actions\":[{\"priority\":\"P1\",\"summary\":\"[coverage] Revive quarantined critical finding with deepen intent\",\"evidence_ids\":[2231]},{\"priority\":\"P2\",\"summary\":\"[class] Probe untested scoped assets from list_untested_assets\",\"evidence_ids\":[901]},{\"priority\":\"P3\",\"summary\":\"Low value cleanup task that must not be created\",\"evidence_ids\":[901]}]}\n```\n"

func TestParseReviewerReplyExtractsReportAndActions(t *testing.T) {
	report, verdict, actions, ok := parseReviewerReply(reviewerSample)
	if !ok {
		t.Fatal("expected parse to succeed")
	}
	if verdict != "incomplete" {
		t.Fatalf("verdict = %q", verdict)
	}
	if !strings.Contains(report, "What Did We Miss?") || strings.Contains(report, "```json") {
		t.Fatalf("report split wrong: %q", report)
	}
	if len(actions) != 3 || actions[0].Priority != "P1" || len(actions[0].EvidenceIDs) != 1 || actions[0].EvidenceIDs[0] != 2231 {
		t.Fatalf("actions = %+v", actions)
	}
}

func TestParseReviewerReplyRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "no json at all", "```json\n{not json}\n```", "{broken"} {
		if _, _, _, ok := parseReviewerReply(in); ok {
			t.Fatalf("input %q must not parse", in)
		}
	}
}

func TestValidateReviewerActionsFiltersDedupesAndCaps(t *testing.T) {
	ids := map[int64]bool{2231: true, 901: true}
	existing := []string{"probe untested scoped assets from list_untested_assets"}
	actions := []reviewerAction{
		{Priority: "P1", Summary: "[coverage] Revive quarantined critical finding with deepen intent", EvidenceIDs: []int64{2231}},
		{Priority: "P2", Summary: "[class] Probe untested scoped assets from list_untested_assets", EvidenceIDs: []int64{901}}, // duplicate
		{Priority: "P2", Summary: "[class] Probe another untested scoped asset surface now", EvidenceIDs: []int64{9999}},       // unknown evidence
		{Priority: "P3", Summary: "[goal] Low value cleanup task that must not be created", EvidenceIDs: []int64{901}},         // bad priority
		{Priority: "P1", Summary: "Untagged follow-up action with valid length", EvidenceIDs: []int64{2231}},                   // missing tag
		{Priority: "P2", Summary: "[evidence] Bind the proof exchange for the quarantined finding again", EvidenceIDs: []int64{2231}},
	}
	create, skipped := validateReviewerActions(actions, ids, existing, 2)
	if len(create) != 2 || create[0].Priority != "P1" || create[1].Summary != "[evidence] Bind the proof exchange for the quarantined finding again" {
		t.Fatalf("create = %+v", create)
	}
	reasons := map[string]bool{}
	for _, s := range skipped {
		reasons[s.Reason] = true
	}
	for _, want := range []string{"duplicate", "unknown_evidence_id", "unsupported_priority", "missing_dimension_tag"} {
		if !reasons[want] {
			t.Errorf("skipped reasons missing %q: %+v", want, skipped)
		}
	}
	// action budget: third valid action must be skipped once the cap is reached.
	first := reviewerAction{Priority: "P1", Summary: "[coverage] One more distinct valid follow-up action", EvidenceIDs: []int64{901}}
	second := reviewerAction{Priority: "P2", Summary: "[class] A different valid follow-up action over the cap", EvidenceIDs: []int64{2231}}
	create2, skipped2 := validateReviewerActions([]reviewerAction{first, second}, ids, nil, 1)
	if len(create2) != 1 || len(skipped2) != 1 || skipped2[0].Reason != "action_budget" {
		t.Fatalf("budget skip = create=%+v skipped=%+v", create2, skipped2)
	}
}

func TestReviewerDueGate(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	first := now.Add(-30 * time.Minute)
	last := now.Add(-21 * time.Minute)
	base := reviewerDecisionInput{
		Now: now, Active: true, Interval: 20 * time.Minute, MinNewNodes: 10,
		LastReview: last, FirstActivity: first, LastNodeAt: now.Add(-2 * time.Minute), BootAnchor: now.Add(-3 * time.Hour), NodesSince: 25,
		TaskReviews: 1, MaxTaskReviews: 6, DayReviews: 2, MaxDayReviews: 12,
	}
	if due, reason := reviewerDue(base); !due || reason != "due" {
		t.Fatalf("base should be due: %v %s", due, reason)
	}
	for name, tc := range map[string]struct {
		mut  func(*reviewerDecisionInput)
		want string
	}{
		"paused/inactive": {func(in *reviewerDecisionInput) { in.Active = false }, "inactive_or_paused"},
		"disabled":        {func(in *reviewerDecisionInput) { in.Interval = 0 }, "disabled"},
		"task budget":     {func(in *reviewerDecisionInput) { in.TaskReviews = 6 }, "task_budget"},
		"day budget":      {func(in *reviewerDecisionInput) { in.DayReviews = 12 }, "day_budget"},
		"few new nodes":   {func(in *reviewerDecisionInput) { in.NodesSince = 9 }, "insufficient_new_nodes"},
		"cooldown":        {func(in *reviewerDecisionInput) { in.LastReview = now.Add(-5 * time.Minute) }, "cooldown"},
		"dormant":         {func(in *reviewerDecisionInput) { in.LastNodeAt = now.Add(-2 * time.Hour) }, "dormant"},
		"no activity": {func(in *reviewerDecisionInput) {
			in.LastReview = time.Time{}
			in.FirstActivity = time.Time{}
			in.BootAnchor = time.Time{}
		}, "no_activity"},
	} {
		in := base
		tc.mut(&in)
		if due, reason := reviewerDue(in); due || reason != tc.want {
			t.Errorf("%s: due=%v reason=%q want %q", name, due, reason, tc.want)
		}
	}
	// Never reviewed: interval is measured from first activity.
	in := base
	in.LastReview = time.Time{}
	in.FirstActivity = now.Add(-19 * time.Minute)
	if due, reason := reviewerDue(in); due || reason != "cooldown" {
		t.Fatalf("first review before interval: due=%v reason=%s", due, reason)
	}
	in.FirstActivity = now.Add(-21 * time.Minute)
	if due, reason := reviewerDue(in); !due || reason != "due" {
		t.Fatalf("first review after interval: due=%v reason=%s", due, reason)
	}
	// Boot grace: an old task with a freshly booted process must wait one
	// interval from boot, not fire immediately and burn the day budget.
	in.FirstActivity = now.Add(-21 * time.Minute)
	in.BootAnchor = now.Add(-5 * time.Minute)
	if due, reason := reviewerDue(in); due || reason != "cooldown" {
		t.Fatalf("boot burst guard: due=%v reason=%s", due, reason)
	}
	in.LastNodeAt = now.Add(-30 * time.Minute)
	in.BootAnchor = now.Add(-3 * time.Hour)
	if due, reason := reviewerDue(in); due || reason != "dormant" {
		t.Fatalf("dormant node guard: due=%v reason=%s", due, reason)
	}
}

func TestReviewerSettingsAutonomousDefaultsAndOffSwitch(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	cleanup := func() {
		for _, k := range []string{reviewerAutoSetting, reviewerIntervalSetting, reviewerMinNodesSetting, reviewerMaxTaskSetting, reviewerMaxDaySetting, reviewerMaxActsSetting} {
			_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	got := s.reviewerSettings()
	if !got.Auto || got.Interval != 20*time.Minute || got.MinNewNodes != 20 || got.MaxPerTask != 6 || got.MaxPerDay != 12 || got.MaxActions != 2 {
		t.Fatalf("defaults = %+v", got)
	}
	if err := f.pg.SetSetting(reviewerAutoSetting, "false"); err != nil {
		t.Fatal(err)
	}
	if s.reviewerSettings().Auto {
		t.Fatal("reviewer_auto_enabled=false must disable auto reviews")
	}
	if err := f.pg.SetSetting(reviewerAutoSetting, "true"); err != nil {
		t.Fatal(err)
	}
	if err := f.pg.SetSetting(reviewerIntervalSetting, "0"); err != nil {
		t.Fatal(err)
	}
	if s.reviewerSettings().Auto {
		t.Fatal("reviewer_interval_min=0 must disable auto reviews")
	}
}

func TestReviewerTaskInactiveSkipsPausedAndQueued(t *testing.T) {
	if !reviewerTaskInactive(nil) {
		t.Fatal("nil task must be inactive")
	}
	if reviewerTaskInactive(&Task{ID: "82"}) {
		t.Fatal("running unpaused task should be eligible")
	}
	if !reviewerTaskInactive(&Task{ID: "82", Paused: true}) {
		t.Fatal("paused task must not receive auto review")
	}
	if !reviewerTaskInactive(&Task{ID: "82", Queued: true}) {
		t.Fatal("queued task must not receive auto review")
	}
}

func TestReviewerHistoryReadsMeteredCallsForBudget(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer history task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	clean := func() { _, _ = f.pg.Exec(`DELETE FROM llm_usage WHERE worker='reviewer'`) }
	clean()
	t.Cleanup(func() {
		clean()
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	insert := func(taskID, sessionID, age string) {
		t.Helper()
		q := fmt.Sprintf(`INSERT INTO llm_usage(task_id, worker, session_id, model, status, ts) VALUES($1, 'reviewer', $2, 'test-model', 'ok', now() - interval '%s')`, age)
		if _, err := f.pg.Exec(q, taskID, sessionID); err != nil {
			t.Fatalf("insert reviewer usage: %v", err)
		}
	}
	insert(fmt.Sprint(task.ID), "reviewer-test-1", "0 seconds")
	insert(fmt.Sprint(task.ID), "reviewer-test-2", "0 seconds")
	insert("another-reviewer-task", "reviewer-test-3", "0 seconds")
	insert(fmt.Sprint(task.ID), "reviewer-test-old", "2 days")
	// Legacy missed-review calls are stored under worker='reviewer' with a
	// missed-review-* session. They must not consume the new autonomous
	// reviewer's 12/day budget (task 84 had 12 legacy rows and got zero
	// reviews).
	for i := 0; i < 12; i++ {
		insert("", fmt.Sprintf("missed-review-legacy-%d", i), "0 seconds")
	}
	last, taskReviews, dayReviews, err := (&Server{m: &Manager{pg: f.pg}}).reviewerHistory(task.ID, reviewerDayStartUTC(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if taskReviews != 3 {
		t.Fatalf("taskReviews = %d, want 3 (all-time reviewer calls for task)", taskReviews)
	}
	if dayReviews != 3 {
		t.Fatalf("dayReviews = %d, want 3 (two task calls + one other task today)", dayReviews)
	}
	if last.IsZero() || time.Since(last) > 20*time.Minute {
		t.Fatalf("last = %v, want the most recent call (just now)", last)
	}
}

func TestBuildReviewerPackIncludesRawState(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("raw reviewer pack", "RAW_DESCRIPTION_MARKER", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	store := f.pg.Exploration(task.ExplorationID)
	factID, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "RAW_FACT_SUMMARY", "detail": "RAW_FACT_DETAIL"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	hintID, err := store.AddNode(pgdb.KindHint, map[string]any{"text": "RAW_HINT_TEXT"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Expire the hint: ListByKind hides it, but dedupe must still remember it.
	if _, err := f.pg.Exec(`UPDATE exploration_nodes SET expires_at = now() - interval '1 hour' WHERE id=$1`, hintID); err != nil {
		t.Fatal(err)
	}
	activeHintID, err := store.AddNode(pgdb.KindHint, map[string]any{"text": "RAW_ACTIVE_HINT_TEXT"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	exhaustedID, err := store.AddNode(pgdb.KindIntent, map[string]any{"summary": "RAW_EXHAUSTED_INTENT", "vuln_class": "csrf", "detail": "RAW_INTENT_OUTCOME"}, 0, "exhausted", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := store.AddNode(pgdb.KindFinding, map[string]any{
		"name": "RAW_FINDING_NAME", "summary": "RAW_FINDING_SUMMARY",
		"evidence": map[string]any{"by": "work#1", "poc": "RAW_POC_MARKER"},
		"impact":   "RAW_IMPACT_MARKER", "description": "RAW_FINDING_DESCRIPTION", "vulnclass": "csrf", "severity": "high",
	}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := f.pg.QueryRow(`INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, status)
VALUES($1,$2,'csrf','RAW_FINDING_NAME','high','s','e','work#1','confirmed') RETURNING id`, task.ID, findingNodeID).Scan(&findingID); err != nil {
		t.Fatalf("insert finding row: %v", err)
	}
	// Prior reviewer hint (expired) must dedupe by its action summary.
	priorID, err := store.AddNode(pgdb.KindHint, map[string]any{"text": "[reviewer P1] [coverage] Prior reviewer action summary long enough (evidence: #1)", "source": "reviewer"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE exploration_nodes SET expires_at = now() - interval '1 hour' WHERE id=$1`, priorID); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg}}
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "raw reviewer pack",
		Description: "RAW_DESCRIPTION_MARKER", Goal: "RAW_GOAL_MARKER", Status: "running", Store: store}
	pack := s.buildReviewerPack(st, task.ID)
	for _, want := range []string{
		"RAW_GOAL_MARKER", "RAW_DESCRIPTION_MARKER", "RAW_FINDING_NAME", "RAW_FINDING_SUMMARY",
		"RAW_POC_MARKER", "RAW_IMPACT_MARKER", "RAW_FINDING_DESCRIPTION", "worker=work#1",
		"RAW_EXHAUSTED_INTENT", "RAW_INTENT_OUTCOME", "RAW_FACT_SUMMARY", "RAW_FACT_DETAIL", "RAW_ACTIVE_HINT_TEXT",
	} {
		if !strings.Contains(pack.text, want) {
			t.Errorf("raw pack missing %q", want)
		}
	}
	for _, id := range []int64{factID, activeHintID, exhaustedID, findingNodeID} {
		if !pack.ids[id] {
			t.Errorf("raw pack ids missing node #%d", id)
		}
	}
	if !strings.Contains(pack.text, fmt.Sprintf("finding #%d", findingID)) {
		t.Errorf("raw pack missing finding id #%d", findingID)
	}
	if !pack.ids[findingID] {
		t.Errorf("finding id #%d must be citable (prompt says node/finding IDs are accepted)", findingID)
	}
	// An action citing the standalone finding id (as printed in the raw state)
	// must pass validation just like a node-id citation.
	fidAction := []reviewerAction{{Priority: "P2", Summary: "[evidence] Verify the finding-id citation is accepted by validation", EvidenceIDs: []int64{findingID}}}
	if create, skipped := validateReviewerActions(fidAction, pack.ids, nil, 2); len(create) != 1 || len(skipped) != 0 {
		t.Fatalf("finding-id citation was not accepted: create=%+v skipped=%+v", create, skipped)
	}
	// Dedupe set covers every intent state and hints, not only open intents.
	foundExhausted, foundHint := false, false
	for _, e := range pack.existing {
		if strings.Contains(e, "raw_exhausted_intent") {
			foundExhausted = true
		}
		if strings.Contains(e, "raw_hint_text") {
			foundHint = true
		}
	}
	if !foundExhausted || !foundHint {
		t.Fatalf("dedupe existing missing exhausted intent/hint: %v", pack.existing)
	}
	// Expired hint and expired prior reviewer action must both remain in dedupe.
	dupAction := []reviewerAction{{Priority: "P1", Summary: "[coverage] Prior reviewer action summary long enough", EvidenceIDs: []int64{factID}}}
	if create, skipped := validateReviewerActions(dupAction, pack.ids, pack.existing, 2); len(create) != 0 || len(skipped) != 1 || skipped[0].Reason != "duplicate" {
		t.Fatalf("expired prior reviewer action not deduped: create=%+v skipped=%+v", create, skipped)
	}
}

type reviewerFakeProvider struct {
	worker string
	taskID string
	calls  int
	reply  string
	onCall func()
}

func (p *reviewerFakeProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.worker = llmrec.WorkerFrom(ctx)
	p.taskID = llmrec.TaskIDFrom(ctx)
	if p.onCall != nil {
		p.onCall()
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.reply)}}, "end_turn", llm.Usage{}, nil
}

func (p *reviewerFakeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestReviewerCoreWritesValidatedHintsAndAttributes(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer core task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	store := f.pg.Exploration(task.ExplorationID)
	factID, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "FACT_FOR_ACTION", "detail": "observed target evidence"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	dupIntentID, err := store.AddNode(pgdb.KindIntent, map[string]any{"summary": "Probe the upload endpoint for parser bypass"}, 0, "open", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	reply := "Report\n\n```json\n" + `{"verdict":"incomplete","actions":[` +
		`{"priority":"P1","summary":"[coverage] Probe the upload endpoint for parser bypass","evidence_ids":[` + fmt.Sprint(factID) + `]},` +
		`{"priority":"P1","summary":"[evidence] Re-test the quarantined parser finding with a negative control","evidence_ids":[` + fmt.Sprint(factID) + `]},` +
		`{"priority":"P2","summary":"[class] Follow an unknown evidence id action that must not be written","evidence_ids":[999999]},` +
		`{"priority":"P3","summary":"[goal] Low priority cleanup action that must not be written","evidence_ids":[` + fmt.Sprint(factID) + `]}` +
		"]}\n```\n"
	prov := &reviewerFakeProvider{reply: reply}
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "reviewer core task", Store: store}
	s := &Server{m: &Manager{pg: f.pg}}
	out, err := s.runReviewerWithProvider(context.Background(), st, "manual", prov)
	if err != nil {
		t.Fatal(err)
	}
	if prov.calls != 1 || prov.worker != "reviewer" || prov.taskID != fmt.Sprint(task.ID) {
		t.Fatalf("attribution calls=%d worker=%q task=%q", prov.calls, prov.worker, prov.taskID)
	}
	if out.Verdict != "incomplete" || len(out.Created) != 1 {
		t.Fatalf("outcome = %+v", out)
	}
	if out.Created[0].HintID == 0 {
		t.Fatalf("hint ids missing: %+v", out.Created)
	}
	skippedReasons := map[string]bool{}
	for _, sk := range out.Skipped {
		skippedReasons[sk.Reason] = true
	}
	if !skippedReasons["duplicate"] || !skippedReasons["unknown_evidence_id"] || !skippedReasons["unsupported_priority"] {
		t.Fatalf("skipped = %+v", out.Skipped)
	}
	// Hint nodes are written once with source=reviewer and cite the evidence.
	hints, err := store.ListByKind(pgdb.KindHint, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(hints) != 1 {
		t.Fatalf("hint nodes = %d, want 1 (%+v)", len(hints), hints)
	}
	for _, h := range hints {
		txt := missedPayloadStr(h, "text")
		if !strings.Contains(txt, "evidence: #"+fmt.Sprint(factID)) || missedPayloadStr(h, "source") != "reviewer" {
			t.Fatalf("hint = %+v text=%q", h.Payload, txt)
		}
	}
	// Report activity is stored under reviewer and anchors the next cadence.
	last, hasReview, first, _, nodesSince, err := store.MissedReviewState()
	if err != nil {
		t.Fatal(err)
	}
	if !hasReview || last.IsZero() || first.IsZero() {
		t.Fatalf("review activity not recorded: last=%v has=%v first=%v", last, hasReview, first)
	}
	// Dedupe must have caught the open intent, and a below-min-node count must
	// keep the scheduler quiet for the same task.
	_ = dupIntentID
	if nodesSince != 0 {
		t.Fatalf("nodesSince immediately after review = %d, want 0", nodesSince)
	}
}

func TestReviewerAutoPausedDuringCallWritesReportButNoHints(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer paused task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	store := f.pg.Exploration(task.ExplorationID)
	factID, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "FACT_PAUSED", "detail": "detail"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "reviewer paused task", Status: "running", Store: store}
	reply := "Report\n\n```json\n" + `{"verdict":"incomplete","actions":[{"priority":"P1","summary":"[evidence] Probe a paused task follow-up action","evidence_ids":[` + fmt.Sprint(factID) + `]}]}` + "\n```\n"
	prov := &reviewerFakeProvider{reply: reply, onCall: func() { st.Paused = true }}
	s := &Server{m: &Manager{pg: f.pg}}
	out, err := s.runReviewerWithProvider(context.Background(), st, "auto", prov)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Created) != 0 || len(out.Skipped) != 1 || out.Skipped[0].Reason != "task_paused_during_review" {
		t.Fatalf("auto review on paused-during-call task: created=%+v skipped=%+v", out.Created, out.Skipped)
	}
	hints, err := store.ListByKind(pgdb.KindHint, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(hints) != 0 {
		t.Fatalf("paused-during-call auto review wrote %d hints, want 0", len(hints))
	}
	if _, hasReview, _, _, _, err := store.MissedReviewState(); err != nil || !hasReview {
		t.Fatalf("paused-during-call auto review did not store its report activity: has=%v err=%v", hasReview, err)
	}
}

// Legacy missed-review rows are stored as reviewer activity with empty
// metadata ({}), and new autonomous-reviewer rows always carry trigger/verdict
// metadata. MissedReviewState must ignore legacy rows so they cannot anchor
// the new reviewer's cadence (the llm_usage budget already filters them).
func TestMissedReviewStateIgnoresLegacyReviewerActivity(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer legacy activity task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	store := f.pg.Exploration(task.ExplorationID)
	if _, err := store.AppendActivity(pgdb.Activity{
		Worker: "reviewer", Kind: "text", Summary: "Missed-opportunities review: incomplete",
		Metadata: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	if _, hasReview, _, _, _, err := store.MissedReviewState(); err != nil || hasReview {
		t.Fatalf("legacy reviewer activity anchored cadence: has=%v err=%v", hasReview, err)
	}
	if _, err := store.AppendActivity(pgdb.Activity{
		Worker: "reviewer", Kind: "text", Summary: "Missed-opportunities review: incomplete",
		Metadata: json.RawMessage(`{"trigger":"auto","verdict":"incomplete"}`),
	}); err != nil {
		t.Fatal(err)
	}
	if last, hasReview, _, _, _, err := store.MissedReviewState(); err != nil || !hasReview || last.IsZero() {
		t.Fatalf("new reviewer activity was not recorded as cadence anchor: last=%v has=%v err=%v", last, hasReview, err)
	}
}

func TestReviewerNoProviderRecordsFailureAndCooldownAnchor(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer no provider task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
	})
	store := f.pg.Exploration(task.ExplorationID)
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "reviewer no provider task", Status: "running", Store: store}
	s := &Server{m: &Manager{pg: f.pg}}
	if _, err := s.runReviewerCore(context.Background(), st, "manual"); err != errReviewerNoProvider {
		t.Fatalf("err = %v, want errReviewerNoProvider", err)
	}
	if _, hasReview, _, _, _, err := store.MissedReviewState(); err != nil || !hasReview {
		t.Fatalf("no-provider failure not recorded as cooldown activity: has=%v err=%v", hasReview, err)
	}
}

func TestReviewerSweepAutoFiresOnlyForActiveTasks(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer sweep task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		for _, k := range []string{reviewerIntervalSetting, reviewerMinNodesSetting, reviewerMaxTaskSetting, reviewerMaxDaySetting} {
			_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	store := f.pg.Exploration(task.ExplorationID)
	factID, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "SWEEP_FACT", "detail": "sweep detail"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(pgdb.Activity{Worker: "worker", Kind: "tool_result", Summary: "sweep activity"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE activity SET created_at = now() - interval '2 minutes' WHERE exploration_id=$1`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{reviewerIntervalSetting: "1", reviewerMinNodesSetting: "1"} {
		if err := f.pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "reviewer sweep task",
		Description: "desc", Goal: "goal", Status: "running", Store: store, Paused: true}
	reply := "Report\n\n```json\n" + `{"verdict":"incomplete","actions":[{"priority":"P1","summary":"[coverage] Sweep follow-up action for the active task","evidence_ids":[` + fmt.Sprint(factID) + `]}]}` + "\n```\n"
	called := make(chan struct{}, 1)
	prov := &reviewerFakeProvider{reply: reply, onCall: func() {
		select {
		case called <- struct{}{}:
		default:
		}
	}}
	s := &Server{m: &Manager{pg: f.pg, tasks: map[string]*Task{st.ID: st}}, reviewerTestProvider: prov}
	sc := newScheduler(s)
	sc.startedAt = time.Now().Add(-5 * time.Minute)
	// Paused task must never auto-fire.
	sc.reviewerSweep()
	select {
	case <-called:
		t.Fatal("reviewer auto-fired for a paused task")
	case <-time.After(150 * time.Millisecond):
	}
	// Unpause: one sweep must fire exactly one automatic review.
	st.Paused = false
	sc.reviewerLastCheck = time.Time{}
	sc.reviewerSweep()
	select {
	case <-called:
	case <-time.After(3 * time.Second):
		t.Fatal("reviewer did not auto-fire for an active due task")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		last, hasReview, _, _, _, err := store.MissedReviewState()
		if err == nil && hasReview && !last.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("review activity not written: last=%v has=%v err=%v", last, hasReview, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if prov.calls != 1 || prov.worker != "reviewer" || prov.taskID != st.ID {
		t.Fatalf("auto attribution calls=%d worker=%q task=%q", prov.calls, prov.worker, prov.taskID)
	}
	hints, err := store.ListByKind(pgdb.KindHint, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(hints) != 1 {
		t.Fatalf("auto review hints = %d, want 1", len(hints))
	}
	// A second sweep with no new nodes must not re-fire.
	sc.reviewerLastCheck = time.Time{}
	sc.reviewerSweep()
	time.Sleep(150 * time.Millisecond)
	if prov.calls != 1 {
		t.Fatalf("second sweep re-fired without new nodes: calls=%d", prov.calls)
	}
}

// Manual and auto runs share the single run slot and the per-task in-flight
// state. While a manual review is running, a due auto sweep must not start a
// second model-backed review; pausing the task while the manual run is active
// must not let a queued auto review spend either.
func TestReviewerManualRunBlocksQueuedAutoDoubleSpend(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("reviewer double spend task", "desc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cleanup := func() {
		_, _ = f.pg.Exec(`DELETE FROM activity WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, task.ExplorationID)
		_, _ = f.pg.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID)
		for _, k := range []string{reviewerIntervalSetting, reviewerMinNodesSetting, reviewerMaxTaskSetting, reviewerMaxDaySetting} {
			_, _ = f.pg.Exec(`DELETE FROM settings WHERE key=$1`, k)
		}
	}
	cleanup()
	t.Cleanup(cleanup)
	store := f.pg.Exploration(task.ExplorationID)
	factID, err := store.AddNode(pgdb.KindFact, map[string]any{"summary": "DOUBLE_SPEND_FACT", "detail": "detail"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(pgdb.Activity{Worker: "worker", Kind: "tool_result", Summary: "recent activity"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`UPDATE activity SET created_at = now() - interval '2 minutes' WHERE exploration_id=$1`, task.ExplorationID); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{reviewerIntervalSetting: "1", reviewerMinNodesSetting: "1"} {
		if err := f.pg.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	st := &Task{ID: fmt.Sprint(task.ID), ExpID: task.ExplorationID, Name: "reviewer double spend task",
		Description: "desc", Goal: "goal", Status: "running", Store: store}
	reply := "Report\n\n```json\n" + `{"verdict":"good","actions":[]}` + "\n```\n"
	started := make(chan struct{})
	release := make(chan struct{})
	var blockOnce sync.Once
	prov := &reviewerFakeProvider{reply: reply, onCall: func() {
		blockOnce.Do(func() {
			close(started)
			<-release
		})
	}}
	s := &Server{m: &Manager{pg: f.pg, tasks: map[string]*Task{st.ID: st}}, reviewerTestProvider: prov}
	sc := newScheduler(s)
	sc.startedAt = time.Now().Add(-5 * time.Minute)

	manualDone := make(chan error, 1)
	go func() {
		_, err := s.runReviewerCore(context.Background(), st, "manual")
		manualDone <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("manual review did not reach the provider")
	}
	pool := reviewerPoolFor(s)
	pool.mu.Lock()
	manualInFlight := pool.inFlight[st.ID]
	semBusy := len(pool.sem) >= cap(pool.sem)
	pool.mu.Unlock()
	if !manualInFlight || !semBusy {
		t.Fatalf("manual run did not share in-flight/slot bookkeeping: inFlight=%v busy=%v", manualInFlight, semBusy)
	}
	// A due auto sweep while the manual run is active must not start another
	// model-backed review.
	sc.reviewerLastCheck = time.Time{}
	sc.reviewerSweep()
	// Pause the task while the manual run is still active, then sweep again: a
	// queued auto review must not spend on a paused task either.
	st.Paused = true
	sc.reviewerLastCheck = time.Time{}
	sc.reviewerSweep()
	close(release)
	select {
	case err := <-manualDone:
		if err != nil {
			t.Fatalf("manual review failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manual review did not finish")
	}
	// Give any erroneously queued auto goroutine time to run before counting.
	time.Sleep(150 * time.Millisecond)
	if prov.calls != 1 {
		t.Fatalf("manual + queued auto caused %d provider calls, want 1", prov.calls)
	}
	// Direct auto invocation on a paused task must re-check and skip before the
	// provider call once the run slot is free.
	before := prov.calls
	if _, err := s.runReviewerCore(context.Background(), st, "auto"); !errors.Is(err, errReviewerNotDue) {
		t.Fatalf("paused auto run error = %v, want errReviewerNotDue", err)
	}
	if prov.calls != before {
		t.Fatalf("paused auto run called provider: %d -> %d", before, prov.calls)
	}
	_ = factID
}

// The reviewer is a classification call on a reasoning model. On Fireworks'
// Responses API, Thinking "disabled" only omits the reasoning field and the
// API then defaults to effort "high": task 106's reviewer calls burned all
// 5000 and 3000 output tokens on reasoning with empty text (llm_records
// 75506/75517). Each attempt must therefore ask for effort "low" explicitly,
// and the retry must RAISE the output budget instead of lowering it.
func TestReviewerAttemptsEscalateBudgetAndAskLowReasoningEffort(t *testing.T) {
	attempts := reviewerAttempts()
	if len(attempts) != 2 {
		t.Fatalf("reviewer attempts = %d, want 2", len(attempts))
	}
	if attempts[0].maxTokens < 6000 {
		t.Fatalf("first reviewer attempt maxTokens = %d, want >= 6000 (5000 was burnt on reasoning)", attempts[0].maxTokens)
	}
	if attempts[1].maxTokens > 8192 {
		t.Fatalf("reviewer retry maxTokens = %d, want <= 8192 (highest cap verified accepted by the provider)", attempts[1].maxTokens)
	}
	if attempts[1].maxTokens <= attempts[0].maxTokens {
		t.Fatalf("reviewer retry must raise the output budget: first=%d retry=%d", attempts[0].maxTokens, attempts[1].maxTokens)
	}
	req := reviewerCompletionRequest(reviewerSystemPrompt, "packet", attempts[0])
	if req.ReasoningEffort != "low" {
		t.Fatalf("reviewer request ReasoningEffort = %q, want low", req.ReasoningEffort)
	}
	if req.Thinking != "disabled" {
		t.Fatalf("reviewer request Thinking = %q, want disabled", req.Thinking)
	}
	if req.MaxTokens != attempts[0].maxTokens || len(req.Messages) != 1 || len(req.Tools) != 0 {
		t.Fatalf("reviewer request shape wrong: %+v", req)
	}
	req2 := reviewerCompletionRequest(reviewerSystemPrompt, "packet", attempts[1])
	if !strings.Contains(req2.System[0], "previous reply was not valid complete JSON") {
		t.Fatalf("retry system prompt missing compact-JSON suffix: %q", req2.System[0])
	}
	if req2.MaxTokens <= req.MaxTokens || req2.ReasoningEffort != "low" {
		t.Fatalf("retry request = maxTokens %d effort %q, want larger budget and low effort", req2.MaxTokens, req2.ReasoningEffort)
	}
}
