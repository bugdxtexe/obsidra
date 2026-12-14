package db

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func dreamerTestTask(t *testing.T) (*DB, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask(t.Name(), "review records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })
	// Dreamer waits DreamerStartDelay after task creation before its first
	// pass; cadence/budget tests use an already-aged task unless they test
	// the start gate itself.
	if _, err := d.Exec(`UPDATE tasks SET created_at=now()-($2::bigint * interval '1 second') WHERE id=$1`, task.ID, int64(DreamerStartDelay/time.Second)+60); err != nil {
		t.Fatal(err)
	}
	return d, task
}

func TestDreamerWaitsForStartDelay(t *testing.T) {
	d, _ := dreamerTestTask(t)
	ctx := context.Background()
	fresh, err := d.CreateTask(t.Name()+"-fresh", "fresh records", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(fresh.ID) })
	if _, err := d.Exploration(fresh.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "goal setup"}); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, fresh.ID); err != nil || c != nil {
		t.Fatalf("fresh task claimed before start delay: claim=%+v err=%v", c, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET created_at=now()-($2::bigint * interval '1 second') WHERE id=$1`, fresh.ID, int64(DreamerStartDelay/time.Second)+1); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, fresh.ID); err != nil || c == nil {
		t.Fatalf("aged task not claimed: claim=%+v err=%v", c, err)
	}
}

func TestDreamerSettingsAndPauseFence(t *testing.T) {
	d, task := dreamerTestTask(t)
	other, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	ctx := t.Context()
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL accepts infinity, but it cannot be scanned into time.Time.
	// A failed response read must roll back the opt-in.
	if _, err := d.Exec(`INSERT INTO task_dreamer_state(task_id,enabled,last_run_at) VALUES ($1,false,'infinity')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err == nil {
		t.Fatal("expected settings response read to fail")
	}
	var enabled bool
	if err := other.QueryRow(`SELECT enabled FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&enabled); err != nil || enabled {
		t.Fatal("failed save committed the opt-in", enabled, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET last_run_at=NULL WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		toggle func(int64, bool) error
	}{
		{"same setting", nil},
		{"pause and resume", other.SetPaused},
		{"queue and resume", other.SetQueued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var revision int64
			if err := d.QueryRow(`UPDATE task_dreamer_state SET lease_token='old',lease_until=now()+interval '1 minute',
passes_today=3,last_error='previous' WHERE task_id=$1 RETURNING revision`, task.ID).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			if tc.toggle == nil {
				if err := other.SetDreamerEnabled(ctx, task.ID, true); err != nil {
					t.Fatal(err)
				}
			} else {
				// No local cancellation or polling between these two commits.
				for _, value := range []bool{true, false} {
					if err := tc.toggle(task.ID, value); err != nil {
						t.Fatal(err)
					}
				}
			}
			var token string
			var live bool
			if err := d.QueryRow(`SELECT lease_token,lease_until IS NOT NULL FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&token, &live); err != nil {
				t.Fatal(err)
			}
			state, err := d.DreamerSettings(ctx, task.ID)
			if err != nil || !state.Enabled || state.PassesToday != 3 || state.LastError != "previous" {
				t.Fatal("settings or budget changed", state, err)
			}
			if tc.toggle == nil {
				if state.Revision != revision || token != "old" || !live {
					t.Fatal("identical PUT revoked a live lease")
				}
			} else if state.Revision <= revision || token != "" || live {
				t.Fatal("stale lease survived a lifecycle transition")
			} else {
				old := DreamerClaim{TaskID: task.ID, Revision: revision, Token: "old", InputTokens: 7, OutputTokens: 9}
				if ok, err := d.PublishDreamerPass(ctx, old, 21, "", nil, nil); err != nil || ok {
					t.Fatal("stale update accepted", ok, err)
				}
				if err := d.FinishDreamerAttempt(ctx, old, "canceled"); err != nil {
					t.Fatal(err)
				}
				after, err := d.DreamerSettings(ctx, task.ID)
				if err != nil || after.Cursor != 0 || after.LastError != "previous" || after.InputTokens != state.InputTokens+7 || after.OutputTokens != state.OutputTokens+9 {
					t.Fatal("late accounting changed state or lost usage", after, err)
				}
			}
		})
	}
}

func TestDreamerLeaseBudgetAndPublication(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	record, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"})
	if err != nil {
		t.Fatal(err)
	}
	state, err := d.DreamerSettings(ctx, task.ID)
	if err != nil || !state.Enabled {
		t.Fatal("default must be on", state, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("disabled task claimed", c, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"paused", "queued", "terminal"} {
		switch kind {
		case "paused":
			d.SetPaused(task.ID, true)
		case "queued":
			d.SetQueued(task.ID, true)
		case "terminal":
			d.SetStatus(task.ID, "done")
		}
		if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
			t.Fatalf("%s task claimed: %+v %v", kind, c, err)
		}
		d.SetPaused(task.ID, false)
		d.SetQueued(task.ID, false)
		d.SetStatus(task.ID, "running")
	}
	var wg sync.WaitGroup
	claims := make(chan *DreamerClaim, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := d.ClaimDreamerPass(ctx, task.ID)
			if err != nil {
				t.Error(err)
			}
			if c != nil {
				claims <- c
			}
		}()
	}
	wg.Wait()
	close(claims)
	if len(claims) != 1 {
		t.Fatalf("expected one lease, got %d", len(claims))
	}
	claim := <-claims
	if err := d.SetDreamerEnabled(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[]}`, task.ID))
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("a", 64), payload, nil); err != nil || ok {
		t.Fatal("stale opt-in generation published", ok, err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("toggle bypassed five-minute interval", c, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	claim.ActivityIDs = []int64{record}
	claim.InputTokens, claim.OutputTokens = 11, 13
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if ok, err := d.PublishDreamerPass(canceled, *claim, record, strings.Repeat("a", 64), payload, nil); err == nil || ok {
		t.Fatal("canceled pass published", ok, err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, record, strings.Repeat("a", 64), payload, nil); err != nil || !ok {
		t.Fatal("active pass failed", ok, err)
	}
	state, err = d.DreamerSettings(ctx, task.ID)
	if err != nil || state.Cursor != record || state.LastRunAt == nil || state.InputTokens != 11 || state.OutputTokens != 13 {
		t.Fatal("cursor or usage not committed with artifact", state, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if err := d.FinishDreamerAttempt(ctx, *claim, "commit_unknown"); err == nil {
		t.Fatal("ambiguous commit charged an already settled lease")
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute',passes_today=48 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "new record"}); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("daily budget bypassed", c, err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c != nil {
		t.Fatal("toggle reset the daily budget", c, err)
	}
	if _, err := d.Exec(`UPDATE task_dreamer_state SET budget_day=CURRENT_DATE-1 WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if c, err := d.ClaimDreamerPass(ctx, task.ID); err != nil || c == nil {
		t.Fatal("next day did not reset quota", c, err)
	}
	state, err = d.DreamerSettings(ctx, task.ID)
	if err != nil || state.InputTokens != 11 || state.OutputTokens != 13 || state.PassesToday != 1 {
		t.Fatal("wrong separate usage ledger", state, err)
	}
}

func TestDreamerRecordAttribution(t *testing.T) {
	payload := json.RawMessage(`{"proposals":[{"text":"First note"},{"text":"Second note"}]}`)
	first := DreamerWriteback{Kind: KindFact, Payload: map[string]any{"summary": "First note"}}
	second := DreamerWriteback{Kind: KindFact, Payload: map[string]any{"summary": "Second note"}}
	if err := validateDreamerWritebacks(payload, []DreamerWriteback{first, second}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]DreamerWriteback{{first}, {second, first}} {
		if err := validateDreamerWritebacks(payload, bad); err == nil {
			t.Fatal("accepted an incomplete or reordered audit trail")
		}
	}
}

func TestDreamerWritebackPublication(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if err := d.SetDreamerEnabled(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "3 records omitted"}); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"candidate_fact","text":"recovered observation"},{"kind":"advice","text":"record the missing details"}]}`, task.ID))
	writebacks := []DreamerWriteback{
		{Kind: KindFact, Payload: map[string]any{"summary": "recovered observation", "evidence": "3 records omitted", "confidence": "inferred", "source": "inference", "provenance": "unverified"}},
		{Kind: KindIntent, Payload: map[string]any{"summary": "record the missing details"}},
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("b", 64), payload, writebacks); err != nil || !ok {
		t.Fatal("writeback publication", ok, err)
	}
	origin, err := d.Exploration(task.ExplorationID).OriginFactID()
	if err != nil || origin == 0 {
		t.Fatal("origin fact", origin, err)
	}
	var kind, state, summary string
	var factID int64
	err = d.QueryRow(`SELECT id,kind,state,payload->>'summary' FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND origin='dreamer'`, task.ExplorationID).Scan(&factID, &kind, &state, &summary)
	if err != nil || kind != KindFact || state != "confirmed" || summary != "recovered observation" {
		t.Fatal("fact writeback", kind, state, summary, err)
	}
	var intent int64
	if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExplorationID).Scan(&intent); err != nil {
		t.Fatal("intent writeback", err)
	}
	var src int64
	if err := d.QueryRow(`SELECT src_id FROM exploration_edges WHERE exploration_id=$1 AND rel='derived_from' AND dst_id=$2`, task.ExplorationID, intent).Scan(&src); err != nil || src != origin {
		t.Fatal("intent origin lineage", src, origin, err)
	}
	// A repeated input window keeps the nodes written with its first publication.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("b", 64), payload, writebacks); err != nil || !ok {
		t.Fatal("repeated window", ok, err)
	}
	var nodes int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND origin='dreamer'`, task.ExplorationID).Scan(&nodes); err != nil || nodes != 2 {
		t.Fatal("repeated window duplicated writebacks", nodes, err)
	}
	// An invalid write-back kind is rejected before anything is stored.
	if _, err := d.Exec(`UPDATE task_dreamer_state SET next_at=now()-interval '1 minute' WHERE task_id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	claim, err = d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	invalid := []DreamerWriteback{writebacks[0], writebacks[1]}
	invalid[0].Kind = KindHint
	ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("c", 64), payload, invalid)
	if ok || err == nil {
		t.Fatal("invalid writeback published", ok, err)
	}
	rows, _, err := d.DreamerBatches(ctx, task.ID, 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatal("invalid writeback stored a batch", rows, err)
	}
	if !reflect.DeepEqual(rows[0].RecordIDs, []int64{factID, intent}) {
		t.Fatal("lost original record IDs or proposal order", rows[0].RecordIDs)
	}
	// The advice proposal — and only the advice — is admitted as an RSI
	// caution lesson through the existing admission path, exactly once even
	// though the same window was published twice above.
	var lessonKind, lessonAction string
	var lessonCount int
	err = d.QueryRow(`SELECT count(*), COALESCE(max(l.kind),''), COALESCE(max(l.action),'')
FROM rsi_lesson_evidence e JOIN rsi_lessons l ON l.id=e.lesson_id
WHERE e.source_kind='dreamer' AND e.source_id=$1 AND e.withdrawn_at IS NULL`, rows[0].ID).Scan(&lessonCount, &lessonKind, &lessonAction)
	if err != nil || lessonCount != 1 || lessonKind != "caution" || lessonAction != "record the missing details" {
		t.Fatalf("advice lesson admission: count=%d kind=%q action=%q err=%v", lessonCount, lessonKind, lessonAction, err)
	}
}

// Default-on must claim for a task that never had a settings save: the claim
// self-provisions task_dreamer_state instead of requiring an opt-in write.
// The fixture task's DB status stays 'created' (engine running state is
// in-memory in Obsidra; DB status only moves to terminal states), so this
// also pins the v58 gate: claim/publish key on NOT-terminal, not DB
// status='running'.
func TestDreamerDefaultOnClaimsWithoutSettingsSave(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "one record"}); err != nil {
		t.Fatal(err)
	}
	var before int64
	if err := d.QueryRow(`SELECT count(*) FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatal("fixture should not pre-create the dreamer state row")
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatalf("default-on task did not claim: %+v %v", claim, err)
	}
	var enabled bool
	if err := d.QueryRow(`SELECT enabled FROM task_dreamer_state WHERE task_id=$1`, task.ID).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("self-provisioned row enabled=%v err=%v", enabled, err)
	}
	if err := d.FinishDreamerAttempt(ctx, *claim, ""); err != nil {
		t.Fatal(err)
	}
}

// Blindspot writebacks publish below the planner default (priority 5) as
// leads for the planner to weigh, never above observed target work.
func TestDreamerBlindspotWritebackPriority(t *testing.T) {
	d, task := dreamerTestTask(t)
	ctx := context.Background()
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(Activity{Kind: "tool_result", Summary: "seed record"}); err != nil {
		t.Fatal(err)
	}
	claim, err := d.ClaimDreamerPass(ctx, task.ID)
	if err != nil || claim == nil {
		t.Fatal(claim, err)
	}
	payload := json.RawMessage(fmt.Sprintf(`{"task_id":%d,"origin":"dreamer","status":"candidate","proposals":[{"kind":"blindspot","text":"Upload endpoint never tested."}]}`, task.ID))
	writebacks := []DreamerWriteback{
		{Kind: KindIntent, Payload: map[string]any{"summary": "Upload endpoint never tested.", "dreamer_kind": "blindspot"}},
	}
	if ok, err := d.PublishDreamerPass(ctx, *claim, 0, strings.Repeat("d", 64), payload, writebacks); err != nil || !ok {
		t.Fatal("blindspot publication", ok, err)
	}
	var priority int
	if err := d.QueryRow(`SELECT priority FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND origin='dreamer'`, task.ExplorationID).Scan(&priority); err != nil || priority != DreamerBlindspotPriority {
		t.Fatalf("blindspot priority=%d err=%v want %d", priority, err, DreamerBlindspotPriority)
	}
}
