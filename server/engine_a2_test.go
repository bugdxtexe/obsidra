package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	"obsidra/agent"
	"obsidra/db"
)

func TestSteerHooksPostToolUseIgnoresErroredWriteTool(t *testing.T) {
	h, g := newGate(2)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	// A failed write tool call must NOT mark the write gate satisfied.
	h.PostToolUse(context.Background(), "report_finding", nil, nil, true)
	if g.wrote.Load() {
		t.Fatal("failed report_finding (isErr=true) must not mark gate.wrote=true")
	}
	_, blocking, _ := h.Stop(context.Background(), normalSettlement())
	if len(blocking) != 1 || blocking[0] != probedNoWriteNudge {
		t.Fatalf("expected probedNoWriteNudge after errored write, got %v", blocking)
	}
	// A subsequent successful write tool call satisfies the gate.
	h.PostToolUse(context.Background(), "record_fact", nil, nil, false)
	if !g.wrote.Load() {
		t.Fatal("successful record_fact (isErr=false) must mark gate.wrote=true")
	}
	if _, blocking, _ := h.Stop(context.Background(), normalSettlement()); len(blocking) != 0 {
		t.Fatalf("expected no nudge after successful write, got %v", blocking)
	}
}

func TestWriteToolsUsesInsertAssetsNotUpsertAsset(t *testing.T) {
	if !writeTools["insert_assets"] {
		t.Fatal("writeTools must include insert_assets")
	}
	if writeTools["upsert_asset"] {
		t.Fatal("writeTools must not retain nonexistent upsert_asset")
	}
}

type dummyHookRunner struct{}

func (dummyHookRunner) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (dummyHookRunner) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (dummyHookRunner) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func TestSteerHooksExposesInnerGuardOnly(t *testing.T) {
	inner := dummyHookRunner{}
	h := steerHooks{inner: inner}
	type innerProvider interface {
		InnerHooks() harness.HookRunner
	}
	ip, ok := any(h).(innerProvider)
	if !ok {
		t.Fatal("steerHooks must implement InnerHooks() harness.HookRunner for subprobe isolation")
	}
	if ip.InnerHooks() != inner {
		t.Fatalf("InnerHooks() = %v, want %v", ip.InnerHooks(), inner)
	}
}

func TestStopTaskDeletesAllPerTaskSyncMaps(t *testing.T) {
	e := NewEngine(nil)
	id := "task-leak-check"
	e.started.Store(id, true)
	e.noResultStarted.Store(id, true)
	e.targetStateStarted.Store(id, true)
	e.targetState.Store(id, "healthy")
	e.targetEpoch.Store(id, int64(3))
	e.reapLast.Store(id, time.Now())

	e.StopTask(id)

	checks := []struct {
		name string
		fn   func() bool
	}{
		{"noResultStarted", func() bool { _, ok := e.noResultStarted.Load(id); return ok }},
		{"targetStateStarted", func() bool { _, ok := e.targetStateStarted.Load(id); return ok }},
		{"targetState", func() bool { _, ok := e.targetState.Load(id); return ok }},
		{"targetEpoch", func() bool { _, ok := e.targetEpoch.Load(id); return ok }},
		{"reapLast", func() bool { _, ok := e.reapLast.Load(id); return ok }},
	}
	for _, c := range checks {
		if c.fn() {
			t.Errorf("StopTask leaked %s entry for %s", c.name, id)
		}
	}
}

func TestRunFinalPlannerRoundBoundsNilPlannerWait(t *testing.T) {
	origInterval := finalPlannerWaitInterval
	finalPlannerWaitInterval = 5 * time.Millisecond
	t.Cleanup(func() { finalPlannerWaitInterval = origInterval })

	e := NewEngine(nil)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return nil, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	met := e.runFinalPlannerRound(ctx, &Task{ID: "999"})
	elapsed := time.Since(start)
	if met {
		t.Fatal("runFinalPlannerRound must return false when planner is unavailable")
	}
	if ctx.Err() != nil || elapsed > 500*time.Millisecond {
		t.Fatalf("runFinalPlannerRound hung waiting for nil planner: elapsed=%v ctxErr=%v", elapsed, ctx.Err())
	}
}

func TestExtendTaskTimeoutStartsDeadlineCoordinatorWhenPreviouslyUnlimited(t *testing.T) {
	e := NewEngine(nil)
	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()
	e.rememberRootCtx(rootCtx)

	task := &Task{ID: "777", TimeoutSeconds: 0}
	// Previously unlimited: startDeadlineCoordinator is a no-op.
	e.startDeadlineCoordinator(rootCtx, task)
	if _, ok := e.coordStarted.Load(task.ID); ok {
		t.Fatal("unlimited task should not start deadline coordinator")
	}

	// Simulate applying a newly added timeout (> 0) as ExtendTaskTimeout does.
	task.TimeoutSeconds = 3600
	e.deadline.Store(task.ID, time.Now().Add(time.Hour).Unix())
	e.ensureDeadlineCoordinator(task, task.TimeoutSeconds)
	if _, ok := e.coordStarted.Load(task.ID); !ok {
		t.Fatal("expected deadline coordinator to start when timeout is added to previously unlimited task")
	}
	// Cleanly tear down the coordinator goroutine.
	e.StopTask(task.ID)
	if _, ok := e.coordStarted.Load(task.ID); ok {
		t.Fatal("StopTask did not clear coordStarted")
	}
}

func TestClaimPausedIntentForChatFencesByToken(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("claim-paused-chat", "paused chat claim fencing")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID)
	})
	st := d.Exploration(expID)
	intentID, err := st.AddIntent(map[string]any{"summary": "paused chat claim test"}, 5, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.ClaimIntentToken(intentID, "work#1")
	if err != nil || first == "" {
		t.Fatalf("claim intent: token=%q err=%v", first, err)
	}
	if err := st.SettleIntentClaim(intentID, first, "paused"); err != nil {
		t.Fatalf("settle to paused: %v", err)
	}
	token, err := claimPausedIntentForChat(st, intentID)
	if err != nil || token == "" || token == first {
		t.Fatalf("claimPausedIntentForChat: token=%q err=%v, want a fresh token", token, err)
	}
	node, err := st.GetNode(intentID)
	if err != nil || node == nil || node.State != "running" || node.Owner != "chat" {
		t.Fatalf("node after chat claim = %+v, %v; want running/chat", node, err)
	}
	// The previous run's token is fenced out; the chat claim's token works.
	if err := st.SettleIntentClaim(intentID, first, "done"); !errors.Is(err, db.ErrIntentClaimLost) {
		t.Fatalf("stale token settle err=%v, want ErrIntentClaimLost", err)
	}
	if err := st.HeartbeatIntentClaim(intentID, token); err != nil {
		t.Fatalf("chat heartbeat: %v", err)
	}
	if again, err := claimPausedIntentForChat(st, intentID); err != nil || again != "" {
		t.Fatalf("second chat claim = %q, %v; want (\"\", nil) while running", again, err)
	}
}

func TestBudgetEndReasonForTerminalStatus(t *testing.T) {
	if got := budgetEndReasonForStatus("timeout"); got != db.EndReasonBudget {
		t.Fatalf("budgetEndReasonForStatus(timeout) = %q, want %q", got, db.EndReasonBudget)
	}
	if got := budgetEndReasonForStatus("done"); got != "" {
		t.Fatalf("budgetEndReasonForStatus(done) = %q, want empty", got)
	}
}
