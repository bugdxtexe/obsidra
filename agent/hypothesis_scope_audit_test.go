package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"obsidra/db"
)

// AF-11 regression: upsert_hypothesis accepted any sequential hypotheses.id,
// so a planner/woker run in task A could close or reopen task B's direction by
// id. Both the lookup and the mutations must be scoped to the current task.
func TestUpsertHypothesisUpdateIsScopedToCurrentTask(t *testing.T) {
	tsA, d, taskA := discoveryToolSet(t)
	ctx := context.Background()

	taskB, err := d.CreateTask("audit hypothesis foreign task", "foreign task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, taskB.ID) })

	hypID, err := d.ProposeHypothesis(ctx, db.Hypothesis{
		TaskID:        taskB.ID,
		ExplorationID: taskB.ExplorationID,
		VulnClass:     "idor",
		ClaimSummary:  "foreign task hypothesis",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Task A attempts to close task B's hypothesis by guessing its id.
	res, callErr := tsA.updateHypothesis(ctx, hypID, "closed", hypothesisArgs{
		CloseReason:   "task A claims foreign hypothesis is dead",
		TerminalCause: "clean_negative",
	})
	if callErr != nil {
		t.Fatalf("updateHypothesis transport error: %v", callErr)
	}
	if !res.IsError {
		t.Fatalf("task A closed a hypothesis owned by task B #%d (result=%q); cross-task update must be refused", hypID, res.Flatten())
	}
	h, err := d.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatal(err)
	}
	if h.State != "proposed" || h.CloseReason != "" {
		t.Fatalf("foreign hypothesis was mutated by task A: state=%q close_reason=%q", h.State, h.CloseReason)
	}

	// A legitimate task-B planner can still close its own hypothesis.
	tsB := NewToolSet(d.Exploration(taskB.ExplorationID), "planner")
	tsB.SetTaskID(taskB.ID)
	res, callErr = tsB.updateHypothesis(ctx, hypID, "closed", hypothesisArgs{
		CloseReason:   "ownership enforced on every foreign variant",
		TerminalCause: "clean_negative",
	})
	if callErr != nil || res.IsError {
		t.Fatalf("task B could not close its own hypothesis: err=%v result=%q", callErr, res.Flatten())
	}

	// Task A attempts to reopen task B's closed hypothesis by id.
	res, callErr = tsA.updateHypothesis(ctx, hypID, "open", hypothesisArgs{
		NewEvidence:  "new exchange",
		ReopenReason: "earlier probes missed a header",
	})
	if callErr != nil {
		t.Fatalf("updateHypothesis transport error: %v", callErr)
	}
	if !res.IsError {
		t.Fatalf("task A reopened task B's hypothesis #%d (result=%q); cross-task reopen must be refused", hypID, res.Flatten())
	}
	h, err = d.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatal(err)
	}
	if h.State != "refuted" && h.State != "blocked" {
		t.Fatalf("task A changed task B hypothesis state to %q, want it to remain closed", h.State)
	}
	if h.NewEvidence != "" || h.ReopenReason != "" {
		t.Fatalf("task A wrote reopen evidence into task B hypothesis: new_evidence=%q reopen_reason=%q", h.NewEvidence, h.ReopenReason)
	}
	_ = taskA
}

// sqlErrConnector makes every Connect fail, which lets a pure unit test drive
// the guard's DB-error path without touching any shared database.
type sqlErrConnector struct{}

func (sqlErrConnector) Connect(context.Context) (driver.Conn, error) {
	return nil, errors.New("stub: hypothesis store unavailable")
}
func (sqlErrConnector) Driver() driver.Driver { return sqlErrDriver{} }

type sqlErrDriver struct{}

func (sqlErrDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("stub: hypothesis store unavailable")
}

// AF-12 regression: a DB error reading closed hypotheses was treated exactly
// like "no closed hypotheses", bypassing the guard. The error must fail closed
// (refuse the intent) and quote the lookup failure.
func TestClosedHypothesisGuardFailsClosedOnLookupError(t *testing.T) {
	broken := &db.DB{DB: sql.OpenDB(sqlErrConnector{})}
	t.Cleanup(func() { _ = broken.Close() })
	ts := NewToolSet(broken.Exploration(1), "planner")
	ts.SetTaskID(7)

	if _, err := ts.closedHypothesisReopenTarget(42, 0, 0, "idor", "", ""); err == nil {
		t.Fatal("closed-hypothesis guard failed open when the closed-hypothesis lookup errored (returned no target and no error)")
	}
	err := ts.checkClosedHypothesis(42, 0, 0, "idor", "", "")
	if err == nil {
		t.Fatal("checkClosedHypothesis passed an intent while the closed-hypothesis lookup was failing")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "closed") {
		t.Fatalf("guard error does not identify the closed-hypothesis lookup: %v", err)
	}
}
