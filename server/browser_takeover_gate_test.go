package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	pgdb "obsidra/db"
)

func TestBrowserTakeoverAgentGateBlocksEveryNonReleasedState(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()
	row, found, err := f.server.browserTakeoverRow(ctx, f.taskID, f.lease)
	if err != nil || !found {
		t.Fatalf("lease row = %+v, %v, %v", row, found, err)
	}
	stack := &browserSessionStack{pg: f.m.pg}
	// Agent-active baseline: the gate passes this row.
	if res, ok := browserSessionTrafficGate("navigate", row, stack); !ok {
		t.Fatalf("agent-active gate refused: %+v", res)
	}
	paused, err := f.m.pg.BrowserTakeovers().Start(ctx, f.lease, f.taskID, "obsidra", pgdb.BrowserTakeoverPaused, 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	for _, state := range []string{
		pgdb.BrowserTakeoverPaused, pgdb.BrowserTakeoverControlled, pgdb.BrowserTakeoverReleasing,
		pgdb.BrowserTakeoverInterrupted, pgdb.BrowserTakeoverBlocked,
	} {
		if _, err := f.m.pg.Exec(`UPDATE browser_takeovers SET state=$2 WHERE id=$1`, paused.ID, state); err != nil {
			t.Fatalf("set state %s: %v", state, err)
		}
		res, ok := browserSessionTrafficGate("navigate", row, stack)
		if ok {
			t.Fatalf("gate allowed agent action in takeover state %s", state)
		}
		text := fmt.Sprint(res.Content)
		if !res.IsError || !strings.Contains(text, state) || !strings.Contains(text, "operator takeover") {
			t.Fatalf("gate refusal for %s = %+v", state, res)
		}
	}
	// Releasing the row restores agent eligibility only after it is released.
	if _, err := f.m.pg.Exec(`UPDATE browser_takeovers SET state='released', ended_at=now() WHERE id=$1`, paused.ID); err != nil {
		t.Fatalf("release row: %v", err)
	}
	if res, ok := browserSessionTrafficGate("navigate", row, stack); !ok {
		t.Fatalf("gate still refused after released: %+v", res)
	}
}

func TestBrowserTakeoverGateFailsClosedWhenStateCannotBeRead(t *testing.T) {
	row := browserLeaseRow{id: 1, taskID: 2, status: pgdb.BrowserLeaseStatusActive}
	// A stack with no DB cannot verify takeover state; the gate must refuse,
	// not silently allow the agent action.
	stack := &browserSessionStack{}
	// nil pg is treated as "no DB wired" in tests; the production stack always
	// has pg. Use a closed DB to exercise the fail-closed error path.
	closed, err := pgdb.Open("postgres://bugdotexe@127.0.0.1:1/nope?sslmode=disable&connect_timeout=1")
	if err == nil {
		_ = closed.Close()
		stack.pg = closed
		res, ok := browserSessionTrafficGate("navigate", row, stack)
		if ok {
			t.Fatal("gate allowed agent action when takeover state read failed")
		}
		if !res.IsError {
			t.Fatalf("gate refusal = %+v, want error", res)
		}
	}
}
