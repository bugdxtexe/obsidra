package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// Regression for task 122 (#31496, #31525): a running intent that waited ~an hour
// in the queue and had just been claimed was reported with elapsed_min 67-74 and
// flagged overdue / ">45m park-and-close", and the planner killed it 6 minutes in.
// elapsed_min/overdue must use claimed_at (run time); queued_min carries the wait.
func TestGraphOverviewRunningIntentElapsedUsesClaimedAt(t *testing.T) {
	ts, d, _ := discoveryToolSet(t)
	ctx := context.Background()
	if o, isErr := addIntentOutcome(t, ts, map[string]any{"summary": "Admin-route sweep after a long queue wait", "vuln_class": "info-disclosure"}); isErr {
		t.Fatalf("add_intent failed: %s", o)
	}
	ints, _ := ts.ts.ListByKind(db.KindIntent, 5)
	if len(ints) == 0 {
		t.Fatal("intent not listed")
	}
	id := ints[0].ID
	// Created 90 minutes ago (queue wait), claimed 5 minutes ago (actual run).
	if _, err := d.Exec(`UPDATE exploration_nodes SET state='running', created_at=now()-interval '90 minutes', claimed_at=now()-interval '5 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	ov, err := ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := ov.Flatten()
	i := strings.Index(text, `"running_intents"`)
	if i < 0 {
		t.Fatal("running_intents missing")
	}
	seg := text[i:]
	if len(seg) > 900 {
		seg = seg[:900]
	}
	if !strings.Contains(seg, `"queued_min":85`) {
		t.Fatalf("queued_min (85m wait) missing: %s", seg)
	}
	if !strings.Contains(seg, `"elapsed_min":5`) && !strings.Contains(seg, `"elapsed_min":4`) && !strings.Contains(seg, `"elapsed_min":6`) {
		t.Fatalf("elapsed_min must be the ~5-minute run time since claim, not the 90-minute queue age: %s", seg)
	}
	if strings.Contains(seg, `"overdue":true`) {
		t.Fatalf("a 5-minute-old run must not be overdue: %s", seg)
	}
	// A run that really has been going 50 minutes is still overdue.
	if _, err := d.Exec(`UPDATE exploration_nodes SET claimed_at=now()-interval '50 minutes' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	ov, err = ts.graphOverview().Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text = ov.Flatten()
	i = strings.Index(text, `"running_intents"`)
	seg = text[i:]
	if len(seg) > 900 {
		seg = seg[:900]
	}
	if !strings.Contains(seg, `"overdue":true`) {
		t.Fatalf("a 50-minute run must be overdue: %s", seg)
	}
}

// The escalation age ladder counts run time for running intents and queue age
// only for open ones: a running intent claimed 5 minutes ago is "fresh", not
// ">45m park-and-close", even if it was created 90 minutes ago.
func TestEscalationDigestRunningIntentAgesFromClaim(t *testing.T) {
	now := time.Now()
	claimed := now.Add(-5 * time.Minute)
	created := now.Add(-90 * time.Minute)
	running := &db.Node{ID: 31496, Kind: db.KindIntent, State: "running", CreatedAt: created, ClaimedAt: &claimed}
	open := &db.Node{ID: 999, Kind: db.KindIntent, State: "open", CreatedAt: now.Add(-50 * time.Minute)}
	lines := escalationDigest([]*db.Node{running, open}, now)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "<10m (n=1)") || !strings.Contains(joined, "#31496") {
		t.Fatalf("running intent claimed 5m ago must be in the <10m bucket: %s", joined)
	}
	if !strings.Contains(joined, ">45m (n=1)") || !strings.Contains(joined, "#999") {
		t.Fatalf("open intent created 50m ago must be in the >45m bucket: %s", joined)
	}
}
