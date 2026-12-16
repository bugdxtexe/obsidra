package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// v62 foundation: rsi_audit_log is append-only and the shared helper validates
// actor/action/object fields and bounded allowlisted before/after summaries.
func TestRSIAuditLogAppendOnlyAndList(t *testing.T) {
	d := openScratchDB(t, "_rsi_audit_it")
	ctx := context.Background()

	id1, err := AppendRSIAudit(ctx, d, RSIAuditEntry{
		Actor:      "operator",
		Action:     "candidate.create",
		ObjectKind: "strategy_candidate",
		ObjectID:   "7",
		Reason:     "fixture candidate",
		After:      map[string]any{"status": "proposed", "title": "fixture"},
	})
	if err != nil || id1 <= 0 {
		t.Fatalf("AppendRSIAudit: id=%d err=%v", id1, err)
	}

	// Stored row carries the validated fields and defaulted empty before JSON.
	var actor, action, kind, obj, reason string
	var before, after []byte
	var createdAt time.Time
	if err := d.QueryRow(`SELECT actor, action, object_kind, object_id, reason, before, after, created_at
FROM rsi_audit_log WHERE id=$1`, id1).Scan(&actor, &action, &kind, &obj, &reason, &before, &after, &createdAt); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if actor != "operator" || action != "candidate.create" || kind != "strategy_candidate" || obj != "7" || reason != "fixture candidate" {
		t.Fatalf("stored audit fields = %q %q %q %q %q", actor, action, kind, obj, reason)
	}
	if strings.TrimSpace(string(before)) != "{}" {
		t.Fatalf("default before JSON = %q, want {}", before)
	}
	var afterObj map[string]any
	if err := json.Unmarshal(after, &afterObj); err != nil || afterObj["status"] != "proposed" {
		t.Fatalf("after JSON = %q err=%v", after, err)
	}
	if createdAt.IsZero() {
		t.Fatal("created_at must be set")
	}

	// Append-only: UPDATE, DELETE, and TRUNCATE must fail at the database layer.
	if _, err := d.Exec(`UPDATE rsi_audit_log SET reason='tampered' WHERE id=$1`, id1); err == nil {
		t.Fatal("UPDATE on rsi_audit_log must be rejected")
	}
	if _, err := d.Exec(`DELETE FROM rsi_audit_log WHERE id=$1`, id1); err == nil {
		t.Fatal("DELETE on rsi_audit_log must be rejected")
	}
	if _, err := d.Exec(`TRUNCATE rsi_audit_log`); err == nil {
		t.Fatal("TRUNCATE on rsi_audit_log must be rejected")
	}

	// Validation: required fields and bounded payloads.
	for _, bad := range []RSIAuditEntry{
		{Actor: "", Action: "a", ObjectKind: "k"},
		{Actor: "op", Action: "", ObjectKind: "k"},
		{Actor: "op", Action: "a", ObjectKind: ""},
		{Actor: strings.Repeat("a", rsiAuditActorMax+1), Action: "a", ObjectKind: "k"},
		{Actor: "op", Action: "a", ObjectKind: "k", Reason: strings.Repeat("r", rsiAuditReasonMax+1)},
		{Actor: "op", Action: "a", ObjectKind: "k", After: map[string]any{"blob": strings.Repeat("x", rsiAuditPayloadMaxBytes+1)}},
	} {
		if _, err := AppendRSIAudit(ctx, d, bad); err == nil {
			t.Fatalf("invalid audit entry accepted: %+v", bad)
		}
	}

	// A second row with a different actor/object for filtering and paging.
	id2, err := AppendRSIAudit(ctx, d, RSIAuditEntry{
		Actor: "operator-2", Action: "benchmark.withdraw", ObjectKind: "benchmark_run", ObjectID: "run-1", Reason: "unreferenced duplicate",
	})
	if err != nil || id2 <= id1 {
		t.Fatalf("second AppendRSIAudit: id=%d err=%v", id2, err)
	}
	rows, hasMore, err := d.ListRSIAudit(ctx, RSIAuditFilter{Limit: 1})
	if err != nil || len(rows) != 1 || rows[0].ID != id2 || !hasMore {
		t.Fatalf("list newest first: rows=%+v hasMore=%v err=%v", rows, hasMore, err)
	}
	rows, hasMore, err = d.ListRSIAudit(ctx, RSIAuditFilter{Limit: 1, BeforeID: id2})
	if err != nil || len(rows) != 1 || rows[0].ID != id1 || hasMore {
		t.Fatalf("list before cursor: rows=%+v hasMore=%v err=%v", rows, hasMore, err)
	}
	rows, _, err = d.ListRSIAudit(ctx, RSIAuditFilter{Actor: "operator-2", ObjectKind: "benchmark_run", ObjectID: "run-1"})
	if err != nil || len(rows) != 1 || rows[0].Action != "benchmark.withdraw" {
		t.Fatalf("filtered list: rows=%+v err=%v", rows, err)
	}
	rows, _, err = d.ListRSIAudit(ctx, RSIAuditFilter{Since: time.Now().Add(time.Hour)})
	if err != nil || len(rows) != 0 {
		t.Fatalf("since filter: rows=%+v err=%v", rows, err)
	}
}

// Transaction rollback must roll back the audit row with the action.
func TestRSIAuditRollsBackWithTransaction(t *testing.T) {
	d := openScratchDB(t, "_rsi_audit_tx_it")
	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRSIAudit(ctx, tx, RSIAuditEntry{Actor: "op", Action: "a", ObjectKind: "k"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	rows, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Limit: 10})
	if err != nil || len(rows) != 0 {
		t.Fatalf("rolled-back audit row persisted: rows=%+v err=%v", rows, err)
	}
}

// A nil database must fail cleanly, never panic.
func TestRSIAuditNilDB(t *testing.T) {
	if _, err := AppendRSIAudit(context.Background(), (*DB)(nil), RSIAuditEntry{Actor: "op", Action: "a", ObjectKind: "k"}); err == nil || !errors.Is(err, errors.New("no database")) && !strings.Contains(err.Error(), "no database") {
		t.Fatalf("nil DB err = %v, want no database", err)
	}
}
