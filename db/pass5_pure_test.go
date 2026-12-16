package db

import (
	"bytes"
	"database/sql"
	"log"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// SV-4 (Pass-5, schema v50): scheduler_events gains a claimed_at claim
// lease column via the ALTER ... IF NOT EXISTS discipline.
func TestPass5SchemaV50ClaimLeaseContract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (49 scheduler_events + 50 claimed_at claim lease + 51 kb_entries + 52 legislation_proposals + 53 llmpolicy + 54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	if !strings.Contains(schemaSQL, "ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ") {
		t.Error("schema.sql missing ALTER TABLE scheduler_events ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ")
	}
	start := strings.Index(schemaSQL, "CREATE TABLE IF NOT EXISTS scheduler_events")
	if start < 0 {
		t.Fatal("schema.sql missing scheduler_events table")
	}
	if !strings.Contains(schemaSQL[start:], "claimed_at") {
		t.Error("scheduler_events DDL missing claimed_at")
	}
}

// SV-4 (Pass-5): claim / pending / mark SQL shapes carry the lease
// predicates — a claimed row is invisible to a second claimer and to
// PendingSchedulerEvents until its lease expires.
func TestPass5ClaimSchedulerEventQueryShape(t *testing.T) {
	for _, s := range []string{
		"UPDATE scheduler_events",
		"SET claimed_at=now()",
		"key=$1",
		"fired_at IS NULL",
		"(claimed_at IS NULL OR claimed_at < now() - $2::interval)",
	} {
		if !strings.Contains(claimSchedulerEventQuery, s) {
			t.Errorf("claimSchedulerEventQuery missing %q:\n%s", s, claimSchedulerEventQuery)
		}
	}
	for _, s := range []string{
		"fired_at IS NULL",
		"(claimed_at IS NULL OR claimed_at < now() - interval '60 seconds')",
		"ORDER BY created_at, key",
		"LIMIT $1",
	} {
		if !strings.Contains(pendingSchedulerEventsQuery, s) {
			t.Errorf("pendingSchedulerEventsQuery missing %q:\n%s", s, pendingSchedulerEventsQuery)
		}
	}
	for _, s := range []string{"fired_at=now()", "claimed_at=now()", "key=$1"} {
		if !strings.Contains(markSchedulerEventFiredQuery, s) {
			t.Errorf("markSchedulerEventFiredQuery missing %q:\n%s", s, markSchedulerEventFiredQuery)
		}
	}
}

// SV-4 (Pass-5): a non-positive lease falls back to the 60s default; a
// positive lease passes through unchanged.
func TestPass5SchedulerClaimLeaseDefault(t *testing.T) {
	if got := schedulerClaimLease(0); got != 60*time.Second {
		t.Errorf("schedulerClaimLease(0) = %v, want 60s default", got)
	}
	if got := schedulerClaimLease(-time.Minute); got != 60*time.Second {
		t.Errorf("schedulerClaimLease(-1m) = %v, want 60s default", got)
	}
	if got := schedulerClaimLease(2 * time.Minute); got != 2*time.Minute {
		t.Errorf("schedulerClaimLease(2m) = %v, want 2m passthrough", got)
	}
	if defaultSchedulerClaimLease != 60*time.Second {
		t.Errorf("defaultSchedulerClaimLease = %v, want 60s", defaultSchedulerClaimLease)
	}
}

// XC-12 (Pass-5): no non-test db/ source may discard a state-changing Exec
// or a result-bearing json.Marshal error with the blank identifier —
// those go through logDiscarded. (Rollback/Close/hash-Write discards are
// the classified-benign set; see the pass-5 report.)
func TestPass5NoMaterialExecOrMarshalDiscards(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "_, _ =") && strings.Contains(line, "Exec") {
				hits = append(hits, name+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
			if strings.Contains(line, "_ = json.Marshal") {
				hits = append(hits, name+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("%d material discards in db/ (want 0):\n%s", len(hits), strings.Join(hits, "\n"))
	}
}

// fakeScopeLogRows feeds scanScopeLog without a DB.
type fakeScopeLogRows struct {
	rows [][]any
	i    int
}

func (r *fakeScopeLogRows) Next() bool {
	if r.i >= len(r.rows) {
		return false
	}
	r.i++
	return true
}

func (r *fakeScopeLogRows) Scan(dest ...any) error {
	row := r.rows[r.i-1]
	for j, d := range dest {
		switch p := d.(type) {
		case *int64:
			*p = row[j].(int64)
		case *string:
			*p = row[j].(string)
		case *time.Time:
			*p = row[j].(time.Time)
		case *sql.NullTime:
			*p = row[j].(sql.NullTime)
		case *[]byte:
			*p = row[j].([]byte)
		default:
			return errFakeScanDest
		}
	}
	return nil
}

func (r *fakeScopeLogRows) Err() error { return nil }

var errFakeScanDest = &fakeScanError{"unexpected scan dest"}

type fakeScanError struct{ s string }

func (e *fakeScanError) Error() string { return e.s }

// XC-12 (Pass-5): scanScopeLog's before/after decodes are aggregated via
// the decodeDiscarder like fields already was — corrupt payloads still
// yield nil attrs and the scan continues, but the corruption is logged
// once (counted), not silently set-patterned per row.
func TestPass5ScanScopeLogCorruptAttrsLogged(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(old); log.SetFlags(oldFlags) })

	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rows := &fakeScopeLogRows{rows: [][]any{
		{int64(2), "edited", "URL", "https://example.com/a", at, sql.NullTime{}, []byte(`{bad`), []byte(`{bad`), []byte(`{bad`)},
		{int64(1), "added", "URL", "https://example.com/b", at, sql.NullTime{}, []byte(`{"max_severity":"high"}`), []byte{}, []byte{}},
	}}
	out, err := scanScopeLog(rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("scanScopeLog returned %d entries, want 2", len(out))
	}
	if out[0].Before != nil || out[0].After != nil {
		t.Fatalf("corrupt row attrs = %+v/%+v, want nil/nil", out[0].Before, out[0].After)
	}
	if out[1].Before == nil || out[1].Before.MaxSeverity != "high" {
		t.Fatalf("valid row before = %+v, want max_severity high", out[1].Before)
	}
	logged := buf.String()
	if !strings.Contains(logged, "scanScopeLog") || !strings.Contains(logged, "3") {
		t.Fatalf("scanScopeLog corrupt-decode log = %q, want one aggregated line with op + count 3", logged)
	}
	if strings.Count(strings.TrimSpace(logged), "\n") != 0 {
		t.Fatalf("scanScopeLog log has extra lines (spam?): %q", logged)
	}
}
