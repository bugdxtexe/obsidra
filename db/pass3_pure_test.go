package db

import (
	"bytes"
	"database/sql"
	"errors"
	"log"
	"sort"
	"strings"
	"testing"
)

// SV-4 (schema v49, lease column v50): scheduler_events outbox table
// shape is present in schema.sql and the version was bumped 48 -> 49 -> 50.
func TestSchemaV49SchedulerEventsContract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (48 + scheduler_events outbox + claim lease + 51 kb_entries + 52 legislation_proposals + 53 llmpolicy + 54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	start := strings.Index(schemaSQL, "CREATE TABLE IF NOT EXISTS scheduler_events")
	if start < 0 {
		t.Fatal("schema.sql missing scheduler_events table")
	}
	block := schemaSQL[start:]
	if end := strings.Index(block, ");"); end >= 0 {
		block = block[:end]
	}
	flat := strings.Join(strings.Fields(block), " ")
	for _, s := range []string{"key TEXT PRIMARY KEY", "kind TEXT", "payload TEXT", "created_at TIMESTAMPTZ", "fired_at TIMESTAMPTZ"} {
		if !strings.Contains(flat, s) {
			t.Errorf("scheduler_events DDL missing %q:\n%s", s, block)
		}
	}
	if !strings.Contains(schemaSQL, "idx_scheduler_events_pending") {
		t.Error("schema.sql missing idx_scheduler_events_pending")
	}
}

// SV-4: Enqueue with an empty key is rejected before touching the DB.
func TestEnqueueSchedulerEventEmptyKey(t *testing.T) {
	d := &DB{}
	if _, err := d.EnqueueSchedulerEvent("", "kind", "payload"); err == nil {
		t.Fatal("EnqueueSchedulerEvent(empty key) succeeded, want error")
	}
	if _, err := d.EnqueueSchedulerEvent("  ", "kind", "payload"); err == nil {
		t.Fatal("EnqueueSchedulerEvent(blank key) succeeded, want error")
	}
}

// AG-10: EdgesPage SQL shape — exclusive src_id cursor, (src_id, rel, dst_id)
// ordering — is the documented contract the agent lane codes against.
func TestEdgesPageQueryShape(t *testing.T) {
	for _, s := range []string{"src_id > $2", "ORDER BY src_id, rel, dst_id", "LIMIT $3"} {
		if !strings.Contains(edgesPageQuery, s) {
			t.Errorf("edgesPageQuery missing %q:\n%s", s, edgesPageQuery)
		}
	}
}

// AG-10 cursor logic (pure): edgeAfterCursor is the Go mirror of
// `src_id > afterSrcID`, and paging a (src_id, rel, dst_id)-sorted slice with
// it partitions the edges by src group.
func TestEdgeAfterCursorPaging(t *testing.T) {
	edges := []Edge{
		{From: 3, Rel: "yields", To: 9},
		{From: 1, Rel: "yields", To: 5},
		{From: 2, Rel: "spawns", To: 7},
		{From: 1, Rel: "covers", To: 4},
		{From: 3, Rel: "yields", To: 8},
		{From: 2, Rel: "spawns", To: 6},
	}
	sort.Slice(edges, func(i, j int) bool {
		a, b := edges[i], edges[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.Rel != b.Rel {
			return a.Rel < b.Rel
		}
		return a.To < b.To
	})
	// Full ordered order is (src, rel, dst).
	wantOrder := []Edge{
		{From: 1, Rel: "covers", To: 4},
		{From: 1, Rel: "yields", To: 5},
		{From: 2, Rel: "spawns", To: 6},
		{From: 2, Rel: "spawns", To: 7},
		{From: 3, Rel: "yields", To: 8},
		{From: 3, Rel: "yields", To: 9},
	}
	for i := range wantOrder {
		if edges[i] != wantOrder[i] {
			t.Fatalf("sorted[%d] = %+v, want %+v", i, edges[i], wantOrder[i])
		}
	}
	// Page through with a limit that covers whole src groups (2 per src here):
	// cursor 0 -> page, cursor = last From -> next page, until empty.
	var got []Edge
	var cursor int64
	for {
		var page []Edge
		for _, e := range edges {
			if edgeAfterCursor(e, cursor) {
				page = append(page, e)
			}
		}
		if len(page) > 2 {
			page = page[:2]
		}
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		cursor = page[len(page)-1].From
		if len(got) > len(edges) {
			t.Fatal("cursor paging did not terminate")
		}
	}
	if len(got) != len(edges) {
		t.Fatalf("paged edges = %d, want %d (%+v)", len(got), len(edges), got)
	}
	for i := range edges {
		if got[i] != edges[i] {
			t.Errorf("paged[%d] = %+v, want %+v", i, got[i], edges[i])
		}
	}
	// Predicate boundary: equal src is NOT after (exclusive), greater is.
	if edgeAfterCursor(Edge{From: 5}, 5) {
		t.Error("edgeAfterCursor(src==cursor) = true, want false (exclusive)")
	}
	if !edgeAfterCursor(Edge{From: 6}, 5) {
		t.Error("edgeAfterCursor(src>cursor) = false, want true")
	}
	if edgeAfterCursor(Edge{From: 4}, 5) {
		t.Error("edgeAfterCursor(src<cursor) = true, want false")
	}
}

// XC-12: logDiscarded logs real errors with the op label, and stays silent
// for nil and for sql.ErrNoRows (an expected absent-row outcome on
// QueryRow scans, not a failure).
func TestLogDiscarded(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(old); log.SetFlags(oldFlags) })

	logDiscarded("test-op key=1", nil)
	logDiscarded("test-op key=1", sql.ErrNoRows)
	if buf.Len() != 0 {
		t.Fatalf("logDiscarded(nil/ErrNoRows) logged %q, want silence", buf.String())
	}
	logDiscarded("test-op key=1", errors.New("boom"))
	if !strings.Contains(buf.String(), "test-op key=1") || !strings.Contains(buf.String(), "boom") {
		t.Fatalf("logDiscarded(err) log = %q, want op + error", buf.String())
	}
}
