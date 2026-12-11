package db

// PG-GATED tests for the Pass-4 DB fixes (AG-10 tuple cursor EdgesPageAfter,
// SV-4 fired-event GC). They skip cleanly while PostgreSQL is unavailable
// (openPass2DB Skipf) and must be run for real where PG exists. Each test
// name carries Pass4 so `go test ./db/ -run Pass4` selects them.

import (
	"sort"
	"strings"
	"testing"
	"time"
)

// AG-10: EdgesPageAfter pages by (src_id, rel, dst_id) tuple — a page of
// size 1 ending mid-src-group resumes exactly at the next tuple (no loss,
// unlike the src-granular EdgesPage), zero cursor is the first page, an
// empty page returns the input cursor, limit<=0 mirrors Edges (5000).
func TestPass4EdgesPageAfterPG(t *testing.T) {
	d := openPass2DB(t)
	expID, err := d.CreateExploration("pass4 edgespageafter", "tuple paging")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	a := mustNode(t, store, KindFact, "src a")
	b := mustNode(t, store, KindFact, "src b")
	leaf1 := mustNode(t, store, KindFact, "leaf 1")
	leaf2 := mustNode(t, store, KindFact, "leaf 2")
	// Scrambled insert order; two edges share src a (mid-group split case).
	mustLink(t, store, b, RelYields, leaf1)
	mustLink(t, store, a, RelYields, leaf2)
	mustLink(t, store, a, RelSpawns, leaf1)
	mustLink(t, store, b, RelSpawns, leaf2)

	want := []Edge{
		{From: a, Rel: RelSpawns, To: leaf1},
		{From: a, Rel: RelYields, To: leaf2},
		{From: b, Rel: RelSpawns, To: leaf2},
		{From: b, Rel: RelYields, To: leaf1},
	}
	sort.Slice(want, func(i, j int) bool {
		x, y := want[i], want[j]
		if x.From != y.From {
			return x.From < y.From
		}
		if x.Rel != y.Rel {
			return x.Rel < y.Rel
		}
		return x.To < y.To
	})

	// Zero cursor, limit 1: four single-edge pages tile the full set.
	var got []Edge
	cursor := EdgeCursor{}
	for i := 0; i < 10; i++ {
		page, next, err := store.EdgesPageAfter(cursor, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			if next != cursor {
				t.Fatalf("empty page cursor = %+v, want input %+v", next, cursor)
			}
			break
		}
		got = append(got, page...)
		cursor = next
		if len(got) > len(want) {
			t.Fatal("paging did not terminate")
		}
	}
	if len(got) != len(want) {
		t.Fatalf("paged %d edges (%+v), want %d (%+v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("paged[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	// Final cursor is the last tuple; one more page is empty + same cursor.
	last := want[len(want)-1]
	if cursor != (EdgeCursor{SrcID: last.From, Rel: last.Rel, DstID: last.To}) {
		t.Fatalf("final cursor = %+v, want last tuple %+v", cursor, last)
	}
	page, next, err := store.EdgesPageAfter(cursor, 10)
	if err != nil || len(page) != 0 || next != cursor {
		t.Fatalf("past-end page = %+v cursor %+v err %v, want empty + input cursor", page, next, err)
	}
	// limit<=0 mirrors Edges: whole set on one page from zero cursor.
	all, _, err := store.EdgesPageAfter(EdgeCursor{}, 0)
	if err != nil || len(all) < len(want) {
		t.Fatalf("EdgesPageAfter(zero,0) = %d rows err %v, want >= %d", len(all), err, len(want))
	}
	// Compat: EdgesPage and Edges still work.
	if _, err := store.EdgesPage(0, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Edges(100); err != nil {
		t.Fatal(err)
	}
}

// SV-4 GC: DeleteFiredSchedulerEvents removes only fired rows older than
// the cutoff; pending rows and recently-fired rows survive, and a repeat
// GC at the same cutoff deletes nothing.
func TestPass4DeleteFiredSchedulerEventsPG(t *testing.T) {
	d := openPass2DB(t)
	prefix := "pass4_gc_"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scheduler_events WHERE key LIKE $1`, prefix+"%") })

	for _, k := range []string{"old", "recent", "pending"} {
		if _, err := d.EnqueueSchedulerEvent(prefix+k, "x", "y"); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.MarkSchedulerEventFired(prefix + "old"); err != nil {
		t.Fatal(err)
	}
	if err := d.MarkSchedulerEventFired(prefix + "recent"); err != nil {
		t.Fatal(err)
	}
	// Backdate the old row's firing beyond the cutoff.
	if _, err := d.Exec(`UPDATE scheduler_events SET fired_at = now() - interval '48 hours' WHERE key=$1`, prefix+"old"); err != nil {
		t.Fatal(err)
	}

	cutoff := time.Now().Add(-24 * time.Hour)
	n, err := d.DeleteFiredSchedulerEvents(cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("DeleteFiredSchedulerEvents = %d deleted, want 1 (old fired only)", n)
	}
	count := func(key string) int {
		var c int
		if err := d.QueryRow(`SELECT count(*) FROM scheduler_events WHERE key=$1`, key).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if count(prefix+"old") != 0 {
		t.Fatal("old fired row survived GC")
	}
	if count(prefix+"recent") != 1 {
		t.Fatal("recently-fired row was GC'd, want kept")
	}
	if count(prefix+"pending") != 1 {
		t.Fatal("pending row was GC'd, want kept")
	}
	pending, err := d.PendingSchedulerEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	foundPending, foundRecent := false, false
	for _, e := range pending {
		if e.Key == prefix+"pending" {
			foundPending = true
		}
		if e.Key == prefix+"recent" && strings.HasPrefix(e.Key, prefix) {
			foundRecent = true
		}
	}
	if !foundPending || foundRecent {
		t.Fatalf("pending scan: pending present=%v recent present=%v, want true/false", foundPending, foundRecent)
	}
	// Repeat GC at same cutoff: nothing left to delete.
	n, err = d.DeleteFiredSchedulerEvents(cutoff)
	if err != nil || n != 0 {
		t.Fatalf("repeat GC = %d, %v, want 0, nil", n, err)
	}
}
