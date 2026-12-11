package db

// PG-GATED tests for the Pass-3 DB fixes (SV-4 scheduler_events outbox,
// AG-10 EdgesPage). They skip cleanly while PostgreSQL is unavailable
// (openPass2DB-style Skipf) and must be run for real where PG exists.
// Each test name carries Pass3 so `go test ./db/ -run Pass3` selects them.

import (
	"strings"
	"testing"
)

// SV-4: enqueue dedups on key (ON CONFLICT DO NOTHING), pending returns
// unfired rows oldest-first, marking fired removes a row from pending,
// delete removes it outright.
func TestPass3SchedulerEventsPG(t *testing.T) {
	d := openPass2DB(t)
	prefix := "pass3_sv4_"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scheduler_events WHERE key LIKE $1`, prefix+"%") })

	inserted, err := d.EnqueueSchedulerEvent(prefix+"a", "finding", `{"id":1}`)
	if err != nil || !inserted {
		t.Fatalf("first enqueue = %v, %v, want true, nil", inserted, err)
	}
	inserted, err = d.EnqueueSchedulerEvent(prefix+"a", "finding", `{"id":1-dup}`)
	if err != nil || inserted {
		t.Fatalf("duplicate enqueue = %v, %v, want false, nil", inserted, err)
	}
	if _, err := d.EnqueueSchedulerEvent(prefix+"b", "goal", `{"id":2}`); err != nil {
		t.Fatal(err)
	}

	// Give b a strictly later created_at so ordering is by created_at,
	// not insertion coincidence within the same clock tick.
	if _, err := d.Exec(`UPDATE scheduler_events SET created_at = created_at + interval '1 second' WHERE key=$1`, prefix+"b"); err != nil {
		t.Fatal(err)
	}

	pending, err := d.PendingSchedulerEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, e := range pending {
		if strings.HasPrefix(e.Key, prefix) {
			keys = append(keys, e.Key)
		}
	}
	if len(keys) != 2 || keys[0] != prefix+"a" || keys[1] != prefix+"b" {
		t.Fatalf("pending keys = %v, want [%s %s] oldest-first", keys, prefix+"a", prefix+"b")
	}
	// Payload/kind round-trip and created_at populated.
	for _, e := range pending {
		if e.Key == prefix+"a" && (e.Kind != "finding" || e.Payload != `{"id":1}`) {
			t.Fatalf("event a = %+v, want kind=finding payload={\"id\":1}", e)
		}
		if e.CreatedAt.IsZero() {
			t.Fatalf("event %s has zero CreatedAt", e.Key)
		}
	}

	// Mark fired: row leaves pending but still exists until deleted.
	if err := d.MarkSchedulerEventFired(prefix + "a"); err != nil {
		t.Fatal(err)
	}
	pending, err = d.PendingSchedulerEvents(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range pending {
		if e.Key == prefix+"a" {
			t.Fatalf("fired event %s still pending: %+v", e.Key, e)
		}
	}
	var fired bool
	if err := d.QueryRow(`SELECT fired_at IS NOT NULL FROM scheduler_events WHERE key=$1`, prefix+"a").Scan(&fired); err != nil {
		t.Fatal(err)
	}
	if !fired {
		t.Fatal("fired_at not set after MarkSchedulerEventFired")
	}

	// Enqueue of the same key stays deduped even after firing.
	inserted, err = d.EnqueueSchedulerEvent(prefix+"a", "finding", `{"id":1}`)
	if err != nil || inserted {
		t.Fatalf("enqueue after fired = %v, %v, want false, nil", inserted, err)
	}

	// Delete removes outright; repeat delete / mark of a missing key errors.
	if err := d.DeleteSchedulerEvent(prefix + "a"); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSchedulerEvent(prefix + "a"); err == nil {
		t.Fatal("second DeleteSchedulerEvent(missing) succeeded, want error")
	}
	if err := d.MarkSchedulerEventFired(prefix + "a"); err == nil {
		t.Fatal("MarkSchedulerEventFired(deleted) succeeded, want error")
	}

	// Limit is honored.
	if _, err := d.EnqueueSchedulerEvent(prefix+"c", "x", "y"); err != nil {
		t.Fatal(err)
	}
	one, err := d.PendingSchedulerEvents(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(one) != 1 {
		t.Fatalf("PendingSchedulerEvents(1) = %d rows, want 1", len(one))
	}
}

// AG-10: EdgesPage returns edges in (src_id, rel, dst_id) order, strictly
// after the cursor src, paged by last-From advancement; Edges() still works.
func TestPass3EdgesPagePG(t *testing.T) {
	d := openPass2DB(t)
	expID, err := d.CreateExploration("pass3 edgespage", "cursor paging")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)

	root := mustNode(t, store, KindFact, "root fact")
	a := mustNode(t, store, KindFact, "src a")
	b := mustNode(t, store, KindFact, "src b")
	c := mustNode(t, store, KindFact, "src c")
	leaf1 := mustNode(t, store, KindFact, "leaf 1")
	leaf2 := mustNode(t, store, KindFact, "leaf 2")
	// Node ids increase with creation here, but sort defensively by id so
	// the expected order is known regardless of allocation order.
	// Edges: a->leaf2 (yields), a->leaf1 (yields), b->leaf1 (spawns), c->leaf2 (yields)
	mustLink(t, store, a, RelYields, leaf2)
	mustLink(t, store, a, RelYields, leaf1)
	mustLink(t, store, b, RelSpawns, leaf1)
	mustLink(t, store, c, RelYields, leaf2)
	_ = root

	want := []Edge{{From: a, Rel: RelYields, To: leaf1}, {From: a, Rel: RelYields, To: leaf2}, {From: b, Rel: RelSpawns, To: leaf1}, {From: c, Rel: RelYields, To: leaf2}}
	// mustLink may have created exactly these; Link uses INSERT ... check rel consts exist.
	all := func() []Edge {
		var out []Edge
		edges, err := store.EdgesPage(0, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range edges {
			if e.From == root {
				continue
			}
			out = append(out, e)
		}
		return out
	}
	gotAll := all()
	if len(gotAll) != len(want) {
		t.Fatalf("EdgesPage(0) = %+v, want %+v", gotAll, want)
	}
	for i := range want {
		if gotAll[i] != want[i] {
			t.Errorf("EdgesPage[%d] = %+v, want %+v", i, gotAll[i], want[i])
		}
	}

	// Page with limit 1... but cursor is src-granular: a page ending mid-src
	// skips the rest of that src. Pin the documented behaviour: page size 2
	// (both a-edges) then advance by last From.
	page1, err := store.EdgesPage(0, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || page1[0].From != a || page1[1].From != a {
		t.Fatalf("page1 = %+v, want both a-edges", page1)
	}
	page2, err := store.EdgesPage(page1[len(page1)-1].From, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || page2[0].From != b || page2[1].From != c {
		t.Fatalf("page2 = %+v, want b then c edges", page2)
	}
	page3, err := store.EdgesPage(page2[len(page2)-1].From, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(page3) != 0 {
		t.Fatalf("page3 = %+v, want empty past the end", page3)
	}

	// Legacy Edges() still returns the edges (compat).
	legacy, err := store.Edges(100)
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) < len(want) {
		t.Fatalf("Edges() = %d rows, want at least %d", len(legacy), len(want))
	}
}
