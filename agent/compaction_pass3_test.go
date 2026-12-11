package agent

import (
	"errors"
	"testing"

	"obsidra/db"
)

// fakeEdgesPager backs loadEdgesPaged with an in-memory edge list using the
// db EdgesPageAfter semantics: edges strictly after the (src_id, rel, dst_id)
// tuple cursor, ORDER BY src_id, rel, dst_id LIMIT limit; the returned
// cursor is the last returned edge's tuple (or the input cursor on an
// empty page). The tuple comparison here is implemented independently of
// the production helpers so a shared compare bug cannot mask itself.
type fakeEdgesPager struct {
	edges []db.Edge
	calls int
}

func fakeEdgeAfter(e db.Edge, after db.EdgeCursor) bool {
	if e.From != after.SrcID {
		return e.From > after.SrcID
	}
	if e.Rel != after.Rel {
		return e.Rel > after.Rel
	}
	return e.To > after.DstID
}

func (f *fakeEdgesPager) page(after db.EdgeCursor, limit int) ([]db.Edge, db.EdgeCursor, error) {
	f.calls++
	next := after
	var out []db.Edge
	for _, e := range f.edges {
		if fakeEdgeAfter(e, after) {
			out = append(out, e)
			next = db.EdgeCursor{SrcID: e.From, Rel: e.Rel, DstID: e.To}
			if len(out) == limit {
				break
			}
		}
	}
	return out, next, nil
}

func edgeList(froms ...int64) []db.Edge {
	var out []db.Edge
	for _, f := range froms {
		out = append(out, db.Edge{From: f, Rel: db.RelYields, To: f + 1000})
	}
	return out
}

// AG-10 residual regression: >pageSize edges sharing ONE src. The old
// src-granular cursor (WHERE src_id > lastFrom) returned only the first
// page of this group and permanently skipped the remainder. The tuple
// cursor must return every edge, in order, across pages.
func TestLoadEdgesPagedSingleSrcFanOut(t *testing.T) {
	var edges []db.Edge
	for i := range 10 {
		edges = append(edges, db.Edge{From: 7, Rel: db.RelYields, To: int64(1000 + i)})
	}
	fake := &fakeEdgesPager{edges: edges}
	got, capped, err := loadEdgesPaged(fake.page, 3, 40_000)
	if err != nil {
		t.Fatal(err)
	}
	if capped {
		t.Fatal("10 edges under a 40000 cap must not report capped")
	}
	if len(got) != 10 {
		t.Fatalf("single-src fan-out: got %d edges, want all 10 (src cursor skips remainder)", len(got))
	}
	for i, e := range got {
		if e.From != 7 || e.To != int64(1000+i) {
			t.Fatalf("edge %d = %+v, want From=7 To=%d", i, e, 1000+i)
		}
	}
	if fake.calls < 4 {
		t.Fatalf("must iterate across the src group, got %d calls", fake.calls)
	}
}

// AG-10 (pass-3): loadColdGraph's edge load must page by cursor until a
// short page, preserving every edge under the cap.
func TestLoadEdgesPagedIteratesByCursor(t *testing.T) {
	fake := &fakeEdgesPager{edges: edgeList(1, 2, 3, 4, 5, 6, 7)}
	got, capped, err := loadEdgesPaged(fake.page, 3, 40_000)
	if err != nil {
		t.Fatal(err)
	}
	if capped {
		t.Fatal("7 edges under a 40000 cap must not report capped")
	}
	if len(got) != 7 {
		t.Fatalf("paged load must return all 7 edges, got %d (%v)", len(got), got)
	}
	for i, e := range got {
		if e.From != int64(i+1) {
			t.Fatalf("edge %d From=%d, want %d", i, e.From, i+1)
		}
	}
	if fake.calls < 3 {
		t.Fatalf("must iterate multiple pages, got %d calls", fake.calls)
	}
}

// AG-10 (pass-3): the 40k cap is a hard stop — paging truncates at the cap
// and reports capped so the caller logs the truncated tail.
func TestLoadEdgesPagedStopsAtCap(t *testing.T) {
	fake := &fakeEdgesPager{edges: edgeList(1, 2, 3, 4, 5, 6, 7, 8, 9, 10)}
	got, capped, err := loadEdgesPaged(fake.page, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	if !capped || len(got) != 5 {
		t.Fatalf("cap=5 must truncate to 5 and report capped, got len=%d capped=%v", len(got), capped)
	}
}

// AG-10 (pass-3): a fetch error aborts the load (no silent partial graph),
// and a non-advancing cursor terminates instead of looping forever.
func TestLoadEdgesPagedErrorAndStallGuard(t *testing.T) {
	boom := errors.New("boom")
	_, _, err := loadEdgesPaged(func(db.EdgeCursor, int) ([]db.Edge, db.EdgeCursor, error) { return nil, db.EdgeCursor{}, boom }, 3, 100)
	if !errors.Is(err, boom) {
		t.Fatalf("fetch error must propagate, got %v", err)
	}

	stall := func(db.EdgeCursor, int) ([]db.Edge, db.EdgeCursor, error) {
		return edgeList(1, 2, 3), db.EdgeCursor{SrcID: 3, Rel: db.RelYields, DstID: 1003}, nil
	} // always same page and same cursor
	got, _, err := loadEdgesPaged(stall, 3, 40_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("stall guard must terminate after the first non-advancing page, got %d edges", len(got))
	}
}
