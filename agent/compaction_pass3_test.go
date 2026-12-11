package agent

import (
	"errors"
	"testing"

	"obsidra/db"
)

// fakeEdgesPager backs loadEdgesPaged with an in-memory edge list using the
// db EdgesPage semantics: WHERE src_id > afterSrcID ORDER BY src_id, rel,
// dst_id LIMIT limit.
type fakeEdgesPager struct {
	edges []db.Edge
	calls int
}

func (f *fakeEdgesPager) page(afterSrcID int64, limit int) ([]db.Edge, error) {
	f.calls++
	var out []db.Edge
	for _, e := range f.edges {
		if e.From > afterSrcID {
			out = append(out, e)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func edgeList(froms ...int64) []db.Edge {
	var out []db.Edge
	for _, f := range froms {
		out = append(out, db.Edge{From: f, Rel: db.RelYields, To: f + 1000})
	}
	return out
}

// AG-10 (pass-3): loadColdGraph's edge load must page by cursor (last From)
// until a short page, preserving every edge under the cap.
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
	_, _, err := loadEdgesPaged(func(int64, int) ([]db.Edge, error) { return nil, boom }, 3, 100)
	if !errors.Is(err, boom) {
		t.Fatalf("fetch error must propagate, got %v", err)
	}

	stall := func(int64, int) ([]db.Edge, error) { return edgeList(1, 2, 3), nil } // always same page
	got, _, err := loadEdgesPaged(stall, 3, 40_000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("stall guard must terminate after the first non-advancing page, got %d edges", len(got))
	}
}
