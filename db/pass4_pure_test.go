package db

import (
	"bytes"
	"errors"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// AG-10 (Pass-4): EdgesPageAfter SQL shape — full tuple cursor
// (src_id, rel, dst_id), (exploration_id, src_id, rel, dst_id) PK order.
func TestEdgesPageAfterQueryShape(t *testing.T) {
	for _, s := range []string{
		"exploration_id=$1",
		"(src_id, rel, dst_id) > ($2, $3, $4)",
		"ORDER BY src_id, rel, dst_id",
		"LIMIT $5",
	} {
		if !strings.Contains(edgesPageAfterQuery, s) {
			t.Errorf("edgesPageAfterQuery missing %q:\n%s", s, edgesPageAfterQuery)
		}
	}
}

// AG-10 (Pass-4): the existing PK (exploration_id, src_id, rel, dst_id)
// supports the tuple scan — no new index / schema bump needed.
func TestSchemaEdgesPKSupportsTupleCursor(t *testing.T) {
	start := strings.Index(schemaSQL, "CREATE TABLE IF NOT EXISTS exploration_edges")
	if start < 0 {
		t.Fatal("schema.sql missing exploration_edges table")
	}
	block := schemaSQL[start:]
	if end := strings.Index(block, ");"); end >= 0 {
		block = block[:end]
	}
	if !strings.Contains(block, "PRIMARY KEY (exploration_id, src_id, rel, dst_id)") {
		t.Errorf("exploration_edges PK does not support tuple cursor:\n%s", block)
	}
}

// AG-10 (Pass-4): tuple-cursor paging — page size 1 splits a src group
// mid-group (the case the old src-granular EdgesPage cursor lost), zero
// cursor returns the first page, cursor is exclusive.
func TestEdgeAfterTupleCursorPaging(t *testing.T) {
	edges := []Edge{
		{From: 3, Rel: "yields", To: 9},
		{From: 1, Rel: "yields", To: 5},
		{From: 2, Rel: "spawns", To: 7},
		{From: 1, Rel: "covers", To: 4},
		{From: 3, Rel: "yields", To: 8},
		{From: 2, Rel: "spawns", To: 6},
		{From: 1, Rel: "yields", To: 6},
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
	// Zero cursor = first page: every real edge is after (0,'',0)
	// because src_id >= 1 always.
	for _, e := range edges {
		if !edgeAfterTupleCursor(e, EdgeCursor{}) {
			t.Errorf("edgeAfterTupleCursor(%+v, zero) = false, want true (first page)", e)
		}
	}
	// Exclusivity: an edge equal to the cursor is NOT after it; the next
	// edge in the same src group IS (mid-group resume).
	mid := EdgeCursor{SrcID: 1, Rel: "covers", DstID: 4}
	if edgeAfterTupleCursor(Edge{From: 1, Rel: "covers", To: 4}, mid) {
		t.Error("edge equal to cursor reported after, want exclusive")
	}
	if !edgeAfterTupleCursor(Edge{From: 1, Rel: "yields", To: 5}, mid) {
		t.Error("same-src edge after cursor tuple not reported after (mid-group resume broken)")
	}
	if edgeAfterTupleCursor(Edge{From: 1, Rel: "covers", To: 3}, mid) {
		t.Error("edge before cursor tuple reported after")
	}
	// Page through with limit 1 (splits every src group) via the Go mirror.
	var got []Edge
	cursor := EdgeCursor{}
	for {
		var page []Edge
		for _, e := range edges {
			if edgeAfterTupleCursor(e, cursor) {
				page = append(page, e)
			}
		}
		if len(page) > 1 {
			page = page[:1]
		}
		if len(page) == 0 {
			break
		}
		got = append(got, page...)
		cursor = nextEdgeCursor(cursor, page)
		if len(got) > len(edges) {
			t.Fatal("tuple cursor paging did not terminate")
		}
	}
	if len(got) != len(edges) {
		t.Fatalf("paged %d edges, want %d (%+v)", len(got), len(edges), got)
	}
	for i := range edges {
		if got[i] != edges[i] {
			t.Errorf("paged[%d] = %+v, want %+v", i, got[i], edges[i])
		}
	}
}

// AG-10 (Pass-4): next cursor = last edge tuple; empty page keeps input.
func TestNextEdgeCursor(t *testing.T) {
	in := EdgeCursor{SrcID: 7, Rel: "yields", DstID: 9}
	if got := nextEdgeCursor(in, nil); got != in {
		t.Errorf("nextEdgeCursor(empty) = %+v, want input %+v", got, in)
	}
	page := []Edge{{From: 7, Rel: "yields", To: 9}, {From: 7, Rel: "spawns", To: 3}}
	want := EdgeCursor{SrcID: 7, Rel: "spawns", DstID: 3}
	if got := nextEdgeCursor(in, page); got != want {
		t.Errorf("nextEdgeCursor = %+v, want last tuple %+v", got, want)
	}
}

// SV-4 (Pass-4): GC delete shape — only fired rows older than the cutoff.
func TestDeleteFiredSchedulerEventsQueryShape(t *testing.T) {
	for _, s := range []string{"DELETE FROM scheduler_events", "fired_at IS NOT NULL", "fired_at < $1"} {
		if !strings.Contains(deleteFiredSchedulerEventsQuery, s) {
			t.Errorf("deleteFiredSchedulerEventsQuery missing %q:\n%s", s, deleteFiredSchedulerEventsQuery)
		}
	}
}

// XC-12 (Pass-4): the scan-loop decode aggregator stays silent with no
// failures, and reports ONE line (count + first error) for many.
func TestDecodeDiscarder(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(old); log.SetFlags(oldFlags) })

	var d decodeDiscarder
	d.op = "test scan"
	d.note(nil)
	d.flush()
	if buf.Len() != 0 {
		t.Fatalf("flush with no failures logged %q, want silence", buf.String())
	}
	d.note(errors.New("bad json 1"))
	d.note(errors.New("bad json 2"))
	d.flush()
	out := buf.String()
	if !strings.Contains(out, "test scan") || !strings.Contains(out, "2") || !strings.Contains(out, "bad json 1") {
		t.Fatalf("aggregated log = %q, want op + count 2 + first error", out)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("aggregated log has %d lines, want exactly 1: %q", strings.Count(out, "\n"), out)
	}
}

// XC-12 (Pass-4): no non-test db/ source may discard a json.Unmarshal
// error with the blank identifier. Logic-feeding decodes log via
// logDiscarded (single-shot) or decodeDiscarder (scan loops); the
// classification lives in the pass-4 report.
func TestNoDiscardedJSONUnmarshal(t *testing.T) {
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
			if strings.Contains(line, "_ = json.Unmarshal") {
				hits = append(hits, name+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
	}
	if len(hits) > 0 {
		t.Fatalf("%d discarded json.Unmarshal in db/ (want 0):\n%s", len(hits), strings.Join(hits, "\n"))
	}
}
