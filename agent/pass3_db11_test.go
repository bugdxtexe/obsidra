package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

// DB-11 (pass-3): canonical ingest drop reasons from map_surface must be
// aggregated per reason (one Skipped note per reason, not one per route
// and not silence).
func TestCanonicalDropAggregate(t *testing.T) {
	var agg canonicalDropAggregate
	agg.note(db.IngestDropNoisePath, nil)
	agg.note(db.IngestDropNoisePath, nil)
	agg.note(db.IngestDropNoisePath, nil)
	agg.note(db.IngestDropOutOfScope, nil)
	agg.note(db.IngestDropNone, nil) // success: never counted
	agg.note(db.IngestDropNone, errors.New("db down"))

	notes := agg.notes()
	joined := strings.Join(notes, ";")
	if len(notes) != 3 {
		t.Fatalf("want 3 aggregate notes (noise_path, out_of_scope, error), got %v", notes)
	}
	if !strings.Contains(joined, "3") || !strings.Contains(joined, string(db.IngestDropNoisePath)) {
		t.Fatalf("noise_path note must carry its count and reason, got %v", notes)
	}
	if !strings.Contains(joined, string(db.IngestDropOutOfScope)) {
		t.Fatalf("out_of_scope note missing, got %v", notes)
	}
	if !strings.Contains(joined, "error") {
		t.Fatalf("ingest error note missing, got %v", notes)
	}
}

// DB-11 (pass-3): zero drops/errors produce no notes, and note order is
// deterministic across identical inputs.
func TestCanonicalDropAggregateEmptyAndStable(t *testing.T) {
	var empty canonicalDropAggregate
	if n := empty.notes(); len(n) != 0 {
		t.Fatalf("empty aggregate must produce no notes, got %v", n)
	}
	var a, b canonicalDropAggregate
	for _, agg := range []*canonicalDropAggregate{&a, &b} {
		agg.note(db.IngestDropInvalidURL, nil)
		agg.note(db.IngestDropNoisePath, nil)
	}
	if strings.Join(a.notes(), "|") != strings.Join(b.notes(), "|") {
		t.Fatalf("notes must be deterministic: %v vs %v", a.notes(), b.notes())
	}
}

// DB-11 (pass-3): ingest_nuclei_jsonl must surface the malformed-line
// skipped count (ParseNucleiJSONLReport) in its result instead of looking
// complete. PG-gated like the other discoveryToolSet tests.
func TestIngestNucleiJSONLSurfacesSkipped(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "nuclei.jsonl")
	data := strings.Join([]string{
		`{"template-id":"t1","host":"a.example.test","matched-at":"https://a.example.test/x","info":{"name":"One","severity":"high"}}`,
		`{bad json`,
		`{"template-id":"t2","host":"b.example.test","matched-at":"https://b.example.test/y","info":{"name":"Two","severity":"low"}}`,
		``,
	}, "\n")
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ts.ingestNucleiJSONL().Call(context.Background(), json.RawMessage(`{"path":"`+path+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ingest_nuclei_jsonl failed: %v %s", err, res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("parse result %q: %v", res.Flatten(), err)
	}
	if out["findings"].(float64) != 2 {
		t.Fatalf("findings must be 2, got %v (%s)", out["findings"], res.Flatten())
	}
	if out["skipped"].(float64) != 1 {
		t.Fatalf("skipped must surface as 1, got %v (%s)", out["skipped"], res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "skipped") {
		t.Fatalf("result must warn about skipped lines, got %s", res.Flatten())
	}
}
