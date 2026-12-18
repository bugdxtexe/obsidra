package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"obsidra/db"
)

// fakeHuntMemory is a minimal HuntMemoryStore for tool-contract tests.
type fakeHuntMemory struct {
	rows     []db.HuntMemory
	clusters []db.HuntMemoryCluster
	q        db.HuntMemoryQuery
}

func (f *fakeHuntMemory) SearchHuntMemory(_ context.Context, q db.HuntMemoryQuery) ([]db.HuntMemory, error) {
	f.q = q
	return f.rows, nil
}

func (f *fakeHuntMemory) SearchHuntMemoryClusters(_ context.Context, q db.HuntMemoryQuery) ([]db.HuntMemoryCluster, error) {
	f.q = q
	return f.clusters, nil
}

// newMemoryTestStore returns a live store when a database is configured, skipping otherwise.
func newMemoryTestStore(t *testing.T) (*db.DB, *db.ExplorationStore) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("hunt memory tool", "recall")
	if err != nil {
		t.Fatal(err)
	}
	return d, d.Exploration(expID)
}

// TestHuntMemoryToolIsOnlyOfferedWhenWired: a tool that cannot reach memory must not appear
// in the catalog at all.
func TestHuntMemoryToolIsOnlyOfferedWhenWired(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	if got := ts.huntMemoryTools(); got != nil {
		t.Fatalf("unwired memory offered %d tools, want none", len(got))
	}
	d, st := newMemoryTestStore(t)
	_ = d
	ts = NewToolSet(st, "worker")
	ts.SetHuntMemory(&fakeHuntMemory{})
	if got := ts.huntMemoryTools(); len(got) != 1 || got[0].Name() != "hunt_memory" {
		t.Fatalf("wired memory tools = %+v, want hunt_memory", got)
	}
}

// TestHuntMemoryToolRecallsByHost: the tool passes the filters through and explains an empty
// result instead of returning a bare empty list (which reads as "nothing to know").
func TestHuntMemoryToolRecallsByHost(t *testing.T) {
	_, st := newMemoryTestStore(t)
	mem := &fakeHuntMemory{
		rows: []db.HuntMemory{{
			ScopeHost: "api.example.com", VulnClass: "idor", Technique: "id swap",
			Attempts: 2, Failures: 2, LastOutcome: db.HuntFailed, LastNote: "object ids are uuidv4",
		}},
		clusters: []db.HuntMemoryCluster{{Cluster: "idor", Attempts: 2, Failures: 2, Variants: 1, LastOutcome: db.HuntFailed}},
	}
	ts := NewToolSet(st, "worker")
	ts.SetHuntMemory(mem)
	tool := ts.huntMemoryTool()
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"api.example.com","vuln_class":"idor","only_dead_ends":true}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if mem.q.Host != "api.example.com" || mem.q.Class == nil || *mem.q.Class != "idor" || !mem.q.OnlyDead {
		t.Fatalf("query = %+v, want host/class/only_dead passed through", mem.q)
	}
	out := res.Flatten()
	if !strings.Contains(out, "id swap") || !strings.Contains(out, `"row_count":1`) || !strings.Contains(out, `"cluster_count":1`) {
		t.Fatalf("output = %s, want the recalled row and its cluster", out)
	}

	// Empty result explains itself.
	mem.rows, mem.clusters = nil, nil
	res, _ = tool.Call(context.Background(), json.RawMessage(`{"host":"fresh.example.com"}`), nil)
	if !strings.Contains(res.Flatten(), "no memory for this host yet") {
		t.Fatalf("empty output = %s, want an explanation", res.Flatten())
	}
	// A call with no host is refused rather than silently returning everything.
	res, _ = tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if !strings.Contains(res.Flatten(), "pass host or root_domain") {
		t.Fatalf("no-host output = %s", res.Flatten())
	}
}

// The tool's answer is the aggregated cluster, not just the fragmented rows: three phrasings
// of one dead end must come back as one lesson with a summed attempt count, and clusters_only
// must omit the rows entirely so a planner pays for one view instead of two.
func TestHuntMemoryToolReturnsClusters(t *testing.T) {
	_, st := newMemoryTestStore(t)
	mem := &fakeHuntMemory{
		clusters: []db.HuntMemoryCluster{{
			Cluster: "sqli/time-based", Attempts: 3, Successes: 1, Failures: 2, Variants: 3,
			LastOutcome: db.HuntWorked, LastNote: "extracted the version",
		}},
		rows: []db.HuntMemory{{ScopeHost: "api.example.com", Technique: "pg_sleep on id", Attempts: 2, Failures: 2, LastOutcome: db.HuntFailed}},
	}
	ts := NewToolSet(st, "worker")
	ts.SetHuntMemory(mem)
	tool := ts.huntMemoryTool()

	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"api.example.com"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	for _, want := range []string{`"clusters"`, "sqli/time-based", `"variants":3`, `"rows"`, "pg_sleep on id"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	// clusters_only drops the raw rows.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"host":"api.example.com","clusters_only":true}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out = res.Flatten()
	if !strings.Contains(out, "sqli/time-based") || strings.Contains(out, "pg_sleep on id") {
		t.Fatalf("clusters_only output must contain clusters and no rows:\n%s", out)
	}
	// A store failure surfaces as an error payload, not a panic or an empty success.
	ts.SetHuntMemory(failingHuntMemory{})
	res, err = tool.Call(context.Background(), json.RawMessage(`{"host":"api.example.com"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), `"error"`) {
		t.Fatalf("store failure output = %s, want an error payload", res.Flatten())
	}
}

// failingHuntMemory is a store whose reads fail.
type failingHuntMemory struct{}

func (failingHuntMemory) SearchHuntMemory(context.Context, db.HuntMemoryQuery) ([]db.HuntMemory, error) {
	return nil, errHuntMemoryDown
}

func (failingHuntMemory) SearchHuntMemoryClusters(context.Context, db.HuntMemoryQuery) ([]db.HuntMemoryCluster, error) {
	return nil, errHuntMemoryDown
}

var errHuntMemoryDown = errors.New("memory store unavailable")
