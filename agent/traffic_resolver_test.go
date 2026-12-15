package agent

import (
	"context"
	"testing"
)

func TestDefaultTrafficURLResolverReachesNewToolSets(t *testing.T) {
	old := defaultTrafficURLResolver
	t.Cleanup(func() { SetDefaultTrafficURLResolver(old) })
	SetDefaultTrafficURLResolver(func(id string) (string, bool) {
		if id == "ex-1" {
			return "https://target.example/api/v1/items/1", true
		}
		return "", false
	})
	for _, worker := range []string{"planner", "worker", "orchestrator"} {
		ts := NewToolSet(nil, worker)
		checker := ts.trafficExistsChecker(context.Background())
		if checker == nil {
			t.Fatalf("%s ToolSet has no traffic existence checker; prove_goal would fail closed", worker)
		}
		ok, err := checker("ex-1")
		if err != nil || !ok {
			t.Fatalf("%s ToolSet resolve ex-1: ok=%v err=%v", worker, ok, err)
		}
		if ok, err := checker("missing"); err != nil || ok {
			t.Fatalf("%s ToolSet resolve missing: ok=%v err=%v", worker, ok, err)
		}
	}
	// Explicit per-ToolSet wiring still overrides the default.
	ts := NewToolSet(nil, "override")
	ts.SetTrafficURLResolver(func(string) (string, bool) { return "", false })
	if ok, _ := ts.trafficExistsChecker(context.Background())("ex-1"); ok {
		t.Fatalf("explicit resolver override was ignored")
	}
}
