package agent

import (
	"strings"
	"testing"

	"obsidra-sdk/harness"
	"obsidra/db"
)

func TestHarvestCapConclusionWritesWhenCappedWithoutConclusion(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	intentID, err := ts.ts.AddNode(db.KindIntent, map[string]any{"summary": "chain attempt"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := harvestCapConclusion(ts.ts, intentID, "", harness.ReasonTimeout, WriteCounts{})
	if id <= 0 {
		t.Fatal("capped run without text/facts did not get a conclusion fact")
	}
	n, err := ts.ts.GetNode(id)
	if err != nil || n == nil || !strings.Contains(string(n.Payload), "cap_conclusion") || !strings.Contains(string(n.Payload), "incomplete") {
		t.Fatalf("cap conclusion node = %+v err=%v", n, err)
	}
	if got := harvestCapConclusion(ts.ts, intentID, "already concluded", harness.ReasonTimeout, WriteCounts{}); got != 0 {
		t.Fatalf("cap conclusion written despite text conclusion: %d", got)
	}
}
