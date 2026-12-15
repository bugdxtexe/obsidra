package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestWorkerTraceIntentErrorNamesActualNodeKind(t *testing.T) {
	got := workerTraceIntentError(25045, &db.Node{ID: 25045, Kind: "fact"})
	for _, want := range []string{"25045", "fact node, not an intent", "node_detail"} {
		if !strings.Contains(got, want) {
			t.Errorf("fact-node error %q missing %q", got, want)
		}
	}
	missing := workerTraceIntentError(99, nil)
	if !strings.Contains(missing, "intent_id 99") || !strings.Contains(missing, "not a node of this task") {
		t.Errorf("missing-node error = %q", missing)
	}
}
