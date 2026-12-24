package agent

import (
	"testing"

	"obsidra/db"
)

func TestRequestRateDataCountsTargetVsLedger(t *testing.T) {
	ts, _, _ := discoveryToolSet(t)
	for _, tool := range []string{"Bash", "Bash", "list_facts", "node_detail", "traffic_search", "record_fact"} {
		if _, err := ts.ts.AppendActivity(db.Activity{Kind: "tool_use", Tool: tool, Worker: "worker"}); err != nil {
			t.Fatal(err)
		}
	}
	rr := ts.requestRateData()
	if rr == nil {
		t.Fatal("request_rate block missing")
	}
	if rr["target_tool_calls"] != 2 || rr["ledger_read_calls"] != 3 || rr["ledger_write_calls"] != 1 || rr["total_tool_calls"] != 6 {
		t.Fatalf("request_rate = %+v", rr)
	}
	if _, ok := rr["warning"]; !ok {
		t.Fatalf("ledger dominance warning missing: %+v", rr)
	}
}
