package agent

import (
	"strings"
	"testing"
)

func TestSummarizeIntentStats(t *testing.T) {
	byTool := map[int64]map[string]int{
		28024: {"Bash": 40, "http_request": 5, "node_detail": 3},
		28327: {"Bash": 90},
		28100: {"list_facts": 2},
	}
	errs := map[int64]int{28024: 2}
	tokIn := map[int64]int64{28024: 1000}
	tokOut := map[int64]int64{28024: 50}
	out := summarizeIntentStats(byTool, errs, tokIn, tokOut, 12)
	if out["total_tool_calls"] != 140 || out["bash_calls"] != 130 || out["http_calls"] != 5 {
		t.Fatalf("totals = %v/%v/%v, want 140/130/5", out["total_tool_calls"], out["bash_calls"], out["http_calls"])
	}
	rows, _ := out["per_intent"].([]intentStatRow)
	if len(rows) != 3 || rows[0].IntentID != 28327 || rows[0].ToolCalls != 90 {
		t.Fatalf("per_intent order wrong: %+v", rows)
	}
	var r28024 *intentStatRow
	for i := range rows {
		if rows[i].IntentID == 28024 {
			r28024 = &rows[i]
		}
	}
	if r28024 == nil || r28024.BashCalls != 40 || r28024.HTTPCalls != 5 || r28024.OtherCalls != 3 || r28024.Errors != 2 || r28024.TokensIn != 1000 || r28024.TokensOut != 50 {
		t.Fatalf("row 28024 = %+v", r28024)
	}
	heavy, _ := out["heavy_intents"].([]int64)
	if len(heavy) != 1 || heavy[0] != 28327 {
		t.Fatalf("heavy_intents = %v, want [28327]", out["heavy_intents"])
	}
	if lim := summarizeIntentStats(byTool, errs, tokIn, tokOut, 1); len(lim["per_intent"].([]intentStatRow)) != 1 {
		t.Fatalf("limit not applied")
	}
	if empty := summarizeIntentStats(map[int64]map[string]int{}, nil, nil, nil, 12); empty["total_tool_calls"] != 0 {
		t.Fatalf("empty stats wrong: %v", empty)
	}
}

func TestDriftSignature(t *testing.T) {
	rows := []map[string]any{
		{"template": "/api/v1/renewals", "distinct_bodies": 3},
		{"template": "/api/v1/estate", "distinct_bodies": 2},
	}
	sig, summary, ok := driftSignature(rows)
	if !ok || sig != "/api/v1/estate=2|/api/v1/renewals=3" {
		t.Fatalf("sig=%q summary=%q ok=%v", sig, summary, ok)
	}
	if !strings.Contains(summary, "/api/v1/estate (2 bodies)") {
		t.Fatalf("summary=%q", summary)
	}
	if _, _, ok := driftSignature([]map[string]any{}); ok {
		t.Fatal("empty drift rows must not produce a signature")
	}
	if _, _, ok := driftSignature("not rows"); ok {
		t.Fatal("non-row value must not produce a signature")
	}
}
