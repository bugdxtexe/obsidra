package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTrimOverviewForRenderCapsBudgetsAndPreservesInput(t *testing.T) {
	hints := make([]map[string]any, 50)
	for i := range hints {
		hints[i] = map[string]any{"id": i, "text": strings.Repeat("h", 2000)}
	}
	digests := []map[string]any{
		{"id": 1, "member_count": 9, "body": strings.Repeat("d", 5000)},
		{"id": 2, "member_count": 4, "body": strings.Repeat("d", 5000)},
	}
	big := make([]map[string]any, 40)
	for i := range big {
		big[i] = map[string]any{"id": i, "summary": strings.Repeat("s", 900)}
	}
	data := map[string]any{
		"hints":            hints,
		"cold_digests":     digests,
		"open_intents":     big,
		"recent_facts":     big,
		"task":             map[string]any{"description": strings.Repeat("x", 5000), "goal": strings.Repeat("g", 3000)},
		"related_tasks":    big,
		"findings_total":   42,
		"frontier_open":    20,
		"class_coverage":   map[string]any{"dispatched_by_class": map[string]int{"idor": 30}},
		"finding_health":   map[string]any{"counts": map[string]any{"quarantined": 3}},
		"surface_verdicts": big,
		"task_scope":       map[string]any{"total": 999, "sample": big},
		"goals":            []map[string]any{{"id": 1, "summary": "goal summary"}},
	}

	trimmed, names := trimOverviewForRender(data)
	if len(names) == 0 {
		t.Fatal("expected trimming to engage on an oversized overview")
	}
	b, err := json.Marshal(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > overviewRenderBudgetBytes+4096 {
		t.Fatalf("trimmed overview still %d bytes, budget %d (+marker slack)", len(b), overviewRenderBudgetBytes)
	}
	if got := len(trimmed["hints"].([]map[string]any)); got != 12 {
		t.Fatalf("hints capped at %d, want 12", got)
	}
	if txt := trimmed["hints"].([]map[string]any)[0]["text"].(string); len([]rune(txt)) > 401 {
		t.Fatalf("hint text not clipped: %d runes", len([]rune(txt)))
	}
	for _, d := range trimmed["cold_digests"].([]map[string]any) {
		if _, has := d["body"]; has {
			t.Fatal("cold digest body must be stripped in render")
		}
		if d["member_count"] == nil {
			t.Fatal("cold digest member_count must survive")
		}
	}
	taskMap := trimmed["task"].(map[string]any)
	if len([]rune(taskMap["description"].(string))) > 1201 || len([]rune(taskMap["goal"].(string))) > 1201 {
		t.Fatal("task description/goal not clipped to 1200 runes")
	}
	if _, has := trimmed["_overview_trimmed"]; !has {
		t.Fatal("trim marker missing — planner must know data was cut")
	}
	// Decision-critical sections survive trimming.
	if trimmed["findings_total"] != 42 || trimmed["class_coverage"] == nil || trimmed["finding_health"] == nil {
		t.Fatal("decision-critical sections must survive the budget")
	}
	// Input untouched: the graph_overview tool shares this map.
	if len(data["hints"].([]map[string]any)) != 50 {
		t.Fatal("input hints mutated")
	}
	if len(data["hints"].([]map[string]any)[0]["text"].(string)) != 2000 {
		t.Fatal("input hint text mutated")
	}
	if _, has := data["_overview_trimmed"]; has {
		t.Fatal("input map gained the trim marker")
	}
}

func TestTrimOverviewForRenderLeavesSmallOverviewAlone(t *testing.T) {
	data := map[string]any{
		"findings_total": 1,
		"hints":          []map[string]any{{"id": 1, "text": "short"}},
		"goals":          []map[string]any{{"id": 1, "summary": "g"}},
	}
	trimmed, names := trimOverviewForRender(data)
	if len(names) != 0 {
		t.Fatalf("small overview must not trim, got %v", names)
	}
	if _, has := trimmed["_overview_trimmed"]; has {
		t.Fatal("small overview must not carry the trim marker")
	}
}
