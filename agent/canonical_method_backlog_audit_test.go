package agent

import (
	"testing"

	"obsidra/db"
)

// AF-03: planner-facing canonical backlog labels an unevidenced method
// explicitly instead of rendering a blank/GET-looking route.
func TestCanonicalSurfaceBacklogLabelsUnevidencedMethodAsUnknown(t *testing.T) {
	routes := []db.CanonicalRoute{
		{ID: 1, TaskID: 7, Authority: "app.example.com", Method: "", PathTemplate: "/api/orders"},
	}
	inputs := []db.CanonicalInput{
		{ID: 10, RouteID: 1, Location: "json_path", ParamName: "role", InferredType: "string"},
	}
	backlog := buildCanonicalSurfaceBacklog(routes, inputs, nil)
	if backlog == nil {
		t.Fatal("backlog is nil")
	}
	hv, ok := backlog["high_value_inputs"].([]map[string]any)
	if !ok || len(hv) != 1 {
		t.Fatalf("high_value_inputs = %#v, want one entry", backlog["high_value_inputs"])
	}
	if got, _ := hv[0]["route"].(string); got != "UNKNOWN app.example.com/api/orders" {
		t.Fatalf("unevidenced route label = %q, want explicit UNKNOWN method label", got)
	}
}
