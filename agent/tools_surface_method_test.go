package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// map_surface must not invent GET for routes whose method the bundle never
// evidenced (AG-15): unevidenced routes register canonical-only (no endpoint
// asset) and say so in the summary.
func TestMapSurfaceDoesNotInventGET(t *testing.T) {
	ts, d, taskID := discoveryToolSet(t)
	// map_surface gates on TaskAllowsHostAuthorized; the shared fixture's
	// task only narrates api.lab.local, so authorize example.test explicitly.
	if _, err := d.Assets().AddAgentScope(taskID, "root_domain", "example.test", "surface method test", "agent"); err != nil {
		t.Fatal(err)
	}
	page := "https://cert-api.example.test/index.html"
	SetSurfaceFetch(func(_ context.Context, u string) (int, string, []byte, error) {
		switch u {
		case page:
			return 200, "text/html", []byte(`<html><script src="/app.js"></script></html>`), nil
		case "https://cert-api.example.test/app.js":
			return 200, "application/javascript", []byte(`const routes = ["/api/v1/patrons"];`), nil
		}
		return 404, "text/plain", nil, nil
	})
	t.Cleanup(func() { SetSurfaceFetch(nil) })

	res, err := ts.mapSurface().Call(context.Background(), json.RawMessage(`{"url":"`+page+`"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("map_surface failed: %v %s", err, res.Flatten())
	}
	var summary SurfaceSummary
	if err := json.Unmarshal([]byte(res.Flatten()), &summary); err != nil {
		t.Fatalf("parse summary %q: %v", res.Flatten(), err)
	}
	if summary.AssetsRegistered != 0 {
		t.Fatalf("unevidenced-method route must not register a GET endpoint asset, summary=%+v", summary)
	}
	joined := strings.Join(summary.Skipped, ";")
	if !strings.Contains(joined, "method unevidenced") {
		t.Fatalf("summary must name the unevidenced method skip, got %v", summary.Skipped)
	}
	routes, _, _, err := d.ListTaskCanonicalSurface(context.Background(), taskID, 10)
	if err != nil {
		t.Fatalf("list canonical: %v", err)
	}
	found := false
	for _, r := range routes {
		if r.PathTemplate == "/api/v1/patrons" {
			found = true
		}
	}
	if !found {
		t.Fatalf("unevidenced route must still register canonical-only, routes=%+v", routes)
	}
}
