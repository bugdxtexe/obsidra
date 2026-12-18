package db

import (
	"context"
	"testing"
)

// AF-04 regression: canonical sync rebuilt canonical_inputs from the URL query
// string only. JS-observed non-query parameters (json_path, form, graphql_arg,
// multipart, header, cookie) are persisted in recon_observations.attributes and
// must reach canonical_inputs when the observation is synced.
func TestCanonicalSyncCarriesJSObservedNonQueryParams(t *testing.T) {
	d := openScratchDB(t, "_audit_canonical_params_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit canonical params sync", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	attrs := `{
		"url": "https://app.example.com/api/orders?limit=5",
		"params": [
			{"name": "userId", "location": "json_path"},
			{"name": "role", "location": "form"},
			{"name": "op", "location": "graphql_arg"},
			{"name": "upload", "location": "multipart"},
			{"name": "X-Tenant", "location": "header"},
			{"name": "limit", "location": "query"}
		]
	}`
	if _, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method, attributes)
VALUES($1, 'endpoint', 'https://app.example.com/api/orders?limit=5', '', $2::jsonb)`, task.ID, attrs); err != nil {
		t.Fatal(err)
	}
	n, err := d.SyncReconObservationsToCanonical(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("synced=%d, want 1", n)
	}
	var routeID int64
	var method string
	if err := d.QueryRow(`SELECT id, method FROM canonical_routes
WHERE task_id=$1 AND authority='app.example.com' AND path_template='/api/orders'`, task.ID).Scan(&routeID, &method); err != nil {
		t.Fatalf("canonical route missing after sync: %v", err)
	}
	if method != "" {
		t.Fatalf("sync fabricated method %q for unevidenced observation", method)
	}

	want := map[string]string{
		"userId":   "json_path",
		"role":     "form",
		"op":       "graphql_arg",
		"upload":   "multipart",
		"X-Tenant": "header",
		"limit":    "query",
	}
	rows, err := d.Query(`SELECT location, param_name FROM canonical_inputs WHERE route_id=$1`, routeID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var loc, name string
		if err := rows.Scan(&loc, &name); err != nil {
			t.Fatal(err)
		}
		got[name] = loc
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for name, loc := range want {
		if got[name] != loc {
			t.Errorf("canonical_inputs[%q] location=%q, want %q (all rows=%v)", name, got[name], loc, got)
		}
	}
	// The URL query param and attributes query param are the same input: dedupe,
	// not a duplicate row or a fabricated extra.
	var limitCount int
	if err := d.QueryRow(`SELECT count(*) FROM canonical_inputs WHERE route_id=$1 AND param_name='limit'`, routeID).Scan(&limitCount); err != nil {
		t.Fatal(err)
	}
	if limitCount != 1 {
		t.Fatalf("query limit rows=%d, want 1 (URL query + observation param must dedupe)", limitCount)
	}
}

// AF-04 negative shape: attributes without params, non-array params, and
// malformed entries must be skipped without inventing inputs or failing sync.
func TestCanonicalSyncIgnoresMalformedObservationParams(t *testing.T) {
	d := openScratchDB(t, "_audit_canonical_params_shape_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit canonical params shape", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	fixtures := []struct{ url, attrs string }{
		{"https://app.example.com/api/one", `{"url": "https://app.example.com/api/one"}`},
		{"https://app.example.com/api/two", `{"params": "not-an-array"}`},
		{"https://app.example.com/api/three", `{"params": [{"name": "", "location": "json_path"}, "string-entry", {"name": "ok", "location": "json_path"}, 7]}`},
	}
	for _, fx := range fixtures {
		if _, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method, attributes)
VALUES($1, 'endpoint', $2, '', $3::jsonb)`, task.ID, fx.url, fx.attrs); err != nil {
			t.Fatal(err)
		}
	}
	n, err := d.SyncReconObservationsToCanonical(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("synced=%d, want 3", n)
	}
	var inputs int
	if err := d.QueryRow(`SELECT count(*) FROM canonical_inputs WHERE task_id=$1`, task.ID).Scan(&inputs); err != nil {
		t.Fatal(err)
	}
	if inputs != 1 {
		t.Fatalf("canonical inputs=%d, want 1 (only the valid ok param)", inputs)
	}
}
