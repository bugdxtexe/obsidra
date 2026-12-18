package db

import (
	"context"
	"testing"
)

// AF-03 (P1): SyncReconObservationsToCanonical must not turn a method-less
// archive/JS observation into a fabricated canonical GET. The canonical store
// keeps the empty (unevidenced) method, and a later observation with a proven
// verb keeps that verb.
func TestCanonicalSyncPreservesUnevidencedMethod(t *testing.T) {
	d := openScratchDB(t, "_audit_canonical_method_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit canonical method sync", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method)
VALUES($1,'endpoint','https://app.example.com/api/orders','')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method)
VALUES($1,'endpoint','https://app.example.com/api/search','POST')`, task.ID); err != nil {
		t.Fatal(err)
	}
	n, err := d.SyncReconObservationsToCanonical(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("synced=%d, want 2", n)
	}
	var method string
	if err := d.QueryRow(`SELECT method FROM canonical_routes WHERE task_id=$1 AND authority='app.example.com' AND path_template='/api/orders'`, task.ID).Scan(&method); err != nil {
		t.Fatalf("canonical route missing after sync: %v", err)
	}
	if method != "" {
		t.Fatalf("canonical sync fabricated method %q for an observation whose verb was never evidenced; want empty unevidenced method", method)
	}
	var known string
	if err := d.QueryRow(`SELECT method FROM canonical_routes WHERE task_id=$1 AND authority='app.example.com' AND path_template='/api/search'`, task.ID).Scan(&known); err != nil {
		t.Fatalf("known-method canonical route missing after sync: %v", err)
	}
	if known != "POST" {
		t.Fatalf("canonical sync changed evidenced method to %q, want POST", known)
	}
}

// AF-15 (P2, same DB seam): IngestCanonicalEndpointWithAuthResult used to
// rewrite an empty method to GET even when called directly (map_surface's
// canonical-only path). The DB layer must preserve the unevidenced verb too.
func TestCanonicalIngestPreservesUnevidencedMethod(t *testing.T) {
	d := openScratchDB(t, "_audit_canonical_method_ingest_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit canonical method ingest", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	routeID, err := d.IngestCanonicalEndpoint(ctx, task.ID, nil,
		"https://app.example.com/api/orders", "", "js_bundle",
		[]map[string]any{{"name": "role", "location": "json_path"}})
	if err != nil {
		t.Fatal(err)
	}
	if routeID <= 0 {
		t.Fatalf("route id = %d, want positive", routeID)
	}
	var method string
	if err := d.QueryRow(`SELECT method FROM canonical_routes WHERE id=$1`, routeID).Scan(&method); err != nil {
		t.Fatal(err)
	}
	if method != "" {
		t.Fatalf("canonical ingest fabricated method %q for an unevidenced observation; want empty method", method)
	}
}

// AF-03 follow-through: when traffic later proves a verb for a route that was
// first stored without one, the unknown row is promoted in place (same route
// id, inputs preserved, provenance merged) instead of leaving a duplicate
// unknown row beside the known route.
func TestCanonicalConcreteIngestPromotesUnknownRoute(t *testing.T) {
	d := openScratchDB(t, "_audit_canonical_method_promote_it")
	ctx := context.Background()
	task, err := d.CreateTask("audit canonical method promote", "audit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "example.com", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO recon_observations(task_id, kind, canonical, method)
VALUES($1,'endpoint','https://app.example.com/api/orders','')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SyncReconObservationsToCanonical(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	var unknownID int64
	if err := d.QueryRow(`SELECT id FROM canonical_routes WHERE task_id=$1 AND authority='app.example.com' AND path_template='/api/orders' AND method=''`, task.ID).Scan(&unknownID); err != nil {
		t.Fatalf("unknown-method route missing after sync: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO canonical_inputs(task_id, route_id, location, param_name) VALUES($1,$2,'json_path','userId')`, task.ID, unknownID); err != nil {
		t.Fatal(err)
	}

	promotedID, err := d.IngestCanonicalEndpointWithAuth(ctx, task.ID, nil,
		"https://app.example.com/api/orders", "get", "traffic",
		[]map[string]any{{"name": "limit", "location": "query"}}, "bearer")
	if err != nil {
		t.Fatal(err)
	}
	if promotedID != unknownID {
		t.Fatalf("concrete GET ingest route id = %d, want promoted unknown row id %d", promotedID, unknownID)
	}
	var method, auth string
	if err := d.QueryRow(`SELECT method, auth_scheme FROM canonical_routes WHERE id=$1`, unknownID).Scan(&method, &auth); err != nil {
		t.Fatal(err)
	}
	if method != "GET" || auth != "bearer" {
		t.Fatalf("promoted route method=%q auth=%q, want GET/bearer", method, auth)
	}
	var routes, inputs int
	_ = d.QueryRow(`SELECT count(*) FROM canonical_routes WHERE task_id=$1 AND authority='app.example.com' AND path_template='/api/orders'`, task.ID).Scan(&routes)
	_ = d.QueryRow(`SELECT count(*) FROM canonical_inputs WHERE route_id=$1`, unknownID).Scan(&inputs)
	if routes != 1 {
		t.Fatalf("canonical routes for promoted path = %d, want 1 (no duplicate unknown row)", routes)
	}
	if inputs != 2 {
		t.Fatalf("canonical inputs after promotion = %d, want 2 (preserved userId + new limit)", inputs)
	}
	var provenance string
	if err := d.QueryRow(`SELECT provenance_sources::text FROM canonical_routes WHERE id=$1`, unknownID).Scan(&provenance); err != nil {
		t.Fatal(err)
	}
	if provenance != `["recon_observation", "traffic"]` && provenance != `["traffic", "recon_observation"]` {
		t.Fatalf("provenance after promotion = %s, want recon_observation + traffic", provenance)
	}
}
