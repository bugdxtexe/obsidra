package db

import "testing"

// TestVerifiedSurfaceVerdictDoesNotBlanketHostSubtreeCoverage is the regression
// guard for the "100% Tested 476/476" false positive (task 144): a host-level
// `verified` surface verdict is auto-written for every confirmed finding
// (autoVerifyFindingSurfaces), and the coverage CTE used to treat it as covering
// the whole host subtree (every endpoint under the host). A verified verdict now
// covers nothing by itself — the finding's own assets are already counted through
// exploration_anchors. Traffic-observed canonical routes are reported separately
// (TrafficObserved) and never folded into Tested. Closure verdicts (out_of_budget
// / blocked / not_confirmed) keep closing the subtree — see
// TestSurfaceVerdictClosesRootDomainSubtreeCoverage.
func TestVerifiedSurfaceVerdictDoesNotBlanketHostSubtreeCoverage(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("coverage-verified-fp", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','fp.test','manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,root_domain) VALUES('subdomain','api.fp.test','fp.test')`); err != nil {
		t.Fatal(err)
	}
	var endpointID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url) VALUES('endpoint','api.fp.test','fp.test','https://api.fp.test/login') RETURNING id`).Scan(&endpointID); err != nil {
		t.Fatal(err)
	}

	// A host-level verified verdict (what a finding on the root URL produces)
	// must NOT count the subtree as tested.
	if _, _, err := d.Assets().SetSurfaceVerdict(task.ID, "fp.test", VerdictVerified, "finding #1 proved this surface"); err != nil {
		t.Fatal(err)
	}
	cov, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 2 || cov.Tested != 0 {
		t.Fatalf("verified verdict must not blanket the host subtree: denominator=%d tested=%d (want 2/0)", cov.Denominator, cov.Tested)
	}
	if cov.Pct == nil || *cov.Pct != 0 {
		t.Fatalf("pct after verified-only verdict = %v, want 0", cov.Pct)
	}

	// A route merely seen in captured traffic is "observed", not "tested".
	if _, err := d.Exec(`INSERT INTO canonical_routes(task_id,asset_id,authority,method,path_template,provenance_sources) VALUES($1,$2,'api.fp.test','GET','/login','["traffic"]'::jsonb)`, task.ID, endpointID); err != nil {
		t.Fatal(err)
	}
	cov, err = d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Tested != 0 {
		t.Fatalf("traffic-observed route must not count as tested: tested=%d (want 0)", cov.Tested)
	}
	if cov.TrafficObserved != 1 {
		t.Fatalf("traffic_observed = %d, want 1", cov.TrafficObserved)
	}

	// The legacy TaskCoverage path (task_scope covTargetCTE) must agree.
	legacy, err := d.Assets().TaskCoverage(task.ID, task.ExplorationID)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Tested != 0 || legacy.TrafficObserved != 1 {
		t.Fatalf("legacy TaskCoverage: tested=%d traffic_observed=%d, want 0/1", legacy.Tested, legacy.TrafficObserved)
	}

	// An asset actually anchored to a fact DOES count as tested.
	var expID int64
	if err := d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, task.ID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	var nodeID int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin) VALUES($1,'fact','{"detail":"host=api.fp.test method=GET template=/login status=200"}','confirmed','observation') RETURNING id`, expID).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2)`, nodeID, endpointID); err != nil {
		t.Fatal(err)
	}
	cov, err = d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Tested != 1 {
		t.Fatalf("fact-anchored asset must count as tested: tested=%d (want 1)", cov.Tested)
	}
	// Backlog must list the still-untested subdomain, not the anchored endpoint.
	untested, total, err := d.Assets().ListUntestedAssetsWithSources(task.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(untested) != 1 || untested[0].ID == endpointID {
		t.Fatalf("backlog after anchoring endpoint: total=%d list=%+v", total, untested)
	}
}
