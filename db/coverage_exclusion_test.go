package db

import "testing"

// TestSurfaceVerdictClosesRootDomainSubtreeCoverage: the coverage gate was
// unsatisfiable on real tasks (task 44: 1,320 in-scope assets, 522 subdomains,
// 763 endpoints) because the only way to mark an asset tested was to run an
// intent/fact against it. A surface_verdict is the explicit exclusion/closure
// path the gate messages promise: closed/blocked root domains must count their
// subtree (subdomains, services, endpoints) as covered, so an honest
// "out_of_budget" closure can complete a task.
func TestSurfaceVerdictClosesRootDomainSubtreeCoverage(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("coverage-verdict", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','closure.test','manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,root_domain) VALUES('subdomain','api.closure.test','closure.test')`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,root_domain,url) VALUES('endpoint','api.closure.test','closure.test','https://api.closure.test/login')`); err != nil {
		t.Fatal(err)
	}

	before, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if before.Denominator != 2 || before.Tested != 0 {
		t.Fatalf("before verdict: %+v", before)
	}

	if _, _, err := d.Assets().SetSurfaceVerdict(task.ID, "closure.test", VerdictOutOfBudget, "root domain out of budget"); err != nil {
		t.Fatal(err)
	}
	after, err := d.Assets().TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Denominator != 2 || after.Tested != 2 {
		t.Fatalf("root-domain verdict must cover its subtree: %+v", after)
	}
	untested, total, err := d.Assets().ListUntestedAssetsWithSources(task.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 || len(untested) != 0 {
		t.Fatalf("untested after root-domain closure: total=%d list=%+v", total, untested)
	}
}
