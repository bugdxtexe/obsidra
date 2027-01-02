package db

import "testing"

// TestScopeMatcherWildcardVsExactHost pins the program-scope rule in the reachability
// gate: root_domain (wildcard program asset) covers the tree, subdomain covers exactly
// that host, and an explicit exclusion overrides either.
func TestScopeMatcherWildcardVsExactHost(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-match", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "subdomain", "app.example.test", "declared host", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || !ok {
		t.Fatalf("exact declared host must be allowed: %v %v", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "evil.app.example.test"); err != nil || ok {
		t.Fatalf("a subdomain of a non-wildcard declared host must stay out: %v %v", ok, err)
	}
	if _, err := as.AddAgentScope(task.ID, "root_domain", "wild.example.test", "wildcard asset", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "deep.child.wild.example.test"); err != nil || !ok {
		t.Fatalf("wildcard root domain must cover the tree: %v %v", ok, err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason) VALUES ($1,'app.example.test','explicit exclusion')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || ok {
		t.Fatalf("excluded host must be denied even when declared: %v %v", ok, err)
	}
}

// TestDependencyHostIsReachableButNotAnAssetRow: a dependency learned from a target's
// response is reachable through the gate, while an explicitly excluded host stays denied.
func TestDependencyHostIsReachableButNotAnAssetRow(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("dep-gate", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "subdomain", "cert-api.portal.example.test", "declared", "manual"); err != nil {
		t.Fatal(err)
	}
	headers := map[string][]string{"Www-Authenticate": {`AzureApiManagementKey realm="https://apim-api-cert-eus2-001.azure-api.net/logs",name="Ocp-Apim-Subscription-Key"`}}
	if _, err := d.IngestDependencyHosts(task.ID, "cert-api.portal.example.test", headers); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "apim-api-cert-eus2-001.azure-api.net"); err != nil || !ok {
		t.Fatalf("learned dependency host must be reachable: %v %v", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "unrelated.example.test"); err != nil || ok {
		t.Fatalf("a non-dependency host must stay denied: %v %v", ok, err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason) VALUES ($1,'apim-api-cert-eus2-001.azure-api.net','excluded dependency')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "apim-api-cert-eus2-001.azure-api.net"); err != nil || ok {
		t.Fatalf("an excluded dependency must be denied: %v %v", ok, err)
	}
}

func TestPathScopedExclusionDoesNotBlockHostAndMatchesPath(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("path-scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "root_domain", "stripchat.com", "wildcard asset", "manual"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "stripchat.com/wiki", "description out-of-scope path", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "stripchat.com/page*", "description out-of-scope path", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "mta*.stripchat.com", "wildcard out-of-scope", "policy"); err != nil {
		t.Fatal(err)
	}

	for _, host := range []string{"go.stripchat.com", "stripchat.com", "de.stripchat.com"} {
		if excluded, _, err := as.TaskExcludesHost(task.ID, host); err != nil || excluded {
			t.Fatalf("host %s unexpectedly host-excluded: excluded=%v err=%v", host, excluded, err)
		}
		if ok, err := as.TaskAllowsHostAuthorized(task.ID, host); err != nil || !ok {
			t.Fatalf("host %s must stay allowed: ok=%v err=%v", host, ok, err)
		}
	}
	if excluded, _, err := as.TaskExcludesHost(task.ID, "mta1.stripchat.com"); err != nil || !excluded {
		t.Fatalf("wildcard host exclusion did not match mta1.stripchat.com: excluded=%v err=%v", excluded, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "mta1.stripchat.com"); err != nil || ok {
		t.Fatalf("wildcard-excluded host must be denied: ok=%v err=%v", ok, err)
	}
	for _, raw := range []string{
		"https://stripchat.com/wiki",
		"https://stripchat.com/wiki/page",
		"https://stripchat.com/page123",
	} {
		if excluded, _, err := as.TaskExcludesURL(task.ID, raw); err != nil || !excluded {
			t.Fatalf("URL %s must be path-excluded: excluded=%v err=%v", raw, excluded, err)
		}
	}
	for _, raw := range []string{
		"https://stripchat.com/",
		"https://stripchat.com/other",
		"https://go.stripchat.com/wiki",
	} {
		if excluded, _, err := as.TaskExcludesURL(task.ID, raw); err != nil || excluded {
			t.Fatalf("URL %s must not be path-excluded: excluded=%v err=%v", raw, excluded, err)
		}
	}
}

func TestPackageExclusionMatchesPackageOnly(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("package-scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if err := as.AddScopeExclusion(task.ID, "pkg:com.paypal.here", "description out-of-scope package", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "pkg:com.paypal.*", "description out-of-scope package wildcard", "policy"); err != nil {
		t.Fatal(err)
	}
	for _, pkg := range []string{"com.paypal.here", "com.paypal.herehd", "com.paypal.other"} {
		if excluded, _, err := as.TaskExcludesPackage(task.ID, pkg); err != nil || !excluded {
			t.Fatalf("package %s must be excluded: excluded=%v err=%v", pkg, excluded, err)
		}
	}
	if excluded, _, err := as.TaskExcludesPackage(task.ID, "com.other.app"); err != nil || excluded {
		t.Fatalf("unrelated package must remain allowed: excluded=%v err=%v", excluded, err)
	}
	if excluded, _, err := as.TaskExcludesHost(task.ID, "com.paypal.here"); err != nil || excluded {
		t.Fatalf("package rule must not act as a host exclusion: excluded=%v err=%v", excluded, err)
	}
}

func TestPruneProgramScopeExclusionsRemovesStaleHostRow(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("program-scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if err := as.AddScopeExclusion(task.ID, "stripchat.com", "program out-of-scope exclusion (https://stripchat.com/page*)", "program"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "stripchat.com/wiki", "program out-of-scope path (https://stripchat.com/wiki)", "program"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "stripchat.com/keep", "description out-of-scope path", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := as.AddScopeExclusion(task.ID, "stripchat.com/legacy", "program exclusion https://stripchat.com/legacy", "program"); err != nil {
		t.Fatal(err)
	}
	if err := as.PruneProgramScopeExclusions(task.ID, []string{"stripchat.com/wiki"}); err != nil {
		t.Fatal(err)
	}
	if excluded, _, err := as.TaskExcludesHost(task.ID, "stripchat.com"); err != nil || excluded {
		t.Fatalf("stale program host exclusion must be pruned: excluded=%v err=%v", excluded, err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://stripchat.com/wiki"); err != nil || !excluded {
		t.Fatalf("program path rule must remain enforced: excluded=%v err=%v", excluded, err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://stripchat.com/keep"); err != nil || !excluded {
		t.Fatalf("policy-sourced path rule must not be pruned: excluded=%v err=%v", excluded, err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://stripchat.com/legacy"); err != nil || !excluded {
		t.Fatalf("importer-owned program path row must be preserved: excluded=%v err=%v", excluded, err)
	}
}

func TestPathScopedExclusionMatchesPercentEncodedPath(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("encoded-path-scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if err := as.AddScopeExclusion(task.ID, "example.com/wiki page", "description out-of-scope path", "policy"); err != nil {
		t.Fatal(err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://example.com/wiki%20page"); err != nil || !excluded {
		t.Fatalf("percent-encoded path must match the decoded exclusion: excluded=%v err=%v", excluded, err)
	}
	for _, raw := range []string{
		"https://example.com/foo/../wiki page",
		"https://example.com/./wiki%20page",
		"https://example.com/Wiki%20Page",
	} {
		if excluded, _, err := as.TaskExcludesURL(task.ID, raw); err != nil || !excluded {
			t.Fatalf("normalized/case-variant path %q must match the exclusion: excluded=%v err=%v", raw, excluded, err)
		}
	}
}

func TestWildcardPathScopedExclusionMatchesSubdomainsOnly(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("wildcard-path-scope", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	if err := as.AddScopeExclusion(task.ID, "*.stripchat.com/wiki", "program out-of-scope path", "program"); err != nil {
		t.Fatal(err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://go.stripchat.com/wiki"); err != nil || !excluded {
		t.Fatalf("wildcard path rule must match subdomain: excluded=%v err=%v", excluded, err)
	}
	if excluded, _, err := as.TaskExcludesURL(task.ID, "https://stripchat.com/wiki"); err != nil || excluded {
		t.Fatalf("wildcard *.stripchat.com path rule must not match apex: excluded=%v err=%v", excluded, err)
	}
}
