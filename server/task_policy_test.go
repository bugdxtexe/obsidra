package server

import (
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

func TestApplyTaskPolicyRuntimePreservesImportedClosedScopeExclusions(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	pg := m.PG()
	suffix := strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))
	var companyID, bountyID, programID int64
	if err := pg.QueryRow(`INSERT INTO companies (name, nkey) VALUES ($1,$2) RETURNING id`,
		"Closed Co "+suffix, "closed-"+suffix).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO bounty_programs (platform, handle, name, open_scope) VALUES ('hackerone',$1,$2,false) RETURNING id`,
		"closed_"+suffix, "Closed "+suffix).Scan(&bountyID); err != nil {
		t.Fatal(err)
	}
	if err := pg.QueryRow(`INSERT INTO company_programs (company_id, program_id, platform, handle, name) VALUES ($1,$2,'hackerone',$3,$4) RETURNING id`,
		companyID, bountyID, "closed_"+suffix, "Closed "+suffix).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		ident    string
		eligible bool
	}{
		{"https://app.example.test/", true},
		{"https://app.example.test:8443/admin", false},
	} {
		if _, err := pg.Exec(`INSERT INTO company_program_scope (company_program_id, asset_type, identifier, eligible_for_submission) VALUES ($1,'URL',$2,$3)`,
			programID, row.ident, row.eligible); err != nil {
			t.Fatal(err)
		}
	}
	task, err := m.CreateTaskWithOptions("closed scope task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ImportProgramScope(tid, programID); err != nil {
		t.Fatal(err)
	}
	as := m.Assets()
	applyTaskPolicyRuntime(pg, as, nil, task)
	var count int
	if err := pg.QueryRow(`SELECT count(*) FROM task_scope_exclusion WHERE task_id=$1 AND source='program' AND reason LIKE 'program exclusion %'`, tid).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("imported program exclusion rows after policy refresh = %d, want 1", count)
	}
	excluded, _, err := as.TaskExcludesURL(tid, "https://app.example.test:8443/admin")
	if err != nil || !excluded {
		t.Fatalf("imported path exclusion must remain enforced after refresh: excluded=%v err=%v", excluded, err)
	}
}

func TestParseRequiredUASuffix(t *testing.T) {
	cases := []struct{ desc, want string }{
		{"**Append the string `(h1)` to your user-agent as follows:** - `User-Agent: [..] (h1)`", "(h1)"},
		{"Program requires a unique string in the User-Agent. Append (acme7) to every request.", "(acme7)"},
		{"No user-agent rule in this description.", ""},
		{"Company name (K Health) and scope table only", ""},
	}
	for _, c := range cases {
		if got := parseRequiredUASuffix(c.desc); got != c.want {
			t.Errorf("parseRequiredUASuffix(%q) = %q, want %q", c.desc, got, c.want)
		}
	}
}

func TestParsePolicyConstraints(t *testing.T) {
	desc := `# Policy
Do not perform denial-of-service or stress testing.
Brute forcing credentials is prohibited.
Social engineering is forbidden.
You must not interact with any medical professional or clinical staff.
Find critical vulnerabilities on the listed assets.
Users may not be spammed.`
	got := parsePolicyConstraints(desc)
	want := map[string]bool{
		"Denial-of-service, stress, or availability testing is prohibited by the program policy.":           true,
		"Brute-force or credential-stuffing activity is prohibited by the program policy.":                  true,
		"Social engineering of staff or users is prohibited by the program policy.":                         true,
		"Interaction with clinicians, medical staff, or real patients is prohibited by the program policy.": true,
		"Spam or phishing activity is prohibited by the program policy.":                                    true,
	}
	if len(got) != len(want) {
		t.Fatalf("got %d constraints, want %d: %+v", len(got), len(want), got)
	}
	for _, c := range got {
		if !want[c.Text] || c.Kind != "deny" {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
	scopeOnly := "| URL | app.example.com | critical | yes | yes |\nScope table only, no operation rules."
	if got := parsePolicyConstraints(scopeOnly); len(got) != 0 {
		t.Fatalf("scope prose must not become constraints: %+v", got)
	}
}

func TestSeedPolicyConstraintsIdempotent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTaskWithOptions(`Do not perform denial-of-service testing.
Brute forcing is prohibited.
Only test the declared in-scope assets.`, "test", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}
	s.seedPolicyConstraints(task)
	s.seedPolicyConstraints(task)
	got, err := task.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d constraints, want 2 after idempotent seed: %+v", len(got), got)
	}
	for _, c := range got {
		if c.Kind != "deny" || c.Origin != "system" {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
}

func TestParseOutOfScopeClasses(t *testing.T) {
	desc := `## Out of Scope
- Findings from the APK manifest or hardcoded API keys in the mobile app.
- Network security configuration issues.
- Reports about software version disclosure.

## In Scope
- Authentication and access-control flaws.`
	got := parsePolicyConstraints(desc)
	if len(got) != 3 {
		t.Fatalf("got %d out-of-scope constraints, want 3: %+v", len(got), got)
	}
	for _, c := range got {
		if c.Kind != "deny" || !strings.HasPrefix(c.Text, "Out of scope by program policy: ") {
			t.Fatalf("unexpected constraint: %+v", c)
		}
	}
	if strings.Contains(got[len(got)-1].Text, "Authentication") {
		t.Fatal("in-scope section leaked into constraints")
	}
}

func TestOutOfScopeParserDoesNotTreatHostnameAsInScopeHeading(t *testing.T) {
	hosts, _, _ := parseOutOfScopeRules("## Out of Scope Assets\nin-scope.example.com\n## In Scope\napp.example.com\n")
	if len(hosts) != 1 || hosts[0] != "in-scope.example.com" {
		t.Fatalf("hostname in-scope.example.com was misread as an in-scope heading: %v", hosts)
	}
	hosts, _, _ = parseOutOfScopeRules("## Out of Scope Assets\nbad.example.com\n## In Scope\nin-scope.example.com\n")
	if len(hosts) != 1 || hosts[0] != "bad.example.com" {
		t.Fatalf("In Scope heading did not end the out-of-scope section: %v", hosts)
	}
}

func TestResolveTaskUASuffixIdentityRules(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	literal := `Append the string "(h1)" to your user-agent.`
	if got := resolveTaskUASuffix(m.pg, literal); got != "(h1)" {
		t.Fatalf("literal rule = %q, want (h1)", got)
	}
	placeholder := `You must append your HackerOne username to the User-Agent of every request.`
	// The test DB is shared with other tests; start from a clean identity state.
	for _, key := range []string{"hackerone_username", "programs.hackerone.username", "test_email.researcher_alias"} {
		if err := m.pg.SetSetting(key, ""); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OBSIDRA_HACKERONE_USERNAME", "")
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "" {
		t.Fatalf("unconfigured username rule = %q, want empty (fail closed)", got)
	}
	// The platform already stores the HackerOne identity and researcher alias; a
	// username rule must resolve from those without a new operator field.
	if err := m.pg.SetSetting("programs.hackerone.username", "bugdotexe"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(bugdotexe)" {
		t.Fatalf("program identity rule = %q, want (bugdotexe)", got)
	}
	if err := m.pg.SetSetting("hackerone_username", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("programs.hackerone.username", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting("test_email.researcher_alias", "bugdotexe+task123@wearehackerone.com"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(bugdotexe)" {
		t.Fatalf("researcher alias rule = %q, want (bugdotexe)", got)
	}
	if err := m.pg.SetSetting("hackerone_username", "alice7"); err != nil {
		t.Fatal(err)
	}
	if got := resolveTaskUASuffix(m.pg, placeholder); got != "(alice7)" {
		t.Fatalf("configured username rule = %q, want (alice7)", got)
	}
	if got := resolveTaskUASuffix(m.pg, `Append (username) to your user-agent.`); got != "(alice7)" {
		t.Fatalf("placeholder literal = %q, want resolved (alice7)", got)
	}
}

func TestParseOutOfScopeHostsAndRuntimePolicy(t *testing.T) {
	desc2518 := `In-scope assets:
cursor.sh
*.x.ai

Out-of-scope assets (NOT authorized — do not test; listed only to avoid them):
authenticator.cursor.sh
https://legacy.example.org/admin
- *.blocked-partner.net [WILDCARD]`

	hosts := parseOutOfScopeHosts(desc2518)
	want := map[string]bool{
		"authenticator.cursor.sh": true,
		"blocked-partner.net":     true,
	}
	if len(hosts) != len(want) {
		t.Fatalf("parseOutOfScopeHosts = %v, want 2 host-scoped exclusions", hosts)
	}
	for _, h := range hosts {
		if !want[h] {
			t.Fatalf("unexpected OOS host %q in %v", h, hosts)
		}
	}
	paths := parseOutOfScopePaths(desc2518)
	if len(paths) != 1 || paths[0].Host != "legacy.example.org" || paths[0].Pattern != "/admin" {
		t.Fatalf("parseOutOfScopePaths = %+v, want legacy.example.org/admin as a path rule", paths)
	}

	// Rate limit: picks strictest across RPS (2/s) and RPM (60/min = 1/s).
	desc2519 := `Do not exceed 2 requests per second per endpoint and 60 requests per minute per source IP.
Requests to program APIs may only be sent when carrying the headers User-Agent: HackerOne/<researcher-handle> and X-HackerOne: <researcher-handle>.`
	if got := parsePolicyRateLimitRPS(desc2519); got < 0.99 || got > 1.01 {
		t.Fatalf("parsePolicyRateLimitRPS = %v, want 1.0 (strictest of 2/s and 60/min)", got)
	}
	if got := parsePolicyRateLimitRPS("rate limit is 20 requests/second (bursts to 40)"); got != 20 {
		t.Fatalf("parsePolicyRateLimitRPS(20/s) = %v, want 20", got)
	}

	// Required headers resolve from configured handle and never emit placeholders.
	t.Setenv("OBSIDRA_HACKERONE_USERNAME", "")
	if hdrs := parseRequiredPolicyHeaders(nil, desc2519); len(hdrs) != 0 {
		t.Fatalf("unconfigured handle must not emit placeholder headers, got %v", hdrs)
	}
	t.Setenv("OBSIDRA_HACKERONE_USERNAME", "bugdotexe")
	hdrs := parseRequiredPolicyHeaders(nil, desc2519)
	if hdrs["X-HackerOne"] != "bugdotexe" || hdrs["User-Agent"] != "HackerOne/bugdotexe" {
		t.Fatalf("parseRequiredPolicyHeaders = %v, want X-HackerOne=bugdotexe and User-Agent=HackerOne/bugdotexe", hdrs)
	}
}

func TestParseRequiredPolicyHeadersBareHackerOne(t *testing.T) {
	t.Setenv("OBSIDRA_HACKERONE_USERNAME", "bugdotexe")
	desc := "Every HTTP request sent during testing must include the following header:\n" +
		"**`HackerOne: <your_handle>`**\n" +
		"Requests to program APIs may only be sent when carrying the headers " +
		"User-Agent: HackerOne/<researcher-handle> and X-HackerOne: <researcher-handle>."
	hdrs := parseRequiredPolicyHeaders(nil, desc)
	if hdrs["HackerOne"] != "bugdotexe" {
		t.Fatalf("bare HackerOne header = %q, want bugdotexe (all headers: %v)", hdrs["HackerOne"], hdrs)
	}
	if hdrs["X-HackerOne"] != "bugdotexe" {
		t.Fatalf("X-HackerOne header = %q, want bugdotexe (must not be truncated by bare match: %v)", hdrs["X-HackerOne"], hdrs)
	}
	if hdrs["User-Agent"] != "HackerOne/bugdotexe" {
		t.Fatalf("User-Agent header = %q, want HackerOne/bugdotexe", hdrs["User-Agent"])
	}

	literal := parseRequiredPolicyHeaders(nil, "HackerOne: bugdotexe")
	if literal["HackerOne"] != "bugdotexe" {
		t.Fatalf("literal HackerOne header = %q, want bugdotexe", literal["HackerOne"])
	}
}

func TestParseOutOfScopePathRulesDoNotExcludeHost(t *testing.T) {
	desc := `In-scope assets:
go.stripchat.com
*.stripchat.com

Out-of-scope assets (NOT authorized — do not test; listed only to avoid them):
ext.stripchat.com
https://stripchat.com/wiki
pxl.stripchat.com
https://stripchat.com/page*
mta*.stripchat.com
support.stripchat.com`
	hosts := parseOutOfScopeHosts(desc)
	wantHosts := map[string]bool{
		"ext.stripchat.com":     true,
		"pxl.stripchat.com":     true,
		"mta*.stripchat.com":    true,
		"support.stripchat.com": true,
	}
	for _, h := range hosts {
		if h == "stripchat.com" {
			t.Fatalf("path-scoped OOS URLs must not exclude the root host: %v", hosts)
		}
		delete(wantHosts, h)
	}
	if len(wantHosts) != 0 {
		t.Fatalf("missing host exclusions %v; got %v", wantHosts, hosts)
	}
	paths := parseOutOfScopePaths(desc)
	wantPaths := []oosPathRule{
		{Host: "stripchat.com", Pattern: "/wiki"},
		{Host: "stripchat.com", Pattern: "/page*"},
	}
	if len(paths) != len(wantPaths) {
		t.Fatalf("path rules = %+v, want %+v", paths, wantPaths)
	}
	for i := range wantPaths {
		if paths[i] != wantPaths[i] {
			t.Fatalf("path rule[%d] = %+v, want %+v", i, paths[i], wantPaths[i])
		}
	}
}

func TestParseOutOfScopePackagesAreSeparatedFromHosts(t *testing.T) {
	desc := `Out-of-scope assets (NOT authorized — do not test; listed only to avoid them):
com.paypal.here
com.paypal.herehd
www.swiftcapital.com
braintree.com
*.atlassian.net
https://stripchat.com/wiki`
	hosts := parseOutOfScopeHosts(desc)
	for _, h := range hosts {
		if h == "com.paypal.here" || h == "com.paypal.herehd" {
			t.Fatalf("mobile package id must not be stored as a host exclusion: %v", hosts)
		}
	}
	pkgs := parseOutOfScopePackages(desc)
	if len(pkgs) != 2 || pkgs[0] != "com.paypal.here" || pkgs[1] != "com.paypal.herehd" {
		t.Fatalf("parseOutOfScopePackages = %v, want com.paypal.here and com.paypal.herehd", pkgs)
	}
	paths := parseOutOfScopePaths(desc)
	if len(paths) != 1 || paths[0].Host != "stripchat.com" || paths[0].Pattern != "/wiki" {
		t.Fatalf("parseOutOfScopePaths = %+v, want stripchat.com/wiki", paths)
	}
}

// Hostnames whose first label resembles a reverse-DNS package prefix
// (app.example.com) must still be enforced as host exclusions. Ambiguous
// entries are kept in both namespaces rather than leaving the web host open.
func TestParseOutOfScopeAmbiguousPackageLikeHostsStayBlocked(t *testing.T) {
	desc := `Out-of-scope assets:
app.example.com
com.example.app
com.paypal.here
`
	hosts := parseOutOfScopeHosts(desc)
	gotHosts := map[string]bool{}
	for _, h := range hosts {
		gotHosts[h] = true
	}
	for _, want := range []string{"app.example.com", "com.example.app"} {
		if !gotHosts[want] {
			t.Errorf("host exclusion missing %q (hosts=%v)", want, hosts)
		}
	}
	pkgs := parseOutOfScopePackages(desc)
	gotPkgs := map[string]bool{}
	for _, p := range pkgs {
		gotPkgs[p] = true
	}
	if !gotPkgs["com.paypal.here"] {
		t.Errorf("unambiguous package com.paypal.here missing (packages=%v)", pkgs)
	}
	if gotHosts["com.paypal.here"] {
		t.Errorf("unambiguous package com.paypal.here must not become a host exclusion")
	}
}

func TestParseOutOfScopeHostLikeNamesAreNotPackages(t *testing.T) {
	desc := `Out-of-scope assets:
app.example.com
io.example.com
de.example.com
https://app.example.com/admin
`
	hosts := parseOutOfScopeHosts(desc)
	gotHosts := map[string]bool{}
	for _, h := range hosts {
		gotHosts[h] = true
	}
	for _, want := range []string{"app.example.com", "io.example.com", "de.example.com"} {
		if !gotHosts[want] {
			t.Errorf("OOS host %q was not parsed as a host (hosts=%v)", want, hosts)
		}
	}
	paths := parseOutOfScopePaths(desc)
	foundPath := false
	for _, p := range paths {
		if p.Host == "app.example.com" && p.Pattern == "/admin" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Errorf("OOS path https://app.example.com/admin was not parsed as a path rule (paths=%+v)", paths)
	}
	for _, pkg := range parseOutOfScopePackages(desc) {
		if pkg == "app.example.com" || pkg == "io.example.com" || pkg == "de.example.com" {
			t.Errorf("web host %q misclassified as a mobile package", pkg)
		}
	}
}

func TestParseOutOfScopeMarkdownFormsAndInScopeTerminator(t *testing.T) {
	desc := `**Out-of-scope assets**
- ` + "`payments.example.com`" + `
- **billing.example.com**
1. admin.example.com
[docs.example.com](https://docs.example.com/path)

**In Scope**
- inscope.example.com
`
	hosts := parseOutOfScopeHosts(desc)
	got := map[string]bool{}
	for _, h := range hosts {
		got[h] = true
	}
	for _, want := range []string{"payments.example.com", "billing.example.com", "admin.example.com", "docs.example.com"} {
		if !got[want] {
			t.Errorf("Markdown OOS host %q not parsed (hosts=%v)", want, hosts)
		}
	}
	if got["inscope.example.com"] {
		t.Errorf("In Scope entry was parsed as out of scope: %v", hosts)
	}
	// Scheme-less path query/fragment must not become a glob pattern.
	paths := parseOutOfScopePaths("Out-of-scope assets:\nexample.com/wiki?x=1#frag\n")
	if len(paths) != 1 || paths[0].Host != "example.com" || paths[0].Pattern != "/wiki" {
		t.Errorf("scheme-less path with query = %+v, want example.com/wiki", paths)
	}
}

func TestPackageCandidatesFromAppShapesAndWildcard(t *testing.T) {
	for _, app := range []string{
		"com.paypal.here",
		"pkg:com.paypal.here",
		"https://play.google.com/store/apps/details?id=com.paypal.here",
		"https://cdn.example.test/apps/com.paypal.here.apk",
		"/tmp/com.paypal.here.apk",
	} {
		cands := packageCandidatesFromApp(app)
		found := false
		for _, c := range cands {
			if c == "com.paypal.here" {
				found = true
			}
		}
		if !found {
			t.Errorf("packageCandidatesFromApp(%q) = %v, want com.paypal.here", app, cands)
		}
	}
	if !isOutOfScopePackage("com.example.my-app") {
		t.Error("hyphenated iOS bundle id must be recognized as a package")
	}
	if !isOutOfScopePackage("com.paypal.*") {
		t.Error("wildcard package rule must be recognized as a package")
	}
	if isOutOfScopePackage("app.example.com") {
		t.Error("common web host app.example.com must not be recognized as a package")
	}
}

func TestTaskPackageExcludedEnforcesOOSPackage(t *testing.T) {
	f := newAPIFixture(t)
	task, err := f.pg.CreateTask("test mobile package", "assess mobile app", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteTask(task.ID) })
	assets := f.pg.Assets()
	if err := assets.AddScopeExclusion(task.ID, "pkg:com.paypal.here", "description out-of-scope package", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddScopeExclusion(task.ID, "pkg:com.paypal.*", "description out-of-scope package wildcard", "policy"); err != nil {
		t.Fatal(err)
	}
	if err := assets.AddScopeExclusion(task.ID, "pkg:com.example.my-app", "description out-of-scope package hyphen", "policy"); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: f.pg, assets: assets}}
	if excluded, reason := s.taskPackageExcluded(task.ID, "com.paypal.here"); !excluded || reason == "" {
		t.Fatalf("out-of-scope package must be excluded: excluded=%v reason=%q", excluded, reason)
	}
	if excluded, _ := s.taskPackageExcluded(task.ID, "com.other.app"); excluded {
		t.Fatal("unrelated package must remain allowed")
	}
	if excluded, _ := s.taskPackageExcluded(task.ID, "https://app.example.test/app.apk"); excluded {
		t.Fatal("APK URL must not be treated as a package id")
	}
	if excluded, _ := s.taskPackageExcluded(task.ID, "https://play.google.com/store/apps/details?id=com.paypal.here"); !excluded {
		t.Fatal("Play Store URL for an out-of-scope package must be excluded")
	}
	if excluded, _ := s.taskPackageExcluded(task.ID, "/tmp/com.example.my-app.apk"); !excluded {
		t.Fatal("APK path for a hyphenated out-of-scope bundle id must be excluded")
	}
}

func TestParseProgramScopeExclusionClassifiesPathPackageAndHost(t *testing.T) {
	cases := []struct {
		ident, kind, value string
	}{
		{"https://stripchat.com/page*", "path", "stripchat.com/page*"},
		{"https://stripchat.com/wiki", "path", "stripchat.com/wiki"},
		{"stripchat.com/admin", "path", "stripchat.com/admin"},
		{"https://stripchat.com/", "host", "stripchat.com"},
		{"*.atlassian.net", "host", "atlassian.net"},
		{"mta*.stripchat.com", "host", "mta*.stripchat.com"},
		{"com.paypal.here", "package", "pkg:com.paypal.here"},
	}
	for _, tc := range cases {
		kind, value := parseProgramScopeExclusion(tc.ident)
		if kind != tc.kind || value != tc.value {
			t.Errorf("parseProgramScopeExclusion(%q) = (%q, %q), want (%q, %q)", tc.ident, kind, value, tc.kind, tc.value)
		}
	}
}

func TestWildcardPathRulesPreserveWildcardHost(t *testing.T) {
	desc := `Out-of-scope assets:
https://*.stripchat.com/wiki
https://*.stripchat.com/page*
`
	paths := parseOutOfScopePaths(desc)
	if len(paths) != 2 {
		t.Fatalf("parseOutOfScopePaths = %+v, want two wildcard path rules", paths)
	}
	for _, p := range paths {
		if p.Host != "*.stripchat.com" {
			t.Fatalf("wildcard path rule host = %q, want *.stripchat.com (rule=%+v)", p.Host, p)
		}
	}
	kind, value := parseProgramScopeExclusion("https://*.stripchat.com/wiki")
	if kind != "path" || value != "*.stripchat.com/wiki" {
		t.Fatalf("parseProgramScopeExclusion wildcard = (%q, %q), want (path, *.stripchat.com/wiki)", kind, value)
	}
}

func TestURLFormPackageIDsAreStoredAsPackageRules(t *testing.T) {
	desc := `Out-of-scope assets:
https://com.paypal.here
com.paypal.herehd
`
	hosts := parseOutOfScopeHosts(desc)
	for _, h := range hosts {
		if h == "com.paypal.here" || h == "com.paypal.herehd" {
			t.Fatalf("package id leaked into host exclusions: %v", hosts)
		}
	}
	pkgs := parseOutOfScopePackages(desc)
	if len(pkgs) != 2 || pkgs[0] != "com.paypal.here" || pkgs[1] != "com.paypal.herehd" {
		t.Fatalf("parseOutOfScopePackages = %v, want both package ids", pkgs)
	}
}

func TestMarkdownOOSAssetHeadingIsParsed(t *testing.T) {
	desc := `###Out-of-Scope Assets, Domains, and Products
- www.paypal-support.com
- com.paypal.here

Some unrelated section`
	hosts := parseOutOfScopeHosts(desc)
	if len(hosts) != 1 || hosts[0] != "www.paypal-support.com" {
		t.Fatalf("parseOutOfScopeHosts(markdown heading) = %v, want www.paypal-support.com", hosts)
	}
	pkgs := parseOutOfScopePackages(desc)
	if len(pkgs) != 1 || pkgs[0] != "com.paypal.here" {
		t.Fatalf("parseOutOfScopePackages(markdown heading) = %v, want com.paypal.here", pkgs)
	}
	domains := parseOutOfScopeHosts("## Out-of-Scope Domains\n- excluded.example.com\n")
	if len(domains) != 1 || domains[0] != "excluded.example.com" {
		t.Fatalf("parseOutOfScopeHosts(Out-of-Scope Domains) = %v, want excluded.example.com", domains)
	}
}
