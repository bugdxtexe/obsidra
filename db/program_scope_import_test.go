package db

import (
	"strings"
	"testing"
)

// Real declared scope of company_programs id=18 (Pavilion Payments). The task-499
// run used only 3 of these; the importer must add all unique declared assets and be
// idempotent so a scope refresh can be re-imported safely.
var pavilionDeclared = []struct {
	kind, identifier string
	eligible         bool
}{
	{"URL", "https://www-cert.playercashadvantage.com/paynow/", true},
	{"URL", "https://www-cert.playercashadvantage.com/dcpadmin/", true},
	{"API", "api.portal.vipprefered.com", false},    // explicitly out of scope
	{"URL", "http://portal.vipprefered.com", false}, // explicitly out of scope
	{"URL", "http://www.vipprefered.com", false},    // explicitly out of scope
	{"URL", "playercashadvantage.com", false},       // explicitly out of scope
	{"API", "cert-api.portal.vipprefered.com", true},
	{"URL", "http://cert.portal.vipprefered.com", true},
	{"URL", "pavilionpay.com", false}, // explicitly out of scope
}

func seedProgramScope(t *testing.T, d *DB, openScope bool, assets []struct {
	kind, identifier string
	eligible         bool
}) (companyID, programID int64) {
	t.Helper()
	// Unique per test: reviewDB databases can be reused across tests in one package.
	suffix := strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))
	name := "Pavilion Payments " + suffix
	handle := "pavilion_payments_" + suffix
	if err := d.QueryRow(`INSERT INTO companies (name, nkey) VALUES ($1,$2) RETURNING id`, name, strings.ToLower(name)).Scan(&companyID); err != nil {
		t.Fatal(err)
	}
	var bountyID int64
	if err := d.QueryRow(`INSERT INTO bounty_programs (platform, handle, name, open_scope) VALUES ('hackerone',$1,$2,$3) RETURNING id`, handle, name, openScope).Scan(&bountyID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO company_programs (company_id, program_id, platform, handle, name) VALUES ($1,$2,'hackerone',$3,$4) RETURNING id`, companyID, bountyID, handle, name).Scan(&programID); err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if _, err := d.Exec(`INSERT INTO company_program_scope (company_program_id, asset_type, identifier, eligible_for_submission) VALUES ($1,$2,$3,$4)`, programID, a.kind, a.identifier, a.eligible); err != nil {
			t.Fatal(err)
		}
	}
	return companyID, programID
}

func TestImportProgramScopeDeclaredAssets(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-import", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, programID := seedProgramScope(t, d, false, pavilionDeclared)

	n, err := d.ImportProgramScope(task.ID, programID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 { // two eligible www-cert URLs collapse to one host scope row
		t.Fatalf("imported %d rows, want 3", n)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='program'`, task.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("program scope rows = %d, want 3", count)
	}
	// Eligible assets only; explicitly out-of-scope rows (eligible_for_submission=false)
	// must never be authorized.
	for _, want := range [][2]string{
		{"subdomain", "cert-api.portal.vipprefered.com"},
		{"subdomain", "cert.portal.vipprefered.com"},
		{"subdomain", "www-cert.playercashadvantage.com"},
	} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND kind=$2 AND domain=$3)`, task.ID, want[0], want[1]).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Fatalf("declared asset %s %s missing from task scope", want[0], want[1])
		}
	}
	for _, skip := range []string{"api.portal.vipprefered.com", "portal.vipprefered.com"} {
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND domain=$2)`, task.ID, skip).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if exists {
			t.Fatalf("explicitly out-of-scope asset %s was authorized", skip)
		}
	}
	// Idempotent re-import.
	n, err = d.ImportProgramScope(task.ID, programID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("re-import inserted %d rows, want 0", n)
	}
}

func TestImportProgramScopeOpenScopeUsesCompanyRow(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-open", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	companyID, programID := seedProgramScope(t, d, true, nil)
	n, err := d.ImportProgramScope(task.ID, programID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("open-scope import rows = %d, want 1 company row", n)
	}
	var gotCompanyID int64
	if err := d.QueryRow(`SELECT company_id FROM task_scope WHERE task_id=$1 AND kind='company' AND source='program'`, task.ID).Scan(&gotCompanyID); err != nil {
		t.Fatal(err)
	}
	if gotCompanyID != companyID {
		t.Fatalf("company scope = %d, want %d", gotCompanyID, companyID)
	}
}

// TestProgramScopeMappingWildcardVsExact encodes the scope semantics: a wildcard
// declaration authorizes every subdomain, any other declaration authorizes exactly
// that host (apex included).
func TestProgramScopeMappingWildcardVsExact(t *testing.T) {
	cases := []struct {
		assetType, identifier, wantKind, wantDomain string
		wantOK                                      bool
	}{
		{"Domain", "*.vipprefered.com", "root_domain", "vipprefered.com", true},
		{"URL", "http://*.newegg.com", "root_domain", "newegg.com", true},
		{"URL", "playercashadvantage.com", "subdomain", "playercashadvantage.com", true},
		{"URL", "http://www.vipprefered.com", "subdomain", "www.vipprefered.com", true},
		{"API", "cert-api.portal.vipprefered.com", "subdomain", "cert-api.portal.vipprefered.com", true},
		{"URL", "https://www-cert.playercashadvantage.com/paynow/", "subdomain", "www-cert.playercashadvantage.com", true},
		{"URL", "", "", "", false},
		{"CIDR", "10.0.0.0/24", "", "", false},
	}
	for _, c := range cases {
		kind, domain, ok := programScopeToTaskScope(c.assetType, c.identifier)
		if ok != c.wantOK || kind != c.wantKind || domain != c.wantDomain {
			t.Fatalf("%s %q -> (%q,%q,%v), want (%q,%q,%v)", c.assetType, c.identifier, kind, domain, ok, c.wantKind, c.wantDomain, c.wantOK)
		}
	}
}

// TestImportProgramScopeOpenScopeRecordsExclusions: an open-scope program authorizes
// the company, but rows listed with eligible_for_submission=false are explicit
// exclusions and must be recorded as such.
func TestImportProgramScopeOpenScopeRecordsExclusions(t *testing.T) {
	d := reviewDB(t)
	task, err := d.CreateTaskWithOptions("scope-open-exclusions", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	assets := []struct {
		kind, identifier string
		eligible         bool
	}{
		{"URL", "https://portal.example.test/app", true},
		{"URL", "https://legacy.example.test/", false},
		{"API", "api.example.test", false},
	}
	_, programID := seedProgramScope(t, d, true, assets)
	if _, err := d.ImportProgramScope(task.ID, programID); err != nil {
		t.Fatal(err)
	}
	var exclusions int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope_exclusion WHERE task_id=$1 AND source='program'`, task.ID).Scan(&exclusions); err != nil {
		t.Fatal(err)
	}
	if exclusions != 2 {
		t.Fatalf("exclusions = %d, want 2", exclusions)
	}
}

func TestProgramScopeToTaskScopeNetParsesIPAndCIDR(t *testing.T) {
	cases := []struct {
		assetType, identifier, wantKind, wantNet string
		wantOK                                   bool
	}{
		{"CIDR", "10.0.0.0/24", "cidr", "10.0.0.0/24", true},
		{"IP_ADDRESS", "203.0.113.42", "ip", "203.0.113.42/32", true},
		{"URL", "http://172.24.192.55:2021/sems", "ip", "172.24.192.55/32", true},
		{"URL", "https://www.example.com/app", "", "", false},
		{"CIDR", "not-a-cidr/24", "", "", false},
	}
	for _, c := range cases {
		kind, netStr, ok := programScopeToTaskScopeNet(c.assetType, c.identifier)
		if ok != c.wantOK || kind != c.wantKind || netStr != c.wantNet {
			t.Fatalf("%s %q -> (%q,%q,%v), want (%q,%q,%v)", c.assetType, c.identifier, kind, netStr, ok, c.wantKind, c.wantNet, c.wantOK)
		}
	}
}

func TestProgramScopeExclusionDomainHandlesPortsAndUserinfo(t *testing.T) {
	cases := []struct {
		ident, fallback, want string
	}{
		{"https://example.com:8443/wiki", "example.com", "example.com/wiki"},
		{"https://user:pass@example.com/wiki?x=1", "example.com", "example.com/wiki"},
		{"http://example.com:8080", "example.com", "example.com"},
		{"example.com/a%20b", "example.com", "example.com/a%20b"},
		{"api.example.com", "api.example.com", "api.example.com"},
	}
	for _, tc := range cases {
		if got := programScopeExclusionDomain(tc.ident, tc.fallback); got != tc.want {
			t.Errorf("programScopeExclusionDomain(%q, %q) = %q, want %q", tc.ident, tc.fallback, got, tc.want)
		}
	}
}
