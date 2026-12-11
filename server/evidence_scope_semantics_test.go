package server

import (
	"testing"

	"obsidra/db"
	"obsidra/traffic"
)

// TR-4 (partial): evidenceScopeAllows treated a subdomain row as a
// wildcard (any sub-subdomain matched), which is broader than the
// canonical authorization gate (TaskAllowsHostAuthorized: subdomain rows
// authorize exactly that host; only root_domain authorizes a tree) and
// it counted auto-discovered rows that the canonical gate ignores.
func TestEvidenceScopeAllowsSubdomainIsExact(t *testing.T) {
	scopes := []db.TaskScope{{Kind: "subdomain", Domain: "api.example.com"}}
	if !evidenceScopeAllows(scopes, "api.example.com") {
		t.Fatal("exact subdomain host should be allowed")
	}
	if evidenceScopeAllows(scopes, "evil.api.example.com") {
		t.Fatal("sub-subdomain of a subdomain row must not be allowed (canonical gate is exact)")
	}
	if evidenceScopeAllows(scopes, "example.com") {
		t.Fatal("parent of a subdomain row must not be allowed")
	}
}

func TestEvidenceScopeAllowsRootDomainIsTreeAndExactDependency(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "dependency", Domain: "idp.other.test"},
	}
	for _, h := range []string{"example.com", "deep.api.example.com", "idp.other.test"} {
		if !evidenceScopeAllows(scopes, h) {
			t.Errorf("%q should be allowed", h)
		}
	}
	if evidenceScopeAllows(scopes, "evil.idp.other.test") {
		t.Error("dependency row must be exact, not a wildcard suffix")
	}
}

func TestEvidenceScopeAllowsIgnoresAutoRows(t *testing.T) {
	scopes := []db.TaskScope{
		{Kind: "subdomain", Domain: "api.example.com", Source: "auto"},
		{Kind: "root_domain", Domain: "auto.test", Source: "auto"},
	}
	if evidenceScopeAllows(scopes, "api.example.com") {
		t.Fatal("auto-sourced subdomain row must not authorize (mirrors TaskAllowsHostAuthorized)")
	}
	if evidenceScopeAllows(scopes, "app.auto.test") {
		t.Fatal("auto-sourced root_domain row must not authorize")
	}
	// A declared (non-auto) row still authorizes.
	scopes = append(scopes, db.TaskScope{Kind: "subdomain", Domain: "api.example.com", Source: "operator"})
	if !evidenceScopeAllows(scopes, "api.example.com") {
		t.Fatal("operator-declared row should authorize the exact host")
	}
}

func TestCaptureCandidateTasksUsesCanonicalScopeSemantics(t *testing.T) {
	scopes := map[int64][]db.TaskScope{
		1: {{Kind: "subdomain", Domain: "api.example.com"}},
		2: {{Kind: "subdomain", Domain: "api.example.com", Source: "auto"}},
	}
	got := captureCandidateTasks(traffic.CapturedEndpoint{Host: "evil.api.example.com"}, scopes)
	if len(got) != 0 {
		t.Fatalf("sub-subdomain routed to tasks %v, want none (exact-host semantics)", got)
	}
	got = captureCandidateTasks(traffic.CapturedEndpoint{Host: "api.example.com"}, scopes)
	if len(got) != 1 || got[0] != 1 {
		t.Fatalf("exact host routed to tasks %v, want [1] only (auto row on task 2 ignored)", got)
	}
}
