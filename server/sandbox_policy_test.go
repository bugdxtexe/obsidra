package server

import (
	"slices"
	"testing"

	"obsidra/db"
	"obsidra/sandbox"
)

func companyID(id int64) *int64 { return &id }

func TestBuildSandboxPolicyScopeToAllowlist(t *testing.T) {
	domains, cidrs, deny, ignored, err := buildSandboxPolicy(sandboxPolicyInputs{
		Scope: []db.TaskScope{
			{Kind: "root_domain", Domain: "Example.COM"},
			{Kind: "subdomain", Domain: "*.api.example.com"},
			{Kind: "dependency", Value: "cdn.vendor.net"},
			{Kind: "ip", Net: "203.0.113.9"},
			{Kind: "cidr", Net: "198.51.100.0/24"},
			{Kind: "company", CompanyID: companyID(7)},
			{Kind: "keyword", Value: "example"},
		},
		CompanyRules: []db.ScopeRule{
			{Kind: "domain", Domain: "corp.example.org"},
			{Kind: "cidr", Net: "192.0.2.0/25"},
			{Kind: "icp", Value: "ignored"},
		},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if ignored != 0 {
		t.Fatalf("ignored = %d, want 0", ignored)
	}
	for _, want := range []string{"example.com", "api.example.com", "cdn.vendor.net", "corp.example.org"} {
		if !slices.Contains(domains, want) {
			t.Errorf("domains %v missing %q", domains, want)
		}
	}
	if len(domains) != 4 {
		t.Errorf("domains = %v, want exactly 4", domains)
	}
	for _, want := range []string{"203.0.113.9/32", "198.51.100.0/24", "192.0.2.0/25"} {
		if !slices.Contains(cidrs, want) {
			t.Errorf("cidrs %v missing %q", cidrs, want)
		}
	}
	if len(deny) != 0 {
		t.Errorf("deny = %v, want none", deny)
	}
}

func TestBuildSandboxPolicyExclusionsAndBlocksNarrow(t *testing.T) {
	domains, _, deny, ignored, err := buildSandboxPolicy(sandboxPolicyInputs{
		Scope: []db.TaskScope{
			{Kind: "root_domain", Domain: "example.com"},
		},
		Exclusions: []string{"status.example.com"},
		TaskAllow: []db.AssetInterceptRule{
			{Enabled: true, Kind: "domain_suffix", Pattern: "extra.example.net"},
			{Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.5"},
			{Enabled: false, Kind: "exact_domain", Pattern: "disabled.example.net"},
		},
		TaskBlock: []db.AssetInterceptRule{
			{Enabled: true, Kind: "exact_domain", Pattern: "blocked.example.com"},
			{Enabled: true, Kind: "exact_url", Pattern: "https://x.example.com/a"}, // no L3/L4 equivalent
			{Enabled: false, Kind: "cidr", Pattern: "10.0.0.0/8"},
		},
		GlobalBlock: []db.AssetInterceptRule{
			{Enabled: true, Kind: "cidr", Pattern: "203.0.113.0/24"},
			{Enabled: true, Kind: "fuzzy_domain", Pattern: "evil.example"},
		},
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !slices.Contains(domains, "extra.example.net") {
		t.Errorf("allow domains missing task allow rule: %v", domains)
	}
	if slices.Contains(domains, "disabled.example.net") {
		t.Errorf("disabled allow rule leaked into policy: %v", domains)
	}
	if ignored != 1 {
		t.Errorf("ignored = %d, want 1 (exact_url)", ignored)
	}
	want := []sandbox.DenyRule{
		{Kind: "cidr", Pattern: "203.0.113.0/24"},
		{Kind: "domain_suffix", Pattern: "status.example.com"},
		{Kind: "exact_domain", Pattern: "blocked.example.com"},
		{Kind: "fuzzy_domain", Pattern: "evil.example"},
	}
	if len(deny) != len(want) {
		t.Fatalf("deny = %v, want %v", deny, want)
	}
	for i := range want {
		if deny[i] != want[i] {
			t.Errorf("deny[%d] = %+v, want %+v (sorted)", i, deny[i], want[i])
		}
	}
}

func TestBuildSandboxPolicyInvalidEntryFailsClosed(t *testing.T) {
	domains, cidrs, deny, _, err := buildSandboxPolicy(sandboxPolicyInputs{
		Scope: []db.TaskScope{
			{Kind: "root_domain", Domain: "example.com"},
			{Kind: "cidr", Net: "not-a-cidr"},
		},
	})
	if err == nil {
		t.Fatal("want error for invalid CIDR")
	}
	if domains != nil || cidrs != nil || deny != nil {
		t.Fatalf("partial grants returned on error: %v %v %v", domains, cidrs, deny)
	}
}

func TestCanonScopeCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":     "203.0.113.9/32",
		"198.51.100.7/24": "198.51.100.0/24",
		"2001:db8::1":     "2001:db8::1/128",
		"2001:db8::/32":   "2001:db8::/32",
	} {
		got, err := canonScopeCIDR(in)
		if err != nil || got != want {
			t.Errorf("canonScopeCIDR(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := canonScopeCIDR("999.1.1.1"); err == nil {
		t.Error("want error for invalid IP")
	}
}

// Seeded targets live in linked assets, not task_scope: with no scope rows
// the asset-derived hosts must still grant egress to the seed target.
func TestBuildSandboxPolicyAssetHostsGrantSeedTarget(t *testing.T) {
	domains, cidrs, _, _, err := buildSandboxPolicy(sandboxPolicyInputs{
		AssetDomains: []string{"example.com"},
		AssetCIDRs:   []string{"93.184.215.14"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) != 1 || domains[0] != "example.com" {
		t.Fatalf("domains = %v", domains)
	}
	if len(cidrs) != 1 || cidrs[0] != "93.184.215.14/32" {
		t.Fatalf("cidrs = %v", cidrs)
	}
}
