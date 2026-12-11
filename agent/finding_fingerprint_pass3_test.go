package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

// AG-4 (pass-3): when a finding carries traffic_refs, the endpoint key must
// follow the PROOF-role traffic URL (resolved via the ToolSet seam), not the
// last URL quoted in the prose. Refs arrive in reproduction order
// (baseline first, proof second); the prose below deliberately ends with a
// different URL (a trailing supporting/home link) so the legacy
// last-URL heuristic picks the WRONG endpoint — the collision this seam
// exists to prevent.
func TestProofRoleTrafficURLSelectsProofEndpoint(t *testing.T) {
	resolver := func(id string) (string, bool) {
		switch id {
		case "tx-baseline":
			return "https://app.example.test/login", true
		case "tx-proof":
			return "https://app.example.test/api/v1/invoices/77?expand=1", true
		}
		return "", false
	}
	ts := NewToolSet(nil, "worker")
	ts.SetTrafficURLResolver(resolver)

	cand := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "Proof GET https://app.example.test/api/v1/invoices/77?expand=1 returned another tenant's invoice. See also https://app.example.test/public/home for context",
		AssetIDs: []int64{10},
	}
	refs := []db.TrafficRef{
		{TrafficID: "tx-baseline", Role: "baseline"},
		{TrafficID: "tx-proof", Role: "proof"},
	}

	proofComp, ok := ts.fingerprintComponentsWithTraffic(cand, refs)
	if !ok {
		t.Fatal("candidate with proof ref must decompose")
	}
	// Heuristic (no refs): last URL in prose is /public/home.
	heurComp, ok := fingerprintComponents(cand)
	if !ok {
		t.Fatal("heuristic candidate must decompose")
	}
	if heurComp.endpoint == proofComp.endpoint {
		t.Fatalf("proof-role selection must differ from last-URL heuristic here, both %q", proofComp.endpoint)
	}
	if !strings.Contains(proofComp.endpoint, "/api/v1/invoices/{id}") {
		t.Fatalf("proof endpoint must key the proof URL path (numeric-templated), got %q", proofComp.endpoint)
	}

	// Stored-style record: prose heuristic whose last URL IS the proof
	// endpoint. The proof-resolved candidate must be compatible with it
	// (same bug), while the heuristic candidate must not (the old miss).
	stored := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "GET https://app.example.test/api/v1/invoices/9999?expand=1 returned another tenant's invoice",
		AssetIDs: []int64{10},
	}
	storedComp, ok := fingerprintComponents(stored)
	if !ok {
		t.Fatal("stored record must decompose")
	}
	if !proofComp.compatible(storedComp) {
		t.Fatalf("proof-resolved candidate must match the stored proof finding: cand=%q stored=%q", proofComp.endpoint, storedComp.endpoint)
	}
	if heurComp.compatible(storedComp) {
		t.Fatal("heuristic candidate keying /public/home must NOT match the stored invoice finding (pre-seam collision/miss)")
	}
}

// AG-4 (pass-3): nil resolver, unresolved proof id, and a proof URL with no
// usable path all fall back to the unchanged last-URL heuristic.
func TestProofRoleTrafficURLFallbacks(t *testing.T) {
	cand := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "Baseline GET https://app.example.test/login returned 200. Proof GET https://app.example.test/api/v1/invoices/77 returned another tenant's invoice",
		AssetIDs: []int64{10},
	}
	refs := []db.TrafficRef{
		{TrafficID: "tx-baseline", Role: "baseline"},
		{TrafficID: "tx-proof", Role: "proof"},
	}
	heur, ok := fingerprintComponents(cand)
	if !ok {
		t.Fatal("heuristic candidate must decompose")
	}

	cases := map[string]func(string) (string, bool){
		"nil resolver":      nil,
		"unresolved proof":  func(string) (string, bool) { return "", false },
		"proof root URL":    func(string) (string, bool) { return "https://app.example.test/", true },
		"proof only base":   func(id string) (string, bool) { return "", id == "tx-baseline" && false },
		"no proof role ref": nil, // handled below with baseline-only refs
	}
	for name, resolver := range cases {
		ts := NewToolSet(nil, "worker")
		ts.SetTrafficURLResolver(resolver) // nil-safe: must not panic
		useRefs := refs
		if name == "no proof role ref" {
			useRefs = []db.TrafficRef{{TrafficID: "tx-baseline", Role: "baseline"}}
			ts.SetTrafficURLResolver(func(id string) (string, bool) {
				return "https://app.example.test/login", id == "tx-baseline"
			})
		}
		got, ok := ts.fingerprintComponentsWithTraffic(cand, useRefs)
		if !ok {
			t.Fatalf("%s: must decompose via heuristic", name)
		}
		if got.endpoint != heur.endpoint {
			t.Fatalf("%s: endpoint must fall back to heuristic %q, got %q", name, heur.endpoint, got.endpoint)
		}
	}
}

// AG-4 (pass-3): SetTrafficURLResolver is nil-safe on a nil *ToolSet and a
// nil resolver leaves heuristic behavior intact (server may not wire it).
func TestSetTrafficURLResolverNilSafe(t *testing.T) {
	var nilTS *ToolSet
	nilTS.SetTrafficURLResolver(func(string) (string, bool) { return "https://x.test/a", true }) // must not panic

	ts := NewToolSet(nil, "worker")
	ts.SetTrafficURLResolver(nil)
	cand := db.RecordFindingInput{
		VulnClass: "idor", Name: "IDOR on invoice",
		Summary:  "GET https://app.example.test/api/v1/invoices/77 returned another tenant's invoice",
		AssetIDs: []int64{10},
	}
	got, ok := ts.fingerprintComponentsWithTraffic(cand, []db.TrafficRef{{TrafficID: "tx-proof", Role: "proof"}})
	heur, _ := fingerprintComponents(cand)
	if !ok || got.endpoint != heur.endpoint {
		t.Fatalf("nil resolver must keep heuristic endpoint %q, got %+v ok=%v", heur.endpoint, got, ok)
	}
}
