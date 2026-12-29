package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra/db"
)

func TestThreatModelEntryValidation(t *testing.T) {
	ok := ThreatModelEntry{Section: "boundary", Key: "estate_peer_gate", Statement: "estate control plane requires X-Estate-Peer enrolment record", Status: "assumed"}
	if err := ok.normalized().Validate(); err != nil {
		t.Fatalf("valid threat model row rejected: %v", err)
	}
	bad := []ThreatModelEntry{
		{Key: "k", Statement: "s"},                                       // missing section
		{Section: "widget", Key: "k", Statement: "s"},                    // unknown section
		{Section: "actor", Statement: "s"},                               // missing key
		{Section: "actor", Key: "k"},                                     // missing statement
		{Section: "actor", Key: "k", Statement: "s", Status: "verified"}, // verified without evidence
	}
	for i, e := range bad {
		if err := e.normalized().Validate(); err == nil {
			t.Fatalf("bad row %d accepted: %+v", i, e)
		}
	}
	verified := ThreatModelEntry{Section: "flow", Key: "flow:supersedes", Statement: "upload supersedes retires another owner's cert", Status: "verified", Evidence: "fact 28037"}
	if err := verified.normalized().Validate(); err != nil {
		t.Fatalf("verified row with evidence rejected: %v", err)
	}
	if got := normalizeThreatModelSection("trust_boundary"); got != "boundary" {
		t.Fatalf("trust_boundary -> %q, want boundary", got)
	}
	if got := normalizeThreatModelStatus(""); got != "assumed" {
		t.Fatalf("default status = %q, want assumed", got)
	}
}

func TestAssumptionEntryValidation(t *testing.T) {
	// An assumed claim needs a falsifier.
	if err := (AssumptionEntry{Claim: "estate_peer_record_source", Status: "assumed"}).normalized().Validate(); err == nil {
		t.Fatal("assumed claim without falsifier accepted")
	}
	if err := (AssumptionEntry{Claim: "estate_peer_record_source", Status: "assumed", Falsifier: "a member-visible route returns an enrolment record"}).normalized().Validate(); err != nil {
		t.Fatalf("assumed claim with falsifier rejected: %v", err)
	}
	// A value-gated claim is needs_source with a provenance, not killed.
	if err := (AssumptionEntry{Claim: "release_credential_source", Status: "needs_source"}).normalized().Validate(); err == nil {
		t.Fatal("needs_source claim without provenance accepted")
	}
	ns := AssumptionEntry{Claim: "release_credential_source", Status: "needs_source", Provenance: "producer", ReopenOn: "release,credential"}
	if err := ns.normalized().Validate(); err != nil {
		t.Fatalf("needs_source claim with provenance rejected: %v", err)
	}
	// verified/refuted need evidence.
	for _, st := range []string{"verified", "refuted"} {
		if err := (AssumptionEntry{Claim: "c", Status: st}).normalized().Validate(); err == nil {
			t.Fatalf("%s claim without evidence accepted", st)
		}
	}
	if got := normalizeAssumptionStatus("needs-source"); got != "needs_source" {
		t.Fatalf("needs-source -> %q, want needs_source", got)
	}
	if got := normalizeAssumptionStatus("value_gated"); got != "needs_source" {
		t.Fatalf("value_gated -> %q, want needs_source", got)
	}
}

func TestParseThreatModelAndAssumptionNodes(t *testing.T) {
	tmPayload, _ := json.Marshal(map[string]any{
		"subtype": FactSubtypeThreatModel, "section": "flow", "key": "Flow:Supersedes",
		"statement": "upload supersedes retires another owner's cert", "evidence": "fact 28037", "status": "verified",
	})
	tm, ok := ParseThreatModelNode(&db.Node{Kind: db.KindFact, Payload: tmPayload})
	if !ok || tm.Key != "flow:supersedes" || tm.Section != "flow" || tm.Status != "verified" {
		t.Fatalf("threat model parse = %+v ok=%v", tm, ok)
	}
	if _, ok := ParseThreatModelNode(&db.Node{Kind: db.KindFact, Payload: []byte(`{"subtype":"threat_model","section":"bogus","key":"k","statement":"s"}`)}); ok {
		t.Fatal("bogus section parsed as a threat model row")
	}

	asPayload, _ := json.Marshal(map[string]any{
		"subtype": FactSubtypeAssumption, "claim": "Estate_Peer_Record_Source", "status": "needs_source",
		"provenance": "producer", "falsifier": "f", "evidence": "", "reopen_on": "handshake,enrolment",
	})
	a, ok := ParseAssumptionNode(&db.Node{Kind: db.KindFact, Payload: asPayload})
	if !ok || a.Claim != "estate_peer_record_source" || a.Status != "needs_source" || a.ReopenOn != "handshake,enrolment" {
		t.Fatalf("assumption parse = %+v ok=%v", a, ok)
	}
	if _, ok := ParseAssumptionNode(&db.Node{Kind: db.KindFact, Payload: []byte(`{"subtype":"flag_gap","gap":"x"}`)}); ok {
		t.Fatal("non-assumption fact parsed as an assumption")
	}
}

func TestNormalizeIntentKind(t *testing.T) {
	cases := map[string]string{"": "", "recon": "recon", "discovery": "recon", "matrix": "matrix", "sweep": "matrix", "exploit": "exploit", "follow-up": "followup", "followup": "followup", "browser": "browser", "walk": "browser", "browser-explore": "browser"}
	for in, want := range cases {
		got, err := normalizeIntentKind(in)
		if err != nil || got != want {
			t.Fatalf("normalizeIntentKind(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := normalizeIntentKind("fuzz"); err == nil {
		t.Fatal("unknown kind accepted")
	}
}

// A needs_source hypothesis is value-gated, not disproven: it must not block
// variants of itself the way a refuted/blocked hypothesis does.
func TestNeedsSourceHypothesisDoesNotBlockVariants(t *testing.T) {
	route := int64(10)
	hyps := []db.Hypothesis{
		{ID: 1, VulnClass: "auth-bypass", RouteID: &route, State: "blocked", TerminalCause: "needs_source", CloseReason: "needs the estate enrolment record"},
		{ID: 2, VulnClass: "idor", RouteID: &route, State: "refuted", TerminalCause: "clean_negative", CloseReason: "ownership enforced"},
	}
	if m := matchClosedHypothesis(hyps, 1, 0, 0, "auth-bypass"); m != nil {
		t.Fatalf("needs_source hypothesis #1 must not block variants, matched #%d", m.ID)
	}
	if m := matchClosedHypothesis(hyps, 0, route, 0, "auth-bypass"); m != nil {
		t.Fatalf("needs_source hypothesis #1 must not block coordinate variants, matched #%d", m.ID)
	}
	if m := matchClosedHypothesis(hyps, 0, route, 0, "idor"); m == nil || m.ID != 2 {
		t.Fatalf("refuted hypothesis #2 must still block variants, got %v", m)
	}
}

func TestThreatModelCompactSummary(t *testing.T) {
	e := ThreatModelEntry{Section: "trigger", Key: "trigger:supersede_other_owner", Statement: "superseding another owner's record returns a proof token", Status: "verified", Evidence: "fact 28039"}.normalized()
	c := e.Compact()
	if !strings.Contains(c, "trigger/trigger:supersede_other_owner") || !strings.Contains(c, "[verified]") || !strings.Contains(c, "evidence:") {
		t.Fatalf("compact summary = %q", c)
	}
}
