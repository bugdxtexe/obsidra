package db

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// DB-12/13: TemplatePath restrictions — dictionary slugs and date segments are
// NOT collapsed; high-entropy and short mixed-case IDs are; path is lowercased
// for canonical comparison.
func TestTemplatePathPass2(t *testing.T) {
	cases := []struct{ in, want string }{
		// date triples stay literal (distinct dated routes must not merge)
		{"/reports/2026/01/15/summary", "/reports/2026/01/15/summary"},
		{"/archive/2026-01-15/report", "/archive/2026-01-15/report"},
		// long dictionary slug stays literal
		{"/docs/password-reset-for-enterprise-accounts", "/docs/password-reset-for-enterprise-accounts"},
		// short mixed-case+digit IDs (10-23) broaden-collapse
		{"/api/users/Ab12Cd34Ef56", "/api/users/{id}"},
		{"/api/items/xK9mQ2vLp8R", "/api/items/{id}"},
		// high-entropy long token still collapses
		{"/t/xK9mQ2vLp8RtYwZ3sD7fGhJkLmN4", "/t/{token}"},
		// existing behaviours preserved
		{"/user/123", "/user/{id}"},
		{"/v1/work-orders/export_summary", "/v1/work-orders/export_summary"},
		{"/v1/me/api-credentials", "/v1/me/api-credentials"},
		// canonical compare is case-insensitive: path lowercased
		{"/API/Users/123/Profile", "/api/users/{id}/profile"},
	}
	for _, tc := range cases {
		if got := TemplatePath(tc.in); got != tc.want {
			t.Errorf("TemplatePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// DB-14: ILIKE pattern escaping helper.
func TestEscapeLikePattern(t *testing.T) {
	cases := map[string]string{
		"plain":     "plain",
		"100%":      `100\%`,
		"a_b":       `a\_b`,
		`a\b`:       `a\\b`,
		"50%_off\\": `50\%\_off\\`,
	}
	for in, want := range cases {
		if got := escapeLikePattern(in); got != want {
			t.Errorf("escapeLikePattern(%q) = %q, want %q", in, got, want)
		}
	}
}

// DB-7: dbname validation.
func TestValidateDBNamePass2(t *testing.T) {
	for _, ok := range []string{"obsidra", "_test1", "App_DB2"} {
		if err := validateDBName(ok); err != nil {
			t.Errorf("validateDBName(%q) = %v, want ok", ok, err)
		}
	}
	for _, bad := range []string{"", "1abc", "a-b", "a;b DROP DATABASE x", `a"b`, "a b", "a.b", "obsidra-test"} {
		if err := validateDBName(bad); err == nil {
			t.Errorf("validateDBName(%q) = nil, want error", bad)
		}
	}
}

// DB-5: SetFindingSeverity validates before touching the DB.
func TestSetFindingSeverityValidates(t *testing.T) {
	d := &DB{}
	if _, err := d.SetFindingSeverity(1, "bogus-severity"); err == nil {
		t.Fatal("SetFindingSeverity(bogus) succeeded, want validation error")
	}
	if _, err := d.SetFindingSeverity(1, "CRITICAL"); err == nil {
		t.Fatal("SetFindingSeverity(CRITICAL) succeeded, want validation error (canonical lowercase set)")
	}
}

// DB-21: escalation self-parent is rejected before any DB access.
func TestUpsertEscalationRejectsSelfParent(t *testing.T) {
	d := &DB{}
	err := d.UpsertFindingEscalation(&FindingEscalation{FindingID: 7, Status: EscalationCandidateStatus, ParentFinding: 7})
	if err == nil {
		t.Fatal("self-parent escalation accepted, want error")
	}
}

// DB-21: transition guard table shape.
func TestEscalationTransitionGuard(t *testing.T) {
	allowed := [][2]string{
		{EscalationNotEvaluated, EscalationCandidateStatus},
		{EscalationNotEvaluated, EscalationNotEscalatable},
		{EscalationCandidateStatus, EscalationRunning},
		{EscalationCandidateStatus, EscalationNeedsEvidence},
		{EscalationRunning, EscalationEscalated},
		{EscalationRunning, EscalationNeedsEvidence},
		{EscalationNeedsEvidence, EscalationCandidateStatus},
		{EscalationNotEscalatable, EscalationCandidateStatus}, // reopen-for-capability path
	}
	for _, tr := range allowed {
		if !escalationTransitionAllowed(tr[0], tr[1]) {
			t.Errorf("transition %s -> %s should be allowed", tr[0], tr[1])
		}
	}
	forbidden := [][2]string{
		{EscalationEscalated, EscalationCandidateStatus},
		{EscalationEscalated, EscalationRunning},
		{EscalationNotEvaluated, EscalationEscalated},
		{EscalationNotEscalatable, EscalationEscalated},
		{"bogus", EscalationCandidateStatus},
	}
	for _, tr := range forbidden {
		if escalationTransitionAllowed(tr[0], tr[1]) {
			t.Errorf("transition %s -> %s should be forbidden", tr[0], tr[1])
		}
	}
}

// DB-3: recon lease fencing predicate (pure).
func TestReconLeaseValidPredicate(t *testing.T) {
	now := time.Now()
	if !reconLeaseValid("owner-a", "owner-a", now.Add(time.Minute), now) {
		t.Error("matching owner with live lease should be valid")
	}
	if reconLeaseValid("owner-a", "owner-b", now.Add(time.Minute), now) {
		t.Error("different owner must be invalid")
	}
	if reconLeaseValid("owner-a", "owner-a", now.Add(-time.Minute), now) {
		t.Error("expired lease must be invalid")
	}
	if reconLeaseValid("owner-a", "", now.Add(time.Minute), now) {
		t.Error("unclaimed run must not validate for a fenced commit")
	}
}

// DB-23: openJSON errors on sealed-corrupt values instead of returning them raw.
func TestOpenJSONSealedCorruptErrors(t *testing.T) {
	d := &DB{}
	d.SetMasterKey(make([]byte, 32))
	corrupt := json.RawMessage(`"enc:v1:not-valid-base64!!!"`)
	if _, err := d.openJSON(corrupt); err == nil {
		t.Fatal("openJSON(sealed-corrupt) succeeded, want error")
	}
	// valid sealed round-trip still works
	sealed, err := d.sealJSON(json.RawMessage(`{"token":"abc"}`))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := d.openJSON(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if string(opened) != `{"token":"abc"}` {
		t.Fatalf("openJSON round-trip = %s", opened)
	}
	// plaintext object passes through unchanged (legacy rows)
	plain := json.RawMessage(`{"token":"abc"}`)
	d2 := &DB{} // no master key
	got, err := d2.openJSON(plain)
	if err != nil || string(got) != string(plain) {
		t.Fatalf("plaintext passthrough = %s, %v", got, err)
	}
}

// DB-11: ingest drop reasons — nil DB / invalid task reports the reason, and
// the new result API is distinct from the legacy signature.
func TestIngestDropReasonInvalidTask(t *testing.T) {
	var d *DB
	id, reason, err := d.IngestCanonicalEndpointWithAuthResult(nil, 0, nil, "https://api.example.com/x", "GET", "test", nil, "unknown")
	if err != nil {
		t.Fatalf("err = %v, want nil (drop is not an error)", err)
	}
	if id != 0 || reason != IngestDropInvalidTask {
		t.Fatalf("got id=%d reason=%q, want 0/%q", id, reason, IngestDropInvalidTask)
	}
	// legacy wrapper keeps (0, nil) behaviour
	id2, err2 := d.IngestCanonicalEndpointWithAuth(nil, 0, nil, "https://api.example.com/x", "GET", "test", nil, "unknown")
	if id2 != 0 || err2 != nil {
		t.Fatalf("legacy wrapper = %d, %v, want 0, nil", id2, err2)
	}
}

// DB-4: MCP env per-value sealing helpers round-trip and stay backward
// compatible with plaintext legacy values.
func TestMCPEnvSealRoundTripPass2(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	d := &DB{}
	d.SetMasterKey(key)
	plain := []byte(`{"API_KEY":"s3cr3t","PLAIN":"hello","EMPTY":""}`)
	sealed, err := d.sealMCPEnvJSON(plain)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "s3cr3t") {
		t.Fatalf("sealed env still contains plaintext secret: %s", sealed)
	}
	opened, err := d.openMCPEnvJSON(sealed)
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]string
	if err := json.Unmarshal(opened, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(plain, &want); err != nil {
		t.Fatal(err)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("env[%s] = %q, want %q", k, got[k], v)
		}
	}
	// legacy plaintext env opens unchanged even without a master key
	if opened2, err := (&DB{}).openMCPEnvJSON(plain); err != nil || string(opened2) != string(plain) {
		t.Fatalf("legacy plaintext env changed: %s, %v", opened2, err)
	}
	if strings.Contains(string(sealed), `"PLAIN":"hello"`) {
		// non-secret-looking values may stay plaintext OR be sealed; either is
		// acceptable, but the secret value must not survive (checked above).
		t.Log("note: non-secret env value sealed too (acceptable)")
	}
}

// Schema v47 contract (PG-free): the integrity constraints and indexes this
// pass adds are present in schema.sql, and schemaVersion is bumped.
func TestSchemaV47Contract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (48 verification CHECK '' allowance + 49 scheduler_events + 50 scheduler claim lease + 51 kb_entries + 52 legislation_proposals + 53 llmpolicy + 54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	mustContain := []string{
		"uq_audit_chain_prev_hash",
		"ck_findings_status",
		"ck_findings_severity",
		"ck_findings_verification",
		"ck_findings_poe",
		"ck_findings_duplicate_not_self",
		"fk_findings_duplicate_of",
		"uq_task_scope_exclusion_task_domain",
		"ck_task_scope_payload",
		"ck_coverage_ledger_history_outcome",
		"fk_goal_proofs_goal_node",
		"fk_goal_proofs_evidence_node",
		"fk_goal_proofs_exploration",
		"fk_oob_hits_task",
		"fk_cold_reviews_duplicate_of",
		"ck_cold_reviews_verdict",
		"ck_finding_escalations_parent_not_self",
		"pg_trgm",
	}
	for _, s := range mustContain {
		if !strings.Contains(schemaSQL, s) {
			t.Errorf("schema.sql missing %q", s)
		}
	}
}
