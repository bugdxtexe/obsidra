package db

import (
	"strings"
	"testing"
)

// Schema v52 contract (PG-free): the legislation_proposals table and the
// pending-title partial unique index are present in schema.sql, and
// schemaVersion was bumped 51 -> 52 (later bumped to 53 by the llmpolicy port, then to 54 by the unclaim_token port).
func TestSchemaV52LegislationContract(t *testing.T) {
	if schemaVersion != 69 {
		t.Fatalf("schemaVersion = %d, want 69 (51 kb_entries + 52 legislation_proposals + 53 llmpolicy + 54 unclaim_token + 55 dreamer memory + 56 chat bridges + 57 dreamer enabled-by-default + 58 dreamer lease gates + 59 working_controls + hint TTL + 60 evidence_hint_node_id + task_guard_policy + 61 rsi evolution registry + 62 shared operator audit + 63 benchmark evidence + 64 shadow evaluation/rollback + 65 memory lifecycle + 66 experiments/budgets + 67 lesson/skill feedback + 68 hardening + 69 ops)", schemaVersion)
	}
	for _, s := range []string{
		"CREATE TABLE IF NOT EXISTS legislation_proposals",
		"applied_kb_id",
		"basis",
		"uq_legislation_pending_title",
		"WHERE status = 'pending'",
	} {
		if !strings.Contains(schemaSQL, s) {
			t.Errorf("schema.sql missing %q", s)
		}
	}
}

func TestValidateLegislationProposalKindAndTitle(t *testing.T) {
	p := LegislationProposal{Title: "Avoid x: repeated dead ends", Description: "d", Detail: "body"}
	if err := validateLegislationProposal(p); err != nil {
		t.Fatalf("valid proposal rejected: %v", err)
	}
	p.Kind = "kb"
	if err := validateLegislationProposal(p); err != nil {
		t.Fatalf("kind=kb rejected: %v", err)
	}
	p.Kind = "prompt"
	if err := validateLegislationProposal(p); err == nil {
		t.Fatal("kind=prompt accepted, want rejection (only kb in this pass)")
	}
	p.Kind = "kb"
	p.Title = "   "
	if err := validateLegislationProposal(p); err == nil {
		t.Fatal("blank title accepted, want rejection")
	}
	p.Title = strings.Repeat("a", 201)
	if err := validateLegislationProposal(p); err == nil {
		t.Fatal("201-char title accepted, want rejection (kb title cap)")
	}
}

func TestValidateLegislationProposalTagsAndCommands(t *testing.T) {
	p := LegislationProposal{Title: "t", Tags: []string{"legislation", "sqli"}}
	if err := validateLegislationProposal(p); err != nil {
		t.Fatalf("valid tags rejected: %v", err)
	}
	p.Tags = []string{"Bad Tag"}
	if err := validateLegislationProposal(p); err == nil {
		t.Fatal("invalid tag accepted, want rejection")
	}
	p.Tags = nil
	p.Commands = make([]string, 21)
	if err := validateLegislationProposal(p); err == nil {
		t.Fatal("21 commands accepted, want rejection")
	}
}

// The generator's titles must stay within the KB title cap and its tags must
// pass KB tag validation, because apply creates a KB entry verbatim.
func TestLegislationProposalPassesKBValidationShape(t *testing.T) {
	p := LegislationProposal{
		Title:       "Avoid ssrf/oob: repeated dead ends",
		Description: "ssrf/oob failed 3 of 3 attempts across hosts.",
		Detail:      "Treated as a dead end by default.",
		Tags:        []string{"legislation", "ssrf", "oob"},
	}
	if err := validateLegislationProposal(p); err != nil {
		t.Fatalf("generator-shaped proposal rejected: %v", err)
	}
	if err := validateKBEntry(KBEntry{Title: p.Title, Description: p.Description, Detail: p.Detail, Commands: p.Commands, Tags: p.Tags}); err != nil {
		t.Fatalf("proposal would fail KB validation on apply: %v", err)
	}
}
