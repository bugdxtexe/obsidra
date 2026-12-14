package server

import (
	"strings"
	"testing"

	"obsidra/agent"
	"obsidra/db"
)

func TestDreamerModeFlag(t *testing.T) {
	for _, tc := range []struct{ env, want string }{
		{"", "on"}, // default on (operator directive 2026-12-13)
		{"off", "off"},
		{"shadow", "shadow"},
		{"SHADOW", "shadow"},
		{" on ", "on"},
		{"ON", "on"},
		{"inject", "on"}, // unknown spellings fall back to the on default
		{"banana", "on"}, // ditto
		{"OFF", "off"},   // explicit off (any case) still disables
	} {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("OBSIDRA_DREAMER", tc.env)
			if got := dreamerMode(); got != tc.want {
				t.Fatalf("OBSIDRA_DREAMER=%q: got %q, want %q", tc.env, got, tc.want)
			}
		})
	}
}

func TestDreamerBlindspotWritebackAndDedupe(t *testing.T) {
	wb := dreamerWriteback(agent.DreamerProposal{Kind: "blindspot", Text: "Upload endpoint never tested."})
	if wb.Kind != db.KindIntent || wb.Payload["dreamer_kind"] != "blindspot" || wb.Payload["summary"] != "Upload endpoint never tested." {
		t.Fatalf("blindspot writeback = %+v", wb)
	}
	adv := dreamerWriteback(agent.DreamerProposal{Kind: "advice", Text: "note"})
	if _, marked := adv.Payload["dreamer_kind"]; marked {
		t.Fatalf("advice must not carry blindspot marker: %+v", adv.Payload)
	}
	props := []agent.DreamerProposal{
		{Kind: "blindspot", Text: "Upload endpoint never tested."},
		{Kind: "blindspot", Text: "  upload ENDPOINT never   tested. "},
		{Kind: "blindspot", Text: "Export path never reviewed."},
		{Kind: "advice", Text: "keep me"},
	}
	existing := map[string]bool{normalizeIntentText("Export path never reviewed."): true}
	got := dedupeBlindspots(props, existing)
	if len(got) != 2 || got[0].Kind != "blindspot" || got[1].Kind != "advice" {
		t.Fatalf("dedupe = %+v", got)
	}
}

func TestDreamerMetaProposalsAreFiltered(t *testing.T) {
	props := []agent.DreamerProposal{
		{Kind: "advice", Text: "Several supplied records are visibly truncated—including constraint text, proof requirements, and the goal summary—so the full authorization boundary is unclear."},
		{Kind: "advice", Text: "The records describe the target and required flag format but do not yet contain any target observation, HTTP evidence, or flag-recovery status."},
		{Kind: "blindspot", Text: "[tooling] Scope-record population for this task stalled: the asset query using a dsl field returned an empty asset list, while the inventory reports linked assets=7."},
		{Kind: "blindspot", Text: "[evidence] Fact 23375 records a verified attacker code_execution capability, but no supplied observation describes a code-execution path."},
		{Kind: "advice", Text: "Review the records and check for duplicates before updating the notes."},
		// Kept: target-specific blindspot and target-evidence advice.
		{Kind: "blindspot", Text: "[prioritization] The seeded partner settlement payout was observed, but the finance-only mark_review export action was never tested with the payout reference while lower-value v2 routes were probed."},
		{Kind: "advice", Text: "Finding 271 reports JWT algorithm confusion but carries no second-account replay proving cross-tenant reach."},
	}
	got := filterDreamerMetaProposals(props, nil)
	if len(got) != 2 {
		t.Fatalf("filtered proposals = %d, want 2: %+v", len(got), got)
	}
	for _, p := range got {
		if strings.Contains(p.Text, "truncated") || strings.Contains(p.Text, "asset query") || strings.Contains(p.Text, "Review the records") {
			t.Fatalf("meta proposal survived: %+v", p)
		}
	}
	if !strings.Contains(got[0].Text, "mark_review") || !strings.Contains(got[1].Text, "second-account replay") {
		t.Fatalf("valid target proposals lost: %+v", got)
	}
}

func TestDreamerSourceAwareFilterDropsBookkeepingCitations(t *testing.T) {
	sources := []agent.DreamerSource{
		{TaskID: 7, Kind: "activity", ID: 1, Origin: "planner", Text: "planned next rounds"},
		{TaskID: 7, Kind: "fact", ID: 2, Origin: "fact", Text: "capability held: attacker code_execution target [verified]"},
		{TaskID: 7, Kind: "fact", ID: 3, Origin: "work#1", Text: "GET /api/partner/v1/statement/2025-09?list_ref=... returned 200 payout BBCTF{x}"},
	}
	props := []agent.DreamerProposal{
		{Kind: "candidate_fact", Text: "The target version stub exposes 3.12.4.", Evidence: []agent.DreamerCitation{{Kind: "activity", ID: 1, Quote: "planned next rounds"}}},
		{Kind: "relation", Text: "The execution capability supersedes the earlier note.", Relation: "supersedes", FromFactID: 2, ToFactID: 3, Evidence: []agent.DreamerCitation{{Kind: "fact", ID: 2, Quote: "capability held"}, {Kind: "fact", ID: 3, Quote: "statement/2025-09"}}},
		{Kind: "relation", Text: "The payout fact supports the statement fact.", Relation: "supports", FromFactID: 3, ToFactID: 2, Evidence: []agent.DreamerCitation{{Kind: "fact", ID: 3, Quote: "statement/2025-09"}}},
	}
	got := filterDreamerMetaProposals(props, sources)
	if len(got) != 1 {
		t.Fatalf("source-aware filter kept %d proposals, want 1: %+v", len(got), got)
	}
	if got[0].Kind != "relation" || got[0].Text != props[2].Text {
		t.Fatalf("wrong proposal kept: %+v", got[0])
	}
}
