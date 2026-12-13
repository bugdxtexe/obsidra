package server

import (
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
