package server

import (
	"strings"
	"testing"

	"obsidra/agent"
)

// Existing installs keep their seeded agent prompt rows (SeedPromptIfEmpty is
// first-insert only), so the Phase-0 prompt changes only reach the live panel
// through the one-shot upgrade paths: triager baseline/poe wording,
// worker exhaustive-chain wording, and mainagent default-to-action.
func TestPromptUpgradesRefreshOldSeededPrompts(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReporterAgent()
	s.seedTriagerAgent()

	// Triager: an old prompt that has every prior upgrade marker but still
	// carries poe_level=<3 or 4> and lacks the baseline requirement.
	tri, err := f.pg.GetAgentByKey("triager")
	if err != nil || tri == nil {
		t.Fatalf("triager agent: %v", err)
	}
	oldTri := "You are the triage reviewer. escalation_hypothesis confirm_finding_escalation folded_finding_ids cargo-cult-validation. " +
		"Before accepted, call update_finding_report(..., poe_level=<3 or 4>)."
	if _, err := f.pg.SavePrompt(tri.ID, oldTri, "legacy triager", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='triager_baseline_requirement_v1'`); err != nil {
		t.Fatal(err)
	}
	s.seedTriagerAgent()
	curTri, err := f.pg.CurrentPrompt(tri.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(curTri, "Proof binding plus baseline binding") {
		t.Fatalf("triager prompt was not upgraded with the baseline requirement: %q", curTri[:min(200, len(curTri))])
	}
	if strings.Contains(curTri, "poe_level=<3 or 4>") {
		t.Fatal("triager prompt still instructs the deprecated poe_level")
	}

	// Worker: old prompt with bb-mindsets / stop-after-one wording is refreshed.
	w, err := f.pg.GetAgentByKey("worker")
	if err != nil || w == nil {
		t.Fatalf("worker agent: %v", err)
	}
	if _, err := f.pg.SavePrompt(w.ID, "old worker: (bb-mindsets) do only this one intent, then stop and return.", "legacy worker", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='worker_prompt_exhaustive_chain_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedWorkerPrompt()
	curWorker, err := f.pg.CurrentPrompt(w.ID)
	if err != nil {
		t.Fatal(err)
	}
	if curWorker != agent.BuiltinPromptSeeds()["worker"] {
		t.Fatal("worker prompt was not upgraded to the exhaustive-chain default")
	}

	// Mainagent: old "ask whether to register a goal" wording is refreshed.
	ma, err := f.pg.GetAgentByKey("mainagent")
	if err != nil || ma == nil {
		t.Fatalf("mainagent: %v", err)
	}
	if _, err := f.pg.SavePrompt(ma.ID, "old mainagent: ask whether to register it as a formal goal.", "legacy mainagent", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mainagent_prompt_default_to_action_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedMainAgentPrompt()
	curMain, err := f.pg.CurrentPrompt(ma.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(curMain, "act by default") {
		t.Fatalf("mainagent prompt was not upgraded to default-to-action: %q", curMain[:min(200, len(curMain))])
	}
}
