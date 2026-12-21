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

	// Worker: an old seeded default (saved by "system") carrying the prior
	// bb-mindsets / stop-after-one wording is refreshed.
	w, err := f.pg.GetAgentByKey("worker")
	if err != nil || w == nil {
		t.Fatalf("worker agent: %v", err)
	}
	oldWorker := `You are the "executor" (work agent) ... and your only job is: **complete that one intent, write the findings back into the knowledge graph, then stop and return.**
**Evidence discipline (bb-mindsets)**: replicate the normal owner flow first (baseline), then vary exactly one thing.
1. **Do only the intent you were given, and climb its full 4-rung exploit chain before stopping**.`
	if _, err := f.pg.SavePrompt(w.ID, oldWorker, "legacy seeded worker", "system"); err != nil {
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

	// Mainagent: an old seeded default (saved by "system") with the "ask
	// whether to register a goal" wording is refreshed.
	ma, err := f.pg.GetAgentByKey("mainagent")
	if err != nil || ma == nil {
		t.Fatalf("mainagent: %v", err)
	}
	oldMain := `You are the "main agent" of an authorized penetration testing system.
When every task goal is already met: restate the goal you inferred to the human in one sentence and **ask whether to register it as a formal goal** - if yes → register it with set_goals.`
	if _, err := f.pg.SavePrompt(ma.ID, oldMain, "legacy seeded mainagent", "system"); err != nil {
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

// TestPromptUpgradesPreserveOperatorCustomizedPrompts pins the no-clobber rule:
// a prompt edited by an operator (or one that no longer carries the old seeded
// wording) must never be reset to the code default by the one-shot upgrades.
func TestPromptUpgradesPreserveOperatorCustomizedPrompts(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	s.seedReporterAgent()
	s.seedTriagerAgent()

	w, err := f.pg.GetAgentByKey("worker")
	if err != nil || w == nil {
		t.Fatalf("worker agent: %v", err)
	}
	ma, err := f.pg.GetAgentByKey("mainagent")
	if err != nil || ma == nil {
		t.Fatalf("mainagent agent: %v", err)
	}

	// 1. A UI edit that still contains every old-default marker: the current-
	// version actor guard must preserve it (a marker alone is not proof it is untouched).
	customWorkerUI := `CUSTOM-WORKER-RULE: only test /health.
**Evidence discipline (bb-mindsets)** ...
Do only the intent you were given, and climb its full 4-rung exploit chain before stopping.
complete that one intent, write the findings back into the knowledge graph, then stop and return.`
	if _, err := f.pg.SavePrompt(w.ID, customWorkerUI, "operator worker customization", "ui"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='worker_prompt_exhaustive_chain_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedWorkerPrompt()
	if cur, err := f.pg.CurrentPrompt(w.ID); err != nil || cur != customWorkerUI {
		t.Fatalf("operator-customized worker prompt was clobbered: cur=%q err=%v", cur[:min(120, len(cur))], err)
	}

	// 2. A UI edit without old markers: also preserved.
	customMainUI := `CUSTOM-MAINAGENT-RULE: never dispatch without asking the operator.`
	if _, err := f.pg.SavePrompt(ma.ID, customMainUI, "operator mainagent customization", "ui"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='mainagent_prompt_default_to_action_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedMainAgentPrompt()
	if cur, err := f.pg.CurrentPrompt(ma.ID); err != nil || cur != customMainUI {
		t.Fatalf("operator-customized mainagent prompt was clobbered: cur=%q err=%v", cur[:min(120, len(cur))], err)
	}

	// 3. Even a system-saved prompt with rewritten old wording (no old markers)
	// is not treated as the old seeded default.
	customWorkerNoMarkers := `CUSTOM-SYSTEM-WORKER: operator wrote a brand-new prompt in a migration.`
	if _, err := f.pg.SavePrompt(w.ID, customWorkerNoMarkers, "rewritten worker", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='worker_prompt_exhaustive_chain_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedWorkerPrompt()
	if cur, err := f.pg.CurrentPrompt(w.ID); err != nil || cur != customWorkerNoMarkers {
		t.Fatalf("rewritten worker prompt without old markers was clobbered: cur=%q err=%v", cur[:min(120, len(cur))], err)
	}
}

// The old goals default told the decomposer to invent a "sane cap (about 12)"
// for every finite goal. SeedPromptIfEmpty is first-insert only and the
// earlier goals prompt reseed is a spent one-shot, so existing DBs need this
// dedicated upgrade or every new task keeps stamping budget_max_intents=12.
func TestGoalsPromptUpgradeRemovesInvented12IntentCap(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	g, err := f.pg.GetAgentByKey("goals")
	if err != nil || g == nil {
		t.Fatalf("goals agent: %v", err)
	}
	oldGoals := "You are a penetration-test goal decomposer.\n" +
		"- budget_max_intents: a sane cap (about 12) for how many intents this goal may consume.\n" +
		"Call set_goals to submit the result."
	if _, err := f.pg.SavePrompt(g.ID, oldGoals, "legacy seeded goals", "system"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='goals_prompt_no_default_intent_cap_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedGoalsPromptNoDefaultCap()
	cur, err := f.pg.CurrentPrompt(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur != agent.BuiltinPromptSeeds()["goals"] {
		t.Fatalf("goals prompt was not upgraded to the no-default-cap default")
	}
	if strings.Contains(cur, "sane cap (about 12)") || !strings.Contains(cur, "never invent a default cap") {
		t.Fatalf("goals prompt still carries the invented cap or lacks the new wording")
	}
}

func TestGoalsPromptUpgradePreservesOperatorEditedPrompt(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	g, err := f.pg.GetAgentByKey("goals")
	if err != nil || g == nil {
		t.Fatalf("goals agent: %v", err)
	}
	custom := "CUSTOM-GOALS: only test /health.\n" +
		"- budget_max_intents: a sane cap (about 12) for how many intents this goal may consume."
	if _, err := f.pg.SavePrompt(g.ID, custom, "operator goals customization", "ui"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='goals_prompt_no_default_intent_cap_v1'`); err != nil {
		t.Fatal(err)
	}
	s.reseedGoalsPromptNoDefaultCap()
	if cur, err := f.pg.CurrentPrompt(g.ID); err != nil || cur != custom {
		t.Fatalf("operator-customized goals prompt was clobbered: cur=%q err=%v", cur, err)
	}
}
